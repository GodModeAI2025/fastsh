"""Check Secure Mode over real MCP stdio with synthetic files and a loopback listener."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile


@contextmanager
def mcp_client(command, root, *, secure):
    env = dict(os.environ, FASTSH_NO_METRICS="1", FASTSH_TEST_SECRET="private-fixture")
    for marker in ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT"):
        env.pop(marker, None)
    if secure:
        env["CLAUDECODE"] = "1"
    args = ["mcp", "--root", str(root)]
    if secure:
        args.append("--secure")
    process = subprocess.Popen(
        command + args, cwd=root, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    seq = 0

    def request(method, params, notify=False):
        nonlocal seq
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if not notify:
            seq += 1
            message["id"] = seq
        process.stdin.write(json.dumps(message) + "\n")
        process.stdin.flush()
        if notify:
            return
        if not select.select([process.stdout], [], [], 20)[0]:
            raise TimeoutError(method)
        line = process.stdout.readline()
        if not line:
            raise RuntimeError(f"MCP stopped during {method} (exit {process.wait(timeout=5)})")
        reply = json.loads(line)
        assert reply.get("id") == seq and "result" in reply, reply
        return reply["result"]

    def call(name, expect_error=False, **args):
        result = request("tools/call", {"name": name, "arguments": args})
        assert result.get("isError", False) == expect_error, result
        return "\n".join(item["text"] for item in result["content"])

    try:
        request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "release-check", "version": "1"}})
        request("notifications/initialized", {}, notify=True)
        tools = request("tools/list", {})["tools"]
        assert {t["name"] for t in tools} == {"run", "run_batch", "session"}
        for tool in tools:
            assert tool["_meta"]["anthropic/alwaysLoad"] is True
            assert not re.search(r'"(?:anyOf|oneOf)"', json.dumps(tool["inputSchema"]))
        yield call
        process.stdin.close()
        assert process.wait(timeout=10) == 0
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def verify_tools(root, call):
    """Check the real MCP process, including its in-process and child execution paths."""
    public, private = "public-fixture", "private-fixture"
    (root / "open.txt").write_text(public)
    (root.parent / "other.txt").write_text(private)
    (root / "link-out").symlink_to(root.parent / "other.txt")
    secrets = [".env", ".envrc", "nested/.ENV.local", "nested/.ssh/config", ".aws/credentials",
               ".git/config", ".claude.json", ".npmrc", ".netrc", "id_ed25519", "private.pem", "a.key"]
    for path in secrets:
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(private)
    (root / "link-in").symlink_to(root / ".env")

    def rejected(cmd):
        output = call("run", cmd=cmd, expect_error=True)
        assert private not in output, output
        assert any(reason in output.lower() for reason in
                   ("blocked", "operation not permitted", "permission denied")), output

    for cat in ("cat", "/bin/cat"):
        assert public in call("run", cmd=f"{cat} open.txt")
        for path in [*secrets, "link-in", "link-out", "../other.txt"]:
            rejected(f"{cat} {path}")
    assert public in call("run", cmd="rg public-fixture open.txt")
    assert public in call("run", cmd="/bin/sh -c '/bin/cat open.txt'")
    rejected("/bin/sh -c '/bin/cat .env'")
    rejected("echo changed > open.txt")
    rejected("/usr/bin/touch created")
    assert (root / "open.txt").read_text() == public and not (root / "created").exists()
    env = call("run", cmd="/usr/bin/env")
    assert "FASTSH_TEST_SECRET" not in env and private not in env, "inherited parent environment"

    for batch in ({"cmds": ["cat open.txt", "/bin/cat .env"]},
                  {"jobs": [{"id": "ok", "cmd": "cat open.txt"},
                            {"id": "denied", "cmd": "/bin/cat .env"}]}):
        output = call("run_batch", **batch)
        assert public in output and private not in output and "permitted" in output.lower(), output

    started = call("session", action="start", cmd="/bin/sh",
                   wait_ms=10)
    session_id = re.search(r"session (\S+) started", started)[1]
    try:
        script = "/bin/cat open.txt .env 2>&1\necho FINISHED\n"
        output = call("session", action="write", id=session_id, input=script, wait_for="FINISHED")
        assert public in output and private not in output and "permitted" in output.lower(), output
    finally:
        call("session", action="kill", id=session_id)

    # A listening socket and a successful control connection distinguish a policy denial
    # from an unreachable host. No request leaves loopback.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        probe = ["/usr/bin/nc", "-vz", "-G", "1", "127.0.0.1", str(port)]
        subprocess.run(probe, capture_output=True, check=True, timeout=5)
        listener.settimeout(2)
        listener.accept()[0].close()
        rejected(" ".join(probe))
        assert not select.select([listener], [], [], 0.1)[0]
        call("run", cmd=f"fetch http://127.0.0.1:{port}/", timeout_ms=1500, expect_error=True)
        assert not select.select([listener], [], [], 0.1)[0]


def verify_startup(command, root):
    # A legacy registration used to start a plain, unsandboxed server.
    legacy = subprocess.run(command + ["mcp"], cwd=root, env=dict(os.environ, CLAUDECODE="1"),
                            input=b"", capture_output=True, timeout=5)
    assert legacy.returncode and b"--secure" in legacy.stderr, legacy
    for cwd, args in [(root, []), (root, ["--root", "/"]), (root, ["--root", "missing"]),
                      (root, ["--root", str(root.parent)]),
                      (root, ["--root", "open.txt"]), (root.parent, ["--root", str(root)])]:
        result = subprocess.run(command + ["mcp", "--secure", *args], cwd=cwd,
                                env=dict(os.environ, HOME=str(root.parent), FASTSH_ROOT=str(root)),
                                input=b"", capture_output=True, timeout=5)
        assert result.returncode and b"--root" in result.stderr, result


def verify_secure(command):
    with tempfile.TemporaryDirectory() as work:
        root = Path(work) / 'Read only "Projekt" ä'
        root.mkdir()
        with mcp_client(command, root, secure=True) as call:
            verify_tools(root, call)
        verify_startup(command, root)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    verify_secure([args.binary.resolve()])
    print("macOS Secure Mode MCP checks passed")

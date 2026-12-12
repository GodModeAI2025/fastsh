# CLAUDE.md

Guidance for **Claude Code** and **Claude Desktop** when using `fastsh` or editing this repo.

**Claude Code permissions.** Use native tools when their permission rules must
apply. Never retry a blocked action through fastsh. The following tips apply
only to separately authorized MCP calls. [Review setup and restrictions](docs/AGENT_SETUP.md#claude-code).

- **Batch parallel checks into one `run_batch` call** (`cwd` + `cmds`, default `8,800 B` cap, or `jobs` DAG via `$OUT_<id>` / `$FILE_<id>`).
- **Use zero-spawn built-ins instead of `python -c`:** `rg --counts`, `rg -N -I`, `fd -H --no-ignore -t f`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn` (filter `total` chunk lines), `outline`, `slice file:A-B`, `awk`, `jq`, `sed`, `diff`, `compact`.
- **Standard mode only.** Use `fetch <url>` for the `L...` structural map (1-hour cache), then `--query`, `--section`, `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache).
- **Sessions** inherit server restrictions. In macOS Secure Mode, network listeners and project writes are blocked.

For module architecture, invariants, and security boundaries, see [`AGENTS.md`](AGENTS.md). Verify changes locally with:

```powershell
cargo test --locked
cargo clippy --all-targets -- -D warnings
cargo build --release --locked
.\target\release\fastsh.exe doctor
```

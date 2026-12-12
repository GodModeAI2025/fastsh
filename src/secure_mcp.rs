//! Launch the entire macOS MCP server inside an independent, read-only sandbox.
use anyhow::{bail, Context, Result};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

const PROFILE: &str = include_str!("secure_mcp.sb");

pub fn project_root(raw: Option<&str>) -> Result<String> {
    let path = raw
        .filter(|s| !s.trim().is_empty())
        .context("Claude Code Secure Mode requires an explicit --root <project>")?;
    let root = PathBuf::from(path)
        .canonicalize()
        .context("invalid --root for Secure Mode")?;
    if !root.is_dir() || root.parent().is_none() {
        bail!("--root must be an existing project directory");
    }
    let home = std::env::home_dir()
        .and_then(|path| path.canonicalize().ok())
        .context("cannot validate --root against the home directory")?;
    if home.starts_with(&root) || root == std::env::temp_dir().canonicalize().unwrap_or_default() {
        bail!("--root must name a project, not the home or temporary directory or a home ancestor");
    }
    root.into_os_string()
        .into_string()
        .map_err(|_| anyhow::anyhow!("--root must be UTF-8"))
}

// Only stdio belongs to the MCP transport. An inherited descriptor can carry
// access granted by the launcher before the sandbox was applied.
fn seal_inherited_fds() -> std::io::Result<()> {
    for entry in std::fs::read_dir("/dev/fd")? {
        let entry = entry?;
        let Ok(fd) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        // SAFETY: single-threaded before Tokio starts. F_SETFD changes descriptor
        // flags only, without taking ownership or closing the directory iterator.
        if fd > 2 && unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

pub fn launch(raw: Option<&str>) -> Result<()> {
    let root = project_root(raw)?;
    // Claude's user-scoped registration is visible to unrelated projects too.
    if !std::env::current_dir()?.canonicalize()?.starts_with(&root) {
        bail!("start Claude Code inside the configured --root project");
    }
    let runner = std::env::current_exe()?.canonicalize()?;
    let executable = runner
        .to_str()
        .context("expected a UTF-8 executable path")?;
    seal_inherited_fds().context("cannot isolate inherited descriptors")?;

    // No shell interpolation and no fallback. On success sandbox-exec replaces
    // this process. A missing executable or rejected profile stops startup.
    let err = Command::new("/usr/bin/sandbox-exec")
        .args([
            "-D",
            &format!("ROOT={root}"),
            "-D",
            &format!("RUNNER={executable}"),
        ])
        .args(["-p", PROFILE, executable, "mcp", "--root", &root])
        .current_dir(&root)
        .env_clear()
        .env("LANG", "en_US.UTF-8")
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("FASTSH_NO_METRICS", "1")
        .exec();
    Err(err).context("could not start macOS sandbox-exec for Secure Mode")
}

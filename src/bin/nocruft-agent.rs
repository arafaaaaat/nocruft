use clap::Parser;
use nocruft::agent::{DEFAULT_AGENT_SOCKET, serve_socket};
use std::path::{Path, PathBuf};

fn parse_non_empty(s: &str) -> Result<String, String> {
    if s.trim().is_empty() {
        return Err("value must not be empty".into());
    }
    Ok(s.to_string())
}

#[derive(Parser)]
#[command(
    name = "nocruft-agent",
    version,
    about = "Privileged maintenance helper daemon for nocruft."
)]
struct AgentCli {
    /// Unix domain socket path to listen on.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_AGENT_SOCKET)]
    socket: PathBuf,

    /// Allow client connections from this numeric UID (repeatable).
    #[arg(long = "allow-uid", value_name = "UID")]
    allow_uids: Vec<u32>,

    /// Allow client connections from SUDO_UID.
    #[arg(long)]
    allow_sudo_user: bool,

    /// Exit after handling N requests.
    #[arg(long, value_name = "N")]
    max_requests: Option<usize>,

    /// Simulate privileged actions without modifying the system.
    #[arg(long)]
    dry_run: bool,

    /// Require client code signature to match this Apple Team ID.
    #[arg(long, value_name = "ID", value_parser = parse_non_empty)]
    allow_team_id: Option<String>,

    /// Allow an exact absolute executable path without a signature (repeatable).
    #[arg(long = "allow-unsigned-exe", value_name = "PATH")]
    allow_unsigned_exes: Vec<PathBuf>,
}

fn validate_unsigned_exe(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(format!(
            "--allow-unsigned-exe must be an absolute path without '..': {}",
            path.display()
        ));
    }
    nocruft::fs_guard::ensure_no_symlink_chain(path)
        .map_err(|e| format!("--allow-unsigned-exe refused symlink component {}: {e}", path.display()))?;
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| format!("--allow-unsigned-exe path unavailable {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "--allow-unsigned-exe must be a regular non-symlink file: {}",
            path.display()
        ));
    }
    let norm = nocruft::fs_guard::normalize_macos_aliases(&nocruft::core::absolute_lexical_path(path));
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
            return Err(format!(
                "--allow-unsigned-exe must be root-owned and not group/world-writable: {}",
                path.display()
            ));
        }
        if let Some(parent) = norm.parent() {
            for anc in parent.ancestors() {
                let am = std::fs::symlink_metadata(anc).map_err(|e| {
                    format!(
                        "--allow-unsigned-exe ancestor unavailable {}: {e}",
                        anc.display()
                    )
                })?;
                if am.file_type().is_symlink()
                    || !am.is_dir()
                    || am.uid() != 0
                    || (am.mode() & 0o022) != 0
                {
                    return Err(format!(
                        "--allow-unsigned-exe ancestor must be a root-owned non-writable directory: {}",
                        anc.display()
                    ));
                }
            }
        }
    }
    Ok(norm)
}

fn main() {
    let cli = AgentCli::parse();
    let mut allowed_uids = Vec::new();
    for uid in cli.allow_uids {
        if !allowed_uids.contains(&uid) {
            allowed_uids.push(uid);
        }
    }
    if cli.allow_sudo_user {
        let suid = std::env::var("SUDO_UID").unwrap_or_else(|_| {
            eprintln!("--allow-sudo-user requires SUDO_UID to be set");
            std::process::exit(2);
        });
        let uid = suid.parse::<u32>().unwrap_or_else(|_| {
            eprintln!("invalid SUDO_UID value: {suid}");
            std::process::exit(2);
        });
        if !allowed_uids.contains(&uid) {
            allowed_uids.push(uid);
        }
    }

    let mut allowed_unsigned_exes = Vec::new();
    for path in &cli.allow_unsigned_exes {
        match validate_unsigned_exe(path) {
            Ok(norm) => {
                if !allowed_unsigned_exes.contains(&norm) {
                    allowed_unsigned_exes.push(norm);
                }
            }
            Err(msg) => {
                eprintln!("{msg}");
                std::process::exit(2);
            }
        }
    }

    if let Err(err) = serve_socket(
        &cli.socket,
        &allowed_uids,
        cli.dry_run,
        cli.max_requests,
        &allowed_unsigned_exes,
        cli.allow_team_id.as_deref(),
    ) {
        eprintln!("nocruft-agent failed on {}: {err}", cli.socket.display());
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid_and_documented() {
        let cmd = AgentCli::command();
        assert!(cmd.get_about().is_some());
        for arg in cmd.get_arguments() {
            if matches!(arg.get_id().as_str(), "help" | "version") {
                continue;
            }
            assert!(
                arg.get_help().is_some(),
                "missing help on --{}",
                arg.get_id()
            );
        }
        cmd.debug_assert();
    }
}

use crate::core::{NocruftError, Result, home_dir};
use crate::fs_guard::{
    FdGuard, ProtectedFolderSet, SafeRemover, ensure_no_symlink_chain, ensure_within_allowed_root,
    open_dir_nofollow_chain,
};
use crate::kb::IgnoreMatcher;
use crate::optimize::{MaintenanceTask, clear_asl_logs_privileged, run_maintenance_task_for_uid};
use crate::protection::{
    MalwareRuleset, MalwareScanConfig, MalwareScanMode, default_open_ruleset,
    scan_malware_with_config_for_peer,
};
use crate::scanners::ScanContext;
use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;

pub const DEFAULT_AGENT_SOCKET: &str = "/var/run/com.nocruft.agent.sock";

const SOL_LOCAL: libc::c_int = 0;
const LOCAL_PEERCRED: libc::c_int = 0x001;
const LOCAL_PEERTOKEN: libc::c_int = 0x006;
const XUCRED_VERSION: libc::c_uint = 0;

/// Typed allowlisted IPC protocol for the privileged helper daemon.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum AgentRequest {
    Ping,
    RemovePath {
        path: PathBuf,
        #[serde(default)]
        allowed_root: PathBuf,
    },
    RemoveAslLogs,
    RunMaintenance {
        task: MaintenanceTask,
        #[serde(default)]
        dry_run: bool,
    },
    ForgetPackageReceipt {
        bundle_id: String,
    },
    LaunchctlBootout {
        plist_path: PathBuf,
    },
    ScanRootPaths {
        paths: Vec<PathBuf>,
        #[serde(default)]
        mode: MalwareScanMode,
        rules: Option<Box<MalwareRuleset>>,
    },
    TerminateProcess {
        pid: i32,
    },
    ClearCronjob {
        user: String,
    },
    RemoveSafariHomepage {
        plist_path: PathBuf,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentResponse {
    pub ok: bool,
    pub detail: String,
    pub euid: u32,
}

impl AgentResponse {
    fn ok(detail: impl Into<String>) -> Self {
        Self {
            ok: true,
            detail: detail.into(),
            euid: unsafe { libc::geteuid() },
        }
    }

    fn err(detail: impl Into<String>) -> Self {
        Self {
            ok: false,
            detail: detail.into(),
            euid: unsafe { libc::geteuid() },
        }
    }
}

/// Validates peer Unix socket UID via `LOCAL_PEERCRED` (`xucred`).
pub fn verify_peer_uid(stream: &UnixStream, allowed_uids: &[u32]) -> Result<u32> {
    let mut cred: libc::xucred = unsafe { std::mem::zeroed() };
    let mut len: libc::socklen_t = std::mem::size_of::<libc::xucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERCRED,
            (&mut cred as *mut libc::xucred) as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0
        || (len as usize) < std::mem::size_of::<libc::xucred>()
        || cred.cr_version != XUCRED_VERSION
    {
        return Err(NocruftError::Protected(
            "failed to verify Unix socket peer credentials".into(),
        ));
    }
    let peer_uid = cred.cr_uid;
    let self_uid = unsafe { libc::geteuid() };
    if peer_uid != 0 && peer_uid != self_uid && !allowed_uids.contains(&peer_uid) {
        return Err(NocruftError::Protected(format!(
            "unauthorized peer uid {peer_uid}"
        )));
    }
    Ok(peer_uid)
}

/// Audit token of the connected Unix-socket peer (`LOCAL_PEERTOKEN`, `audit_token_t`
/// = 8 u32 fields: auid, euid, egid, ruid, rgid, pid, asid, pidversion).
#[derive(Debug, Clone, Copy, Default)]
pub struct PeerAuditToken {
    pub pid: i32,
    pub euid: u32,
    pub egid: u32,
    pub raw: [u32; 8],
}

/// Reads the peer's full 32-byte `audit_token_t` from the Unix socket (`LOCAL_PEERTOKEN`).
pub fn peer_audit_token(stream: &UnixStream) -> Option<PeerAuditToken> {
    let mut token = [0u32; 8];
    let mut len = std::mem::size_of_val(&token) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            SOL_LOCAL,
            LOCAL_PEERTOKEN,
            token.as_mut_ptr() as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || len as usize != std::mem::size_of_val(&token) {
        return None;
    }
    // struct audit_token_t { unsigned int val[8]; } with fields:
    // [0]=auid [1]=euid [2]=egid [3]=ruid [4]=rgid [5]=pid [6]=asid [7]=pidversion
    Some(PeerAuditToken {
        pid: token[5] as i32,
        euid: token[1],
        egid: token[2],
        raw: token,
    })
}

/// Returns the executable path of a running pid via `libproc` (`PROC_PIDPATHINFO_MAXSIZE`).
pub fn pid_executable_path(pid: i32) -> Option<PathBuf> {
    let mut buf = [0u8; 4096];
    let rc =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if rc <= 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(rc as usize);
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..end])))
}

/// Returns the executable path bound to a kernel `audit_token_t` (macOS 11+), avoiding PID/execve races.
fn pid_executable_path_audittoken(token: &[u32; 8]) -> Option<PathBuf> {
    unsafe extern "C" {
        fn proc_pidpath_audittoken(
            audittoken: *mut [u32; 8],
            buffer: *mut libc::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }
    let mut tok = *token;
    let mut buf = [0u8; 4096];
    let rc = unsafe {
        proc_pidpath_audittoken(&mut tok, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32)
    };
    if rc <= 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(rc as usize);
    Some(PathBuf::from(std::ffi::OsStr::from_bytes(&buf[..end])))
}

/// Verifies the connected peer process's live code signature via its kernel `audit_token_t`
/// (`SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidityWithErrors`) against `allowed_team_id`.
pub fn verify_peer_codesign(
    stream: &UnixStream,
    allowed_uids: &[u32],
    allowed_team_id: Option<&str>,
) -> std::result::Result<PeerAuditToken, (NocruftError, crate::fs_guard::CodeSignInfo)> {
    let token = peer_audit_token(stream).ok_or_else(|| {
        (
            NocruftError::Protected("failed to read peer audit token".into()),
            crate::fs_guard::CodeSignInfo::default(),
        )
    })?;
    if token.euid != 0
        && token.euid != unsafe { libc::geteuid() }
        && !allowed_uids.contains(&token.euid)
    {
        return Err((
            NocruftError::Protected(format!("unauthorized peer euid {}", token.euid)),
            crate::fs_guard::CodeSignInfo::default(),
        ));
    }
    let cs = crate::fs_guard::inspect_codesign_audit_token(&token.raw, true, true);
    let Some(team_id) = allowed_team_id.filter(|s| !s.is_empty()) else {
        return Err((
            NocruftError::Protected("no --allow-team-id configured for peer verification".into()),
            cs,
        ));
    };
    let label = pid_executable_path_audittoken(&token.raw)
        .unwrap_or_else(|| PathBuf::from(format!("pid:{}", token.pid)));
    if let Err(e) = check_peer_codesign_info(&label, &cs, team_id) {
        return Err((e, cs));
    }
    Ok(token)
}

fn check_peer_codesign_info(
    exe: &Path,
    cs: &crate::fs_guard::CodeSignInfo,
    pinned_team_id: &str,
) -> Result<()> {
    if !cs.signed || !cs.valid || cs.revoked || cs.adhoc {
        return Err(NocruftError::Protected(format!(
            "peer '{}' is not a validly code-signed client (signed={}, valid={}, revoked={}, adhoc={})",
            exe.display(),
            cs.signed,
            cs.valid,
            cs.revoked,
            cs.adhoc
        )));
    }
    if cs.team_id.as_deref() != Some(pinned_team_id) {
        return Err(NocruftError::Protected(format!(
            "peer team id {:?} does not match pinned {}",
            cs.team_id, pinned_team_id
        )));
    }
    Ok(())
}

fn has_parent_dir_component(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
}

fn has_com_apple_prefix(name: &str) -> bool {
    name.to_ascii_lowercase().starts_with("com.apple.")
}

/// Executes one allowlisted request enforcing `PrivilegedSymlinkGuard` and input validation.
pub fn handle_agent_request(req: AgentRequest, dry_run: bool) -> AgentResponse {
    handle_agent_request_for_peer(req, dry_run, unsafe { libc::geteuid() })
}

pub fn handle_agent_request_for_peer(
    req: AgentRequest,
    server_dry_run: bool,
    peer_uid: u32,
) -> AgentResponse {
    match req {
        AgentRequest::Ping => AgentResponse::ok(format!(
            "nocruft-agent v{} pid={} dry_run={}",
            env!("CARGO_PKG_VERSION"),
            std::process::id(),
            server_dry_run
        )),
        AgentRequest::RemovePath { path, allowed_root } => {
            if has_parent_dir_component(&path) || has_parent_dir_component(&allowed_root) {
                return AgentResponse::err("refused path containing '..'");
            }
            // Server-side containment: the client-supplied `allowed_root` is only
            // an upper bound; non-root peers are restricted to their own home roots.
            let Some((_, peer_home)) = passwd_for_uid(peer_uid) else {
                return AgentResponse::err(format!("cannot resolve home for peer uid {peer_uid}"));
            };
            let mut server_roots = vec![
                peer_home.join("Library/Caches"),
                peer_home.join("Library/Logs"),
                peer_home.join(".Trash"),
            ];
            if peer_uid == 0 {
                server_roots.push(PathBuf::from("/Library/Caches"));
                server_roots.push(PathBuf::from("/Library/Logs"));
                server_roots.push(PathBuf::from("/private/var/log/asl"));
            }
            // Tests use tempfile dirs; never allow /tmp (world-writable) in production.
            #[cfg(test)]
            server_roots.push(std::env::temp_dir());
            let root_ok = if allowed_root.as_os_str().is_empty() {
                server_roots
                    .iter()
                    .any(|r| ensure_within_allowed_root(&path, r).is_ok())
            } else {
                // Both the client root and a server root must contain the target.
                server_roots
                    .iter()
                    .any(|r| ensure_within_allowed_root(&path, r).is_ok())
                    && ensure_within_allowed_root(&path, &allowed_root).is_ok()
            };
            if !root_ok {
                return AgentResponse::err(format!(
                    "refused: '{}' is outside the agent's allowed removal roots",
                    path.display()
                ));
            }
            let remover =
                SafeRemover::with_protected(ProtectedFolderSet::default_system(), server_dry_run);
            match remover.remove_item(&path) {
                Ok(()) => AgentResponse::ok(format!("removed {}", path.display())),
                Err(e) => AgentResponse::err(e.to_string()),
            }
        }
        AgentRequest::RemoveAslLogs => match clear_asl_logs_privileged(server_dry_run) {
            Ok(()) => AgentResponse::ok("ASL logs cleared"),
            Err(e) => AgentResponse::err(e),
        },
        AgentRequest::RunMaintenance { task, dry_run } => {
            let effective_dry = server_dry_run || dry_run;
            let Some((_, peer_home)) = passwd_for_uid(peer_uid) else {
                return AgentResponse::err(format!("cannot resolve home for peer uid {peer_uid}"));
            };
            let out = run_maintenance_task_for_uid(task, &peer_home, Some(peer_uid), effective_dry);
            AgentResponse {
                ok: out.succeeded,
                detail: out.detail,
                euid: unsafe { libc::geteuid() },
            }
        }
        AgentRequest::ForgetPackageReceipt { bundle_id } => {
            if !is_safe_bundle_identifier(&bundle_id) {
                return AgentResponse::err("invalid package bundle identifier");
            }
            if server_dry_run {
                return AgentResponse::ok(format!(
                    "dry-run: /usr/sbin/pkgutil --forget {bundle_id}"
                ));
            }
            match Command::new("/usr/sbin/pkgutil")
                .env_clear()
                .args(["--forget", &bundle_id])
                .output()
            {
                Ok(out) if out.status.success() => {
                    AgentResponse::ok(format!("forgot receipt {bundle_id}"))
                }
                Ok(out) => {
                    AgentResponse::err(String::from_utf8_lossy(&out.stderr).trim().to_string())
                }
                Err(e) => AgentResponse::err(e.to_string()),
            }
        }
        AgentRequest::LaunchctlBootout { plist_path } => {
            if has_parent_dir_component(&plist_path) {
                return AgentResponse::err("refused plist path containing '..'");
            }
            let is_plist = plist_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("plist"))
                .unwrap_or(false);
            if !is_plist {
                return AgentResponse::err("launchctl target must be a .plist file");
            }
            let is_apple_plist = plist_path
                .file_name()
                .and_then(|s| s.to_str())
                .map(has_com_apple_prefix)
                .unwrap_or(false);
            if is_apple_plist {
                return AgentResponse::err("refused unloading Apple system plist");
            }
            if ensure_no_symlink_chain(&plist_path).is_err() {
                return AgentResponse::err("refused symlink plist target");
            }
            let Some((_, peer_home)) = passwd_for_uid(peer_uid) else {
                return AgentResponse::err(format!("cannot resolve home for peer uid {peer_uid}"));
            };
            let allowed_launch_roots = if peer_uid == 0 {
                vec![
                    PathBuf::from("/Library/LaunchAgents"),
                    PathBuf::from("/Library/LaunchDaemons"),
                    peer_home.join("Library/LaunchAgents"),
                ]
            } else {
                // Non-root peers may only manage their own user LaunchAgents.
                vec![peer_home.join("Library/LaunchAgents")]
            };
            let under_allowed = allowed_launch_roots
                .iter()
                .any(|root| ensure_within_allowed_root(&plist_path, root).is_ok());
            if !under_allowed {
                return AgentResponse::err(format!(
                    "plist '{}' outside LaunchAgents/LaunchDaemons",
                    plist_path.display()
                ));
            }
            let Ok(canonical_plist) = fs::canonicalize(&plist_path) else {
                return AgentResponse::err("plist target does not exist or cannot be resolved");
            };
            if !allowed_launch_roots
                .iter()
                .any(|root| ensure_within_allowed_root(&canonical_plist, root).is_ok())
            {
                return AgentResponse::err("resolved plist escaped LaunchAgents/LaunchDaemons");
            }
            if canonical_plist
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(has_com_apple_prefix)
            {
                return AgentResponse::err("refused unloading Apple system plist");
            }
            let validated_label = {
                use std::os::unix::fs::MetadataExt;
                use std::os::unix::io::FromRawFd;
                let (Some(parent), Some(fname)) =
                    (canonical_plist.parent(), canonical_plist.file_name())
                else {
                    return AgentResponse::err("invalid plist path");
                };
                let Ok(c_fname) = CString::new(fname.as_bytes()) else {
                    return AgentResponse::err("invalid plist filename");
                };
                let dir_fd = match open_dir_nofollow_chain(parent) {
                    Ok(fd) => FdGuard(fd),
                    Err(e) => return AgentResponse::err(e.to_string()),
                };
                let fd = unsafe {
                    libc::openat(
                        dir_fd.0,
                        c_fname.as_ptr(),
                        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return AgentResponse::err(
                        "failed opening plist target without following symlinks",
                    );
                }
                let file = unsafe { fs::File::from_raw_fd(fd) };
                let Ok(meta) = file.metadata() else {
                    return AgentResponse::err("failed reading plist metadata");
                };
                if !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
                    return AgentResponse::err("plist target is not a regular bounded file");
                }
                if peer_uid != 0 && meta.uid() != peer_uid {
                    return AgentResponse::err("refused unloading plist not owned by peer user");
                }
                let Ok(plist::Value::Dictionary(dict)) =
                    plist::Value::from_reader(BufReader::new(file.take(1024 * 1024 + 1)))
                else {
                    return AgentResponse::err("invalid plist dictionary");
                };
                let label = dict
                    .get("Label")
                    .and_then(|v| v.as_string())
                    .map(str::to_owned);
                if let Some(ref lbl) = label
                    && has_com_apple_prefix(lbl)
                {
                    return AgentResponse::err("refused unloading plist with Apple Label");
                }
                if peer_uid != 0 {
                    let Some(ref lbl) = label else {
                        return AgentResponse::err("plist is missing required Label");
                    };
                    if !is_safe_launchd_label(lbl) {
                        return AgentResponse::err("refused unloading plist with invalid Label");
                    }
                    if is_system_launch_label(lbl) {
                        return AgentResponse::err(
                            "refused unloading Label matching a system LaunchAgent/LaunchDaemon",
                        );
                    }
                }
                label
            };
            if server_dry_run {
                let msg = if peer_uid != 0 {
                    let lbl = validated_label.as_deref().unwrap_or_default();
                    format!("dry-run: /bin/launchctl bootout gui/{peer_uid}/{lbl}")
                } else {
                    format!(
                        "dry-run: /bin/launchctl unload -w {}",
                        canonical_plist.display()
                    )
                };
                return AgentResponse::ok(msg);
            }
            let out = if peer_uid != 0 {
                let target = format!(
                    "gui/{peer_uid}/{}",
                    validated_label.as_deref().unwrap_or_default()
                );
                Command::new("/bin/launchctl")
                    .env_clear()
                    .args(["bootout", &target])
                    .output()
            } else {
                Command::new("/bin/launchctl")
                    .env_clear()
                    .args(["unload", "-w"])
                    .arg(&canonical_plist)
                    .output()
            };
            match out {
                Ok(out) if out.status.success() => {
                    AgentResponse::ok(format!("unloaded {}", canonical_plist.display()))
                }
                Ok(out) => {
                    AgentResponse::err(String::from_utf8_lossy(&out.stderr).trim().to_string())
                }
                Err(e) => AgentResponse::err(e.to_string()),
            }
        }
        AgentRequest::ScanRootPaths { paths, mode, rules } => {
            if paths.is_empty() || paths.len() > 32 {
                return AgentResponse::err("paths must contain 1..=32 directories");
            }
            let Some((_, peer_home)) = passwd_for_uid(peer_uid) else {
                return AgentResponse::err("cannot resolve peer home");
            };
            let mut canonical_paths = Vec::with_capacity(paths.len());
            for p in &paths {
                if !p.is_absolute()
                    || has_parent_dir_component(p)
                    || ensure_no_symlink_chain(p).is_err()
                {
                    return AgentResponse::err(format!(
                        "unsafe or non-absolute path '{}'",
                        p.display()
                    ));
                }
                let Ok(canon) = fs::canonicalize(p) else {
                    return AgentResponse::err(format!("cannot resolve path '{}'", p.display()));
                };
                canonical_paths.push(canon);
            }
            if peer_uid != 0 {
                #[cfg_attr(not(test), allow(unused_mut))]
                let mut allowed_roots = vec![
                    peer_home.clone(),
                    PathBuf::from("/Applications"),
                    PathBuf::from("/Library/LaunchAgents"),
                    PathBuf::from("/Library/LaunchDaemons"),
                ];
                #[cfg(test)]
                allowed_roots.push(std::env::temp_dir());
                let canon_allowed: Vec<PathBuf> = allowed_roots
                    .into_iter()
                    .filter_map(|r| fs::canonicalize(&r).ok())
                    .map(|r| crate::fs_guard::norm_path_key_icase(&r))
                    .collect();
                for p in &canonical_paths {
                    let pk = crate::fs_guard::norm_path_key_icase(p);
                    if !canon_allowed.iter().any(|root| pk.starts_with(root)) {
                        return AgentResponse::err(format!(
                            "refused scan root '{}' outside allowed roots",
                            p.display()
                        ));
                    }
                }
            }
            if let Some(ref custom) = rules
                && crate::rule_sign::verify_ruleset(custom, None).is_err()
            {
                return AgentResponse::err("refused unsigned or invalid custom rules");
            }
            let rs = rules
                .map(|rules| *rules)
                .unwrap_or_else(default_open_ruleset);
            let cfg = MalwareScanConfig::for_mode(mode);
            let mut ctx = ScanContext::system_default(IgnoreMatcher::default());
            ctx.home = peer_home.clone();
            ctx.protected = ProtectedFolderSet::for_home(&peer_home);
            ctx.applications_dirs = vec![
                PathBuf::from("/Applications"),
                peer_home.join("Applications"),
            ];
            let hit = scan_malware_with_config_for_peer(
                &ctx,
                &canonical_paths,
                &rs,
                &cfg,
                None,
                Some(peer_uid),
            );
            let json = serde_json::to_string(&hit).unwrap_or_else(|_| "null".into());
            AgentResponse::ok(json)
        }
        AgentRequest::TerminateProcess { pid } => {
            if pid <= 1 || pid == std::process::id() as i32 {
                return AgentResponse::err("refused invalid, init, or agent pid");
            }
            // Snapshot process identity BEFORE checking its executable path so PID reuse cannot slip through.
            let Some((orig_uid, orig_start_s, orig_start_u)) = process_bsd_identity(pid) else {
                return AgentResponse::err(format!("process pid {pid} not found"));
            };
            if peer_uid != 0 && orig_uid != peer_uid {
                return AgentResponse::err(format!(
                    "refused terminating process owned by another user (pid {pid})"
                ));
            }
            let Some(exe) = pid_executable_path(pid) else {
                return AgentResponse::err(format!("process pid {pid} not found"));
            };
            if is_protected_process_path(&exe) {
                return AgentResponse::err(format!(
                    "refused terminating protected process {}",
                    exe.display()
                ));
            }
            if server_dry_run {
                return AgentResponse::ok(format!("dry-run: kill -TERM {pid}"));
            }
            // Re-verify PID identity (uid + start timestamp) immediately before kill(2).
            let Some((cur_uid, cur_start_s, cur_start_u)) = process_bsd_identity(pid) else {
                return AgentResponse::err(format!("process pid {pid} exited before terminate"));
            };
            if (cur_uid, cur_start_s, cur_start_u) != (orig_uid, orig_start_s, orig_start_u) {
                return AgentResponse::err(format!("refused terminating reused pid {pid}"));
            }
            let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
            if rc == 0 {
                AgentResponse::ok(format!("terminated pid {pid}"))
            } else {
                AgentResponse::err(format!(
                    "kill({pid}) failed: {}",
                    std::io::Error::last_os_error()
                ))
            }
        }
        AgentRequest::ClearCronjob { user } => {
            let valid_user = !user.is_empty()
                && user.len() <= 64
                && !user.starts_with('-')
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
            if !valid_user {
                return AgentResponse::err("invalid crontab username");
            }
            if peer_uid != 0
                && passwd_for_uid(peer_uid).map(|(n, _)| n).as_deref() != Some(user.as_str())
            {
                return AgentResponse::err("refused: crontab target does not match peer user");
            }
            if server_dry_run {
                return AgentResponse::ok(format!("dry-run: /usr/bin/crontab -u {user} -r"));
            }
            match Command::new("/usr/bin/crontab")
                .env_clear()
                .args(["-u", &user, "-r"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    AgentResponse::ok(format!("cleared crontab for {user}"))
                }
                Ok(out) => {
                    AgentResponse::err(String::from_utf8_lossy(&out.stderr).trim().to_string())
                }
                Err(e) => AgentResponse::err(e.to_string()),
            }
        }
        AgentRequest::RemoveSafariHomepage { plist_path } => {
            if has_parent_dir_component(&plist_path)
                || !is_allowed_safari_pref_path(&plist_path, peer_uid)
                || ensure_no_symlink_chain(&plist_path).is_err()
            {
                return AgentResponse::err(
                    "refused Safari preference path outside the peer's home",
                );
            }
            let Ok(canonical_plist) = fs::canonicalize(&plist_path) else {
                return AgentResponse::err("Safari preference file does not exist");
            };
            if !is_allowed_safari_pref_path(&canonical_plist, peer_uid) {
                return AgentResponse::err(
                    "resolved Safari preference path outside the peer's home",
                );
            }
            if server_dry_run {
                return AgentResponse::ok(format!(
                    "dry-run: clear HomePage and NewTabPageURL in {}",
                    canonical_plist.display()
                ));
            }
            match clear_safari_homepage_file(&canonical_plist, peer_uid) {
                Ok(()) => AgentResponse::ok(format!(
                    "cleared Safari homepage keys in {}",
                    canonical_plist.display()
                )),
                Err(e) => AgentResponse::err(e),
            }
        }
    }
}

pub(crate) fn passwd_for_uid(uid: u32) -> Option<(String, PathBuf)> {
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    loop {
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 65536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 || result.is_null() || pwd.pw_name.is_null() || pwd.pw_dir.is_null() {
            return None;
        }
        break;
    }
    let name = unsafe { CStr::from_ptr(pwd.pw_name) }
        .to_str()
        .ok()?
        .to_string();
    let dir = unsafe { CStr::from_ptr(pwd.pw_dir) }
        .to_str()
        .ok()?
        .to_string();
    Some((name, PathBuf::from(dir)))
}

fn is_allowed_safari_pref_path(path: &Path, peer_uid: u32) -> bool {
    let Some((_, home)) = passwd_for_uid(peer_uid) else {
        return false;
    };
    let mut allowed = vec![
        home.join("Library/Preferences/com.apple.Safari.plist"),
        home.join(
            "Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari.plist",
        ),
    ];
    if peer_uid == 0 {
        allowed.push(PathBuf::from("/Library/Preferences/com.apple.Safari.plist"));
        allowed.push(PathBuf::from(
            "/Library/Containers/com.apple.Safari/Data/Library/Preferences/com.apple.Safari.plist",
        ));
    }
    let norm = crate::fs_guard::norm_path_key_icase(path);
    allowed
        .iter()
        .any(|p| crate::fs_guard::norm_path_key_icase(p) == norm)
}

fn clear_safari_homepage_file(
    plist_path: &Path,
    peer_uid: u32,
) -> std::result::Result<(), String> {
    use std::os::unix::io::FromRawFd;
    let parent = plist_path
        .parent()
        .ok_or_else(|| "Safari plist has no parent directory".to_string())?;
    let fname = plist_path
        .file_name()
        .ok_or_else(|| "Safari plist has no filename".to_string())?;
    let c_fname = CString::new(fname.as_bytes()).map_err(|_| "invalid filename".to_string())?;
    let dir_fd = FdGuard(open_dir_nofollow_chain(parent).map_err(|e| e.to_string())?);

    let in_fd = unsafe {
        libc::openat(
            dir_fd.0,
            c_fname.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if in_fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let file = unsafe { fs::File::from_raw_fd(in_fd) };
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() || meta.len() > 1024 * 1024 {
        return Err("Safari preference path is not a regular bounded file".into());
    }
    if meta.nlink() != 1 {
        return Err("refused Safari preference file with hardlink count != 1".into());
    }
    if peer_uid != 0 && meta.uid() != peer_uid {
        return Err("refused Safari preference file not owned by peer user".into());
    }
    match plist::Value::from_reader(BufReader::new(file.take(1024 * 1024 + 1))) {
        Ok(plist::Value::Dictionary(mut dict)) => {
            dict.remove("HomePage");
            dict.remove("NewTabPageURL");
            let tmp_name = format!(
                ".nocruft_safari_{}_{}.tmp",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            );
            let c_tmp = CString::new(tmp_name.as_str()).map_err(|_| "invalid tmp name".to_string())?;
            let out_fd = unsafe {
                libc::openat(
                    dir_fd.0,
                    c_tmp.as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    0o600 as libc::c_uint,
                )
            };
            if out_fd < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            let mut out = unsafe { fs::File::from_raw_fd(out_fd) };
            let unlink_tmp = || unsafe { libc::unlinkat(dir_fd.0, c_tmp.as_ptr(), 0) };
            if let Err(e) = plist::Value::Dictionary(dict).to_writer_binary(&mut out) {
                drop(out);
                unlink_tmp();
                return Err(e.to_string());
            }
            use std::os::unix::io::AsRawFd;
            if let Err(e) = out.set_permissions(meta.permissions()) {
                drop(out);
                unlink_tmp();
                return Err(e.to_string());
            }
            if unsafe { libc::geteuid() } == 0 {
                let rc = unsafe { libc::fchown(out.as_raw_fd(), meta.uid(), meta.gid()) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    drop(out);
                    unlink_tmp();
                    return Err(err.to_string());
                }
            }
            if let Err(e) = out.sync_all() {
                drop(out);
                unlink_tmp();
                return Err(e.to_string());
            }
            drop(out);
            if unsafe { libc::renameat(dir_fd.0, c_tmp.as_ptr(), dir_fd.0, c_fname.as_ptr()) } != 0 {
                let err = std::io::Error::last_os_error();
                unlink_tmp();
                return Err(err.to_string());
            }
            if unsafe { libc::fsync(dir_fd.0) } != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            Ok(())
        }
        Ok(_) => Err("unexpected plist root type".into()),
        Err(e) => Err(e.to_string()),
    }
}

fn is_protected_process_path(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    [
        "/system/",
        "/usr/libexec/",
        "/bin/",
        "/sbin/",
        "/usr/bin/",
        "/usr/sbin/",
        "/library/",
        "/private/var/root/",
        "/var/root/",
    ]
    .iter()
    .any(|prefix| s.starts_with(prefix))
}

fn process_bsd_identity(pid: i32) -> Option<(u32, u64, u64)> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo) as *mut libc::c_void,
            expected,
        )
    };
    if rc != expected {
        return None;
    }
    Some((info.pbi_uid, info.pbi_start_tvsec, info.pbi_start_tvusec))
}

fn read_request_line(stream: &UnixStream) -> std::io::Result<String> {
    const MAX_REQUEST_BYTES: usize = 1024 * 1024;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut reader = stream;
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 4096];
    loop {
        let now = std::time::Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "request deadline exceeded",
            ));
        }
        let _ = reader.set_read_timeout(Some(deadline - now));
        let n = match reader.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 {
            break;
        }
        if let Some(pos) = chunk[..n].iter().position(|&b| b == b'\n') {
            if buf.len() + pos + 1 > MAX_REQUEST_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "request too large",
                ));
            }
            buf.extend_from_slice(&chunk[..=pos]);
            return String::from_utf8(buf).map_err(|e| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, format!("invalid utf-8: {e}"))
            });
        }
        if buf.len() + n > MAX_REQUEST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request too large",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "request too large or incomplete",
    ))
}

fn is_system_launch_label(label: &str) -> bool {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    for dir in [
        "/Library/LaunchAgents",
        "/Library/LaunchDaemons",
        "/System/Library/LaunchAgents",
        "/System/Library/LaunchDaemons",
    ] {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            if !p
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("plist"))
            {
                continue;
            }
            if p.file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|stem| stem.eq_ignore_ascii_case(label))
            {
                return true;
            }
            let read_target = match fs::symlink_metadata(&p) {
                Ok(m) if m.file_type().is_symlink() => {
                    // System LaunchAgents may symlink to root-owned plists in /Applications or /Library.
                    let Ok(canon) = fs::canonicalize(&p) else {
                        continue;
                    };
                    let Ok(cm) = fs::symlink_metadata(&canon) else {
                        continue;
                    };
                    let norm = crate::fs_guard::norm_path_key_icase(&canon);
                    let in_sys = ["/library", "/system/library", "/applications", "/usr"]
                        .iter()
                        .any(|r| norm.starts_with(r));
                    if !in_sys || cm.uid() != 0 || !cm.file_type().is_file() {
                        continue;
                    }
                    canon
                }
                Ok(m) if m.file_type().is_file() => p,
                _ => continue,
            };
            if let Ok(file) = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&read_target)
                && let Ok(meta) = file.metadata()
                && meta.file_type().is_file()
                && meta.len() <= 1024 * 1024
                && let Ok(plist::Value::Dictionary(dict)) =
                    plist::Value::from_reader(BufReader::new(file.take(1024 * 1024 + 1)))
                && dict
                    .get("Label")
                    .and_then(|v| v.as_string())
                    .is_some_and(|l| l.eq_ignore_ascii_case(label))
            {
                return true;
            }
        }
    }
    false
}

fn is_safe_launchd_label(label: &str) -> bool {
    !label.is_empty()
        && !label.starts_with('-')
        && !has_com_apple_prefix(label)
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'@'))
}

fn is_safe_bundle_identifier(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && !has_com_apple_prefix(id)
        && id.contains('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Runs the Unix-socket daemon loop (stops cleanly if `max_requests` is `Some(n)`).
pub fn serve_socket(
    socket_path: &Path,
    allowed_uids: &[u32],
    dry_run: bool,
    max_requests: Option<usize>,
    allowed_unsigned_exes: &[PathBuf],
    allowed_team_id: Option<&str>,
) -> std::io::Result<()> {
    serve_socket_with_ready(
        socket_path,
        allowed_uids,
        dry_run,
        max_requests,
        None,
        allowed_unsigned_exes,
        allowed_team_id,
    )
}

struct SocketCleanupGuard<'a> {
    path: &'a Path,
    dev_ino: Option<(u64, u64)>,
}
impl Drop for SocketCleanupGuard<'_> {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if let Ok(meta) = fs::symlink_metadata(self.path)
            && meta.file_type().is_socket()
            && self
                .dev_ino
                .is_some_and(|(dev, ino)| meta.dev() == dev && meta.ino() == ino)
        {
            let _ = fs::remove_file(self.path);
        }
    }
}

fn is_safe_root_socket_ancestor(anc: &Path, meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != 0 {
        return false;
    }
    if (meta.mode() & 0o022) == 0 {
        return true;
    }
    // macOS ships `/private/var/run` as `0o775 root:daemon` (gid 1).
    let norm = crate::fs_guard::norm_path_key_icase(anc);
    norm == Path::new("/private/var/run") && meta.gid() == 1 && (meta.mode() & 0o002) == 0
}

fn serve_socket_with_ready(
    socket_path: &Path,
    allowed_uids: &[u32],
    dry_run: bool,
    max_requests: Option<usize>,
    ready: Option<std::sync::mpsc::Sender<()>>,
    allowed_unsigned_exes: &[PathBuf],
    allowed_team_id: Option<&str>,
) -> std::io::Result<()> {
    // Validate multi-UID and unsigned-exe policy BEFORE touching or unlinking anything at `socket_path`.
    if unsafe { libc::geteuid() } == 0 && allowed_uids.len() > 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "multiple --allow-uid values are not supported on a single owner-only socket",
        ));
    }
    if unsafe { libc::geteuid() } == 0
        && !allowed_unsigned_exes.is_empty()
        && allowed_uids.iter().any(|&u| u != 0)
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing --allow-unsigned-exe for non-root --allow-uid when running as root",
        ));
    }
    if has_parent_dir_component(socket_path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing '..' component in socket path",
        ));
    }
    if let Some(raw_parent) = socket_path.parent()
        && !raw_parent.as_os_str().is_empty()
    {
        ensure_no_symlink_chain(raw_parent)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
    }
    let abs_socket = crate::core::absolute_lexical_path(socket_path);
    let socket_path = abs_socket.as_path();
    let check_root_ancestors = |dir: &Path, require_exists: bool| -> std::io::Result<()> {
        let abs_parent = crate::fs_guard::normalize_macos_aliases(
            &crate::core::absolute_lexical_path(dir),
        );
        for anc in abs_parent.ancestors() {
            let meta = match fs::symlink_metadata(anc) {
                Ok(m) => m,
                Err(e) if !require_exists && e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            if !is_safe_root_socket_ancestor(anc, &meta) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "refusing root socket in unsafe ancestor dir '{}'",
                        anc.display()
                    ),
                ));
            }
        }
        Ok(())
    };
    if let Some(parent) = socket_path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_no_symlink_chain(parent)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        if unsafe { libc::geteuid() } == 0 {
            check_root_ancestors(parent, false)?;
        }
        fs::create_dir_all(parent)?;
        if unsafe { libc::geteuid() } == 0 {
            check_root_ancestors(parent, true)?;
        }
    }
    let mut pinned_unsigned_exes: Vec<(PathBuf, (u64, u64))> =
        Vec::with_capacity(allowed_unsigned_exes.len());
    for p in allowed_unsigned_exes {
        use std::os::unix::fs::MetadataExt;
        ensure_no_symlink_chain(p)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        let canon = fs::canonicalize(p)?;
        let meta = fs::symlink_metadata(&canon)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("refusing non-regular allowlisted exe '{}'", p.display()),
            ));
        }
        if unsafe { libc::geteuid() } == 0 {
            if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!(
                        "allowlisted exe must be root-owned and not group/world-writable: '{}'",
                        p.display()
                    ),
                ));
            }
            if let Some(parent) = canon.parent() {
                for anc in parent.ancestors() {
                    let am = fs::symlink_metadata(anc)?;
                    if am.file_type().is_symlink()
                        || !am.is_dir()
                        || am.uid() != 0
                        || (am.mode() & 0o022) != 0
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!(
                                "allowlisted exe ancestor must be a root-owned non-writable directory: '{}'",
                                anc.display()
                            ),
                        ));
                    }
                }
            }
        }
        pinned_unsigned_exes.push((canon, (meta.dev(), meta.ino())));
    }
    if let Ok(meta) = fs::symlink_metadata(socket_path) {
        use std::os::unix::fs::FileTypeExt;
        if !meta.file_type().is_socket() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "refusing to unlink non-socket path '{}'",
                    socket_path.display()
                ),
            ));
        }
        let _ = fs::remove_file(socket_path);
    }
    // Bind under restrictive umask(0077) so the socket is never world-accessible even briefly.
    let old_mask = unsafe { libc::umask(0o077) };
    let bind_res = UnixListener::bind(socket_path);
    unsafe { libc::umask(old_mask) };
    let listener = bind_res?;
    let sock_dev_ino = {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let m = fs::symlink_metadata(socket_path)?;
        if !m.file_type().is_socket() || m.uid() != unsafe { libc::geteuid() } {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "bound socket path '{}' is not owned socket",
                    socket_path.display()
                ),
            ));
        }
        Some((m.dev(), m.ino()))
    };
    let _cleanup = SocketCleanupGuard {
        path: socket_path,
        dev_ino: sock_dev_ino,
    };
    // Tighten socket to owner-only (0o600) and chown via dirfd + AT_SYMLINK_NOFOLLOW
    // so a race inside `/private/var/run` (root:daemon) cannot redirect chmod/chown to a symlink target.
    {
        let sock_parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket has no parent dir")
            })?;
        let sock_name = socket_path.file_name().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "socket has no filename")
        })?;
        let c_name = CString::new(sock_name.as_bytes()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid socket name")
        })?;
        let parent_fd = crate::fs_guard::open_dir_nofollow_chain(sock_parent)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
        let close_fd = crate::fs_guard::FdGuard(parent_fd);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                close_fd.0,
                c_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let expected = sock_dev_ino.expect("verified above");
        if (st.st_mode & libc::S_IFMT) != libc::S_IFSOCK
            || st.st_dev as u64 != expected.0
            || st.st_ino != expected.1
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "socket path changed during startup",
            ));
        }
        if unsafe { libc::geteuid() } == 0 && allowed_uids.len() == 1 {
            let rc = unsafe {
                libc::fchownat(
                    close_fd.0,
                    c_name.as_ptr(),
                    allowed_uids[0],
                    u32::MAX,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        let rc = unsafe {
            libc::fchmodat(
                close_fd.0,
                c_name.as_ptr(),
                0o600,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    if let Some(tx) = ready {
        let _ = tx.send(());
    }
    let mut handled = 0usize;
    const MAX_CONCURRENT_CONNS: usize = 8;
    let active_workers = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut workers: Vec<std::thread::JoinHandle<()>> = Vec::new();
    let shared_uids = std::sync::Arc::new(allowed_uids.to_vec());
    let shared_pinned = std::sync::Arc::new(pinned_unsigned_exes);
    let shared_team_id: std::sync::Arc<Option<String>> =
        std::sync::Arc::new(allowed_team_id.map(String::from));
    let allow_unsigned = cfg!(test) || !allowed_unsigned_exes.is_empty();

    for conn in listener.incoming() {
        let mut stream = match conn {
            Ok(s) => s,
            Err(_) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
        };
        // Reap finished worker threads and bound concurrency so a stalled peer cannot block all clients.
        let mut idx = 0;
        while idx < workers.len() {
            if workers[idx].is_finished() {
                let _ = workers.swap_remove(idx).join();
            } else {
                idx += 1;
            }
        }
        while active_workers.load(std::sync::atomic::Ordering::Acquire) >= MAX_CONCURRENT_CONNS {
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        active_workers.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        let active_clone = active_workers.clone();
        let uids_clone = shared_uids.clone();
        let pinned_clone = shared_pinned.clone();
        let team_clone = shared_team_id.clone();
        workers.push(std::thread::spawn(move || {
            struct ActiveGuard(std::sync::Arc<std::sync::atomic::AtomicUsize>);
            impl Drop for ActiveGuard {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
                }
            }
            let _guard = ActiveGuard(active_clone);
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
            let resp = match verify_peer_codesign(&stream, &uids_clone, team_clone.as_deref()) {
                Err((codesign_err, cs_info)) => {
                    // Never fall back on revoked certs, invalid signatures, or foreign Team IDs.
                    // Ad-hoc arm64 dev/test binaries lack a cert chain for revocation checks, so
                    // re-verify live code integrity without revocation before allowing fallback.
                    let fallback_eligible = allow_unsigned
                        && (cs_info.is_definitely_unsigned()
                            || (cs_info.adhoc
                                && !cs_info.revoked
                                && cs_info.team_id.is_none()
                                && peer_audit_token(&stream).is_some_and(|tok| {
                                    crate::fs_guard::inspect_codesign_audit_token(
                                        &tok.raw, true, false,
                                    )
                                    .valid
                                })));
                    if fallback_eligible {
                        match verify_peer_uid(&stream, &uids_clone).and_then(|uid| {
                            let token = peer_audit_token(&stream).ok_or_else(|| {
                                NocruftError::Protected("failed to read peer audit token".into())
                            })?;
                            if token.euid != uid {
                                return Err(NocruftError::Protected(
                                    "peer audit token euid mismatch".into(),
                                ));
                            }
                            let exe = pid_executable_path_audittoken(&token.raw).ok_or_else(|| {
                                NocruftError::Protected("cannot resolve peer executable".into())
                            })?;
                            let dev_ok = if !pinned_clone.is_empty() {
                                let Ok(exe_norm) = fs::canonicalize(&exe) else {
                                    return Err(NocruftError::Protected(
                                        "cannot canonicalize peer executable".into(),
                                    ));
                                };
                                let Ok(exe_meta) = fs::symlink_metadata(&exe_norm) else {
                                    return Err(NocruftError::Protected(
                                        "cannot stat peer executable".into(),
                                    ));
                                };
                                use std::os::unix::fs::MetadataExt;
                                let exe_id = (exe_meta.dev(), exe_meta.ino());
                                pinned_clone
                                    .iter()
                                    .any(|(canon, dev_ino)| canon == &exe_norm && *dev_ino == exe_id)
                            } else if cfg!(test) {
                                let agent_home =
                                    fs::canonicalize(home_dir()).unwrap_or_else(|_| home_dir());
                                let peer_home = passwd_for_uid(uid)
                                    .map(|(_, home)| fs::canonicalize(&home).unwrap_or(home))
                                    .unwrap_or_else(|| agent_home.clone());
                                let exe_key = fs::canonicalize(&exe)
                                    .map(|p| crate::fs_guard::norm_path_key_icase(&p))
                                    .unwrap_or_else(|_| crate::fs_guard::norm_path_key_icase(&exe));
                                exe_key
                                    .starts_with(crate::fs_guard::norm_path_key_icase(&peer_home))
                                    || exe_key.starts_with(crate::fs_guard::norm_path_key_icase(
                                        &agent_home,
                                    ))
                            } else {
                                false
                            };
                            if dev_ok {
                                Ok((uid, exe))
                            } else {
                                Err(NocruftError::Protected(format!(
                                    "unsigned peer rejected ({codesign_err}); executable {}",
                                    exe.display()
                                )))
                            }
                        }) {
                            Ok((peer_uid, _exe)) => match read_request_line(&stream) {
                                Ok(line) => match serde_json::from_str::<AgentRequest>(&line) {
                                    Ok(req) => handle_agent_request_for_peer(req, dry_run, peer_uid),
                                    Err(e) => AgentResponse::err(format!("malformed request: {e}")),
                                },
                                Err(e) => AgentResponse::err(e.to_string()),
                            },
                            Err(e) => AgentResponse::err(e.to_string()),
                        }
                    } else {
                        AgentResponse::err(codesign_err.to_string())
                    }
                }
                Ok(token) => match read_request_line(&stream) {
                    Ok(line) => match serde_json::from_str::<AgentRequest>(&line) {
                        Ok(req) => handle_agent_request_for_peer(req, dry_run, token.euid),
                        Err(e) => AgentResponse::err(format!("malformed request: {e}")),
                    },
                    Err(e) => AgentResponse::err(e.to_string()),
                },
            };
            if let Ok(json) = serde_json::to_string(&resp) {
                let _ = writeln!(stream, "{json}");
                let _ = stream.flush();
            }
        }));
        handled += 1;
        if let Some(limit) = max_requests
            && handled >= limit
        {
            break;
        }
    }
    for w in workers {
        let _ = w.join();
    }
    Ok(())
}

/// Sends one typed request over Unix domain socket to a running `nocruft-agent`.
pub fn call_agent(socket_path: &Path, req: &AgentRequest) -> Result<AgentResponse> {
    const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_read_timeout(Some(std::time::Duration::from_secs(30)))?;
    stream.set_write_timeout(Some(std::time::Duration::from_secs(10)))?;
    let line = serde_json::to_string(req).map_err(|e| NocruftError::InvalidInput(e.to_string()))?;
    writeln!(stream, "{line}")?;
    stream.flush()?;

    let mut resp_line = String::new();
    let mut reader = BufReader::new(stream).take(MAX_RESPONSE_BYTES + 1);
    reader.read_line(&mut resp_line)?;
    if resp_line.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(NocruftError::InvalidInput("agent response exceeded size cap".into()));
    }
    serde_json::from_str::<AgentResponse>(&resp_line)
        .map_err(|e| NocruftError::InvalidInput(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn safari_pref_path_is_limited_to_peer_home() {
        let uid = unsafe { libc::geteuid() };
        let (_, home) = passwd_for_uid(uid).unwrap();
        assert!(is_allowed_safari_pref_path(
            &home.join("Library/Preferences/com.apple.Safari.plist"),
            uid
        ));
        assert!(!is_allowed_safari_pref_path(
            Path::new("/tmp/x/Library/Preferences/com.apple.Safari.plist"),
            uid
        ));
    }

    #[test]
    fn agent_enforces_symlink_root_containment_and_unix_socket_ipc() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("allowed");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let target_in = root.join("old.cache");
        let victim_out = outside.join("keep.txt");
        fs::write(&target_in, b"junk").unwrap();
        fs::write(&victim_out, b"keep").unwrap();

        let escape_link = root.join("link_out");
        symlink(&outside, &escape_link).unwrap();

        let sock = dir.path().join("nocruft-agent.sock");
        let sock_srv = sock.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            serve_socket_with_ready(&sock_srv, &[], false, Some(4), Some(tx), &[], None).unwrap()
        });
        rx.recv().unwrap();

        let ping = call_agent(&sock, &AgentRequest::Ping).unwrap();
        assert!(ping.ok, "ping failed: {}", ping.detail);

        // Reject symlink escape outside allowed_root
        let esc_resp = call_agent(
            &sock,
            &AgentRequest::RemovePath {
                path: escape_link.join("keep.txt"),
                allowed_root: root.clone(),
            },
        )
        .unwrap();
        assert!(!esc_resp.ok);
        assert!(victim_out.exists());

        // Reject invalid pkgutil receipt identifier
        let bad_pkg = call_agent(
            &sock,
            &AgentRequest::ForgetPackageReceipt {
                bundle_id: "--help".into(),
            },
        )
        .unwrap();
        assert!(!bad_pkg.ok);

        // Allow valid file removal strictly inside allowed_root
        let ok_rm = call_agent(
            &sock,
            &AgentRequest::RemovePath {
                path: target_in.clone(),
                allowed_root: root.clone(),
            },
        )
        .unwrap();
        assert!(ok_rm.ok);
        assert!(!target_in.exists());

        // Reject when allowed_root itself is a symlink pointing outside
        let sym_root = dir.path().join("fake_root_sym");
        symlink(&outside, &sym_root).unwrap();
        let sym_root_resp = handle_agent_request(
            AgentRequest::RemovePath {
                path: sym_root.join("keep.txt"),
                allowed_root: sym_root,
            },
            false,
        );
        assert!(!sym_root_resp.ok);
        assert!(victim_out.exists());

        // Reject Apple package receipts and Apple LaunchDaemon bootout
        let apple_pkg = handle_agent_request(
            AgentRequest::ForgetPackageReceipt {
                bundle_id: "com.apple.pkg.Core".into(),
            },
            true,
        );
        assert!(!apple_pkg.ok);
        let apple_plist = handle_agent_request(
            AgentRequest::LaunchctlBootout {
                plist_path: PathBuf::from("/Library/LaunchDaemons/com.apple.demo.plist"),
            },
            true,
        );
        assert!(!apple_plist.ok);

        // Monotonic dry-run: even when server_dry_run=false, client dry_run=true forces dry-run!
        // And RepairDiskPermissions uses peer_uid (501), never uid 0!
        let perm_resp = handle_agent_request_for_peer(
            AgentRequest::RunMaintenance {
                task: MaintenanceTask::RepairDiskPermissions,
                dry_run: true,
            },
            false,
            501,
        );
        assert!(perm_resp.ok);
        assert!(perm_resp.detail.contains("resetUserPermissions / 501"));

        // New ops: dry-run cron, Safari homepage reset, pid<=1 guard, ScanRootPaths
        let bad_pid = handle_agent_request(AgentRequest::TerminateProcess { pid: 1 }, true);
        assert!(!bad_pid.ok);
        let self_pid = handle_agent_request(
            AgentRequest::TerminateProcess {
                pid: std::process::id() as i32,
            },
            true,
        );
        assert!(!self_pid.ok);
        let missing_pid =
            handle_agent_request(AgentRequest::TerminateProcess { pid: 999_999 }, true);
        assert!(!missing_pid.ok);

        let current_user = passwd_for_uid(unsafe { libc::geteuid() })
            .map(|(n, _)| n)
            .unwrap_or_default();
        let cron_dry = handle_agent_request(
            AgentRequest::ClearCronjob {
                user: current_user.clone(),
            },
            true,
        );
        assert!(cron_dry.ok && cron_dry.detail.contains(&format!("-u {current_user} -r")));
        if unsafe { libc::geteuid() } != 0 {
            let other_cron = handle_agent_request(
                AgentRequest::ClearCronjob {
                    user: "root".into(),
                },
                true,
            );
            assert!(
                !other_cron.ok,
                "non-root peer must not clear another user's crontab"
            );
        }

        let saf_pref = root.join("Library/Preferences/com.apple.Safari.plist");
        fs::create_dir_all(saf_pref.parent().unwrap()).unwrap();
        let mut dict = plist::Dictionary::new();
        dict.insert(
            "HomePage".into(),
            plist::Value::String("https://evil.test".into()),
        );
        plist::Value::Dictionary(dict)
            .to_file_xml(&saf_pref)
            .unwrap();
        let saf_resp = handle_agent_request(
            AgentRequest::RemoveSafariHomepage {
                plist_path: saf_pref.clone(),
            },
            false,
        );
        assert!(
            !saf_resp.ok,
            "path outside the peer's home must be rejected"
        );
        clear_safari_homepage_file(&fs::canonicalize(&saf_pref).unwrap(), 0).unwrap();
        let cleared = plist::Value::from_file(&saf_pref).unwrap();
        assert!(cleared.as_dictionary().unwrap().get("HomePage").is_none());

        let scan_resp = handle_agent_request(
            AgentRequest::ScanRootPaths {
                paths: vec![root.clone()],
                mode: MalwareScanMode::Fast,
                rules: None,
            },
            true,
        );
        assert!(scan_resp.ok);
        if unsafe { libc::geteuid() } != 0 {
            let root_scan = handle_agent_request(
                AgentRequest::ScanRootPaths {
                    paths: vec![PathBuf::from("/")],
                    mode: MalwareScanMode::Fast,
                    rules: None,
                },
                true,
            );
            assert!(!root_scan.ok);
        }

        handle.join().unwrap();
        assert!(
            fs::symlink_metadata(&sock).is_err(),
            "socket should be unlinked on daemon exit"
        );
    }

    #[test]
    fn non_root_peer_cannot_bootout_system_launch_items() {
        let resp = handle_agent_request_for_peer(
            AgentRequest::LaunchctlBootout {
                plist_path: PathBuf::from("/Library/LaunchDaemons/com.example.vendor.plist"),
            },
            true,
            501,
        );
        assert!(
            !resp.ok,
            "non-root peer must not unload system launch items"
        );
    }

    #[test]
    fn peer_codesign_rejects_revoked_certificate() {
        const TEST_TEAM_ID: &str = "TESTTEAM01";
        let cs = crate::fs_guard::CodeSignInfo {
            signed: true,
            valid: true,
            revoked: true,
            adhoc: false,
            apple_platform: false,
            team_id: Some(TEST_TEAM_ID.into()),
            status: 0,
        };
        let err = check_peer_codesign_info(Path::new("/usr/bin/true"), &cs, TEST_TEAM_ID)
            .unwrap_err();
        assert!(matches!(err, NocruftError::Protected(_)));

        let ok_cs = crate::fs_guard::CodeSignInfo {
            revoked: false,
            ..cs
        };
        assert!(check_peer_codesign_info(Path::new("/usr/bin/true"), &ok_cs, TEST_TEAM_ID).is_ok());
    }

    #[test]
    fn rejects_case_variant_apple_bundle_id_and_plist() {
        assert!(!is_safe_bundle_identifier("Com.Apple.Safari"));
        assert!(!is_safe_bundle_identifier("COM.APPLE.finder"));
        assert!(is_safe_bundle_identifier("com.example.tool"));
        let resp = handle_agent_request_for_peer(
            AgentRequest::LaunchctlBootout {
                plist_path: PathBuf::from("/Library/LaunchDaemons/Com.Apple.demo.PLIST"),
            },
            true,
            0,
        );
        assert!(!resp.ok);
        assert!(resp.detail.contains("Apple"), "detail={}", resp.detail);
    }

    #[test]
    fn serve_socket_refuses_to_unlink_regular_file_or_symlink() {
        let dir = tempdir().unwrap();
        let reg = dir.path().join("keep.txt");
        fs::write(&reg, b"important").unwrap();
        assert!(serve_socket_with_ready(&reg, &[], true, Some(1), None, &[], None).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"important");

        let lnk = dir.path().join("link.sock");
        symlink(&reg, &lnk).unwrap();
        assert!(serve_socket_with_ready(&lnk, &[], true, Some(1), None, &[], None).is_err());
        assert!(fs::symlink_metadata(&lnk).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&reg).unwrap(), b"important");
    }

    #[test]
    fn root_socket_ancestor_allows_only_macos_var_run_group_write() {
        if let Ok(meta) = fs::symlink_metadata("/private/var/run") {
            assert!(is_safe_root_socket_ancestor(
                Path::new("/private/var/run"),
                &meta
            ));
            assert!(!is_safe_root_socket_ancestor(
                Path::new("/private/tmp/other"),
                &meta
            ));
        }
        let dir = tempdir().unwrap();
        let sock = dir.path().join("agent.sock");
        let missing = dir.path().join("nonexistent-exe");
        assert!(serve_socket_with_ready(&sock, &[], true, Some(1), None, &[missing], None).is_err());
    }
}

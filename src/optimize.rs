use crate::core::{CancellationToken, NocruftError, Result, deterministic_node_id};
use crate::fs_guard::SafeRemover;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

unsafe extern "C" {
    fn nocruft_purgeable_estimate(mount_path: *const libc::c_char) -> u64;
    fn nocruft_start_disk_recovery(
        mount_path: *const libc::c_char,
        bytes_needed: u64,
        out_bytes_free: *mut u64,
    ) -> bool;
    fn valloc(size: libc::size_t) -> *mut libc::c_void;
}

/// Disk capacity summary (`get_disk_space`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskSpaceReport {
    pub mount_point: PathBuf,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub purgeable_bytes: u64,
}

/// Queries volume total, available, and CoreServices purgeable recovery estimate.
/// Returns the display name of the volume mounted at `mount_point`.
/// Uses `NSURLVolumeNameKey`-style lookup through `getattrlist` when available,
/// otherwise falls back to the standard startup volume name.
pub fn volume_name(mount_point: &Path) -> String {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        // ATTR_VOL_NAME = 0x00000020 (attrlist bit), volume name lives in attr_data.
        #[repr(C)]
        struct AttrList {
            bitmapcount: u16,
            reserved: u16,
            commonattr: u32,
            volattr: u32,
            dirattr: u32,
            fileattr: u32,
            forkattr: u32,
        }
        #[repr(C)]
        struct AttrBuf {
            length: u32,
            name: [u8; 256],
        }
        if let Ok(c) = CString::new(mount_point.as_os_str().as_bytes()) {
            let mut list = AttrList {
                bitmapcount: 5,
                reserved: 0,
                commonattr: 0,
                volattr: 0x0000_2000, // ATTR_VOL_NAME
                dirattr: 0,
                fileattr: 0,
                forkattr: 0,
            };
            let mut buf = AttrBuf {
                length: 0,
                name: [0; 256],
            };
            let rc = unsafe {
                libc::getattrlist(
                    c.as_ptr(),
                    &mut list as *mut _ as *mut libc::c_void,
                    &mut buf as *mut _ as *mut libc::c_void,
                    std::mem::size_of::<AttrBuf>(),
                    0,
                )
            };
            if rc == 0 && buf.length >= 8 {
                let off = i32::from_ne_bytes(buf.name[0..4].try_into().unwrap_or([0; 4]));
                let len = i32::from_ne_bytes(buf.name[4..8].try_into().unwrap_or([0; 4]));
                if off >= 8 && len > 0 {
                    let start = off as usize;
                    let end = start.saturating_add(len as usize);
                    if end <= buf.name.len() {
                        let s = String::from_utf8_lossy(&buf.name[start..end])
                            .trim_end_matches('\0')
                            .trim()
                            .to_string();
                        if !s.is_empty() {
                            return s;
                        }
                    }
                }
            }
        }
    }
    if mount_point == Path::new("/") {
        "Macintosh HD".to_string()
    } else {
        mount_point
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Volume")
            .to_string()
    }
}

pub fn get_disk_space(mount_point: &Path) -> Result<DiskSpaceReport> {
    let c_path = CString::new(mount_point.as_os_str().as_bytes())
        .map_err(|_| NocruftError::InvalidInput("interior nul in mount path".into()))?;
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let bsize = u64::from(stat.f_bsize);
    let total_bytes = stat.f_blocks.saturating_mul(bsize);
    let available_bytes = stat.f_bavail.saturating_mul(bsize);
    let purgeable_bytes = unsafe { nocruft_purgeable_estimate(c_path.as_ptr()) };
    Ok(DiskSpaceReport {
        mount_point: mount_point.to_path_buf(),
        total_bytes,
        available_bytes,
        purgeable_bytes,
    })
}

/// Triggers `CSDiskSpaceStartRecovery` to reclaim macOS purgeable space (`PurgeableOptimizeTaskRunner`).
pub fn free_purgeable_space(mount_point: &Path, dry_run: bool) -> Result<DiskSpaceReport> {
    let before = get_disk_space(mount_point)?;
    if dry_run || before.purgeable_bytes == 0 {
        return Ok(before);
    }
    let c_path = CString::new(mount_point.as_os_str().as_bytes())
        .map_err(|_| NocruftError::InvalidInput("interior nul in mount path".into()))?;
    let mut free_after = 0u64;
    let ok = unsafe {
        nocruft_start_disk_recovery(c_path.as_ptr(), before.purgeable_bytes, &mut free_after)
    };
    if ok {
        let after = get_disk_space(mount_point)?;
        if after.available_bytes > before.available_bytes {
            return Ok(after);
        }
    }
    // Fallback: thin Time Machine local snapshots (`tmutil thinlocalsnapshots`),
    // which are the main share of purgeable space when CoreServices recovery
    // makes no progress.
    let purgeable_arg = before.purgeable_bytes.to_string();
    let _ = Command::new("/usr/bin/tmutil")
        .env_clear()
        .arg("thinlocalsnapshots")
        .arg(mount_point)
        .arg(&purgeable_arg)
        .arg("4")
        .output();
    let after = get_disk_space(mount_point)?;
    if after.available_bytes > before.available_bytes || ok {
        Ok(after)
    } else {
        Err(NocruftError::CommandFailed(
            "CSDiskSpaceStartRecovery returned false and snapshot thinning freed nothing".into(),
        ))
    }
}

/// Snapshot of macOS Mach VM statistics (`host_statistics64(HOST_VM_INFO64)`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct VmMemoryStats {
    pub page_size: u64,
    pub free_bytes: u64,
    pub active_bytes: u64,
    pub inactive_bytes: u64,
    pub wired_bytes: u64,
    pub compressed_bytes: u64,
    pub purgeable_bytes: u64,
}

impl VmMemoryStats {
    #[allow(deprecated)]
    pub fn read_current() -> Result<Self> {
        let page_size = unsafe { libc::vm_page_size } as u64;
        let mut info: libc::vm_statistics64_data_t = unsafe { std::mem::zeroed() };
        let mut count: libc::mach_msg_type_number_t = (std::mem::size_of::<
            libc::vm_statistics64_data_t,
        >() / std::mem::size_of::<libc::integer_t>())
            as libc::mach_msg_type_number_t;

        let host = unsafe { libc::mach_host_self() };
        let kr = unsafe {
            libc::host_statistics64(
                host,
                libc::HOST_VM_INFO64,
                (&mut info as *mut libc::vm_statistics64_data_t) as libc::host_info64_t,
                &mut count,
            )
        };
        unsafe extern "C" {
            fn mach_port_deallocate(
                task: libc::mach_port_t,
                name: libc::mach_port_t,
            ) -> libc::kern_return_t;
        }
        unsafe {
            mach_port_deallocate(libc::mach_task_self(), host);
        }
        if kr != libc::KERN_SUCCESS {
            return Err(NocruftError::CommandFailed(format!(
                "host_statistics64 failed with kern_return_t {kr}"
            )));
        }
        let ps = page_size;
        Ok(Self {
            page_size: ps,
            free_bytes: u64::from(info.free_count).saturating_mul(ps),
            active_bytes: u64::from(info.active_count).saturating_mul(ps),
            inactive_bytes: u64::from(info.inactive_count).saturating_mul(ps),
            wired_bytes: u64::from(info.wire_count).saturating_mul(ps),
            compressed_bytes: u64::from(info.compressor_page_count).saturating_mul(ps),
            purgeable_bytes: u64::from(info.purgeable_count).saturating_mul(ps),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RamCleanResult {
    pub before: VmMemoryStats,
    pub after: VmMemoryStats,
    pub freed_bytes: u64,
    pub chunks_allocated: usize,
}

/// 1:1 implementation of `CMRAMCleaner._cleanMemoryWithCancellationBlock:` using
/// incompressible random 1 KiB buffers copied across 256 MiB `valloc` pressure chunks.
pub fn free_up_ram(
    cancel: &CancellationToken,
    max_chunks_override: Option<usize>,
    dry_run: bool,
) -> Result<RamCleanResult> {
    let before = VmMemoryStats::read_current()?;
    if dry_run {
        return Ok(RamCleanResult {
            before,
            after: before,
            freed_bytes: 0,
            chunks_allocated: 0,
        });
    }

    const CHUNK_SIZE: usize = 0x1000_0000; // 256 MiB
    const STRIDE: usize = 1024;
    const NUM_SEEDS: usize = 10;

    // 1. Allocate 10 x 1 KiB random incompressible buffers via arc4random_buf.
    let mut seeds: Vec<Vec<u8>> = (0..NUM_SEEDS)
        .map(|_| {
            let mut buf = vec![0u8; STRIDE];
            unsafe { libc::arc4random_buf(buf.as_mut_ptr() as *mut libc::c_void, STRIDE) };
            buf
        })
        .collect();

    let target_chunks = max_chunks_override
        .map(|c| c.clamp(1, 16))
        .unwrap_or_else(|| {
            // Divide reclaimable/available memory into 256 MiB chunks, capped sensibly.
            let est = (before
                .free_bytes
                .saturating_add(before.inactive_bytes)
                .saturating_add(before.purgeable_bytes)
                >> 28) as usize;
            est.clamp(1, 16)
        });

    let mut allocs: Vec<*mut libc::c_void> = Vec::with_capacity(target_chunks);
    let mut pressure_trips = 0u32;

    for _ in 0..target_chunks {
        if cancel.is_cancelled() {
            break;
        }
        let ptr = unsafe { valloc(CHUNK_SIZE) };
        if ptr.is_null() {
            break;
        }
        allocs.push(ptr);

        // Fill 256 MiB in 1 KiB steps from random seed buffers so VM compressor cannot squash pages.
        let steps = CHUNK_SIZE / STRIDE;
        let base = ptr as *mut u8;
        for step in 0..steps {
            let pick = (unsafe { libc::arc4random() } % NUM_SEEDS as u32) as usize;
            unsafe {
                std::ptr::copy_nonoverlapping(
                    seeds[pick].as_ptr(),
                    base.add(step * STRIDE),
                    STRIDE,
                );
            }
        }

        if let Ok(cur) = VmMemoryStats::read_current() {
            let cur_used_pressure = cur
                .active_bytes
                .saturating_add(cur.wired_bytes)
                .saturating_add(cur.compressed_bytes);
            let prev_pressure = before
                .active_bytes
                .saturating_add(before.wired_bytes)
                .saturating_add(before.compressed_bytes);
            if cur.free_bytes < before.free_bytes / 2 || cur_used_pressure < prev_pressure {
                pressure_trips += 1;
            }
            if pressure_trips > 1 {
                break;
            }
        }
    }

    let chunks_allocated = allocs.len();
    for ptr in allocs {
        unsafe { libc::free(ptr) };
    }
    seeds.clear();

    let after = VmMemoryStats::read_current().unwrap_or(before);
    let freed_bytes = after.free_bytes.saturating_sub(before.free_bytes);
    Ok(RamCleanResult {
        before,
        after,
        freed_bytes,
        chunks_allocated,
    })
}

/// Supported maintenance tasks matching `PerformanceService` & `skill-performance.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MaintenanceTask {
    FlushDnsCache,
    FreeUpPurgeableSpace,
    ReindexSpotlight,
    RepairDiskPermissions,
    SpeedUpMail,
    FreeUpRam,
    RunPeriodicScripts,
    ThinLocalSnapshots,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceOutcome {
    pub task: MaintenanceTask,
    pub succeeded: bool,
    pub requires_privilege: bool,
    pub detail: String,
}

/// Runs a maintenance task; when `dry_run` is true, validates prerequisites without mutating system state.
pub fn run_maintenance_task(
    task: MaintenanceTask,
    home: &Path,
    dry_run: bool,
) -> MaintenanceOutcome {
    run_maintenance_task_for_uid(task, home, None, dry_run)
}

/// Runs a maintenance task targeting an explicit user UID (essential when invoked as root via `sudo`/`nocruft-agent`).
pub fn run_maintenance_task_for_uid(
    task: MaintenanceTask,
    home: &Path,
    target_uid: Option<u32>,
    dry_run: bool,
) -> MaintenanceOutcome {
    match task {
        MaintenanceTask::FlushDnsCache => exec_system_cmd(
            task,
            true,
            dry_run,
            &[
                ("/usr/bin/dscacheutil", &["-flushcache"]),
                ("/usr/bin/killall", &["-HUP", "mDNSResponder"]),
            ],
        ),
        MaintenanceTask::ReindexSpotlight => {
            exec_system_cmd(task, true, dry_run, &[("/usr/bin/mdutil", &["-E", "/"])])
        }
        MaintenanceTask::RepairDiskPermissions => {
            let resolved_uid = match target_uid {
                Some(u) => u,
                None => std::env::var("SUDO_UID")
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                    .filter(|&u| u != 0)
                    .unwrap_or_else(|| unsafe { libc::getuid() }),
            };
            if resolved_uid == 0 {
                return MaintenanceOutcome {
                    task,
                    succeeded: false,
                    requires_privilege: true,
                    detail: "refused resetUserPermissions for uid 0; run via sudo or pass target user uid".into(),
                };
            }
            let uid = resolved_uid.to_string();
            if dry_run {
                return MaintenanceOutcome {
                    task,
                    succeeded: true,
                    requires_privilege: true,
                    detail: format!("dry-run: /usr/sbin/diskutil resetUserPermissions / {uid}"),
                };
            }
            run_single_cmd(
                task,
                true,
                "/usr/sbin/diskutil",
                &["resetUserPermissions", "/", &uid],
            )
        }
        MaintenanceTask::RunPeriodicScripts => {
            if macos_major_version().unwrap_or(15) >= 14 {
                return MaintenanceOutcome {
                    task,
                    succeeded: false,
                    requires_privilege: true,
                    detail: "periodic scripts are only supported before macOS 14".into(),
                };
            }
            exec_system_cmd(
                task,
                true,
                dry_run,
                &[("/usr/sbin/periodic", &["daily", "weekly", "monthly"])],
            )
        }
        MaintenanceTask::ThinLocalSnapshots => exec_system_cmd(
            task,
            true,
            dry_run,
            &[(
                "/usr/bin/tmutil",
                &["thinlocalsnapshots", "/", "10000000000", "4"],
            )],
        ),
        MaintenanceTask::SpeedUpMail => speed_up_mail(home, dry_run),
        MaintenanceTask::FreeUpPurgeableSpace => {
            match free_purgeable_space(Path::new("/"), dry_run) {
                Ok(rep) => MaintenanceOutcome {
                    task,
                    succeeded: true,
                    requires_privilege: false,
                    detail: format!(
                        "available={} purgeable={}",
                        rep.available_bytes, rep.purgeable_bytes
                    ),
                },
                Err(e) => MaintenanceOutcome {
                    task,
                    succeeded: false,
                    requires_privilege: false,
                    detail: e.to_string(),
                },
            }
        }
        MaintenanceTask::FreeUpRam => match free_up_ram(&CancellationToken::new(), None, dry_run) {
            Ok(r) => MaintenanceOutcome {
                task,
                succeeded: true,
                requires_privilege: false,
                detail: format!("freed={} chunks={}", r.freed_bytes, r.chunks_allocated),
            },
            Err(e) => MaintenanceOutcome {
                task,
                succeeded: false,
                requires_privilege: false,
                detail: e.to_string(),
            },
        },
    }
}

fn speed_up_mail(home: &Path, dry_run: bool) -> MaintenanceOutcome {
    let task = MaintenanceTask::SpeedUpMail;
    if is_process_running("Mail") {
        return MaintenanceOutcome {
            task,
            succeeded: false,
            requires_privilege: false,
            detail: "Mail is open — quit Mail before reindexing".into(),
        };
    }

    let mut dbs = Vec::new();
    for mail_dir in [
        home.join("Library/Mail"),
        home.join("Library/Containers/com.apple.mail/Data/Library/Mail"),
    ] {
        for entry in walkdir::WalkDir::new(&mail_dir)
            .max_depth(4)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file() && entry.file_name() == "Envelope Index" {
                let p = entry.path().to_path_buf();
                if !dbs.contains(&p) {
                    dbs.push(p);
                }
            }
        }
    }

    if dbs.is_empty() {
        return MaintenanceOutcome {
            task,
            succeeded: false,
            requires_privilege: false,
            detail: "Mail Envelope Index database not found".into(),
        };
    }
    if dry_run {
        return MaintenanceOutcome {
            task,
            succeeded: true,
            requires_privilege: false,
            detail: format!("dry-run: VACUUM {} Envelope Index DB(s)", dbs.len()),
        };
    }
    for db in &dbs {
        if let Err(e) = crate::fs_guard::ensure_no_symlink_chain(db) {
            return MaintenanceOutcome {
                task,
                succeeded: false,
                requires_privilege: false,
                detail: format!("refused symlinked Mail DB {}: {e}", db.display()),
            };
        }
        match crate::fs_guard::open_sqlite_nofollow_verified(
            db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            None,
        ) {
            Ok(conn) => {
                let _ = conn.busy_timeout(std::time::Duration::from_secs(3));
                if let Err(e) = conn.execute_batch("VACUUM;") {
                    return MaintenanceOutcome {
                        task,
                        succeeded: false,
                        requires_privilege: false,
                        detail: format!("VACUUM {} failed: {e}", db.display()),
                    };
                }
            }
            Err(e) => {
                return MaintenanceOutcome {
                    task,
                    succeeded: false,
                    requires_privilege: false,
                    detail: format!("open {} failed: {e}", db.display()),
                };
            }
        }
    }
    MaintenanceOutcome {
        task,
        succeeded: true,
        requires_privilege: false,
        detail: format!("vacuumed {} Mail Envelope Index database(s)", dbs.len()),
    }
}

fn exec_system_cmd(
    task: MaintenanceTask,
    requires_privilege: bool,
    dry_run: bool,
    cmds: &[(&str, &[&str])],
) -> MaintenanceOutcome {
    if dry_run {
        let preview = cmds
            .iter()
            .map(|(bin, args)| format!("{bin} {}", args.join(" ")))
            .collect::<Vec<_>>()
            .join(" && ");
        return MaintenanceOutcome {
            task,
            succeeded: true,
            requires_privilege,
            detail: format!("dry-run: {preview}"),
        };
    }
    for (bin, args) in cmds {
        let out = run_single_cmd(task, requires_privilege, bin, args);
        if !out.succeeded {
            return out;
        }
    }
    MaintenanceOutcome {
        task,
        succeeded: true,
        requires_privilege,
        detail: "completed".into(),
    }
}

fn run_single_cmd(
    task: MaintenanceTask,
    requires_privilege: bool,
    bin: &str,
    args: &[&str],
) -> MaintenanceOutcome {
    match Command::new(bin).env_clear().args(args).output() {
        Ok(o) if o.status.success() => MaintenanceOutcome {
            task,
            succeeded: true,
            requires_privilege,
            detail: String::from_utf8_lossy(&o.stdout).trim().to_string(),
        },
        Ok(o) => MaintenanceOutcome {
            task,
            succeeded: false,
            requires_privilege,
            detail: format!(
                "{bin} exited {:?}: {}",
                o.status.code(),
                String::from_utf8_lossy(&o.stderr).trim()
            ),
        },
        Err(e) => MaintenanceOutcome {
            task,
            succeeded: false,
            requires_privilege,
            detail: format!("{bin} failed: {e}"),
        },
    }
}

/// Login / Background item matching `ResultSchemaV2.performance.schema.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerformanceItem {
    pub id: String,
    pub kind: String,
    pub name: String,
    pub identifier: String,
    pub label: Option<String>,
    pub path: PathBuf,
    pub program: Option<String>,
    pub state: String,
    pub is_mdm_managed: bool,
    pub needs_helper: bool,
}

/// Lists LaunchAgents/LaunchDaemons for the `get_performance` inventory.
pub fn list_performance_items(home: &Path, sys_lib: &Path) -> Vec<PerformanceItem> {
    let mut out = Vec::new();
    let dirs = [
        (home.join("Library/LaunchAgents"), false),
        (sys_lib.join("LaunchAgents"), true),
        (sys_lib.join("LaunchDaemons"), true),
    ];

    for (dir, needs_helper) in dirs {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for ent in rd.flatten() {
            let p = ent.path();
            if !p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("plist"))
            {
                continue;
            }
            if !fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
                continue;
            }
            let plist_val = crate::fs_guard::read_file_bytes_bounded_nofollow(&p, 1024 * 1024)
                .ok()
                .and_then(|bytes| plist::Value::from_reader(std::io::Cursor::new(&bytes)).ok());
            let identifier = p
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            let dict = plist_val.as_ref().and_then(|v| v.as_dictionary());
            let label = dict
                .and_then(|d| d.get("Label"))
                .and_then(|v| v.as_string())
                .map(String::from);
            let program = dict
                .and_then(|d| d.get("Program"))
                .and_then(|v| v.as_string())
                .map(String::from)
                .or_else(|| {
                    dict.and_then(|d| d.get("ProgramArguments"))
                        .and_then(|v| v.as_array())
                        .and_then(|arr| arr.first())
                        .and_then(|v| v.as_string())
                        .map(String::from)
                });
            let id_lc = identifier.to_ascii_lowercase();
            let label_lc = label.as_deref().unwrap_or("").to_ascii_lowercase();
            let program_lc = program.as_deref().unwrap_or("").to_ascii_lowercase();
            let has_mdm_vendor = |s: &str| {
                s.contains("jamf")
                    || s.contains("nudge")
                    || s.contains("kandji")
                    || s.contains("mosyle")
            };
            let is_mdm_managed = has_mdm_vendor(&id_lc)
                || has_mdm_vendor(&label_lc)
                || has_mdm_vendor(&program_lc)
                || crate::kb::KbCatalog::global().is_excluded(
                    &[
                        crate::kb::SCANNER_SELF_EXCLUDE,
                        crate::kb::SCANNER_LAUNCH_ITEMS,
                        crate::kb::SCANNER_LOGIN_DAEMONS,
                    ],
                    Some(&p),
                    home,
                    sys_lib,
                    Some(&id_lc),
                )
                || (!label_lc.is_empty()
                    && crate::kb::KbCatalog::global().is_excluded(
                        &[
                            crate::kb::SCANNER_SELF_EXCLUDE,
                            crate::kb::SCANNER_LAUNCH_ITEMS,
                            crate::kb::SCANNER_LOGIN_DAEMONS,
                        ],
                        Some(&p),
                        home,
                        sys_lib,
                        Some(&label_lc),
                    ));
            let id = deterministic_node_id("background", "launchd", &p.to_string_lossy());
            let name = label.clone().unwrap_or_else(|| identifier.clone());
            out.push(PerformanceItem {
                id,
                kind: "background".into(),
                name,
                identifier,
                label,
                path: p,
                program,
                state: "unknown".into(),
                is_mdm_managed,
                needs_helper,
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Safely removes a user LaunchAgent item (refuses MDM-managed items per `skill-performance.md`).
pub fn remove_background_item(item: &PerformanceItem, remover: &SafeRemover) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if item.is_mdm_managed {
        return Err(NocruftError::Protected(format!(
            "refused to remove MDM-managed item '{}'",
            item.name
        )));
    }
    let euid = unsafe { libc::geteuid() };
    if item.needs_helper && euid != 0 {
        return Err(NocruftError::Protected(format!(
            "system item '{}' requires root privileges to remove",
            item.name
        )));
    }
    crate::fs_guard::ensure_no_symlink_chain(&item.path)?;
    let meta = fs::symlink_metadata(&item.path)?;
    if !meta.file_type().is_file() {
        return Err(NocruftError::Protected(format!(
            "refused to remove non-regular background item '{}'",
            item.path.display()
        )));
    }
    crate::fs_guard::validate_removable(&item.path, &remover.protected)?;
    // Under sudo (`euid == 0`), avoid loading/unloading a user LaunchAgent in the root system domain.
    let user_domain = if euid == 0 && !item.needs_helper {
        Some(format!("gui/{}", meta.uid()))
    } else {
        None
    };
    let unloaded = if !remover.dry_run {
        let mut cmd = Command::new("/bin/launchctl");
        cmd.env_clear();
        if let Some(ref dom) = user_domain {
            cmd.args(["bootout", dom]).arg(&item.path);
        } else {
            cmd.args(["unload"]).arg(&item.path);
        }
        crate::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            64 * 1024,
            std::time::Duration::from_secs(10),
        )
        .is_ok()
    } else {
        false
    };
    let res = remover.remove_item(&item.path);
    if let Err(ref rm_err) = res
        && unloaded
    {
        let mut cmd = Command::new("/bin/launchctl");
        cmd.env_clear();
        if let Some(ref dom) = user_domain {
            cmd.args(["bootstrap", dom]).arg(&item.path);
        } else {
            cmd.args(["load"]).arg(&item.path);
        }
        if let Err(reload_err) = crate::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            64 * 1024,
            std::time::Duration::from_secs(10),
        ) {
            return Err(NocruftError::InvalidInput(format!(
                "failed to remove '{}' ({rm_err}) AND failed to reload it ({reload_err})",
                item.path.display()
            )));
        }
    }
    res
}

fn is_asl_not_loaded_error(plist_path: &str, code: Option<i32>, stderr: &str) -> bool {
    plist_path.ends_with("aslmanager.plist")
        && (matches!(code, Some(3 | 113))
            || stderr.contains("Could not find specified service")
            || stderr.contains("No such process"))
}

/// Clears Apple System Logs (`/private/var/log/asl`) matching `RemoveASLLogsRequest`
/// helper: stops syslogd & aslmanager, removes regular non-symlink
/// `.asl` logs via `SafeRemover`, restarts both.
pub fn clear_asl_logs_privileged(dry_run: bool) -> std::result::Result<(), String> {
    if dry_run {
        return Ok(());
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err(
            "administrator/root privileges (nocruft-agent or sudo) required to clear /var/log/asl"
                .into(),
        );
    }
    let daemons = [
        "/System/Library/LaunchDaemons/com.apple.syslogd.plist",
        "/System/Library/LaunchDaemons/com.apple.aslmanager.plist",
    ];
    let mut errors = Vec::new();
    let mut unloaded: Vec<&str> = Vec::new();
    let mut unload_failed = false;
    for p in daemons {
        match Command::new("/bin/launchctl")
            .env_clear()
            .args(["unload", p])
            .output()
        {
            Ok(out) if out.status.success() => unloaded.push(p),
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                if !is_asl_not_loaded_error(p, out.status.code(), &stderr) {
                    unload_failed = true;
                    errors.push(format!(
                        "launchctl unload {p} exited with {}: {}",
                        out.status,
                        stderr.trim()
                    ));
                }
            }
            Err(e) => {
                unload_failed = true;
                errors.push(format!("launchctl unload {p}: {e}"));
            }
        }
    }
    if !unload_failed {
        let remover = SafeRemover::with_protected(
            crate::fs_guard::ProtectedFolderSet::default_system(),
            false,
        );
        let asl_dir = Path::new("/private/var/log/asl");
        match fs::read_dir(asl_dir) {
            Ok(rd) => {
                for ent in rd {
                    let ent = match ent {
                        Ok(e) => e,
                        Err(e) => {
                            errors.push(format!("{}: {e}", asl_dir.display()));
                            continue;
                        }
                    };
                    let p = ent.path();
                    if !p
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("asl"))
                    {
                        continue;
                    }
                    match fs::symlink_metadata(&p) {
                        Ok(meta) => {
                            if !meta.file_type().is_symlink()
                                && meta.is_file()
                                && let Err(e) = remover.remove_item(&p)
                            {
                                errors.push(format!("{}: {e}", p.display()));
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => errors.push(format!("{}: {e}", p.display())),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => errors.push(format!("{}: {e}", asl_dir.display())),
        }
    }
    for p in unloaded {
        let mut cmd = Command::new("/bin/launchctl");
        cmd.env_clear().args(["load", p]);
        if let Err(e) = crate::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            64 * 1024,
            std::time::Duration::from_secs(10),
        ) {
            errors.push(format!("launchctl load {p}: {e}"));
        }
    }
    if !errors.is_empty() {
        return Err(format!("ASL log cleanup failed: {}", errors.join("; ")));
    }
    Ok(())
}

pub fn filter_hung_candidates(procs: Vec<(u32, String)>) -> Vec<(u32, String)> {
    let kb = crate::kb::KbCatalog::global();
    procs
        .into_iter()
        .filter(|(_, name_or_bid)| !kb.is_hung_app_ignored(name_or_bid))
        .collect()
}

pub fn is_process_running(name: &str) -> bool {
    running_process_names().contains(name)
}

/// Snapshot of running process names (basenames of executable paths) from one `ps` call.
pub fn running_process_names() -> HashSet<String> {
    let mut cmd = Command::new("/bin/ps");
    cmd.env_clear().args(["-axo", "comm="]);
    let Ok(stdout) = crate::protection::run_cmd_stdout_bounded_timeout(
        cmd,
        4 * 1024 * 1024,
        std::time::Duration::from_secs(5),
    ) else {
        return HashSet::new();
    };
    parse_process_names(&String::from_utf8_lossy(&stdout))
}

fn parse_process_names(output: &str) -> HashSet<String> {
    output
        .lines()
        .filter_map(|line| Path::new(line.trim()).file_name())
        .filter_map(|name| name.to_str())
        .map(String::from)
        .collect()
}

fn macos_major_version() -> Option<u32> {
    let out = Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()
        .ok()?;
    let ver = String::from_utf8_lossy(&out.stdout);
    ver.trim().split('.').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_guard::ProtectedFolderSet;
    use tempfile::tempdir;

    #[test]
    fn volume_name_reads_attrreference_header() {
        let name = volume_name(Path::new("/"));
        assert!(!name.is_empty());
        assert!(name.chars().all(|c| !c.is_control()), "name={name:?}");
    }

    #[test]
    fn parse_process_names_takes_basenames() {
        let names = parse_process_names(
            " /Applications/Foo.app/Contents/MacOS/Foo\n/usr/bin/Safari\n/sbin/launchd\n",
        );
        assert!(names.contains("Foo"));
        assert!(names.contains("Safari"));
        assert!(names.contains("launchd"));
    }

    #[test]
    fn reads_disk_space_and_vm_stats() {
        let ds = get_disk_space(Path::new("/")).unwrap();
        assert!(ds.total_bytes > 0);
        let vm = VmMemoryStats::read_current().unwrap();
        assert!(vm.page_size >= 4096);
        assert!(vm.active_bytes + vm.free_bytes + vm.wired_bytes > 0);
    }

    #[test]
    fn ram_cleaner_dry_run_and_small_real_chunk() {
        let cancel = CancellationToken::new();
        let dry = free_up_ram(&cancel, Some(1), true).unwrap();
        assert_eq!(dry.chunks_allocated, 0);

        // Exercise actual Mach VM + 1-chunk valloc path safely (256 MiB allocated & freed immediately).
        let real = free_up_ram(&cancel, Some(1), false).unwrap();
        assert_eq!(real.chunks_allocated, 1);
    }

    #[test]
    fn lists_and_protects_mdm_background_items() {
        let dir = tempdir().unwrap();
        let agents = dir.path().join("Library/LaunchAgents");
        fs::create_dir_all(&agents).unwrap();

        let mut d1 = plist::Dictionary::new();
        d1.insert(
            "Label".into(),
            plist::Value::String("com.user.helper".into()),
        );
        plist::Value::Dictionary(d1)
            .to_file_xml(agents.join("com.user.helper.plist"))
            .unwrap();

        let mut d2 = plist::Dictionary::new();
        d2.insert(
            "Label".into(),
            plist::Value::String("com.Jamf.agent".into()),
        );
        plist::Value::Dictionary(d2)
            .to_file_xml(agents.join("com.Jamf.agent.plist"))
            .unwrap();

        let mut d3 = plist::Dictionary::new();
        d3.insert(
            "Label".into(),
            plist::Value::String("com.Kandji.helper".into()),
        );
        plist::Value::Dictionary(d3)
            .to_file_xml(agents.join("com.Kandji.helper.plist"))
            .unwrap();

        let items = list_performance_items(dir.path(), &dir.path().join("SysLib"));
        assert_eq!(items.len(), 3);
        let mdm_items: Vec<_> = items.iter().filter(|i| i.is_mdm_managed).collect();
        assert_eq!(mdm_items.len(), 2);
        let user = items.iter().find(|i| !i.is_mdm_managed).unwrap();

        let remover = SafeRemover::with_protected(ProtectedFolderSet::for_home(dir.path()), false);
        for mdm in mdm_items {
            assert!(matches!(
                remove_background_item(mdm, &remover),
                Err(NocruftError::Protected(_))
            ));
        }
        remove_background_item(user, &remover).unwrap();
        assert!(!user.path.exists());
    }

    #[test]
    fn filters_hung_app_ignores_from_scanner75() {
        let filtered = filter_hung_candidates(vec![
            (10, "com.kolide.agent".into()),
            (11, "com.google.Keystone.Agent".into()),
            (12, "com.example.RealHungApp".into()),
        ]);
        assert_eq!(filtered, vec![(12, "com.example.RealHungApp".into())]);
    }

    #[test]
    fn asl_not_loaded_error_matches_only_aslmanager() {
        let asl = "/System/Library/LaunchDaemons/com.apple.aslmanager.plist";
        let sys = "/System/Library/LaunchDaemons/com.apple.syslogd.plist";
        assert!(is_asl_not_loaded_error(asl, Some(3), ""));
        assert!(is_asl_not_loaded_error(
            asl,
            Some(1),
            "Could not find specified service"
        ));
        assert!(!is_asl_not_loaded_error(asl, Some(1), "permission denied"));
        assert!(!is_asl_not_loaded_error(sys, Some(3), "No such process"));
    }
}

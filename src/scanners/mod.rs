pub mod dev_ai;
pub mod junk;
pub mod purge;
pub mod trash_mail_downloads;

use crate::core::{
    CancellationToken, DeletionLedger, DeletionOutcome, ProgressCallback, ProgressUpdate,
    RemovalAction, ScanCategory, ScanNode, ScanSession, home_dir,
};
use crate::fs_guard::{ProtectedFolderSet, SafeRemover, measure_path, validate_removable};
use crate::kb::IgnoreMatcher;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Shared runtime context passed to all scanners so test fixtures can override `home` and roots.
#[derive(Clone)]
pub struct ScanContext {
    pub home: PathBuf,
    pub system_library: PathBuf,
    pub applications_dirs: Vec<PathBuf>,
    pub volumes_dir: PathBuf,
    pub ignore: IgnoreMatcher,
    pub protected: ProtectedFolderSet,
    pub cancel: CancellationToken,
    pub progress: Option<ProgressCallback>,
    /// When true, every filesystem deletion is routed to the Trash instead of
    /// being unlinked (`nocruft config --trash-default true`).
    pub move_to_trash_default: bool,
}

impl ScanContext {
    pub fn system_default(ignore: IgnoreMatcher) -> Self {
        let home = home_dir();
        let system_library = std::env::var_os("NOCRUFT_SYSTEM_LIBRARY")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/Library"));
        let applications_dirs = match std::env::var_os("NOCRUFT_APPLICATIONS_DIR") {
            Some(dir) => vec![PathBuf::from(dir)],
            None => vec![PathBuf::from("/Applications"), home.join("Applications")],
        };
        Self {
            protected: ProtectedFolderSet::for_home(&home),
            applications_dirs,
            home,
            system_library,
            volumes_dir: PathBuf::from("/Volumes"),
            ignore,
            cancel: CancellationToken::new(),
            progress: None,
            move_to_trash_default: false,
        }
    }

    /// Test-friendly isolated context rooted in a temporary directory.
    pub fn for_root(root: &Path, ignore: IgnoreMatcher) -> Self {
        Self {
            protected: ProtectedFolderSet::for_home(root),
            applications_dirs: vec![root.join("Applications")],
            home: root.to_path_buf(),
            system_library: root.join("SystemLibrary"),
            volumes_dir: root.join("Volumes"),
            ignore,
            cancel: CancellationToken::new(),
            progress: None,
            move_to_trash_default: false,
        }
    }

    pub fn report_progress(&self, phase: &str, item: &str, fraction: f64) {
        if let Some(cb) = &self.progress {
            cb(ProgressUpdate {
                phase: phase.to_string(),
                current_item: item.to_string(),
                fraction: fraction.clamp(0.0, 1.0),
            });
        }
    }

    pub fn is_skipped(&self, path: &Path, scope: &str) -> bool {
        self.ignore.is_ignored(path, Some(scope))
    }
}

/// Static catalog entry for path-based cache/log/AI/dev scanners.
#[derive(Debug, Clone, Copy)]
pub struct CatalogTarget {
    pub app_name: &'static str,
    pub rel_path: &'static str,
    pub recommended: bool,
}

/// Scans a static catalog of home-relative targets under one group node.
pub fn scan_home_catalog(
    ctx: &ScanContext,
    category: ScanCategory,
    group_key: &str,
    group_title: &str,
    targets: &[CatalogTarget],
) -> Option<ScanNode> {
    let mut children = Vec::new();
    for (idx, t) in targets.iter().enumerate() {
        if ctx.cancel.is_cancelled() {
            break;
        }
        let full = ctx.home.join(t.rel_path);
        if crate::fs_guard::ensure_no_symlink_chain(&full).is_err()
            || std::fs::symlink_metadata(&full).is_err()
            || ctx.is_skipped(&full, category.as_str())
        {
            continue;
        }
        ctx.report_progress(
            group_key,
            t.app_name,
            (idx + 1) as f64 / targets.len().max(1) as f64,
        );
        let size = measure_path(&full, &ctx.cancel).physical_bytes;
        if size == 0 {
            continue;
        }
        let mut node = ScanNode::leaf(
            category,
            group_key,
            format!("{} ({})", t.app_name, t.rel_path),
            full,
            size,
            t.recommended,
        );
        node.app_name = Some(t.app_name.to_string());
        children.push(node);
    }
    wrap_group(category, group_key, group_title, children)
}

/// Wraps non-empty child nodes into a group node, recomputing aggregate size and selection.
pub fn wrap_group(
    category: ScanCategory,
    group_key: &str,
    title: &str,
    children: Vec<ScanNode>,
) -> Option<ScanNode> {
    if children.is_empty() {
        return None;
    }
    let mut group = ScanNode::leaf(
        category,
        group_key,
        title,
        PathBuf::from(format!("group://{}/{}", category.as_str(), group_key)),
        0,
        true,
    );
    group.path = None;
    group.can_be_selected = true;
    group.removal_action = RemovalAction::DeletePermanent;
    group.children = children;
    group.recompute();
    Some(group)
}

/// Scans immediate subdirectories or files inside `dir`, creating one leaf per non-empty child.
pub fn scan_directory_children(
    ctx: &ScanContext,
    category: ScanCategory,
    group_key: &str,
    dir: &Path,
    recommended: bool,
) -> Vec<ScanNode> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in rd.flatten() {
        if ctx.cancel.is_cancelled() {
            break;
        }
        let path = entry.path();
        if entry.file_type().is_ok_and(|ft| ft.is_symlink())
            || ctx.is_skipped(&path, category.as_str())
            || ctx.protected.is_protected_folder(&path)
        {
            continue;
        }
        let size = measure_path(&path, &ctx.cancel).physical_bytes;
        if size == 0 {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        let mut node = ScanNode::leaf(category, group_key, name.clone(), path, size, recommended);
        node.app_name = Some(name);
        out.push(node);
    }
    out.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    out
}

/// Executes cleanup across all selected leaves of a `ScanSession`, routing filesystem
/// removals through `SafeRemover` and specialized items (`ExternalCommand`, `ManualOnly`)
/// through dedicated macOS helpers without touching protected folders.
pub fn execute_session_cleanup(
    session: &ScanSession,
    ctx: &ScanContext,
    dry_run: bool,
) -> DeletionLedger {
    let mut ledger = DeletionLedger::default();
    let mut fs_batch: Vec<(PathBuf, PathBuf, u64, bool)> = Vec::new();
    let mut ext_leaves = Vec::new();
    let mut seen_fs_paths: std::collections::HashMap<PathBuf, usize> =
        std::collections::HashMap::new();
    let mut mail_running: Option<bool> = None;

    for root in &session.roots {
        for leaf in root.selected_leaves() {
            // Re-check the ignore list at cleanup time: a path ignored after the
            // scan (or containing an ignored descendant) must not be removed.
            if let Some(p) = &leaf.path
                && (ctx.is_skipped(p, leaf.category.as_str())
                    || ctx.ignore.contains_ignored(p, Some(leaf.category.as_str())))
            {
                ledger.record(p.clone(), leaf.size_bytes, DeletionOutcome::SkippedIgnored);
                continue;
            }
            if (leaf.category == ScanCategory::MailAttachments || leaf.group_key == "mail_trash")
                && *mail_running
                    .get_or_insert_with(|| crate::optimize::is_process_running("Mail"))
            {
                let p = leaf.path.clone().unwrap_or_else(|| PathBuf::from(&leaf.id));
                ledger.record(
                    p,
                    leaf.size_bytes,
                    DeletionOutcome::SkippedOpenApp("Mail".into()),
                );
                continue;
            }
            match leaf.removal_action {
                RemovalAction::DeletePermanent | RemovalAction::MoveToTrash => {
                    if let Some(p) = &leaf.path {
                        if leaf.category == ScanCategory::ProjectArtifacts
                            && let Err(e) = crate::scanners::purge::validate_artifact(p, &ctx.home)
                        {
                            ledger.record(
                                p.clone(),
                                leaf.size_bytes,
                                DeletionOutcome::SkippedProtected(e),
                            );
                            continue;
                        }
                        let to_trash = (leaf.removal_action == RemovalAction::MoveToTrash
                            || ctx.move_to_trash_default)
                            && !crate::fs_guard::is_already_in_trash(p);
                        let norm = crate::fs_guard::norm_path_key_icase(p);
                        if let Some(&idx) = seen_fs_paths.get(&norm) {
                            // Merge trash preference safely: if any overlapping leaf requested Trash, use Trash.
                            fs_batch[idx].3 |= to_trash;
                            continue;
                        }
                        let idx = fs_batch.len();
                        seen_fs_paths.insert(norm.clone(), idx);
                        fs_batch.push((norm, p.clone(), leaf.size_bytes, to_trash));
                    }
                }
                RemovalAction::ExternalCommand => ext_leaves.push(leaf),
                RemovalAction::ManualOnly => {
                    let p = leaf.path.clone().unwrap_or_else(|| PathBuf::from(&leaf.id));
                    ledger.record(
                        p,
                        leaf.size_bytes,
                        DeletionOutcome::SkippedProtected("manual action required".into()),
                    );
                }
            }
        }
    }

    if !fs_batch.is_empty() {
        // Deduplicate ancestor/descendant overlaps shortest-path-first using normalized paths,
        // and OR-merge `to_trash` into the ancestor whenever a nested leaf requested Trash.
        let mut normalized = fs_batch;
        normalized.sort_by_key(|(norm, _, _, _)| norm.components().count());
        let mut deduped_norm: Vec<(PathBuf, PathBuf, u64, bool)> =
            Vec::with_capacity(normalized.len());
        let mut accepted_idx: std::collections::HashMap<PathBuf, usize> =
            std::collections::HashMap::with_capacity(normalized.len());
        for (norm, p, sz, to_trash) in normalized {
            if let Some(&anc_i) = norm
                .ancestors()
                .find_map(|a| accepted_idx.get(a))
            {
                deduped_norm[anc_i].3 |= to_trash;
                continue;
            }
            let idx = deduped_norm.len();
            accepted_idx.insert(norm.clone(), idx);
            deduped_norm.push((norm, p, sz, to_trash));
        }
        let deduped: Vec<(PathBuf, u64, bool)> = deduped_norm
            .into_iter()
            .map(|(_, p, sz, to_trash)| (p, sz, to_trash))
            .collect();
        let remover = SafeRemover::with_protected(ctx.protected.clone(), dry_run);
        let sub =
            remover.execute_batch_with_progress(&deduped, &ctx.cancel, ctx.progress.as_ref());
        ledger.freed_bytes = ledger.freed_bytes.saturating_add(sub.freed_bytes);
        ledger.removed_count += sub.removed_count;
        ledger.failed_count += sub.failed_count;
        ledger.entries.extend(sub.entries);
    }

    let ext_total = ext_leaves.len().max(1);
    for (idx, leaf) in ext_leaves.iter().enumerate() {
        if ctx.cancel.is_cancelled() {
            break;
        }
        ctx.report_progress("Cleaning", &leaf.title, idx as f64 / ext_total as f64);
        let path = leaf.path.clone().unwrap_or_else(|| PathBuf::from(&leaf.id));
        let outcome = run_external_cleanup_leaf(leaf, &path, &ctx.protected, dry_run);
        ledger.record(path, leaf.size_bytes, outcome);
    }
    if !ext_leaves.is_empty() {
        ctx.report_progress("Cleaning", "done", 1.0);
    }

    ledger
}

fn run_external_cleanup_leaf(
    leaf: &ScanNode,
    path: &Path,
    protected: &ProtectedFolderSet,
    dry_run: bool,
) -> DeletionOutcome {
    if leaf.group_key == "app_updates" {
        return DeletionOutcome::SkippedIgnored;
    }
    if leaf.category == ScanCategory::Purgeable || leaf.group_key == "purgeable" {
        return match crate::optimize::free_purgeable_space(path, dry_run) {
            Ok(_) if dry_run => DeletionOutcome::SimulatedDryRun,
            Ok(_) => DeletionOutcome::Removed,
            Err(e) => DeletionOutcome::Failed(e.to_string()),
        };
    }

    if leaf.group_key == "universal_binaries" {
        if let Err(e) = validate_removable(path, protected) {
            return DeletionOutcome::SkippedProtected(e.to_string());
        }
        if dry_run {
            return DeletionOutcome::SimulatedDryRun;
        }
        return match thin_universal_binary(path) {
            Ok(()) => DeletionOutcome::Removed,
            Err(e) => DeletionOutcome::Failed(e),
        };
    }

    if leaf.group_key == "quarantine_events" {
        if let Err(e) = validate_removable(path, protected)
            .and_then(|()| crate::fs_guard::ensure_no_symlink_chain(path))
        {
            return DeletionOutcome::SkippedProtected(e.to_string());
        }
        if dry_run {
            return DeletionOutcome::SimulatedDryRun;
        }
        let conn = match crate::fs_guard::open_sqlite_nofollow_verified(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
            None,
        ) {
            Ok(c) => c,
            Err(crate::core::NocruftError::SymlinkEscape(m)) => {
                return DeletionOutcome::SkippedProtected(m);
            }
            Err(e) => return DeletionOutcome::Failed(e.to_string()),
        };
        return match conn.execute("DELETE FROM LSQuarantineEvent", []) {
            Ok(_) => DeletionOutcome::Removed,
            Err(e) => DeletionOutcome::Failed(e.to_string()),
        };
    }

    if leaf.group_key == "asl_logs" {
        if dry_run {
            return DeletionOutcome::SimulatedDryRun;
        }
        return match crate::optimize::clear_asl_logs_privileged(false) {
            Ok(()) => DeletionOutcome::Removed,
            Err(e) => DeletionOutcome::Failed(e),
        };
    }

    if leaf.group_key == "xcode_junk" && leaf.title.starts_with("Unavailable Simulator:") {
        let Some(udid) = path.file_name().and_then(|s| s.to_str()) else {
            return DeletionOutcome::Failed("missing simulator UDID".into());
        };
        if dry_run {
            return DeletionOutcome::SimulatedDryRun;
        }
        return match Command::new("/usr/bin/xcrun")
            .args(["simctl", "delete", udid])
            .status()
        {
            Ok(st) if st.success() => DeletionOutcome::Removed,
            Ok(st) => DeletionOutcome::Failed(format!("xcrun simctl exited with {st}")),
            Err(e) => DeletionOutcome::Failed(e.to_string()),
        };
    }

    DeletionOutcome::Failed(format!(
        "unsupported external cleanup group: {}",
        leaf.group_key
    ))
}

fn thin_universal_binary(path: &Path) -> std::result::Result<(), String> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    if path.as_os_str().as_bytes().ends_with(b"/") {
        return Err("refused trailing slash on binary path".into());
    }
    crate::fs_guard::ensure_no_symlink_chain(path).map_err(|e| e.to_string())?;
    let meta = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("refused thinning non-regular file or symlink".into());
    }
    if (meta.mode() & 0o6000) != 0 {
        return Err("refused thinning setuid/setgid binary".into());
    }
    let parent = path
        .parent()
        .ok_or_else(|| "binary has no parent directory".to_string())?;
    let target_name = path
        .file_name()
        .ok_or_else(|| "binary has no filename".to_string())?;
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        let pm = std::fs::symlink_metadata(parent).map_err(|e| e.to_string())?;
        if pm.file_type().is_symlink() || !pm.is_dir() || pm.uid() != 0 || (pm.mode() & 0o022) != 0
        {
            return Err("refused root thinning inside non-root or writable directory".into());
        }
    }
    let orig_id = (meta.dev(), meta.ino());
    let orig_mode = meta.mode() & 0o777;
    // Rewriting a code-signed Mach-O in place invalidates its signature; refuse
    // to thin signed binaries (a signature check is what the upstream tool warns about).
    let cs = crate::fs_guard::inspect_codesign(path, true, false);
    if !cs.is_definitely_unsigned() {
        return Err(
            "refused thinning a signed or unverifiable binary: only confirmed unsigned binaries may be thinned".into(),
        );
    }
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "x86_64"
    };
    let tmp_dir_guard =
        crate::fs_guard::TempDirGuard::new_in(parent, ".nocruft_thin").map_err(|e| e.to_string())?;
    let tmp_dir_name = tmp_dir_guard
        .0
        .file_name()
        .ok_or_else(|| "missing temp dir name".to_string())?;
    let tmp = tmp_dir_guard.0.join("slice.bin");
    let status = Command::new("/usr/bin/lipo")
        .arg(path)
        .args(["-thin", arch, "-output"])
        .arg(&tmp)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!("lipo exited with {status}"));
    }
    // Anchor temp-file chmod/chown and atomic renameat to O_NOFOLLOW dirfds so no
    // swapped symlink can redirect permission/ownership changes or rename target.
    let parent_fd = crate::fs_guard::FdGuard(
        crate::fs_guard::open_dir_nofollow_chain(parent).map_err(|e| e.to_string())?,
    );
    let c_tmp_dir = std::ffi::CString::new(tmp_dir_name.as_bytes())
        .map_err(|_| "interior nul in temp dir name".to_string())?;
    let c_slice = std::ffi::CString::new("slice.bin").unwrap();
    let c_target = std::ffi::CString::new(target_name.as_bytes())
        .map_err(|_| "interior nul in binary filename".to_string())?;
    let tmp_dir_raw = unsafe {
        libc::openat(
            parent_fd.0,
            c_tmp_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if tmp_dir_raw < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let tmp_dir_fd = crate::fs_guard::FdGuard(tmp_dir_raw);
    let tmp_raw = unsafe {
        libc::openat(
            tmp_dir_fd.0,
            c_slice.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if tmp_raw < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let tmp_fd = crate::fs_guard::FdGuard(tmp_raw);
    let mut tmp_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(tmp_fd.0, &mut tmp_st) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if (tmp_st.st_mode & libc::S_IFMT) != libc::S_IFREG || tmp_st.st_nlink != 1 {
        return Err("refused non-regular or hardlinked temp slice".into());
    }
    if unsafe { libc::fchmod(tmp_fd.0, orig_mode as libc::mode_t) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if euid == 0 && unsafe { libc::fchown(tmp_fd.0, meta.uid(), meta.gid()) } != 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent_fd.0,
            c_target.as_ptr(),
            &mut cur_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    if (cur_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || (cur_st.st_dev as u64, cur_st.st_ino) != orig_id
    {
        return Err("binary changed during lipo thinning".into());
    }
    if unsafe { libc::renameat(tmp_dir_fd.0, c_slice.as_ptr(), parent_fd.0, c_target.as_ptr()) }
        != 0
    {
        return Err(std::io::Error::last_os_error().to_string());
    }
    Ok(())
}

fn collect_leaf_states(
    node: &ScanNode,
    selected: &mut Vec<PathBuf>,
    deselected: &mut Vec<PathBuf>,
    trash_paths: &mut Vec<PathBuf>,
) {
    if node.children.is_empty() {
        if let Some(p) = &node.path {
            let norm = crate::fs_guard::norm_path_key_icase(p);
            if node.can_be_selected && node.selected == crate::core::SelectionState::Selected {
                if node.removal_action == RemovalAction::MoveToTrash {
                    trash_paths.push(norm.clone());
                }
                selected.push(norm);
            } else {
                deselected.push(norm);
            }
        }
        return;
    }
    for c in &node.children {
        collect_leaf_states(c, selected, deselected, trash_paths);
    }
}

fn should_keep_leaf(
    leaf: &mut ScanNode,
    winners: &std::collections::HashSet<PathBuf>,
    blocked_parents: &std::collections::HashSet<PathBuf>,
    selected_exact: &std::collections::HashSet<PathBuf>,
    trash_covered: &std::collections::HashSet<PathBuf>,
    seen_exact: &mut std::collections::HashSet<PathBuf>,
) -> bool {
    let Some(p) = &leaf.path else {
        return true;
    };
    let norm = crate::fs_guard::norm_path_key_icase(p);
    let is_sel = leaf.can_be_selected && leaf.selected == crate::core::SelectionState::Selected;
    if is_sel && blocked_parents.contains(&norm) {
        leaf.selected = crate::core::SelectionState::Deselected;
        return seen_exact.insert(norm);
    }
    let has_strict_winner = norm.ancestors().skip(1).any(|a| winners.contains(a));
    if has_strict_winner || seen_exact.contains(&norm) {
        return false;
    }
    // Keep the selected copy consistently when exact duplicates appear in any order.
    if !is_sel && selected_exact.contains(&norm) {
        return false;
    }
    if is_sel
        && leaf.removal_action == RemovalAction::DeletePermanent
        && trash_covered.contains(&norm)
    {
        leaf.removal_action = RemovalAction::MoveToTrash;
    }
    seen_exact.insert(norm);
    true
}

fn dedup_node_leaves(
    node: &mut ScanNode,
    winners: &std::collections::HashSet<PathBuf>,
    blocked_parents: &std::collections::HashSet<PathBuf>,
    selected_exact: &std::collections::HashSet<PathBuf>,
    trash_covered: &std::collections::HashSet<PathBuf>,
    seen_exact: &mut std::collections::HashSet<PathBuf>,
) {
    if node.children.is_empty() {
        return;
    }
    let is_dup_group = node.category == ScanCategory::Duplicates
        && node.children.iter().all(|c| c.children.is_empty());
    node.children.retain_mut(|c| {
        if c.children.is_empty() {
            should_keep_leaf(
                c,
                winners,
                blocked_parents,
                selected_exact,
                trash_covered,
                seen_exact,
            )
        } else {
            dedup_node_leaves(
                c,
                winners,
                blocked_parents,
                selected_exact,
                trash_covered,
                seen_exact,
            );
            if c.category == ScanCategory::Duplicates
                && c.children.iter().all(|k| k.children.is_empty())
            {
                c.children.len() >= 2
            } else {
                !c.children.is_empty()
            }
        }
    });
    if is_dup_group && node.children.len() < 2 {
        node.children.clear();
    }
    node.recompute();
}

/// Removes duplicate and descendant leaf paths across scan roots regardless of input
/// order, and deselects any parent that covers an explicitly deselected descendant.
pub(crate) fn dedup_roots_by_path(roots: &mut Vec<ScanNode>) {
    let mut selected = Vec::new();
    let mut deselected = Vec::new();
    let mut trash_paths = Vec::new();
    for r in roots.iter() {
        collect_leaf_states(r, &mut selected, &mut deselected, &mut trash_paths);
    }
    let mut deselected_ancestors = std::collections::HashSet::new();
    for d in &deselected {
        for anc in d.ancestors().skip(1) {
            if !deselected_ancestors.insert(anc.to_path_buf()) {
                break;
            }
        }
    }
    let mut blocked_parents = std::collections::HashSet::new();
    for s in &selected {
        if deselected_ancestors.contains(s) {
            blocked_parents.insert(s.clone());
        }
    }
    selected.retain(|s| !blocked_parents.contains(s));
    let mut trash_covered = std::collections::HashSet::new();
    for t in trash_paths {
        if blocked_parents.contains(&t) {
            continue;
        }
        for anc in t.ancestors() {
            if !trash_covered.insert(anc.to_path_buf()) {
                break;
            }
        }
    }
    let selected_exact: std::collections::HashSet<PathBuf> = selected.iter().cloned().collect();
    selected.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
    let mut winners: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for s in selected {
        if !s.ancestors().any(|a| winners.contains(a)) {
            winners.insert(s);
        }
    }

    let mut seen_exact = std::collections::HashSet::new();
    roots.retain_mut(|r| {
        if r.children.is_empty() {
            should_keep_leaf(
                r,
                &winners,
                &blocked_parents,
                &selected_exact,
                &trash_covered,
                &mut seen_exact,
            )
        } else {
            dedup_node_leaves(
                r,
                &winners,
                &blocked_parents,
                &selected_exact,
                &trash_covered,
                &mut seen_exact,
            );
            !r.children.is_empty()
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn execute_session_cleanup_routes_external_commands_safely() {
        let dir = tempdir().unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let app_bin = dir.path().join("Applications/Demo.app/Contents/MacOS/Demo");
        fs::create_dir_all(app_bin.parent().unwrap()).unwrap();
        fs::write(&app_bin, b"fat-stub").unwrap();

        let sim = dir
            .path()
            .join("Library/Developer/CoreSimulator/Devices/1111-2222");
        fs::create_dir_all(&sim).unwrap();

        let junk = dir.path().join("Library/Caches/com.demo/old.cache");
        fs::create_dir_all(junk.parent().unwrap()).unwrap();
        fs::write(&junk, vec![1u8; 512]).unwrap();

        let mut univ = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "universal_binaries",
            "Demo (Demo)",
            app_bin.clone(),
            100,
            true,
        );
        univ.removal_action = RemovalAction::ExternalCommand;

        let mut sim_node = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "xcode_junk",
            "Unavailable Simulator: iPhone (17.0)",
            sim,
            200,
            true,
        );
        sim_node.removal_action = RemovalAction::ExternalCommand;

        let mut manual = ScanNode::leaf(
            ScanCategory::Applications,
            "manual",
            "Manual Item",
            dir.path().join("manual.txt"),
            50,
            true,
        );
        manual.removal_action = RemovalAction::ManualOnly;

        let cache = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "old.cache",
            junk.clone(),
            512,
            true,
        );

        let session = ScanSession::new("test", vec![univ, sim_node, manual, cache]);
        let ledger = execute_session_cleanup(&session, &ctx, true);

        // External commands and cache simulated cleanly, ManualOnly excluded from cleanup, nothing deleted.
        assert_eq!(ledger.removed_count, 3);
        assert_eq!(ledger.failed_count, 0);
        assert!(app_bin.exists());
        assert!(junk.exists());
    }

    #[test]
    fn quarantine_events_cleanup_purges_rows_without_deleting_db() {
        let dir = tempdir().unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let qdb = dir
            .path()
            .join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
        fs::create_dir_all(qdb.parent().unwrap()).unwrap();
        let conn = rusqlite::Connection::open(&qdb).unwrap();
        conn.execute_batch(
            "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY);
             INSERT INTO LSQuarantineEvent VALUES ('evt-1'), ('evt-2');",
        )
        .unwrap();
        drop(conn);

        let mut qnode = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "quarantine_events",
            "Quarantine Events Database",
            qdb.clone(),
            4096,
            true,
        );
        qnode.removal_action = RemovalAction::ExternalCommand;

        let session = ScanSession::new("qtest", vec![qnode]);
        let ledger = execute_session_cleanup(&session, &ctx, false);
        assert_eq!(ledger.removed_count, 1);
        assert!(qdb.exists(), "QuarantineEventsV2 DB file must stay intact");

        let conn = rusqlite::Connection::open(&qdb).unwrap();
        let cnt: i64 = conn
            .query_row("SELECT COUNT(*) FROM LSQuarantineEvent", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 0);
    }

    #[test]
    fn quarantine_events_cleanup_does_not_create_missing_db() {
        let dir = tempdir().unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let missing = dir
            .path()
            .join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
        fs::create_dir_all(missing.parent().unwrap()).unwrap();

        let mut qnode = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "quarantine_events",
            "Quarantine Events Database",
            missing.clone(),
            4096,
            true,
        );
        qnode.removal_action = RemovalAction::ExternalCommand;

        let session = ScanSession::new("qmissing", vec![qnode]);
        let ledger = execute_session_cleanup(&session, &ctx, false);
        assert_eq!(ledger.failed_count, 1);
        assert!(!missing.exists(), "must not create an empty database file");
    }

    #[test]
    fn quarantine_events_cleanup_refuses_symlink_leaf_and_dedup_drops_descendants() {
        let dir = tempdir().unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let real_db = dir.path().join("target.sqlite");
        let conn = rusqlite::Connection::open(&real_db).unwrap();
        conn.execute("CREATE TABLE LSQuarantineEvent (id INTEGER)", [])
            .unwrap();
        conn.execute("INSERT INTO LSQuarantineEvent VALUES (1)", [])
            .unwrap();
        drop(conn);

        let qlink = dir
            .path()
            .join("Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2");
        fs::create_dir_all(qlink.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&real_db, &qlink).unwrap();
        let mut qnode = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "quarantine_events",
            "Quarantine Events Database",
            qlink,
            4096,
            true,
        );
        qnode.removal_action = RemovalAction::ExternalCommand;
        let ledger = execute_session_cleanup(&ScanSession::new("qsym", vec![qnode]), &ctx, false);
        assert_eq!(ledger.failed_count, 1);
        let cnt: i64 = rusqlite::Connection::open(&real_db)
            .unwrap()
            .query_row("SELECT COUNT(*) FROM LSQuarantineEvent", [], |r| r.get(0))
            .unwrap();
        assert_eq!(cnt, 1, "symlink target DB must remain untouched");

        let parent = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "VSCode",
            dir.path().join("Library/Caches/com.microsoft.VSCode"),
            100,
            true,
        );
        let child = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "dev_junk",
            "VSCode Cache",
            dir.path().join("Library/Caches/com.microsoft.VSCode/Cache"),
            50,
            true,
        );
        let mut roots = vec![parent, child];
        dedup_roots_by_path(&mut roots);
        assert_eq!(roots.len(), 1, "descendant cache must be deduped");

        // Reversed order `[child, parent]` must also keep only parent.
        let parent2 = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "VSCode",
            dir.path().join("Library/Caches/com.microsoft.VSCode"),
            100,
            true,
        );
        let child2 = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "dev_junk",
            "VSCode Cache",
            dir.path().join("Library/Caches/com.microsoft.VSCode/Cache"),
            50,
            true,
        );
        let mut rev = vec![child2, parent2];
        dedup_roots_by_path(&mut rev);
        assert_eq!(rev.len(), 1);
        assert_eq!(rev[0].title, "VSCode");

        // Selected parent must be deselected when a strict descendant is explicitly deselected.
        let parent3 = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "Parent",
            dir.path().join("Library/Caches/Demo"),
            100,
            true,
        );
        let child3 = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "dev_junk",
            "Child",
            dir.path().join("Library/Caches/Demo/KeepMe"),
            50,
            false,
        );
        let mut mixed = vec![parent3, child3];
        dedup_roots_by_path(&mut mixed);
        assert_eq!(mixed[0].selected, crate::core::SelectionState::Deselected);

        // `[deselected, selected]` exact duplicate yields 1 selected row regardless of order.
        let d_exact = ScanNode::leaf(
            ScanCategory::Duplicates,
            "dup",
            "a.bin",
            dir.path().join("dup/a.bin"),
            100,
            false,
        );
        let s_exact = ScanNode::leaf(
            ScanCategory::Malware,
            "mal",
            "a.bin",
            dir.path().join("dup/a.bin"),
            100,
            true,
        );
        let mut exact_rev = vec![d_exact, s_exact];
        dedup_roots_by_path(&mut exact_rev);
        assert_eq!(exact_rev.len(), 1);
        assert_eq!(exact_rev[0].category, ScanCategory::Malware);

        // Unselectable leaf must not suppress selectable child.
        let mut unsel_parent = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "Unsel",
            dir.path().join("Library/Caches/Unsel"),
            100,
            true,
        );
        unsel_parent.can_be_selected = false;
        let sel_child = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "dev_junk",
            "Child",
            dir.path().join("Library/Caches/Unsel/Sub"),
            50,
            true,
        );
        let mut unsel = vec![unsel_parent, sel_child];
        dedup_roots_by_path(&mut unsel);
        assert_eq!(unsel.len(), 2);

        // Exact dup or parent DeletePermanent must upgrade to MoveToTrash if any selected copy uses MoveToTrash.
        let mut perm_dup = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "junk",
            "a.bin",
            dir.path().join("case/A.bin"),
            100,
            true,
        );
        perm_dup.removal_action = RemovalAction::DeletePermanent;
        let mut trash_dup = ScanNode::leaf(
            ScanCategory::Applications,
            "apps",
            "a.bin",
            dir.path().join("Case/a.bin"),
            100,
            true,
        );
        trash_dup.removal_action = RemovalAction::MoveToTrash;
        let mut case_roots = vec![perm_dup, trash_dup];
        dedup_roots_by_path(&mut case_roots);
        assert_eq!(case_roots.len(), 1);
        assert_eq!(case_roots[0].removal_action, RemovalAction::MoveToTrash);

        let mut perm_parent = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "junk",
            "dir",
            dir.path().join("shared"),
            200,
            true,
        );
        perm_parent.removal_action = RemovalAction::DeletePermanent;
        let mut trash_child = ScanNode::leaf(
            ScanCategory::Applications,
            "apps",
            "child",
            dir.path().join("shared/sub.dat"),
            50,
            true,
        );
        trash_child.removal_action = RemovalAction::MoveToTrash;
        let mut parent_roots = vec![perm_parent, trash_child];
        dedup_roots_by_path(&mut parent_roots);
        assert_eq!(parent_roots.len(), 1);
        assert_eq!(parent_roots[0].removal_action, RemovalAction::MoveToTrash);

        // execute_session_cleanup must skip a parent directory containing an ignored child.
        let parent_dir = dir.path().join("parent_with_ignored");
        let keep_child = parent_dir.join("keep");
        std::fs::create_dir_all(&keep_child).unwrap();
        std::fs::write(keep_child.join("important.txt"), b"save").unwrap();
        let ignore = crate::kb::IgnoreMatcher::new(vec![crate::kb::IgnoreRule {
            id: 1,
            path: keep_child.clone(),
            scope: "all".into(),
            rule_type: "path".into(),
            created_at: 0,
        }]);
        let ctx = ScanContext::for_root(dir.path(), ignore);
        let leaf = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "caches",
            "parent",
            parent_dir.clone(),
            10,
            true,
        );
        let session = crate::core::ScanSession::new("ign-parent", vec![leaf]);
        let ledger = execute_session_cleanup(&session, &ctx, false);
        assert!(keep_child.join("important.txt").exists());
        assert!(matches!(
            ledger.entries[0].outcome,
            DeletionOutcome::SkippedIgnored
        ));
    }
}

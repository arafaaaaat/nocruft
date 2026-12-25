use crate::core::CancellationToken;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::os::macos::fs::MetadataExt as MacosMetadataExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Virtual / duplicate firmlink mounts excluded by `SpaceLensScanning.framework` (pre-lowercased).
const EXCLUDED_PATHS: &[&str] = &[
    "/system/volumes/data",
    "/home",
    "/net",
    "/dev",
    "/private/var/vm",
    "/library/reminders",
];

/// Node in a Space Lens storage tree (`SpaceLensFileSystemEntity`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceLensNode {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub size_bytes: u64,
    pub logical_bytes: u64,
    pub leaves_count: u64,
    pub cloud_evicted_count: u64,
    /// Directories that could not be read (permission denied / needs Full Disk Access).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub permission_denied_count: u64,
    pub children: Vec<SpaceLensNode>,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

/// APFS private (non-shared) size of a single file via `getattrlist(ATTR_CMNEXT_PRIVATESIZE)`.
/// For clone files this is smaller than `st_blocks * 512` (often 0 for pure clones),
/// so Space Lens does not double-count shared extents.
#[cfg(target_os = "macos")]
fn private_size(path: &Path, follow: bool) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    // struct attrlist layout (sys/attr.h)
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
    // buffer: uint32 length, then int64 private size
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut al = AttrList {
        bitmapcount: 5, // ATTR_BIT_MAP_COUNT
        reserved: 0,
        commonattr: 0,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0x0000_0008, // ATTR_CMNEXT_PRIVATESIZE
    };
    let mut buf = [0u8; 16];
    let opts = if follow {
        libc::FSOPT_ATTR_CMN_EXTENDED
    } else {
        libc::FSOPT_NOFOLLOW | libc::FSOPT_ATTR_CMN_EXTENDED
    };
    let rc = unsafe {
        libc::getattrlist(
            c_path.as_ptr(),
            &mut al as *mut _ as *mut libc::c_void,
            buf.as_mut_ptr() as *mut libc::c_void,
            buf.len(),
            opts,
        )
    };
    if rc != 0 {
        return None;
    }
    let len = u32::from_ne_bytes(buf[0..4].try_into().ok()?);
    if len < 12 {
        return None;
    }
    let priv_sz = i64::from_ne_bytes(buf[4..12].try_into().ok()?);
    if priv_sz < 0 {
        None
    } else {
        Some(priv_sz as u64)
    }
}

#[cfg(not(target_os = "macos"))]
fn private_size(_path: &Path, _follow: bool) -> Option<u64> {
    None
}

/// Builds a Space Lens storage tree rooted at `root`, deduplicating hardlinks and skipping virtual mounts.
pub fn scan_spacelens_with_progress(
    root: &Path,
    cancel: &CancellationToken,
    max_depth: Option<usize>,
    progress: Option<&crate::core::ProgressCallback>,
) -> SpaceLensNode {
    let seen_inodes: std::sync::Mutex<HashSet<(u64, u64)>> = std::sync::Mutex::new(HashSet::new());
    let tracker = ProgressTracker {
        cb: progress,
        counter: std::sync::atomic::AtomicUsize::new(0),
    };
    let root_dev = fs::metadata(root).map(|m| m.dev()).ok();
    scan_node_inner(root, 0, max_depth, root_dev, &seen_inodes, cancel, &tracker)
}

struct ProgressTracker<'a> {
    cb: Option<&'a crate::core::ProgressCallback>,
    counter: std::sync::atomic::AtomicUsize,
}

impl ProgressTracker<'_> {
    fn tick(&self, path: &Path) {
        let Some(cb) = self.cb else { return };
        let seen = self
            .counter
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1;
        if seen.is_multiple_of(256) {
            cb(crate::core::ProgressUpdate {
                phase: "Analyzing".into(),
                current_item: path.to_string_lossy().to_string(),
                fraction: 0.0,
            });
        }
    }
}

fn is_excluded(path: &Path) -> bool {
    let abs = crate::fs_guard::norm_path_key_icase(path);
    EXCLUDED_PATHS
        .iter()
        .any(|ex| abs.as_os_str() == *ex)
}

fn scan_node_inner(
    path: &Path,
    depth: usize,
    max_depth: Option<usize>,
    root_dev: Option<u64>,
    seen_inodes: &std::sync::Mutex<HashSet<(u64, u64)>>,
    cancel: &CancellationToken,
    tracker: &ProgressTracker<'_>,
) -> SpaceLensNode {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(String::from)
        .unwrap_or_else(|| path.to_string_lossy().to_string());
    tracker.tick(path);

    let meta_res = if depth == 0 {
        fs::metadata(path)
    } else {
        fs::symlink_metadata(path)
    };
    let Ok(meta) = meta_res else {
        return SpaceLensNode {
            name,
            path: path.to_path_buf(),
            is_dir: false,
            size_bytes: 0,
            logical_bytes: 0,
            leaves_count: 0,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: Vec::new(),
        };
    };

    if depth > 0 && meta.file_type().is_symlink() {
        return SpaceLensNode {
            name,
            path: path.to_path_buf(),
            is_dir: false,
            size_bytes: 0,
            logical_bytes: 0,
            leaves_count: 0,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: Vec::new(),
        };
    }

    if !meta.is_dir() {
        if (meta.st_flags() & crate::fs_guard::SF_DATALESS) != 0 {
            return SpaceLensNode {
                name,
                path: path.to_path_buf(),
                is_dir: false,
                size_bytes: 0,
                logical_bytes: 0,
                leaves_count: 0,
                cloud_evicted_count: 1,
                permission_denied_count: 0,
                children: Vec::new(),
            };
        }
        if meta.nlink() > 1
            && !seen_inodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert((meta.dev(), meta.ino()))
        {
            return SpaceLensNode {
                name,
                path: path.to_path_buf(),
                is_dir: false,
                size_bytes: 0,
                logical_bytes: 0,
                leaves_count: 0,
                cloud_evicted_count: 0,
                permission_denied_count: 0,
                children: Vec::new(),
            };
        }
        let blocks_bytes = meta.blocks().saturating_mul(512);
        // Clone-aware: APFS private size excludes extents shared with clones.
        let physical = match private_size(path, depth == 0) {
            Some(priv_sz) if priv_sz < blocks_bytes => priv_sz,
            _ => blocks_bytes,
        };
        return SpaceLensNode {
            name,
            path: path.to_path_buf(),
            is_dir: false,
            size_bytes: physical,
            logical_bytes: meta.len(),
            leaves_count: 1,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: Vec::new(),
        };
    }

    let mut node = SpaceLensNode {
        name,
        path: path.to_path_buf(),
        is_dir: true,
        size_bytes: 0,
        logical_bytes: 0,
        leaves_count: 0,
        cloud_evicted_count: 0,
        permission_denied_count: 0,
        children: Vec::new(),
    };

    if cancel.is_cancelled() || is_excluded(path) {
        return node;
    }

    // Do not cross into external mounted volumes when scanning root unless explicitly targeted.
    if let Some(rdev) = root_dev
        && depth > 0
        && meta.dev() != rdev
    {
        return node;
    }

    let rd = match fs::read_dir(path) {
        Ok(rd) => rd,
        Err(e) => {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                node.permission_denied_count = 1;
            }
            return node;
        }
    };

    let child_paths: Vec<PathBuf> = rd
        .flatten()
        .map(|ent| ent.path())
        .filter(|p| !is_excluded(p))
        .collect();
    let within_tree_depth = max_depth.map(|m| depth < m).unwrap_or(true);

    // Parallel traversal with a shared inode set (mutex-protected) so hardlinks
    // that span different subtrees are still counted exactly once.
    use rayon::prelude::*;
    let children: Vec<SpaceLensNode> = if depth <= 4 && child_paths.len() > 1 {
        child_paths
            .par_iter()
            .map(|child_path| {
                scan_node_inner(
                    child_path,
                    depth + 1,
                    max_depth,
                    root_dev,
                    seen_inodes,
                    cancel,
                    tracker,
                )
            })
            .collect()
    } else {
        child_paths
            .iter()
            .map(|child_path| {
                scan_node_inner(
                    child_path,
                    depth + 1,
                    max_depth,
                    root_dev,
                    seen_inodes,
                    cancel,
                    tracker,
                )
            })
            .collect()
    };

    for child in children {
        node.size_bytes = node.size_bytes.saturating_add(child.size_bytes);
        node.logical_bytes = node.logical_bytes.saturating_add(child.logical_bytes);
        node.leaves_count = node.leaves_count.saturating_add(child.leaves_count);
        node.cloud_evicted_count = node
            .cloud_evicted_count
            .saturating_add(child.cloud_evicted_count);
        node.permission_denied_count = node
            .permission_denied_count
            .saturating_add(child.permission_denied_count);
        if within_tree_depth {
            node.children.push(child);
        }
    }

    node.children
        .sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    node
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn builds_sorted_spacelens_tree_with_hardlink_dedup() {
        let dir = tempdir().unwrap();
        let big = dir.path().join("big");
        let small = dir.path().join("small");
        fs::create_dir_all(&big).unwrap();
        fs::create_dir_all(&small).unwrap();
        let f1 = big.join("a.bin");
        let f1_hl = big.join("a_link.bin");
        fs::write(&f1, vec![1u8; 16384]).unwrap();
        fs::hard_link(&f1, &f1_hl).unwrap();
        fs::write(small.join("b.bin"), vec![2u8; 4096]).unwrap();

        let tree = scan_spacelens_with_progress(dir.path(), &CancellationToken::new(), Some(3), None);
        assert_eq!(tree.leaves_count, 2);
        assert_eq!(tree.logical_bytes, 16384 + 4096);
        assert_eq!(tree.children[0].name, "big");
        assert_eq!(tree.children[1].name, "small");
    }

    #[test]
    fn scans_symlink_root_file_and_dir_without_zeroing() {
        let dir = tempdir().unwrap();
        let target_file = dir.path().join("real.bin");
        fs::write(&target_file, vec![3u8; 16384]).unwrap();
        let sym_file = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&target_file, &sym_file).unwrap();
        let node = scan_spacelens_with_progress(&sym_file, &CancellationToken::new(), Some(2), None);
        assert_eq!(node.logical_bytes, 16384);
        assert!(node.size_bytes > 0, "symlink root file reported 0 bytes");
    }
}

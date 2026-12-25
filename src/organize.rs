use crate::core::{CancellationToken, RemovalAction, ScanCategory, ScanNode, SelectionState};
use crate::fs_guard::measure_path;
use crate::kb::{
    KbCatalog, SCANNER_APFS_FIRMLINK, SCANNER_APP_CONTAINERS, SCANNER_IMAZING,
    SCANNER_ORGANIZE_VM_MEDIA, SCANNER_USER_LIBRARY_GUARD,
};
use crate::scanners::{ScanContext, wrap_group};

fn is_under_library(lib_root: &Path, path: &Path) -> bool {
    let norm = crate::fs_guard::normalize_macos_aliases(&crate::core::absolute_lexical_path(path))
        .to_string_lossy()
        .to_ascii_lowercase();
    let lib = crate::fs_guard::normalize_macos_aliases(&crate::core::absolute_lexical_path(lib_root))
        .to_string_lossy()
        .to_ascii_lowercase();
    norm == lib || norm.strip_prefix(&lib).is_some_and(|rest| rest.starts_with('/'))
}

fn is_organize_excluded(ctx: &ScanContext, path: &Path) -> bool {
    KbCatalog::global().is_excluded_for_traversal(
        &[
            SCANNER_ORGANIZE_VM_MEDIA,
            SCANNER_USER_LIBRARY_GUARD,
            SCANNER_APP_CONTAINERS,
            SCANNER_IMAZING,
            SCANNER_APFS_FIRMLINK,
        ],
        Some(path),
        &ctx.home,
        &ctx.system_library,
        None,
    )
}
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

/// Incremental cache entry matching `OrganizeModule/DuplicatesLastScan.swift`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedFileHash {
    pub size: u64,
    pub mtime_ns: u64,
    pub full_hash: String,
}

/// Scans `roots` for exact duplicate files using size bucketing -> partial 3-slice blake3 -> full blake3.
/// Excludes `~/Library` by default matching `skill-cleanup.md`.
/// Default incremental hash cache (`Duplicates/LastScan.json` parity).
pub fn default_duplicates_cache_path(home: &Path) -> std::path::PathBuf {
    home.join("Library/Application Support/nocruft/Duplicates/LastScan.json")
}

pub fn scan_duplicates(
    ctx: &ScanContext,
    roots: &[PathBuf],
    cache_path: Option<&Path>,
) -> Option<ScanNode> {
    scan_duplicates_with_progress(ctx, roots, cache_path, (0.0, 1.0))
}

pub fn scan_duplicates_with_progress(
    ctx: &ScanContext,
    roots: &[PathBuf],
    cache_path: Option<&Path>,
    progress_range: (f64, f64),
) -> Option<ScanNode> {
    let base = progress_range.0.clamp(0.0, 1.0);
    let top = progress_range.1.clamp(base, 1.0);
    let progress_at = |local: f64| base + (top - base) * local.clamp(0.0, 1.0);
    let mut size_buckets: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut bundle_buckets: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    let lib_root = crate::fs_guard::normalize_macos_aliases(&crate::core::absolute_lexical_path(
        &ctx.home.join("Library"),
    ));

    let is_bundle_dir = |p: &Path| {
        p.extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "app" | "bundle" | "framework" | "xcodeproj" | "photoslibrary"
                )
            })
    };

    let mut walked = 0usize;
    for root in roots {
        if !root.exists()
            || is_under_library(&lib_root, root)
            || ctx.is_skipped(root, "duplicates")
            || is_organize_excluded(ctx, root)
        {
            continue;
        }
        let mut it = walkdir::WalkDir::new(root).follow_links(false).into_iter();
        while let Some(res) = it.next() {
            let Ok(entry) = res else {
                continue;
            };
            if ctx.cancel.is_cancelled() {
                break;
            }
            let p = entry.path();
            walked += 1;
            if walked.is_multiple_of(512) {
                ctx.report_progress(
                    "Duplicates scan",
                    &entry.file_name().to_string_lossy(),
                    progress_at(0.0),
                );
            }
            if is_under_library(&lib_root, p)
                || ctx.is_skipped(p, "duplicates")
                || is_organize_excluded(ctx, p)
            {
                if entry.file_type().is_dir() {
                    it.skip_current_dir();
                }
                continue;
            }
            if entry.file_type().is_dir() && p != root.as_path() && is_bundle_dir(p) {
                let sz = measure_path(p, &ctx.cancel).logical_bytes;
                if sz > 0 {
                    bundle_buckets.entry(sz).or_default().push(p.to_path_buf());
                }
                it.skip_current_dir();
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            #[cfg(target_os = "macos")]
            {
                use std::os::macos::fs::MetadataExt as MacMetaExt;
                if (meta.st_flags() & crate::fs_guard::SF_DATALESS) != 0 {
                    continue;
                }
            }
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                    continue;
                }
            }
            let len = meta.len();
            if len > 0 {
                size_buckets.entry(len).or_default().push(p.to_path_buf());
            }
        }
    }

    // Load incremental hash cache if supplied.
    let mut cache: HashMap<PathBuf, CachedFileHash> = cache_path
        .and_then(|p| crate::fs_guard::read_file_bytes_bounded_nofollow(p, 64 * 1024 * 1024).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let scanned_files: Option<HashSet<PathBuf>> = (cache_path.is_some() && !cache.is_empty())
        .then(|| size_buckets.values().flatten().cloned().collect());
    let candidate_buckets: Vec<(u64, Vec<PathBuf>)> = size_buckets
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect();

    // Stage 1: parallel partial hash (head + mid + tail 4 KiB).
    let total_candidates: usize = candidate_buckets.iter().map(|(_, paths)| paths.len()).sum();
    let processed = AtomicUsize::new(0);
    let report_lock = std::sync::Mutex::new(0usize);
    type HashedEntry = (PathBuf, u64, Option<u64>, String);
    let partial_groups: Vec<Vec<HashedEntry>> = candidate_buckets
        .par_iter()
        .flat_map(|(sz, paths)| {
            if ctx.cancel.is_cancelled() {
                return Vec::new();
            }
            let mut by_partial: HashMap<[u8; 32], Vec<PathBuf>> = HashMap::new();
            for p in paths {
                if let Ok(h) = partial_blake3(p, *sz) {
                    by_partial.entry(h).or_default().push(p.clone());
                }
                let done = processed.fetch_add(1, Ordering::Relaxed) + 1;
                if (done.is_multiple_of(64) || done == total_candidates)
                    && let Ok(mut last) = report_lock.lock()
                    && done > *last
                {
                    *last = done;
                    ctx.report_progress(
                        "Duplicates scan",
                        &p.file_name().unwrap_or_default().to_string_lossy(),
                        progress_at(done as f64 / total_candidates.max(1) as f64),
                    );
                }
            }
            by_partial
                .into_values()
                .filter(|v| v.len() >= 2)
                .map(|v| {
                    v.into_iter()
                        .filter_map(|p| {
                            let (real_sz, mtime_ns, h) =
                                cached_or_full_hash(&p, *sz, &cache).ok()?;
                            Some((p, real_sz, mtime_ns, h))
                        })
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        })
        .collect();

    // Stage 2: group by exact full blake3 hash and apply DuplicateAutoselector.
    let mut by_full: HashMap<String, Vec<(PathBuf, u64)>> = HashMap::new();
    for group in partial_groups {
        for (p, sz, mtime_ns, h) in group {
            if h.is_empty() {
                continue;
            }
            if let Some(mt) = mtime_ns {
                cache.insert(
                    p.clone(),
                    CachedFileHash {
                        size: sz,
                        mtime_ns: mt,
                        full_hash: h.clone(),
                    },
                );
            }
            by_full.entry(h).or_default().push((p, sz));
        }
    }

    // Stage 2b: BundleNodeBucketItemCalculator parity — hash atomic bundles with identical sizes.
    for (sz, paths) in bundle_buckets.into_iter().filter(|(_, v)| v.len() >= 2) {
        if ctx.cancel.is_cancelled() {
            break;
        }
        for bpath in paths {
            if ctx.cancel.is_cancelled() {
                break;
            }
            if let Ok(h) = hash_bundle_tree(&bpath, &ctx.cancel) {
                by_full.entry(h).or_default().push((bpath, sz));
            }
        }
    }
    if !candidate_buckets.is_empty() || !by_full.is_empty() {
        ctx.report_progress("Duplicates scan", "done", progress_at(1.0));
    }

    if !ctx.cancel.is_cancelled()
        && let Some(cp) = cache_path
    {
        if let Some(ref sf) = scanned_files {
            cache.retain(|p, _| sf.contains(p));
        }
        if let Some(parent) = cp.parent()
            && !parent.as_os_str().is_empty()
        {
            if crate::fs_guard::ensure_no_symlink_chain(parent).is_err() {
                return wrap_group(
                    ScanCategory::Duplicates,
                    "duplicates",
                    "Duplicate Files",
                    Vec::new(),
                );
            }
            let _ = fs::create_dir_all(parent);
        }
        if crate::fs_guard::ensure_no_symlink_chain(cp).is_ok()
            && let Ok(json) = serde_json::to_string(&cache)
        {
            let tmp = cp.with_file_name(format!(
                ".LastScan.nocruft.{}_{}.tmp",
                std::process::id(),
                SystemTime::now()
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            use std::os::unix::fs::OpenOptionsExt;
            if let Ok(mut f) = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
            {
                use std::io::Write;
                if f.write_all(json.as_bytes()).is_ok() && f.sync_all().is_ok() {
                    drop(f);
                    if fs::rename(&tmp, cp).is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                } else {
                    drop(f);
                    let _ = fs::remove_file(&tmp);
                }
            }
        }
    }

    let mut group_nodes = Vec::new();
    for (hash, mut items) in by_full {
        if items.len() < 2 {
            continue;
        }
        // DuplicateAutoselector: keep item 0 (shallowest path / canonical original), select remaining copies.
        items.sort_by(|(a, _), (b, _)| {
            let da = a.components().count();
            let db = b.components().count();
            da.cmp(&db).then_with(|| a.cmp(b))
        });

        let mut children = Vec::new();
        for (idx, (path, _logical_sz)) in items.iter().enumerate() {
            let phys = measure_path(path, &ctx.cancel).physical_bytes;
            let keep_original = idx == 0;
            let mut leaf = ScanNode::leaf(
                ScanCategory::Duplicates,
                "duplicates",
                path.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("file")
                    .to_string(),
                path.clone(),
                phys,
                !keep_original,
            );
            leaf.removal_action = RemovalAction::MoveToTrash;
            leaf.subtitle = Some(if keep_original {
                "Original (kept)".into()
            } else {
                "Duplicate copy".into()
            });
            children.push(leaf);
        }

        let title = format!(
            "{} ({} copies)",
            items[0]
                .0
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("Duplicates"),
            items.len()
        );
        if let Some(mut g) = wrap_group(ScanCategory::Duplicates, &hash[..12], &title, children) {
            g.recompute();
            group_nodes.push(g);
        }
    }

    group_nodes.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    wrap_group(
        ScanCategory::Duplicates,
        "duplicates",
        "Duplicate Files",
        group_nodes,
    )
}

fn partial_blake3(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    let mut f = crate::fs_guard::open_regular_nofollow(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut buf = [0u8; 4096];
    let offsets = if size <= 12288 {
        vec![0]
    } else {
        vec![0, size / 2 - 2048, size - 4096]
    };

    for off in offsets {
        f.seek(SeekFrom::Start(off))?;
        let n = f.read(&mut buf)?;
        hasher.update(&buf[..n]);
        if size <= 12288 {
            // Read the rest if small file
            loop {
                let m = f.read(&mut buf)?;
                if m == 0 {
                    break;
                }
                hasher.update(&buf[..m]);
            }
        }
    }
    Ok(*hasher.finalize().as_bytes())
}

fn cached_or_full_hash(
    path: &Path,
    size: u64,
    cache: &HashMap<PathBuf, CachedFileHash>,
) -> std::io::Result<(u64, Option<u64>, String)> {
    let mut f = crate::fs_guard::open_regular_nofollow(path)?;
    let meta = f.metadata()?;
    if is_dataless_meta(&meta) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "dataless cloud placeholder",
        ));
    }
    let mtime_ns = meta_mtime_ns(&meta).ok();
    let real_len = meta.len();
    if real_len == size
        && let Some(mt) = mtime_ns
        && let Some(c) = cache.get(path)
        && c.size == size
        && c.mtime_ns == mt
    {
        return Ok((real_len, mtime_ns, c.full_hash.clone()));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok((real_len, mtime_ns, hasher.finalize().to_hex().to_string()))
}

fn meta_mtime_ns(m: &fs::Metadata) -> std::io::Result<u64> {
    let d = m.modified()?.duration_since(SystemTime::UNIX_EPOCH).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "pre-epoch file mtime")
    })?;
    Ok(d.as_secs()
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(d.subsec_nanos())))
}

/// Bundles (`BundleNodeBucketItemCalculator`) deterministic recursive blake3 hash over sorted relative paths, symlinks, and length-prefixed bytes.
fn hash_bundle_tree(root: &Path, cancel: &CancellationToken) -> std::io::Result<String> {
    use std::os::unix::ffi::OsStrExt;
    let mut entries: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let e = entry.map_err(std::io::Error::from)?;
        let ft = e.file_type();
        if !ft.is_file() && !ft.is_symlink() {
            continue;
        }
        let rel = e
            .path()
            .strip_prefix(root)
            .map_err(std::io::Error::other)?
            .to_path_buf();
        entries.push((rel, e.path().to_path_buf(), ft.is_symlink()));
    }
    entries.sort_by(|(a, _, _), (b, _, _)| a.cmp(b));

    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    for (rel, full, is_symlink) in entries {
        if cancel.is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "cancelled",
            ));
        }
        let rel_bytes = rel.as_os_str().as_bytes();
        hasher.update(&[if is_symlink { b'L' } else { b'F' }]);
        hasher.update(&(rel_bytes.len() as u64).to_le_bytes());
        hasher.update(rel_bytes);
        if is_symlink {
            let target = fs::read_link(&full)?;
            let tb = target.as_os_str().as_bytes();
            hasher.update(&(tb.len() as u64).to_le_bytes());
            hasher.update(tb);
            continue;
        }
        let mut f = crate::fs_guard::open_regular_nofollow(&full)?;
        let meta = f.metadata()?;
        if is_dataless_meta(&meta) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "dataless cloud placeholder",
            ));
        }
        let expected_len = meta.len();
        hasher.update(&expected_len.to_le_bytes());
        let mut total = 0u64;
        loop {
            if cancel.is_cancelled() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Interrupted,
                    "cancelled",
                ));
            }
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            hasher.update(&buf[..n]);
        }
        if total != expected_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file size changed while hashing bundle",
            ));
        }
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn is_dataless_meta(meta: &fs::Metadata) -> bool {
    #[cfg(target_os = "macos")]
    {
        use std::os::macos::fs::MetadataExt as MacMetaExt;
        (meta.st_flags() & crate::fs_guard::SF_DATALESS) != 0
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = meta;
        false
    }
}

fn is_dataless_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| is_dataless_meta(&m))
}

/// Computes a normalized 12-bin RGB histogram and 64-bit difference hash (`ImageSimilarityCalculator`).
pub fn compute_image_fingerprint(path: &Path) -> Option<(u64, [f32; 12])> {
    let img = open_image_with_imageio_fallback(path)?;
    let small = img.resize_exact(9, 8, image::imageops::FilterType::Triangle);
    let gray = small.grayscale().to_luma8();
    let mut hash = 0u64;
    let mut bit = 0u32;
    for y in 0..8 {
        for x in 0..8 {
            let left = gray.get_pixel(x, y)[0];
            let right = gray.get_pixel(x + 1, y)[0];
            if left > right {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    let rgb = small.to_rgb8();
    let mut hist = [0f32; 12];
    let n = (rgb.width() * rgb.height()) as f32;
    for px in rgb.pixels() {
        hist[(px[0] as usize / 64).min(3)] += 1.0;
        hist[4 + (px[1] as usize / 64).min(3)] += 1.0;
        hist[8 + (px[2] as usize / 64).min(3)] += 1.0;
    }
    if n > 0.0 {
        for h in &mut hist {
            *h /= n;
        }
    }
    Some((hash, hist))
}

fn open_image_with_imageio_fallback(path: &Path) -> Option<image::DynamicImage> {
    let mut f = crate::fs_guard::open_regular_nofollow(path).ok()?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(128 * 1024 * 1024);
    if let Ok(mut reader) =
        image::ImageReader::new(std::io::BufReader::new(&mut f)).with_guessed_format()
    {
        reader.limits(limits.clone());
        if let Ok(img) = reader.decode() {
            return Some(img);
        }
    }
    // Use macOS ImageIO (`/usr/bin/sips`) to decode HEIC/HEIF/RAW/TIFF from a copied temp file
    // so `sips` never follows a raced symlink/FIFO and runs under a bounded timeout.
    let tmp_dir = crate::fs_guard::TempDirGuard::new("nocruft_img").ok()?;
    let safe_in = tmp_dir.0.join("input");
    let tmp = tmp_dir.0.join("out.png");
    f.seek(SeekFrom::Start(0)).ok()?;
    let mut dst = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&safe_in)
        .ok()?;
    let copied = std::io::copy(&mut f.take(64 * 1024 * 1024 + 1), &mut dst).ok()?;
    drop(dst);
    if copied > 64 * 1024 * 1024 {
        return None;
    }
    let mut cmd = std::process::Command::new("/usr/bin/sips");
    cmd.env_clear()
        .args(["-s", "format", "png", "-Z", "128"])
        .arg(&safe_in)
        .arg("--out")
        .arg(&tmp);
    crate::protection::run_cmd_stdout_bounded_timeout(
        cmd,
        64 * 1024,
        std::time::Duration::from_secs(10),
    )
    .ok()?;
    let tmp_f = crate::fs_guard::open_regular_nofollow(&tmp).ok()?;
    let mut reader = image::ImageReader::new(std::io::BufReader::new(tmp_f))
        .with_guessed_format()
        .ok()?;
    reader.limits(limits);
    reader.decode().ok()
}

fn color_hist_l1(a: &[f32; 12], b: &[f32; 12]) -> f32 {
    a.iter().zip(b.iter()).map(|(x, y)| (x - y).abs()).sum()
}

/// Scans `roots` for visually similar images using 64-bit dHash + Hamming distance clustering.
pub fn scan_similar_images(
    ctx: &ScanContext,
    roots: &[PathBuf],
    max_hamming: u32,
) -> Option<ScanNode> {
    let mut img_paths = Vec::new();
    let lib_root = crate::fs_guard::normalize_macos_aliases(&crate::core::absolute_lexical_path(
        &ctx.home.join("Library"),
    ));
    for root in roots {
        if !root.exists()
            || is_under_library(&lib_root, root)
            || ctx.is_skipped(root, "similar_images")
            || is_organize_excluded(ctx, root)
        {
            continue;
        }
        for entry in walkdir::WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                !is_under_library(&lib_root, e.path())
                    && !ctx.is_skipped(e.path(), "similar_images")
                    && !is_organize_excluded(ctx, e.path())
            })
            .flatten()
        {
            if ctx.cancel.is_cancelled() {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let ext = entry
                .path()
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase());
            if matches!(
                ext.as_deref(),
                Some(
                    "png"
                        | "jpg"
                        | "jpeg"
                        | "webp"
                        | "gif"
                        | "bmp"
                        | "heic"
                        | "heif"
                        | "tiff"
                        | "tif"
                )
            ) {
                img_paths.push(entry.path().to_path_buf());
            }
        }
    }

    let total_imgs = img_paths.len();
    let processed = AtomicUsize::new(0);
    let report_lock = std::sync::Mutex::new(0usize);
    let hashed: Vec<(PathBuf, u64, [f32; 12], u64)> = img_paths
        .par_iter()
        .filter_map(|p| {
            if ctx.cancel.is_cancelled() {
                return None;
            }
            let done = processed.fetch_add(1, Ordering::Relaxed) + 1;
            if (done.is_multiple_of(32) || done == total_imgs)
                && let Ok(mut last) = report_lock.lock()
                && done > *last
            {
                *last = done;
                ctx.report_progress(
                    "Similar Images",
                    &p.file_name().unwrap_or_default().to_string_lossy(),
                    0.8 * done as f64 / total_imgs.max(1) as f64,
                );
            }
            if is_dataless_file(p) {
                return None;
            }
            let (dhash, hist) = compute_image_fingerprint(p)?;
            let sz = measure_path(p, &ctx.cancel).physical_bytes;
            Some((p.clone(), dhash, hist, sz))
        })
        .collect();

    // Greedy single-linkage clustering by Hamming distance <= max_hamming + color histogram check
    let mut used = vec![false; hashed.len()];
    let mut groups = Vec::new();
    let hashed_total = hashed.len().max(1);
    for i in 0..hashed.len() {
        if ctx.cancel.is_cancelled() {
            break;
        }
        if i.is_multiple_of(64) {
            ctx.report_progress(
                "Similar Images",
                &format!("comparing image {}", i + 1),
                0.8 + 0.2 * i as f64 / hashed_total as f64,
            );
        }
        if used[i] {
            continue;
        }
        let mut cluster = vec![i];
        used[i] = true;
        for j in (i + 1)..hashed.len() {
            if !used[j]
                && (hashed[i].1 ^ hashed[j].1).count_ones() <= max_hamming
                && color_hist_l1(&hashed[i].2, &hashed[j].2) <= 1.2
            {
                used[j] = true;
                cluster.push(j);
            }
        }
        if cluster.len() < 2 {
            continue;
        }
        // Prefer larger, then shallower, then lexicographically smaller image as Reference image
        cluster.sort_by(|&a, &b| {
            hashed[b]
                .3
                .cmp(&hashed[a].3)
                .then_with(|| {
                    hashed[a]
                        .0
                        .components()
                        .count()
                        .cmp(&hashed[b].0.components().count())
                })
                .then_with(|| hashed[a].0.cmp(&hashed[b].0))
        });
        let mut children = Vec::new();
        for (pos, &idx) in cluster.iter().enumerate() {
            let (ref p, _, _, sz) = hashed[idx];
            let mut leaf = ScanNode::leaf(
                ScanCategory::SimilarImages,
                "similar_images",
                p.file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("image")
                    .to_string(),
                p.clone(),
                sz,
                false,
            );
            leaf.removal_action = RemovalAction::MoveToTrash;
            leaf.subtitle = Some(if pos == 0 {
                "Reference image".into()
            } else {
                "Similar image".into()
            });
            children.push(leaf);
        }
        if let Some(mut g) = wrap_group(
            ScanCategory::SimilarImages,
            &format!("sim_{i}"),
            &format!("Similar Images ({})", children.len()),
            children,
        ) {
            g.selected = SelectionState::Deselected;
            groups.push(g);
        }
    }

    if !hashed.is_empty() && !ctx.cancel.is_cancelled() {
        ctx.report_progress("Similar Images", "done", 1.0);
    }
    wrap_group(
        ScanCategory::SimilarImages,
        "similar_images",
        "Similar Images",
        groups,
    )
}

/// Scans `roots` for large & old files (`>= min_bytes` and `mtime` older than `min_age`).
pub fn scan_large_and_old_files(
    ctx: &ScanContext,
    roots: &[PathBuf],
    min_bytes: u64,
    min_age: Option<Duration>,
) -> Option<ScanNode> {
    let now = SystemTime::now();
    let lib_root = crate::fs_guard::normalize_macos_aliases(&crate::core::absolute_lexical_path(
        &ctx.home.join("Library"),
    ));
    let mut nodes = Vec::new();

    for root in roots {
        if !root.exists()
            || is_under_library(&lib_root, root)
            || ctx.is_skipped(root, "large_old_files")
            || is_organize_excluded(ctx, root)
        {
            continue;
        }
        for entry in walkdir::WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                !is_under_library(&lib_root, e.path())
                    && !ctx.is_skipped(e.path(), "large_old_files")
                    && !is_organize_excluded(ctx, e.path())
            })
            .flatten()
        {
            if ctx.cancel.is_cancelled() {
                break;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            #[cfg(target_os = "macos")]
            {
                use std::os::macos::fs::MetadataExt as MacMetaExt;
                if (meta.st_flags() & crate::fs_guard::SF_DATALESS) != 0 {
                    continue;
                }
            }
            if let Some(req_age) = min_age {
                let mtime = meta.modified().unwrap_or(now);
                if now.duration_since(mtime).unwrap_or_default() < req_age {
                    continue;
                }
            }
            let phys = measure_path(entry.path(), &ctx.cancel).physical_bytes;
            if phys == 0 || phys < min_bytes {
                continue;
            }
            let mut leaf = ScanNode::leaf(
                ScanCategory::LargeOldFiles,
                "large_old_files",
                entry.file_name().to_string_lossy().to_string(),
                entry.path().to_path_buf(),
                phys,
                false,
            );
            leaf.removal_action = RemovalAction::MoveToTrash;
            nodes.push(leaf);
        }
    }

    nodes.sort_by_key(|a| std::cmp::Reverse(a.size_bytes));
    wrap_group(
        ScanCategory::LargeOldFiles,
        "large_old_files",
        "Large & Old Files",
        nodes,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kb::IgnoreMatcher;
    use tempfile::tempdir;

    #[test]
    fn finds_duplicates_and_keeps_one_original() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("Docs");
        let nested = root.join("sub/deep");
        fs::create_dir_all(&nested).unwrap();

        let payload = vec![0xABu8; 20_000];
        let orig = root.join("report.pdf");
        let dup = nested.join("report_copy.pdf");
        fs::write(&orig, &payload).unwrap();
        fs::write(&dup, &payload).unwrap();
        fs::write(root.join("unique.txt"), b"unique").unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let group = scan_duplicates(&ctx, &[root], None).unwrap();
        assert_eq!(group.children.len(), 1);
        let dup_group = &group.children[0];
        assert_eq!(dup_group.children.len(), 2);
        // Shallow original kept unselected, deeper copy selected.
        assert_eq!(dup_group.children[0].path.as_deref(), Some(orig.as_path()));
        assert_eq!(dup_group.children[0].selected, SelectionState::Deselected);
        assert_eq!(dup_group.children[1].path.as_deref(), Some(dup.as_path()));
        assert_eq!(dup_group.children[1].selected, SelectionState::Selected);
    }

    #[test]
    fn duplicate_cache_prunes_stale_paths() {
        let dir = tempdir().unwrap();
        let root1 = dir.path().join("one");
        let root2 = dir.path().join("two");
        fs::create_dir_all(&root1).unwrap();
        fs::create_dir_all(&root2).unwrap();
        fs::write(root1.join("a.txt"), vec![1u8; 4096]).unwrap();
        fs::write(root1.join("b.txt"), vec![1u8; 4096]).unwrap();
        fs::write(root2.join("solo.txt"), vec![2u8; 4096]).unwrap();
        let cache_path = dir.path().join("cache.json");
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        scan_duplicates(&ctx, &[root1], Some(&cache_path)).unwrap();
        let first = fs::read_to_string(&cache_path).unwrap();
        assert!(first.contains("a.txt"));
        let _ = scan_duplicates(&ctx, &[root2], Some(&cache_path));
        let second = fs::read_to_string(&cache_path).unwrap();
        assert!(
            !second.contains("a.txt"),
            "stale cache entry kept: {second}"
        );
    }

    #[test]
    fn clusters_similar_images_by_dhash() {
        let dir = tempdir().unwrap();
        let imgs = dir.path().join("Pics");
        fs::create_dir_all(&imgs).unwrap();

        let mut img1 = image::RgbImage::new(64, 64);
        let mut img2 = image::RgbImage::new(64, 64);
        let mut img3 = image::RgbImage::new(64, 64);
        for y in 0..64 {
            for x in 0..64 {
                let v = (x * 4) as u8;
                img1.put_pixel(x, y, image::Rgb([v, v, v]));
                img2.put_pixel(x, y, image::Rgb([v.saturating_add(1), v, v]));
                let inv = 255 - v;
                img3.put_pixel(x, y, image::Rgb([inv, inv, inv]));
            }
        }
        img1.save(imgs.join("a.png")).unwrap();
        img2.save(imgs.join("b.png")).unwrap();
        img3.save(imgs.join("diff.png")).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let sim = scan_similar_images(&ctx, &[imgs], 6).unwrap();
        assert_eq!(sim.children.len(), 1);
        assert_eq!(sim.children[0].children.len(), 2);
    }

    #[test]
    fn duplicates_report_progress() {
        let dir = tempdir().unwrap();
        let root = dir.path().join("Docs");
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("a.txt"), vec![1u8; 4096]).unwrap();
        fs::write(root.join("b.txt"), vec![1u8; 4096]).unwrap();
        let updates = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = updates.clone();
        let mut ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        ctx.progress = Some(std::sync::Arc::new(move |u| {
            sink.lock().unwrap().push(u);
        }));
        let _ = scan_duplicates(&ctx, &[root], None);
        assert!(!updates.lock().unwrap().is_empty());
    }

    #[test]
    fn finds_duplicate_bundles_without_recursing_into_files() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("A/Demo.bundle/Contents");
        let b = dir.path().join("B/Nested/Demo.bundle/Contents");
        fs::create_dir_all(&a).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("bin.dat"), vec![9u8; 4096]).unwrap();
        fs::write(b.join("bin.dat"), vec![9u8; 4096]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        let dup = scan_duplicates(&ctx, &[dir.path().to_path_buf()], None).unwrap();
        assert_eq!(dup.children.len(), 1);
        assert_eq!(dup.children[0].children.len(), 2);
        assert!(
            dup.children[0].children[0]
                .path
                .as_ref()
                .unwrap()
                .ends_with("Demo.bundle")
        );
    }

    #[test]
    fn excludes_vm_images_and_photo_libraries_via_kb_rules() {
        let dir = tempdir().unwrap();
        let vms = dir.path().join("VMs");
        fs::create_dir_all(&vms).unwrap();
        fs::write(vms.join("win11-a.vmdk"), vec![5u8; 4096]).unwrap();
        fs::write(vms.join("win11-b.vmdk"), vec![5u8; 4096]).unwrap();
        fs::create_dir_all(vms.join("Backup.pvm")).unwrap();
        fs::write(vms.join("Backup.pvm/disk.hdd"), vec![5u8; 4096]).unwrap();

        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        assert!(scan_duplicates(&ctx, std::slice::from_ref(&vms), None).is_none());
        assert!(scan_large_and_old_files(&ctx, &[vms], 1024, None).is_none());
    }

    #[test]
    fn bundle_hash_distinguishes_equal_length_symlinks_and_blocks_library_root() {
        let dir = tempdir().unwrap();
        let b1 = dir.path().join("One.framework");
        let b2 = dir.path().join("Two.framework");
        fs::create_dir_all(b1.join("Versions/A")).unwrap();
        fs::create_dir_all(b2.join("Versions/A")).unwrap();
        fs::create_dir_all(b1.join("Versions/B")).unwrap();
        fs::create_dir_all(b2.join("Versions/B")).unwrap();
        fs::write(b1.join("Versions/A/bin"), vec![1u8; 64]).unwrap();
        fs::write(b2.join("Versions/A/bin"), vec![1u8; 64]).unwrap();
        std::os::unix::fs::symlink("A", b1.join("Versions/Current")).unwrap();
        std::os::unix::fs::symlink("B", b2.join("Versions/Current")).unwrap();

        let cancel = CancellationToken::new();
        assert_ne!(
            hash_bundle_tree(&b1, &cancel).unwrap(),
            hash_bundle_tree(&b2, &cancel).unwrap()
        );

        let lib = dir.path().join("Library/Keychains");
        fs::create_dir_all(&lib).unwrap();
        fs::write(lib.join("a.bin"), vec![7u8; 4096]).unwrap();
        fs::write(lib.join("b.bin"), vec![7u8; 4096]).unwrap();
        let ctx = ScanContext::for_root(dir.path(), IgnoreMatcher::default());
        assert!(scan_duplicates(&ctx, &[dir.path().join("Library")], None).is_none());
    }

    #[test]
    fn open_regular_nofollow_rejects_symlink_and_fifo() {
        use crate::fs_guard::open_regular_nofollow;
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.bin");
        fs::write(&target, b"hello").unwrap();
        let link = dir.path().join("link.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(open_regular_nofollow(&link).is_err());

        let fifo = dir.path().join("pipe.fifo");
        let c_fifo = std::ffi::CString::new(fifo.to_string_lossy().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
        assert!(open_regular_nofollow(&fifo).is_err());
        assert!(open_image_with_imageio_fallback(&link).is_none());
        assert!(open_image_with_imageio_fallback(&fifo).is_none());
    }
}

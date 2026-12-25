//! Mach-O section SHA-256 matching for the 5.6.x `MalwareRuleSectionHashData`
//! rules (`segment`, `section`, `size`, `hash`). Each rule is an exact SHA-256
//! of one Mach-O section's bytes (for example `__TEXT.__text`), so the match is
//! computed over the file's own section contents.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use sha2::{Digest, Sha256};

const MH_MAGIC: u32 = 0xFEED_FACE;
const MH_MAGIC_64: u32 = 0xFEED_FACF;
const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;

/// `(segment, section) -> size -> [(malware_id, sha256)]`
pub type SectionHashIndex = HashMap<(String, String), HashMap<u64, Vec<(String, String)>>>;

struct Section {
    segment: String,
    section: String,
    size: u64,
    offset: u64,
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn read_exact_at(f: &mut File, offset: u64, buf: &mut [u8]) -> bool {
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return false;
    }
    f.read_exact(buf).is_ok()
}

fn u32_at(bytes: &[u8], off: usize, le: bool) -> u32 {
    let raw: [u8; 4] = bytes[off..off + 4].try_into().unwrap_or([0; 4]);
    if le {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    }
}

fn u64_at(bytes: &[u8], off: usize, le: bool) -> u64 {
    let raw: [u8; 8] = bytes[off..off + 8].try_into().unwrap_or([0; 8]);
    if le {
        u64::from_le_bytes(raw)
    } else {
        u64::from_be_bytes(raw)
    }
}

/// Parses the load commands of a single thin Mach-O image located at
/// `slice_offset` and returns its sections (with absolute file offsets).
fn parse_thin_sections(f: &mut File, slice_offset: u64, file_len: u64) -> Vec<Section> {
    let mut hdr = [0u8; 32];
    if !read_exact_at(f, slice_offset, &mut hdr) {
        return Vec::new();
    }
    let magic_be = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let (le, is64) = match magic_be {
        MH_MAGIC => (false, false),
        MH_MAGIC_64 => (false, true),
        v if v.swap_bytes() == MH_MAGIC => (true, false),
        v if v.swap_bytes() == MH_MAGIC_64 => (true, true),
        _ => return Vec::new(),
    };

    let ncmds = u32_at(&hdr, 16, le) as usize;
    let sizeofcmds = u32_at(&hdr, 20, le) as usize;
    if ncmds > 4096 || sizeofcmds > 16 * 1024 * 1024 {
        return Vec::new();
    }
    let header_size = if is64 { 32u64 } else { 28u64 };
    let Some(cmds_end) = slice_offset
        .checked_add(header_size)
        .and_then(|s| s.checked_add(sizeofcmds as u64))
    else {
        return Vec::new();
    };
    if cmds_end > file_len {
        return Vec::new();
    }
    let mut cmds = vec![0u8; sizeofcmds];
    if !read_exact_at(f, slice_offset + header_size, &mut cmds) {
        return Vec::new();
    }

    let mut sections = Vec::new();
    let mut cursor = 0usize;
    for _ in 0..ncmds {
        if cursor + 8 > cmds.len() {
            break;
        }
        let cmd = u32_at(&cmds, cursor, le);
        let cmdsize = u32_at(&cmds, cursor + 4, le) as usize;
        if cmdsize < 8 || cursor + cmdsize > cmds.len() {
            break;
        }

        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let nsects = u32_at(&cmds, cursor + 64, le) as usize;
            let mut sec_cursor = cursor + 72;
            for _ in 0..nsects {
                if sec_cursor + 80 > cursor + cmdsize {
                    break;
                }
                let sectname = cstr(&cmds[sec_cursor..sec_cursor + 16]);
                let segname = cstr(&cmds[sec_cursor + 16..sec_cursor + 32]);
                let size = u64_at(&cmds, sec_cursor + 40, le);
                let offset = u32_at(&cmds, sec_cursor + 48, le) as u64;
                sections.push(Section {
                    segment: segname,
                    section: sectname,
                    size,
                    offset,
                });
                sec_cursor += 80;
            }
        } else if cmd == LC_SEGMENT && cmdsize >= 56 {
            let nsects = u32_at(&cmds, cursor + 48, le) as usize;
            let mut sec_cursor = cursor + 56;
            for _ in 0..nsects {
                if sec_cursor + 68 > cursor + cmdsize {
                    break;
                }
                let sectname = cstr(&cmds[sec_cursor..sec_cursor + 16]);
                let segname = cstr(&cmds[sec_cursor + 16..sec_cursor + 32]);
                let size = u32_at(&cmds, sec_cursor + 36, le) as u64;
                let offset = u32_at(&cmds, sec_cursor + 40, le) as u64;
                sections.push(Section {
                    segment: segname,
                    section: sectname,
                    size,
                    offset,
                });
                sec_cursor += 68;
            }
        }
        cursor += cmdsize;
    }

    // Convert section offsets (relative to the slice) to absolute file offsets.
    // Drop sections that extend past the slice boundary instead of clamping.
    for sec in &mut sections {
        let Some(abs) = slice_offset.checked_add(sec.offset) else {
            sec.size = 0;
            continue;
        };
        if abs >= file_len || abs.checked_add(sec.size).is_none_or(|end| end > file_len) {
            sec.size = 0;
        }
        sec.offset = abs;
    }
    sections
}

/// Returns every slice `(offset, size)` of a Mach-O file (a single entry for
/// thin images, one per architecture for fat/universal binaries).
fn slices(f: &mut File, file_len: u64) -> Vec<(u64, u64)> {
    match crate::fs_guard::parse_fat_macho_slices(f, file_len) {
        Some(Some(list)) => list.into_iter().map(|(_, off, sz)| (off, sz)).collect(),
        Some(None) => vec![(0, file_len)],
        None => Vec::new(),
    }
}

/// Checks a Mach-O file's sections against the compiled section-hash index and
/// returns the matched malware IDs (deduplicated, in index order).
pub fn match_macho_sections(path: &Path, index: &SectionHashIndex) -> Vec<String> {
    if index.is_empty() {
        return Vec::new();
    }
    use std::os::unix::fs::OpenOptionsExt;
    let Ok(mut f) = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    else {
        return Vec::new();
    };
    let Ok(meta) = f.metadata() else {
        return Vec::new();
    };
    if !meta.file_type().is_file() {
        return Vec::new();
    }
    let file_len = meta.len();
    let mut matched: Vec<String> = Vec::new();
    for (slice_offset, slice_size) in slices(&mut f, file_len) {
        let slice_end = slice_offset.saturating_add(slice_size).min(file_len);
        for sec in parse_thin_sections(&mut f, slice_offset, slice_end) {
            let Some(size_map) = index.get(&(sec.segment.clone(), sec.section.clone())) else {
                continue;
            };
            let Some(candidates) = size_map.get(&sec.size) else {
                continue;
            };
            if sec.size == 0 || sec.size > 64 * 1024 * 1024 || sec.offset >= file_len {
                continue;
            }
            if f.seek(SeekFrom::Start(sec.offset)).is_err() {
                continue;
            }
            let mut hasher = Sha256::new();
            let mut remaining = sec.size;
            let mut buf = [0u8; 64 * 1024];
            let mut ok = true;
            while remaining > 0 {
                let want = remaining.min(buf.len() as u64) as usize;
                match f.read(&mut buf[..want]) {
                    Ok(0) => {
                        ok = false;
                        break;
                    }
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                        remaining -= n as u64;
                    }
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            let digest: String = hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            for (malware_id, expected) in candidates {
                if digest.eq_ignore_ascii_case(expected) && !matched.iter().any(|m| m == malware_id)
                {
                    matched.push(malware_id.clone());
                }
            }
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_thin_macho(path: &Path, text: &[u8]) {
        // Minimal 64-bit Mach-O: header + one LC_SEGMENT_64 (__TEXT) that
        // embeds one section_64 (__text): cmdsize = 72 + 80 = 152.
        let header_size = 32u32;
        let seg_size = 72u32;
        let sect_size = 80u32;
        let cmds_size = seg_size + sect_size;
        let text_offset = header_size + cmds_size;
        let mut data = Vec::new();
        data.extend_from_slice(&MH_MAGIC_64.to_le_bytes());
        data.extend_from_slice(&0x0100_000Cu32.to_le_bytes()); // cputype arm64
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&2u32.to_le_bytes()); // filetype
        data.extend_from_slice(&1u32.to_le_bytes()); // ncmds
        data.extend_from_slice(&cmds_size.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes()); // flags
        data.extend_from_slice(&0u32.to_le_bytes()); // reserved

        let mut seg = vec![0u8; cmds_size as usize];
        seg[0..4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        seg[4..8].copy_from_slice(&cmds_size.to_le_bytes());
        seg[8..14].copy_from_slice(b"__TEXT");
        seg[64..68].copy_from_slice(&1u32.to_le_bytes()); // nsects
        let sect = (seg_size as usize)..(cmds_size as usize);
        seg[sect.start..sect.start + 6].copy_from_slice(b"__text");
        seg[sect.start + 16..sect.start + 22].copy_from_slice(b"__TEXT");
        seg[sect.start + 40..sect.start + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());
        seg[sect.start + 48..sect.start + 52].copy_from_slice(&text_offset.to_le_bytes());
        data.extend_from_slice(&seg);
        data.extend_from_slice(text);
        std::fs::write(path, data).unwrap();
    }

    #[test]
    fn matches_fat_binary_second_slice() {
        const FAT_MAGIC: u32 = 0xCAFE_BABE;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("fat");
        let thin_text = b"fat_arm64_text";
        write_thin_macho(&file, thin_text);
        let mut thin = std::fs::read(&file).unwrap();

        // Wrap the thin image as a 2-arch fat binary: the first arch is a
        // non-overlapping placeholder, the second one is the real thin image above.
        let slice0_offset = 4096u64;
        let slice1_offset = slice0_offset + (((thin.len() as u64) + 0xFFF) & !0xFFF);
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        for (cpu, offset) in [
            (0x0100_0007u32, slice0_offset as u32),
            (0x0100_000Cu32, slice1_offset as u32),
        ] {
            fat.extend_from_slice(&cpu.to_be_bytes());
            fat.extend_from_slice(&0u32.to_be_bytes());
            fat.extend_from_slice(&offset.to_be_bytes());
            fat.extend_from_slice(&(thin.len() as u32).to_be_bytes());
            fat.extend_from_slice(&12u32.to_be_bytes());
        }
        fat.resize(slice1_offset as usize, 0);
        fat.append(&mut thin);
        std::fs::write(&file, fat).unwrap();

        let digest: String = Sha256::digest(thin_text)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut index: SectionHashIndex = HashMap::new();
        index
            .entry(("__TEXT".into(), "__text".into()))
            .or_default()
            .entry(thin_text.len() as u64)
            .or_default()
            .push(("777".into(), digest));
        assert_eq!(match_macho_sections(&file, &index), vec!["777".to_string()]);
    }

    #[test]
    fn matches_section_hash_and_ignores_other_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample");
        let text = b"\xDE\xAD\xBE\xEF__text_payload__";
        write_thin_macho(&file, text);

        let digest: String = Sha256::digest(text)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut index: SectionHashIndex = HashMap::new();
        index
            .entry(("__TEXT".into(), "__text".into()))
            .or_default()
            .entry(text.len() as u64)
            .or_default()
            .push(("539".into(), digest));

        assert_eq!(match_macho_sections(&file, &index), vec!["539".to_string()]);

        let mut wrong: SectionHashIndex = HashMap::new();
        wrong
            .entry(("__TEXT".into(), "__text".into()))
            .or_default()
            .entry(1)
            .or_default()
            .push(("1".into(), "00".repeat(32)));
        assert!(match_macho_sections(&file, &wrong).is_empty());

        // Tiny crafted Mach-O declaring 16 MiB sizeofcmds must bail before allocating.
        let crafted = dir.path().join("crafted");
        let mut hdr = [0u8; 32];
        hdr[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
        hdr[16..20].copy_from_slice(&1u32.to_le_bytes());
        hdr[20..24].copy_from_slice(&(16u32 * 1024 * 1024).to_le_bytes());
        std::fs::write(&crafted, hdr).unwrap();
        assert!(match_macho_sections(&crafted, &index).is_empty());

        let sym = dir.path().join("sym.dylib");
        std::os::unix::fs::symlink(&file, &sym).unwrap();
        assert!(match_macho_sections(&sym, &index).is_empty());

        // Truncated section extending past EOF must not match (size reset to 0 instead of clamped).
        let trunc = dir.path().join("trunc");
        let mut tbytes = std::fs::read(&file).unwrap();
        tbytes.truncate(tbytes.len() - 1);
        std::fs::write(&trunc, tbytes).unwrap();
        assert!(match_macho_sections(&trunc, &index).is_empty());
    }
}

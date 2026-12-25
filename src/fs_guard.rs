use crate::core::{
    CancellationToken, NocruftError, DeletionLedger, DeletionOutcome, Result, absolute_lexical_path,
    home_dir, normalize_lexical,
};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::os::macos::fs::MetadataExt as MacosMetadataExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

// macOS <sys/stat.h> file flags observed in SDK + FileManagerService RE
const UF_IMMUTABLE: u32 = 0x0000_0002;
const SF_IMMUTABLE: u32 = 0x0002_0000;
const SF_RESTRICTED: u32 = 0x0008_0000;
const SF_NOUNLINK: u32 = 0x0010_0000;
pub(crate) const SF_DATALESS: u32 = 0x4000_0000;

// macOS <sys/resource.h> iopolicy constants matching CMDatalessFilesConfigurator
const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: libc::c_int = 3;
const IOPOL_SCOPE_PROCESS: libc::c_int = 0;
const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: libc::c_int = 1;

unsafe extern "C" {
    fn setiopolicy_np(iotype: libc::c_int, scope: libc::c_int, policy: libc::c_int) -> libc::c_int;

    fn nocruft_bulk_measure_dir(
        dir_path: *const libc::c_char,
        cb: extern "C" fn(*mut libc::c_void, u32, u64, u32, u32, u64, u64),
        ctx: *mut libc::c_void,
        cancelled: extern "C" fn(*mut libc::c_void) -> bool,
        cancel_ctx: *mut libc::c_void,
    ) -> bool;

    fn nocruft_codesign_inspect(
        path: *const libc::c_char,
        check_validity: bool,
        check_revocation: bool,
        team_buf: *mut libc::c_char,
        team_buf_len: libc::size_t,
        out_signed: *mut bool,
        out_valid: *mut bool,
        out_revoked: *mut bool,
        out_adhoc: *mut bool,
        out_platform: *mut bool,
    ) -> i32;
    fn nocruft_codesign_inspect_audit_token(
        token: *const u32,
        check_validity: bool,
        check_revocation: bool,
        team_buf: *mut libc::c_char,
        team_buf_len: libc::size_t,
        out_signed: *mut bool,
        out_valid: *mut bool,
        out_revoked: *mut bool,
        out_adhoc: *mut bool,
        out_platform: *mut bool,
    ) -> i32;
    fn renamex_np(
        from: *const libc::c_char,
        to: *const libc::c_char,
        flags: libc::c_uint,
    ) -> libc::c_int;
}

const RENAME_EXCL: libc::c_uint = 0x0000_0004;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeSignInfo {
    pub signed: bool,
    pub valid: bool,
    pub revoked: bool,
    pub adhoc: bool,
    pub apple_platform: bool,
    pub team_id: Option<String>,
    pub status: i32,
}

impl CodeSignInfo {
    /// True only when Security.framework explicitly reported `errSecCSUnsigned` (-67062)
    /// and returned no signature metadata, so callers fail closed on other errors.
    pub fn is_definitely_unsigned(&self) -> bool {
        self.status == -67062 && !self.signed && !self.valid && self.team_id.is_none()
    }
}

fn codesign_info_from_raw(
    status: i32,
    team_buf: &[u8; 128],
    signed: bool,
    valid: bool,
    revoked: bool,
    adhoc: bool,
    apple_platform: bool,
) -> CodeSignInfo {
    let end = team_buf
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(team_buf.len());
    let team_id = String::from_utf8_lossy(&team_buf[..end]).trim().to_string();
    CodeSignInfo {
        signed,
        valid,
        revoked,
        adhoc,
        apple_platform,
        team_id: (!team_id.is_empty()).then_some(team_id),
        status,
    }
}

/// Validates a live running process's code signature via its kernel `audit_token_t`
/// (`SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidityWithErrors`).
pub fn inspect_codesign_audit_token(
    token: &[u32; 8],
    check_validity: bool,
    check_revocation: bool,
) -> CodeSignInfo {
    let mut team_buf = [0u8; 128];
    let mut signed = false;
    let mut valid = false;
    let mut revoked = false;
    let mut adhoc = false;
    let mut platform = false;
    let status = unsafe {
        nocruft_codesign_inspect_audit_token(
            token.as_ptr(),
            check_validity,
            check_revocation,
            team_buf.as_mut_ptr() as *mut libc::c_char,
            team_buf.len(),
            &mut signed,
            &mut valid,
            &mut revoked,
            &mut adhoc,
            &mut platform,
        )
    };
    codesign_info_from_raw(status, &team_buf, signed, valid, revoked, adhoc, platform)
}

/// Inspects code-signing metadata, Team ID, and certificate validity/revocation via native
/// `Security.framework` (`SecStaticCodeCreateWithPath` + `SecCodeCopySigningInformation` +
/// `SecStaticCodeCheckValidityWithErrors`) without spawning `codesign`.
pub fn inspect_codesign(path: &Path, check_validity: bool, check_revocation: bool) -> CodeSignInfo {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return CodeSignInfo {
            status: -1,
            ..CodeSignInfo::default()
        };
    };
    let mut team_buf = [0u8; 128];
    let mut signed = false;
    let mut valid = false;
    let mut revoked = false;
    let mut adhoc = false;
    let mut platform = false;
    let status = unsafe {
        nocruft_codesign_inspect(
            c_path.as_ptr(),
            check_validity,
            check_revocation,
            team_buf.as_mut_ptr() as *mut libc::c_char,
            team_buf.len(),
            &mut signed,
            &mut valid,
            &mut revoked,
            &mut adhoc,
            &mut platform,
        )
    };
    codesign_info_from_raw(status, &team_buf, signed, valid, revoked, adhoc, platform)
}

/// Disables implicit iCloud dataless file materialization for the current process,
/// mirroring `CMDatalessFilesConfigurator` so scanning never triggers cloud downloads.
pub fn disable_dataless_materialization() {
    unsafe {
        setiopolicy_np(
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
            IOPOL_SCOPE_PROCESS,
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
        );
    }
}

/// Protected folder roots matching `FileRemoval.ProtectedFolderSet`.
#[derive(Clone)]
pub struct ProtectedFolderSet {
    exact_roots: HashSet<PathBuf>,
}

impl ProtectedFolderSet {
    /// Builds the default macOS protected-root set for the current user's home.
    pub fn for_home(home: &Path) -> Self {
        let home = normalize_macos_aliases(&absolute_lexical_path(home));
        let mut exact_roots = HashSet::new();

        for sys in [
            "/",
            "/Applications",
            "/Library",
            "/Library/Application Support",
            "/Library/Keychains",
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
            "/Library/Preferences",
            "/Library/PrivilegedHelperTools",
            "/System",
            "/System/Library",
            "/Users",
            "/bin",
            "/etc",
            "/private",
            "/sbin",
            "/usr",
            "/var",
            "/Volumes",
            "/private/var",
            "/private/var/log",
            "/private/var/tmp",
            "/private/var/at",
            "/private/var/audit",
            "/private/var/backups",
            "/private/var/folders",
            "/private/var/run",
            "/private/var/vm",
        ] {
            exact_roots.insert(PathBuf::from(sys));
        }

        let lib = home.join("Library");
        for rel in [
            "",
            "Desktop",
            "Documents",
            "Downloads",
            "Library",
            "Movies",
            "Music",
            "Pictures",
            "Public",
        ] {
            exact_roots.insert(if rel.is_empty() {
                home.to_path_buf()
            } else {
                home.join(rel)
            });
        }

        for lib_sub in [
            "Accounts",
            "Application Support",
            "Autosave Information",
            "Containers",
            "Group Containers",
            "Keychains",
            "LaunchAgents",
            "Mail",
            "Messages",
            "Mobile Documents",
            "Mobile Documents/.Trash",
            "Mobile Documents/com~apple~CloudDocs",
            "Mobile Documents/com~apple~CloudDocs/.Trash",
            "CloudStorage",
            "CloudStorage/iCloud Drive",
            "CloudStorage/iCloud Drive/.Trash",
            "Preferences",
        ] {
            exact_roots.insert(lib.join(lib_sub));
        }

        Self { exact_roots }
    }

    pub fn default_system() -> Self {
        Self::for_home(&home_dir())
    }

    /// Returns true if `path` itself is a protected folder root or resides under `/System/Library/`.
    /// Matches ASCII case-insensitively to prevent bypassing guards on default macOS APFS.
    pub fn is_protected_folder(&self, path: &Path) -> bool {
        let norm = absolute_lexical_path(path);
        let alias_norm = normalize_macos_aliases(&norm);
        let norm_lc = norm.to_string_lossy().to_ascii_lowercase();
        let alias_lc = alias_norm.to_string_lossy().to_ascii_lowercase();
        if self.exact_roots.iter().any(|r| {
            let r_lc = r.to_string_lossy().to_ascii_lowercase();
            r_lc == norm_lc || r_lc == alias_lc
        }) {
            return true;
        }
        // System immutable hierarchy and core user home roots are always protected at root level
        if [
            "/system",
            "/usr",
            "/bin",
            "/sbin",
            "/library/apple",
            "/private/etc",
            "/private/var/db",
            "/private/var/root",
            "/dev",
        ]
        .iter()
        .any(|pref| alias_lc == *pref || alias_lc.starts_with(&format!("{pref}/")))
            || is_protected_any_user_root_lc(&norm_lc)
            || is_protected_any_user_root_lc(&alias_lc)
        {
            return true;
        }
        false
    }
}

/// Protects `/Users/<user>` and top-level personal/Library folders for ANY local user account,
/// even when invoked under `sudo` where `HOME` may be `/var/root`.
fn is_protected_any_user_root_lc(norm_lc: &str) -> bool {
    let Some(rel) = norm_lc
        .strip_prefix("/users/")
        .or_else(|| (norm_lc == "/users").then_some(""))
    else {
        return false;
    };
    if rel.is_empty() {
        return true;
    }
    let Some((_, rest)) = rel.split_once('/') else {
        return true; // /users/<user>
    };
    matches!(
        rest.trim_end_matches('/'),
        "" | "desktop"
            | "documents"
            | "downloads"
            | "library"
            | "movies"
            | "music"
            | "pictures"
            | "public"
            | "library/accounts"
            | "library/application support"
            | "library/autosave information"
            | "library/containers"
            | "library/group containers"
            | "library/keychains"
            | "library/launchagents"
            | "library/mail"
            | "library/messages"
            | "library/mobile documents"
            | "library/mobile documents/.trash"
            | "library/mobile documents/com~apple~clouddocs"
            | "library/mobile documents/com~apple~clouddocs/.trash"
            | "library/cloudstorage"
            | "library/cloudstorage/icloud drive"
            | "library/cloudstorage/icloud drive/.trash"
            | "library/preferences"
    )
}

/// Checks if a file has SIP protection (`com.apple.rootless` xattr or `SF_RESTRICTED` flag).
pub fn is_protected_by_rootless(path: &Path) -> bool {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.st_flags() & SF_RESTRICTED) != 0
    {
        return true;
    }
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let Ok(c_attr) = CString::new("com.apple.rootless") else {
        return false;
    };
    let rc = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            c_attr.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    rc >= 0
}

pub fn normalize_macos_aliases(path: &Path) -> PathBuf {
    let mut raw: Vec<Component<'_>> = path.components().collect();
    rewrite_leading_macos_alias(&mut raw);
    let aliased: PathBuf = raw.into_iter().collect();
    normalize_lexical(&aliased)
}

pub(crate) fn path_eq_or_under_icase(path: &Path, root: &Path) -> bool {
    let p = norm_path_key_icase(path);
    let r = norm_path_key_icase(root);
    p == r || p.starts_with(&r)
}

/// Returns an absolute, alias-normalized, ASCII-lowercased path key for APFS comparisons.
/// Keep the original `PathBuf` for display and filesystem syscalls.
pub fn norm_path_key_icase(path: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let norm = normalize_macos_aliases(&absolute_lexical_path(path));
    let mut bytes = norm.as_os_str().as_bytes().to_vec();
    bytes.make_ascii_lowercase();
    PathBuf::from(std::ffi::OsString::from_vec(bytes))
}

/// Opens a regular file without following symlinks or blocking on FIFOs and reads up to `max_bytes`.
pub fn read_file_bytes_bounded_nofollow(path: &Path, max_bytes: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size cap",
        ));
    }
    let mut out = Vec::new();
    std::io::BufReader::new(file)
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() as u64 > max_bytes {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file exceeds size cap",
        ));
    }
    Ok(out)
}

/// Validates and parses a Mach-O fat header from an already-opened regular file.
/// Returns `Some(None)` if not a fat magic, `None` if corrupt/overlapping/out-of-bounds,
/// or `Some(Some(slices))` with `(cputype, offset, size)` entries.
pub(crate) fn parse_fat_macho_slices(
    f: &mut fs::File,
    file_len: u64,
) -> Option<Option<Vec<(u32, u64, u64)>>> {
    use std::io::{Read, Seek, SeekFrom};
    const FAT_MAGIC: u32 = 0xCAFE_BABE;
    const FAT_CIGAM: u32 = 0xBEBA_FECA;
    const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
    const FAT_CIGAM_64: u32 = 0xBFBA_FECA;

    f.seek(SeekFrom::Start(0)).ok()?;
    let mut hdr = [0u8; 8];
    if f.read_exact(&mut hdr).is_err() {
        return Some(None);
    }
    let raw_magic = u32::from_be_bytes(hdr[0..4].try_into().ok()?);
    let (is_64, swapped) = match raw_magic {
        FAT_MAGIC => (false, false),
        FAT_CIGAM => (false, true),
        FAT_MAGIC_64 => (true, false),
        FAT_CIGAM_64 => (true, true),
        _ => return Some(None),
    };
    let read_u32 = |b: &[u8]| -> u32 {
        let arr: [u8; 4] = b.try_into().unwrap_or([0; 4]);
        if swapped {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };
    let read_u64 = |b: &[u8]| -> u64 {
        let arr: [u8; 8] = b.try_into().unwrap_or([0; 8]);
        if swapped {
            u64::from_le_bytes(arr)
        } else {
            u64::from_be_bytes(arr)
        }
    };
    let nfat = read_u32(&hdr[4..8]);
    // Java `.class` files share `0xCAFE_BABE` with major version numbers >= 45.
    if !(1..=16).contains(&nfat) {
        return None;
    }
    let stride = if is_64 { 32u64 } else { 20u64 };
    let header_end = 8u64 + u64::from(nfat) * stride;
    if header_end > file_len {
        return None;
    }
    let mut slices = Vec::with_capacity(nfat as usize);
    let mut ranges: Vec<(u64, u64)> = Vec::with_capacity(nfat as usize);
    for i in 0..nfat {
        let (cputype, offset, size) = if is_64 {
            f.seek(SeekFrom::Start(8 + u64::from(i) * 32)).ok()?;
            let mut rec = [0u8; 32];
            f.read_exact(&mut rec).ok()?;
            (
                read_u32(&rec[0..4]),
                read_u64(&rec[8..16]),
                read_u64(&rec[16..24]),
            )
        } else {
            f.seek(SeekFrom::Start(8 + u64::from(i) * 20)).ok()?;
            let mut rec = [0u8; 20];
            f.read_exact(&mut rec).ok()?;
            (
                read_u32(&rec[0..4]),
                u64::from(read_u32(&rec[8..12])),
                u64::from(read_u32(&rec[12..16])),
            )
        };
        let end = offset.checked_add(size)?;
        if size == 0
            || offset < header_end
            || end > file_len
            || ranges.iter().any(|&(rs, re)| rs < end && offset < re)
        {
            return None;
        }
        ranges.push((offset, end));
        slices.push((cputype, offset, size));
    }
    Some(Some(slices))
}

/// Private (`0o700`) temporary directory removed automatically on drop.
pub(crate) struct TempDirGuard(pub(crate) PathBuf);

impl TempDirGuard {
    pub(crate) fn new(prefix: &str) -> std::io::Result<Self> {
        Self::new_in(&std::env::temp_dir(), prefix)
    }

    pub(crate) fn new_in(base: &Path, prefix: &str) -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let pid = std::process::id();
        for attempt in 0..64u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = base.join(format!("{prefix}_{pid}_{nanos}_{seq}_{attempt}"));
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => return Ok(Self(dir)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not create unique temp work dir",
        ))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Rewrites a leading macOS system alias (`/var`, `/tmp`, `/etc` -> `/private/...`)
/// case-insensitively without collapsing any `..` segments.
fn rewrite_leading_macos_alias(components: &mut Vec<Component<'_>>) {
    if components.len() >= 2
        && matches!(components[0], Component::RootDir)
        && let Component::Normal(first) = components[1]
        && first.to_str().is_some_and(|s| {
            s.eq_ignore_ascii_case("var")
                || s.eq_ignore_ascii_case("tmp")
                || s.eq_ignore_ascii_case("etc")
        })
    {
        components.insert(1, Component::Normal(std::ffi::OsStr::new("private")));
    }
}

/// Opens a regular non-symlink file without blocking on FIFOs (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
pub(crate) fn open_regular_nofollow(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    if !file.metadata()?.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("not a regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Checks SQLite database and sidecar paths for symlinks/hardlinks/non-regular files,
/// verifies parent dirs contain no symlinks, opens via rusqlite with `SQLITE_OPEN_NOFOLLOW`,
/// and confirms `(dev, ino)` of the DB and any pre-existing sidecars did not change.
pub(crate) fn open_sqlite_nofollow_verified(
    path: &Path,
    flags: rusqlite::OpenFlags,
    create_mode: Option<u32>,
) -> Result<rusqlite::Connection> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    const SQLITE_OPEN_NOFOLLOW: rusqlite::OpenFlags =
        rusqlite::OpenFlags::from_bits_retain(0x0100_0000);
    ensure_no_symlink_in_parents(path)?;
    let mut sidecar_ids: Vec<(PathBuf, (u64, u64))> = Vec::new();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        let side = PathBuf::from(p);
        match fs::symlink_metadata(&side) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(NocruftError::SymlinkEscape(format!(
                        "refused symlinked SQLite path '{}'",
                        side.display()
                    )));
                }
                if !meta.file_type().is_file() || meta.nlink() != 1 {
                    return Err(NocruftError::Protected(format!(
                        "refused non-regular or hardlinked SQLite path '{}'",
                        side.display()
                    )));
                }
                if !suffix.is_empty() {
                    sidecar_ids.push((side, (meta.dev(), meta.ino())));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    if let Some(mode) = create_mode {
        opts.write(true).create(true).mode(mode);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.nlink() != 1 {
        return Err(NocruftError::Protected(format!(
            "refused non-regular or hardlinked SQLite path '{}'",
            path.display()
        )));
    }
    if let Some(mode) = create_mode {
        file.set_permissions(fs::Permissions::from_mode(mode))?;
    }
    let expected = (meta.dev(), meta.ino());
    drop(file);
    // Normalize leading macOS aliases (`/var`, `/tmp`, `/etc` -> `/private/...`) so
    // SQLite's `SQLITE_OPEN_NOFOLLOW` does not reject `/var/folders/...` with error 1550.
    let open_path = normalize_macos_aliases(&absolute_lexical_path(path));
    let conn = rusqlite::Connection::open_with_flags(&open_path, flags | SQLITE_OPEN_NOFOLLOW)?;
    let same = fs::symlink_metadata(path).is_ok_and(|m| {
        m.file_type().is_file() && m.nlink() == 1 && (m.dev(), m.ino()) == expected
    });
    if !same {
        return Err(NocruftError::SymlinkEscape(format!(
            "SQLite path '{}' changed during open",
            path.display()
        )));
    }
    for (side, expected_id) in sidecar_ids {
        let side_ok = fs::symlink_metadata(&side).is_ok_and(|m| {
            m.file_type().is_file() && m.nlink() == 1 && (m.dev(), m.ino()) == expected_id
        });
        if !side_ok {
            return Err(NocruftError::SymlinkEscape(format!(
                "SQLite sidecar '{}' changed during open",
                side.display()
            )));
        }
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut p = path.as_os_str().to_os_string();
        p.push(suffix);
        let side = PathBuf::from(p);
        if let Ok(m) = fs::symlink_metadata(&side)
            && (m.file_type().is_symlink() || !m.file_type().is_file() || m.nlink() != 1)
        {
            return Err(NocruftError::SymlinkEscape(format!(
                "SQLite sidecar '{}' is invalid after open",
                side.display()
            )));
        }
    }
    Ok(conn)
}

/// Checks every component in `path` (including leaf when `check_leaf` is true) has no symlink.
/// Walks raw components left-to-right *before* resolving `..` so `<symlink>/..` is always caught.
fn check_no_symlinks_internal(path: &Path, check_leaf: bool) -> Result<()> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut raw_components: Vec<_> = abs.components().collect();
    if raw_components.is_empty() {
        return Err(NocruftError::InvalidInput("empty path".into()));
    }
    rewrite_leading_macos_alias(&mut raw_components);
    let limit = if check_leaf {
        raw_components.len()
    } else {
        raw_components.len().saturating_sub(1)
    };
    let mut cur = PathBuf::new();
    for comp in &raw_components[..limit] {
        match comp {
            Component::RootDir => cur.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                cur.pop();
                if cur.as_os_str().is_empty() {
                    cur.push("/");
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&cur)
                    && meta.file_type().is_symlink()
                {
                    return Err(NocruftError::SymlinkEscape(format!(
                        "directory component '{}' is a symlink",
                        cur.display()
                    )));
                }
            }
            Component::Prefix(_) => {}
        }
    }
    Ok(())
}

/// Verifies no user-controlled ancestor directory of `path` is a symlink
/// (`ensureNoSymlinkInParentFoldersOf:`), normalizing macOS system aliases
/// (`/var`, `/tmp`, `/etc` -> `/private/...`).
pub fn ensure_no_symlink_in_parents(path: &Path) -> Result<()> {
    check_no_symlinks_internal(path, false)
}

/// Verifies NO existing component of `path`, including the leaf itself, is a symlink.
pub fn ensure_no_symlink_chain(path: &Path) -> Result<()> {
    check_no_symlinks_internal(path, true)
}

pub(crate) struct FdGuard(pub(crate) libc::c_int);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

/// Opens an absolute directory step-by-step with `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
/// after normalizing macOS root aliases (`/var`, `/tmp`, `/etc` -> `/private/...`).
pub(crate) fn open_dir_nofollow_chain(dir: &Path) -> Result<libc::c_int> {
    if !dir.is_absolute() {
        return Err(NocruftError::InvalidInput("directory path must be absolute".into()));
    }
    let mut raw_components: Vec<Component> = dir.components().collect();
    rewrite_leading_macos_alias(&mut raw_components);
    let mut fd = unsafe {
        libc::open(
            c"/".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    for comp in raw_components {
        match comp {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                unsafe { libc::close(fd) };
                return Err(NocruftError::SymlinkEscape(format!(
                    "refused '..' component in '{}'",
                    dir.display()
                )));
            }
            Component::Prefix(_) => {
                unsafe { libc::close(fd) };
                return Err(NocruftError::InvalidInput("unsupported path prefix".into()));
            }
            Component::Normal(name) => {
                let c_name = match CString::new(name.as_bytes()) {
                    Ok(c) => c,
                    Err(_) => {
                        unsafe { libc::close(fd) };
                        return Err(NocruftError::InvalidInput("interior nul in path".into()));
                    }
                };
                let next = unsafe {
                    libc::openat(
                        fd,
                        c_name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                unsafe { libc::close(fd) };
                if next < 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                fd = next;
            }
        }
    }
    Ok(fd)
}

/// Validates that `target` resolves strictly inside `allowed_root` without escaping via symlinks or `..`.
pub fn ensure_within_allowed_root(target: &Path, allowed_root: &Path) -> Result<()> {
    ensure_no_symlink_chain(allowed_root)?;
    ensure_no_symlink_in_parents(target)?;
    let abs_root = if allowed_root.is_absolute() {
        allowed_root.to_path_buf()
    } else {
        std::env::current_dir()?.join(allowed_root)
    };
    let abs_target = if target.is_absolute() {
        target.to_path_buf()
    } else {
        std::env::current_dir()?.join(target)
    };
    let norm_root_key = norm_path_key_icase(&abs_root);
    let norm_target_key = norm_path_key_icase(&abs_target);
    if norm_target_key == norm_root_key || !norm_target_key.starts_with(&norm_root_key) {
        return Err(NocruftError::SymlinkEscape(format!(
            "'{}' must be strictly inside allowed root '{}'",
            target.display(),
            allowed_root.display()
        )));
    }
    let norm_root = normalize_macos_aliases(&abs_root);
    let norm_target = normalize_macos_aliases(&abs_target);
    let canon_root = fs::canonicalize(&norm_root)?;
    let parent = norm_target.parent().unwrap_or(Path::new("/"));
    if parent.exists() {
        let canon_parent = fs::canonicalize(parent)?;
        if !norm_path_key_icase(&canon_parent).starts_with(norm_path_key_icase(&canon_root)) {
            return Err(NocruftError::SymlinkEscape(format!(
                "'{}' resolved parent '{}' outside allowed root '{}'",
                target.display(),
                canon_parent.display(),
                canon_root.display()
            )));
        }
    }
    Ok(())
}

/// True when `path` is a mount point (its device differs from its parent's).
fn is_mount_point(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return false;
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return false;
    };
    meta.dev() != parent_meta.dev()
}

/// Checks whether a path is safe to remove (not a protected folder root, not SIP-protected, no symlinked parents).
pub fn validate_removable(path: &Path, protected: &ProtectedFolderSet) -> Result<()> {
    // Check raw components BEFORE lexical normalization collapses `<symlink>/..`.
    ensure_no_symlink_in_parents(path)?;
    let path = absolute_lexical_path(path);
    if protected.is_protected_folder(&path) {
        return Err(NocruftError::Protected(format!(
            "refused to remove protected folder '{}'",
            path.display()
        )));
    }
    if is_mount_point(&path) {
        return Err(NocruftError::Protected(format!(
            "refused to remove mount point '{}'",
            path.display()
        )));
    }
    // Never remove anything inside an active `.git` directory (source control data).
    if path
        .components()
        .any(|c| c.as_os_str().to_string_lossy().eq_ignore_ascii_case(".git"))
    {
        return Err(NocruftError::Protected(format!(
            "refused to remove path inside a .git repository '{}'",
            path.display()
        )));
    }
    if is_protected_by_rootless(&path) {
        return Err(NocruftError::Protected(format!(
            "refused to remove SIP/rootless path '{}'",
            path.display()
        )));
    }
    if let Ok(meta) = fs::symlink_metadata(&path)
        && (meta.st_flags() & SF_NOUNLINK) != 0
    {
        return Err(NocruftError::Protected(format!(
            "SF_NOUNLINK set on '{}'",
            path.display()
        )));
    }
    Ok(())
}

/// True when `path` already lives inside a user, volume, or iCloud Trash directory.
pub fn is_already_in_trash(path: &Path) -> bool {
    let abs = norm_path_key_icase(path);
    let home = home_dir();
    for rel in [
        ".Trash",
        "Library/Mobile Documents/.Trash",
        "Library/Mobile Documents/com~apple~CloudDocs/.Trash",
        "Library/CloudStorage/iCloud Drive/.Trash",
    ] {
        let root = norm_path_key_icase(&home.join(rel));
        if abs == root || abs.starts_with(&root) {
            return true;
        }
    }
    let uid = unsafe { libc::getuid() }.to_string();
    let comps: Vec<Component> = abs.components().collect();
    comps.len() >= 5
        && comps[0] == Component::RootDir
        && comps[1].as_os_str() == std::ffi::OsStr::new("volumes")
        && comps[3].as_os_str() == std::ffi::OsStr::new(".trashes")
        && comps[4].as_os_str() == std::ffi::OsStr::new(&uid)
}

/// Safe file/directory remover mirroring `ProtectedFileRemover` + `SymlinkSafeFileRemover`.
pub struct SafeRemover {
    pub protected: ProtectedFolderSet,
    pub dry_run: bool,
    pub unlock_user_immutable: bool,
}

impl SafeRemover {
    pub fn new(dry_run: bool) -> Self {
        Self {
            protected: ProtectedFolderSet::default_system(),
            dry_run,
            unlock_user_immutable: true,
        }
    }

    pub fn with_protected(protected: ProtectedFolderSet, dry_run: bool) -> Self {
        Self {
            protected,
            dry_run,
            unlock_user_immutable: true,
        }
    }

    /// Removes a file or directory without following symlinks at any parent or leaf.
    pub fn remove_item(&self, path: &Path) -> Result<()> {
        ensure_no_symlink_in_parents(path)?;
        let path = absolute_lexical_path(path);
        validate_removable(&path, &self.protected)?;
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| NocruftError::Protected("refused to remove root path".into()))?;
        let name = path
            .file_name()
            .ok_or_else(|| NocruftError::InvalidInput("path has no filename".into()))?;
        let c_name = CString::new(name.as_bytes())
            .map_err(|_| NocruftError::InvalidInput("interior nul in path".into()))?;
        let parent_fd = match open_dir_nofollow_chain(parent) {
            Ok(fd) => FdGuard(fd),
            Err(NocruftError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::fstatat(
                parent_fd.0,
                c_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(err.into());
        }
        if (st.st_flags & (SF_RESTRICTED | SF_NOUNLINK)) != 0 {
            return Err(NocruftError::Protected(format!(
                "SF_RESTRICTED/SF_NOUNLINK set on '{}'",
                path.display()
            )));
        }

        if self.dry_run {
            return Ok(());
        }

        let mode_type = st.st_mode & libc::S_IFMT;
        if mode_type != libc::S_IFDIR {
            check_and_unlock_non_dir(
                parent_fd.0,
                &c_name,
                &path,
                &st,
                self.unlock_user_immutable,
            )?;
            if unsafe { libc::unlinkat(parent_fd.0, c_name.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            return Ok(());
        }

        let dir_fd = unsafe {
            libc::openat(
                parent_fd.0,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if is_protected_by_rootless_fd(dir_fd) {
            unsafe { libc::close(dir_fd) };
            return Err(NocruftError::Protected(format!(
                "refused to remove SIP/rootless path '{}'",
                path.display()
            )));
        }
        remove_dir_no_follow_fd(dir_fd, &path, &self.protected, self.unlock_user_immutable)?;
        if unsafe { libc::unlinkat(parent_fd.0, c_name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    /// Moves `path` to `~/.Trash` after verifying no symlinked parents (`trashItemRefusingSymlinkedParentsAt:`).
    pub fn move_to_trash(&self, path: &Path) -> Result<PathBuf> {
        ensure_no_symlink_in_parents(path)?;
        let path = absolute_lexical_path(path);
        validate_removable(&path, &self.protected)?;
        if is_already_in_trash(&path) {
            return Err(NocruftError::InvalidInput(format!(
                "'{}' is already in Trash; remove it permanently instead",
                path.display()
            )));
        }
        if fs::symlink_metadata(&path).is_err() {
            return Err(NocruftError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("not found: {}", path.display()),
            )));
        }
        let trash_dir = home_dir().join(".Trash");
        let base_name = path
            .file_name()
            .ok_or_else(|| NocruftError::InvalidInput("path has no filename".into()))?;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let dest = unique_trash_destination(&trash_dir, &path, base_name, stamp)?;
        if self.dry_run {
            return Ok(dest);
        }
        ensure_no_symlink_chain(&trash_dir)?;
        fs::create_dir_all(&trash_dir)?;
        let c_src = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| NocruftError::InvalidInput("interior nul in path".into()))?;
        let mut final_dest = dest.clone();
        let mut rename_done = false;
        let mut last_err = None;
        for attempt in 0..16u64 {
            let cand = if attempt == 0 {
                dest.clone()
            } else {
                unique_trash_destination(&trash_dir, &path, base_name, stamp.wrapping_add(attempt))?
            };
            let c_dst = CString::new(cand.as_os_str().as_bytes())
                .map_err(|_| NocruftError::InvalidInput("interior nul in destination path".into()))?;
            let rc = unsafe { renamex_np(c_src.as_ptr(), c_dst.as_ptr(), RENAME_EXCL) };
            if rc == 0 {
                final_dest = cand;
                rename_done = true;
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EEXIST) {
                last_err = Some(err);
                continue;
            }
            last_err = Some(err);
            final_dest = cand;
            break;
        }
        if !rename_done {
            let rename_err = last_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::AlreadyExists, "trash destination collision")
            });
            // Fall back to copy+remove only for cross-volume moves (EXDEV).
            if rename_err.raw_os_error() != Some(libc::EXDEV) {
                return Err(rename_err.into());
            }
            let src_parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or_else(|| NocruftError::Protected("refused to copy root path".into()))?;
            let src_parent_fd = FdGuard(open_dir_nofollow_chain(src_parent)?);
            let mut created = false;
            if let Err(e) = copy_into_trash_at(
                src_parent_fd.0,
                base_name,
                &path,
                &final_dest,
                &self.protected,
                &mut created,
                0,
            ) {
                if created {
                    let _ = remove_partial_trash_copy(&final_dest);
                }
                return Err(e);
            }
            if let Err(e) = self.remove_item(&path) {
                // Keep the Trash copy intact so a partial source removal never destroys the only copy.
                return Err(NocruftError::InvalidInput(format!(
                    "copied to Trash at '{}' but failed to remove source '{}': {e}",
                    final_dest.display(),
                    path.display()
                )));
            }
        }
        Ok(final_dest)
    }

    /// Removes or trashes a list of `(path, bytes, move_to_trash)` items, recording outcomes into a ledger.
    pub fn execute_batch(
        &self,
        items: &[(PathBuf, u64, bool)],
        cancel: &CancellationToken,
    ) -> DeletionLedger {
        self.execute_batch_with_progress(items, cancel, None)
    }

    /// Same as `execute_batch`, reporting per-item progress when a callback is supplied.
    pub fn execute_batch_with_progress(
        &self,
        items: &[(PathBuf, u64, bool)],
        cancel: &CancellationToken,
        progress: Option<&crate::core::ProgressCallback>,
    ) -> DeletionLedger {
        let mut ledger = DeletionLedger::default();
        let total = items.len().max(1);
        for (idx, (path, bytes, to_trash)) in items.iter().enumerate() {
            if cancel.is_cancelled() {
                break;
            }
            if let Some(cb) = progress {
                cb(crate::core::ProgressUpdate {
                    phase: "Cleaning".into(),
                    current_item: path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("item")
                        .to_string(),
                    fraction: idx as f64 / total as f64,
                });
            }
            if self.dry_run {
                let res = validate_removable(path, &self.protected).and_then(|()| {
                    if *to_trash && is_already_in_trash(path) {
                        return Err(NocruftError::InvalidInput(format!(
                            "'{}' is already in Trash; remove it permanently instead",
                            path.display()
                        )));
                    }
                    Ok(())
                });
                let outcome = match res {
                    Ok(()) => DeletionOutcome::SimulatedDryRun,
                    Err(NocruftError::Protected(m)) => DeletionOutcome::SkippedProtected(m),
                    Err(e) => DeletionOutcome::Failed(e.to_string()),
                };
                ledger.record(path.clone(), *bytes, outcome);
                continue;
            }

            let res = if *to_trash {
                self.move_to_trash(path).map(|_| DeletionOutcome::Trashed)
            } else {
                self.remove_item(path).map(|_| DeletionOutcome::Removed)
            };
            let outcome = match res {
                Ok(o) => o,
                Err(NocruftError::Protected(m)) => DeletionOutcome::SkippedProtected(m),
                Err(NocruftError::SymlinkEscape(m)) => DeletionOutcome::SkippedProtected(m),
                Err(e) => DeletionOutcome::Failed(e.to_string()),
            };
            ledger.record(path.clone(), *bytes, outcome);
        }
        if let Some(cb) = progress
            && !cancel.is_cancelled()
        {
            cb(crate::core::ProgressUpdate {
                phase: "Cleaning".into(),
                current_item: "done".into(),
                fraction: 1.0,
            });
        }
        ledger
    }

}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Picks a Trash destination that does not exist yet, adding a counter when
/// the timestamped name is also taken (same-millisecond batch trashes).
fn unique_trash_destination(
    trash_dir: &Path,
    path: &Path,
    base_name: &std::ffi::OsStr,
    stamp: u64,
) -> Result<PathBuf> {
    const NAME_MAX: usize = 255;
    let base = trash_dir.join(base_name);
    match fs::symlink_metadata(&base) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(base),
        Err(e) => return Err(e.into()),
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("item");
    let ext = path.extension().and_then(|e| e.to_str());
    let mut counter = 0u32;
    loop {
        let suffix = match (counter, ext) {
            (0, Some(e)) => format!(" {stamp}.{e}"),
            (0, None) => format!(" {stamp}"),
            (n, Some(e)) => format!(" {stamp}-{n}.{e}"),
            (n, None) => format!(" {stamp}-{n}"),
        };
        let keep = NAME_MAX.saturating_sub(suffix.len());
        let short_stem = if keep == 0 {
            ""
        } else {
            truncate_utf8_bytes(stem, keep)
        };
        let name = format!("{short_stem}{suffix}");
        let dest = trash_dir.join(name);
        match fs::symlink_metadata(&dest) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(dest),
            Err(e) => return Err(e.into()),
        }
        counter = counter.checked_add(1).ok_or_else(|| {
            NocruftError::InvalidInput("could not allocate unique Trash filename".into())
        })?;
    }
}

const MAX_TRASH_COPY_DEPTH: usize = 128;

/// Recursively copies `src_name` under `src_parent_fd` using `dirfd`-anchored
/// `fstatat`/`openat`/`readlinkat` calls to a new `dest` for the cross-volume trash fallback.
/// Checks protected/SIP/immutable flags before copying so protected subtrees are rejected early.
fn copy_into_trash_at(
    src_parent_fd: libc::c_int,
    src_name: &std::ffi::OsStr,
    src_path: &Path,
    dest: &Path,
    protected: &ProtectedFolderSet,
    created: &mut bool,
    depth: usize,
) -> Result<()> {
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if depth > MAX_TRASH_COPY_DEPTH {
        return Err(NocruftError::InvalidInput(format!(
            "refused to copy directory nested deeper than {MAX_TRASH_COPY_DEPTH} levels: '{}'",
            src_path.display()
        )));
    }
    if protected.is_protected_folder(src_path) {
        return Err(NocruftError::Protected(format!(
            "refused to copy protected path '{}'",
            src_path.display()
        )));
    }
    let c_name = CString::new(src_name.as_bytes())
        .map_err(|_| NocruftError::InvalidInput("interior nul in path".into()))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            src_parent_fd,
            c_name.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    if (st.st_flags & (SF_RESTRICTED | SF_NOUNLINK)) != 0 {
        return Err(NocruftError::Protected(format!(
            "SF_RESTRICTED/SF_NOUNLINK set on '{}'",
            src_path.display()
        )));
    }
    let mode_type = st.st_mode & libc::S_IFMT;
    if mode_type == libc::S_IFLNK {
        let mut buf = vec![0u8; 4096];
        let n = unsafe {
            libc::readlinkat(
                src_parent_fd,
                c_name.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        buf.truncate(n as usize);
        let target = PathBuf::from(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(buf));
        std::os::unix::fs::symlink(target, dest)?;
        *created = true;
        return Ok(());
    }
    if mode_type == libc::S_IFDIR {
        if is_mount_point(src_path) {
            return Err(NocruftError::Protected(format!(
                "refused to copy mount point '{}'",
                src_path.display()
            )));
        }
        if src_name.to_string_lossy().eq_ignore_ascii_case(".git") {
            return Err(NocruftError::Protected(format!(
                "refused to copy .git directory '{}'",
                src_path.display()
            )));
        }
        let src_fd = unsafe {
            libc::openat(
                src_parent_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if src_fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if is_protected_by_rootless_fd(src_fd) {
            unsafe { libc::close(src_fd) };
            return Err(NocruftError::Protected(format!(
                "refused to copy SIP/rootless path '{}'",
                src_path.display()
            )));
        }
        let mut dir_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(src_fd, &mut dir_st) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(src_fd) };
            return Err(err.into());
        }
        if (dir_st.st_flags & (SF_RESTRICTED | SF_NOUNLINK)) != 0 {
            unsafe { libc::close(src_fd) };
            return Err(NocruftError::Protected(format!(
                "SF_RESTRICTED/SF_NOUNLINK set on '{}'",
                src_path.display()
            )));
        }
        fs::create_dir(dest)?;
        *created = true;
        let dirp = unsafe { libc::fdopendir(src_fd) };
        if dirp.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(src_fd) };
            return Err(err.into());
        }
        let guard = DirStreamGuard(dirp);
        let dir_fd = unsafe { libc::dirfd(guard.0) };
        loop {
            unsafe { *libc::__error() = 0 };
            let ent = unsafe { libc::readdir(guard.0) };
            if ent.is_null() {
                let errno = unsafe { *libc::__error() };
                if errno != 0 {
                    return Err(std::io::Error::from_raw_os_error(errno).into());
                }
                break;
            }
            let name_bytes = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) }.to_bytes();
            if name_bytes == b"." || name_bytes == b".." {
                continue;
            }
            let name_os = std::ffi::OsStr::from_bytes(name_bytes);
            let child = src_path.join(name_os);
            let mut child_created = false;
            copy_into_trash_at(
                dir_fd,
                name_os,
                &child,
                &dest.join(name_os),
                protected,
                &mut child_created,
                depth + 1,
            )?;
        }
        drop(guard);
        let _ = fs::set_permissions(dest, fs::Permissions::from_mode(dir_st.st_mode as u32 & 0o777));
        return Ok(());
    }
    if mode_type != libc::S_IFREG {
        return Err(NocruftError::Protected(format!(
            "refused to copy non-regular file '{}'",
            src_path.display()
        )));
    }
    let raw_fd = unsafe {
        libc::openat(
            src_parent_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut src_f = unsafe { fs::File::from_raw_fd(raw_fd) };
    let fmeta = src_f.metadata()?;
    if !fmeta.file_type().is_file() {
        return Err(NocruftError::Protected(format!(
            "refused to copy non-regular file '{}'",
            src_path.display()
        )));
    }
    if (fmeta.st_flags() & (SF_DATALESS | SF_RESTRICTED | SF_NOUNLINK)) != 0 {
        return Err(NocruftError::Protected(format!(
            "refused to copy protected/dataless file '{}'",
            src_path.display()
        )));
    }
    let mut dst_f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dest)?;
    *created = true;
    std::io::copy(&mut src_f, &mut dst_f)?;
    let _ = dst_f.set_permissions(fs::Permissions::from_mode(fmeta.mode() & 0o777));
    Ok(())
}

fn unlock_dir_perms_for_cleanup(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(meta) = fs::symlink_metadata(&cur) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(&cur) {
            for ent in rd.flatten() {
                stack.push(ent.path());
            }
        }
    }
}

fn remove_partial_trash_copy(dest: &Path) -> std::io::Result<()> {
    let Ok(meta) = fs::symlink_metadata(dest) else {
        return Ok(());
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        unlock_dir_perms_for_cleanup(dest);
        fs::remove_dir_all(dest)
    } else {
        fs::remove_file(dest)
    }
}

struct DirStreamGuard(*mut libc::DIR);
impl Drop for DirStreamGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { libc::closedir(self.0) };
        }
    }
}

fn remove_dir_no_follow_fd(
    fd: libc::c_int,
    dir: &Path,
    protected: &ProtectedFolderSet,
    unlock_user_immutable: bool,
) -> Result<()> {
    let mut parent_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd, &mut parent_st) } != 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err.into());
    }
    if (parent_st.st_flags & (SF_RESTRICTED | SF_NOUNLINK)) != 0 {
        unsafe { libc::close(fd) };
        return Err(NocruftError::Protected(format!(
            "refused SIP/nounlink directory '{}'",
            dir.display()
        )));
    }
    if unlock_user_immutable
        && (parent_st.st_flags & UF_IMMUTABLE) != 0
        && (parent_st.st_flags & SF_IMMUTABLE) == 0
        && unsafe { libc::fchflags(fd, parent_st.st_flags & !UF_IMMUTABLE) } != 0
    {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err.into());
    }
    let dirp = unsafe { libc::fdopendir(fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err.into());
    }
    let guard = DirStreamGuard(dirp);
    let dir_fd = unsafe { libc::dirfd(guard.0) };

    let mut subdirs: Vec<(CString, PathBuf)> = Vec::new();
    loop {
        unsafe { *libc::__error() = 0 };
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            let errno = unsafe { *libc::__error() };
            if errno != 0 {
                return Err(std::io::Error::from_raw_os_error(errno).into());
            }
            break;
        }
        let name_c = unsafe { std::ffi::CStr::from_ptr((*ent).d_name.as_ptr()) };
        let name_bytes = name_c.to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
            continue;
        }
        let name_os = std::ffi::OsStr::from_bytes(name_bytes);
        let child = dir.join(name_os);
        if name_os.to_string_lossy().eq_ignore_ascii_case(".git") {
            return Err(NocruftError::Protected(format!(
                "refused to remove nested .git directory '{}'",
                child.display()
            )));
        }
        if protected.is_protected_folder(&child) {
            return Err(NocruftError::Protected(format!(
                "refused protected child '{}'",
                child.display()
            )));
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatat(dir_fd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }
            != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        if st.st_dev != parent_st.st_dev {
            return Err(NocruftError::Protected(format!(
                "refused mount point child '{}'",
                child.display()
            )));
        }
        if (st.st_flags & (SF_RESTRICTED | SF_NOUNLINK)) != 0 {
            return Err(NocruftError::Protected(format!(
                "refused SIP/nounlink child '{}'",
                child.display()
            )));
        }
        let mode_type = st.st_mode & libc::S_IFMT;
        if mode_type == libc::S_IFDIR {
            subdirs.push((name_c.to_owned(), child));
        } else {
            check_and_unlock_non_dir(dir_fd, name_c, &child, &st, unlock_user_immutable)?;
            if unsafe { libc::unlinkat(dir_fd, name_c.as_ptr(), 0) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
        }
    }
    // Close this DIR* before recursing so deep directory trees cannot exhaust EMFILE.
    drop(guard);
    let reopen_verified = |dir: &Path, expected: &libc::stat| -> Result<FdGuard> {
        let fd = FdGuard(open_dir_nofollow_chain(dir)?);
        let mut cur_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd.0, &mut cur_st) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if cur_st.st_dev != expected.st_dev || cur_st.st_ino != expected.st_ino {
            return Err(NocruftError::SymlinkEscape(format!(
                "directory '{}' changed during recursive removal",
                dir.display()
            )));
        }
        Ok(fd)
    };
    let mut cur_fd: Option<FdGuard> = None;
    for (sub_name, sub_path) in subdirs {
        let fd = match cur_fd.take() {
            Some(fd) => fd,
            None => reopen_verified(dir, &parent_st)?,
        };
        let sub_fd = unsafe {
            libc::openat(
                fd.0,
                sub_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        drop(fd);
        if sub_fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut sub_st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(sub_fd, &mut sub_st) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(sub_fd) };
            return Err(err.into());
        }
        if sub_st.st_dev != parent_st.st_dev {
            unsafe { libc::close(sub_fd) };
            return Err(NocruftError::Protected(format!(
                "refused mount point child '{}'",
                sub_path.display()
            )));
        }
        if is_protected_by_rootless_fd(sub_fd) {
            unsafe { libc::close(sub_fd) };
            return Err(NocruftError::Protected(format!(
                "refused SIP/rootless child '{}'",
                sub_path.display()
            )));
        }
        remove_dir_no_follow_fd(sub_fd, &sub_path, protected, unlock_user_immutable)?;
        let reopened = reopen_verified(dir, &parent_st)?;
        if unsafe { libc::unlinkat(reopened.0, sub_name.as_ptr(), libc::AT_REMOVEDIR) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        cur_fd = Some(reopened);
    }
    Ok(())
}

fn check_and_unlock_non_dir(
    dir_fd: libc::c_int,
    name_c: &std::ffi::CStr,
    child: &Path,
    st: &libc::stat,
    unlock_user_immutable: bool,
) -> Result<()> {
    let mode_type = st.st_mode & libc::S_IFMT;
    let clear_uchg = unlock_user_immutable
        && (st.st_flags & UF_IMMUTABLE) != 0
        && (st.st_flags & SF_IMMUTABLE) == 0;
    let need_open = mode_type == libc::S_IFREG || (mode_type == libc::S_IFLNK && clear_uchg);
    if !need_open {
        return Ok(());
    }
    let open_flags = if mode_type == libc::S_IFLNK {
        libc::O_SYMLINK | libc::O_NONBLOCK | libc::O_CLOEXEC
    } else {
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC
    };
    let cfd = unsafe { libc::openat(dir_fd, name_c.as_ptr(), open_flags) };
    if cfd < 0 {
        let err = std::io::Error::last_os_error();
        if mode_type == libc::S_IFREG && err.kind() == std::io::ErrorKind::PermissionDenied && !clear_uchg {
            if is_protected_by_rootless(child) {
                return Err(NocruftError::Protected(format!(
                    "refused SIP/rootless child '{}'",
                    child.display()
                )));
            }
            return Ok(());
        }
        return Err(err.into());
    }
    let cfd = FdGuard(cfd);
    let mut live_st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(cfd.0, &mut live_st) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let live_type = live_st.st_mode & libc::S_IFMT;
    if live_type != mode_type {
        return Err(NocruftError::SymlinkEscape(format!(
            "file type changed during removal of '{}'",
            child.display()
        )));
    }
    if live_type == libc::S_IFREG && is_protected_by_rootless_fd(cfd.0) {
        return Err(NocruftError::Protected(format!(
            "refused SIP/rootless child '{}'",
            child.display()
        )));
    }
    if clear_uchg
        && (live_st.st_flags & UF_IMMUTABLE) != 0
        && (live_st.st_flags & SF_IMMUTABLE) == 0
        && unsafe { libc::fchflags(cfd.0, live_st.st_flags & !UF_IMMUTABLE) } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

fn is_protected_by_rootless_fd(fd: libc::c_int) -> bool {
    let Ok(c_attr) = CString::new("com.apple.rootless") else {
        return false;
    };
    let rc = unsafe {
        libc::fgetxattr(fd, c_attr.as_ptr(), std::ptr::null_mut(), 0, 0, 0)
    };
    rc >= 0
}

/// Physical & logical sizing metrics matching `CMByteSizer` / APFS semantics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SizeReport {
    pub physical_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub dataless_skipped: u64,
}

struct ProgressSpec<'a> {
    cb: &'a crate::core::ProgressCallback,
    phase: &'a str,
    item: &'a str,
    fraction: f64,
}

struct BulkAccum<'a> {
    seen_inodes: &'a mut HashSet<(u64, u64)>,
    report: &'a mut SizeReport,
    progress: Option<ProgressSpec<'a>>,
}

extern "C" fn bulk_cancel_cb(ctx: *mut libc::c_void) -> bool {
    let cancel = unsafe { &*(ctx as *const CancellationToken) };
    cancel.is_cancelled()
}

extern "C" fn bulk_stat_cb(
    ctx: *mut libc::c_void,
    dev: u32,
    ino: u64,
    nlink: u32,
    flags: u32,
    physical_bytes: u64,
    logical_bytes: u64,
) {
    let acc = unsafe { &mut *(ctx as *mut BulkAccum<'_>) };
    if (flags & SF_DATALESS) != 0 {
        acc.report.dataless_skipped += 1;
        return;
    }
    if nlink > 1 && !acc.seen_inodes.insert((u64::from(dev), ino)) {
        return;
    }
    acc.report.file_count += 1;
    acc.report.logical_bytes = acc.report.logical_bytes.saturating_add(logical_bytes);
    acc.report.physical_bytes = acc.report.physical_bytes.saturating_add(physical_bytes);
    if acc.report.file_count.is_multiple_of(4096)
        && let Some(progress) = &acc.progress
    {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            (progress.cb)(crate::core::ProgressUpdate {
                phase: progress.phase.to_string(),
                current_item: format!("{} ({} files)", progress.item, acc.report.file_count),
                fraction: progress.fraction,
            });
        }));
    }
}

/// Computes APFS-accurate disk usage via macOS `getattrlistbulk(2)` + `O_NOFOLLOW` traversal
/// (falling back to `walkdir` if unavailable), deduplicating hardlinks and skipping `SF_DATALESS`.
pub fn measure_path(path: &Path, cancel: &CancellationToken) -> SizeReport {
    measure_path_with_progress(path, cancel, None, "", "", 0.0)
}

pub fn measure_path_with_progress(
    path: &Path,
    cancel: &CancellationToken,
    progress: Option<&crate::core::ProgressCallback>,
    phase: &str,
    item: &str,
    fraction: f64,
) -> SizeReport {
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut report = SizeReport::default();

    let Ok(root_meta) = fs::symlink_metadata(path) else {
        return report;
    };

    if !root_meta.is_dir() {
        accumulate_entry(&root_meta, &mut seen_inodes, &mut report);
        return report;
    }

    if let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) {
        let mut acc = BulkAccum {
            seen_inodes: &mut seen_inodes,
            report: &mut report,
            progress: progress.map(|cb| ProgressSpec {
                cb,
                phase,
                item,
                fraction,
            }),
        };
        let ok = unsafe {
            nocruft_bulk_measure_dir(
                c_path.as_ptr(),
                bulk_stat_cb,
                (&mut acc as *mut BulkAccum<'_>) as *mut libc::c_void,
                bulk_cancel_cb,
                (cancel as *const CancellationToken) as *mut libc::c_void,
            )
        };
        if ok {
            return report;
        }
    }

    // Reset accumulators in case `nocruft_bulk_measure_dir` partially populated them before failing.
    report = SizeReport::default();
    seen_inodes.clear();
    let mut last_reported = 0u64;
    for entry in walkdir::WalkDir::new(path).follow_links(false).into_iter() {
        if cancel.is_cancelled() {
            break;
        }
        let Ok(ent) = entry else { continue };
        let Ok(meta) = ent.metadata() else { continue };
        accumulate_entry(&meta, &mut seen_inodes, &mut report);
        if report.file_count.is_multiple_of(4096)
            && report.file_count != last_reported
            && let Some(cb) = progress
        {
            last_reported = report.file_count;
            cb(crate::core::ProgressUpdate {
                phase: phase.to_string(),
                current_item: format!("{item} ({} files)", report.file_count),
                fraction,
            });
        }
    }
    report
}

fn accumulate_entry(
    meta: &fs::Metadata,
    seen_inodes: &mut HashSet<(u64, u64)>,
    report: &mut SizeReport,
) {
    if meta.is_dir() {
        return;
    }
    if (meta.st_flags() & SF_DATALESS) != 0 {
        report.dataless_skipped += 1;
        return;
    }
    if meta.nlink() > 1 && !seen_inodes.insert((meta.dev(), meta.ino())) {
        return;
    }
    report.file_count += 1;
    report.logical_bytes = report.logical_bytes.saturating_add(meta.len());
    // macOS stat.st_blocks is always in 512-byte units.
    report.physical_bytes = report
        .physical_bytes
        .saturating_add(meta.blocks().saturating_mul(512));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn blocks_protected_folders_and_system_paths() {
        let home = PathBuf::from("/Users/testuser");
        let set = ProtectedFolderSet::for_home(&home);
        assert!(set.is_protected_folder(Path::new("/System/Library")));
        assert!(set.is_protected_folder(Path::new("/private/var/db/foo")));
        assert!(set.is_protected_folder(Path::new("/var/db/foo")));
        assert!(set.is_protected_folder(Path::new("/etc/hosts")));
        assert!(set.is_protected_folder(Path::new("/var/root/Library/Keychains")));
        assert!(set.is_protected_folder(Path::new("/Volumes")));
        assert!(set.is_protected_folder(Path::new("/private/var/log")));
        assert!(set.is_protected_folder(Path::new("/private/var/tmp")));
        assert!(set.is_protected_folder(Path::new("/dev/null")));
        assert!(!set.is_protected_folder(Path::new("/private/var/log/asl/old.asl")));
        assert!(set.is_protected_folder(&home.join("Library")));
        assert!(set.is_protected_folder(&home.join("Library/Preferences")));
        assert!(set.is_protected_folder(&home.join("Library/Mobile Documents/.Trash")));
        assert!(set.is_protected_folder(&home.join("Library/CloudStorage/iCloud Drive/.Trash")));
        // Sub-items inside Library/Caches are allowed when not the root protected folder.
        assert!(!set.is_protected_folder(&home.join("Library/Caches/com.example.app")));
    }

    #[test]
    fn refuses_symlink_parent_escape() {
        let dir = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let outside_file = outside.path().join("victim.txt");
        fs::write(&outside_file, b"keep me").unwrap();

        let link_dir = dir.path().join("escape_dir");
        symlink(outside.path(), &link_dir).unwrap();
        let target_via_link = link_dir.join("victim.txt");

        let remover = SafeRemover::with_protected(ProtectedFolderSet::for_home(dir.path()), false);
        let err = remover.remove_item(&target_via_link).unwrap_err();
        assert!(matches!(err, NocruftError::SymlinkEscape(_)));
        assert!(outside_file.exists(), "victim file must remain untouched");
    }

    #[test]
    fn removes_symlink_leaf_without_touching_target() {
        let dir = tempdir().unwrap();
        let target = dir.path().join("real.txt");
        fs::write(&target, b"real").unwrap();
        let link = dir.path().join("link.txt");
        symlink(&target, &link).unwrap();

        let remover = SafeRemover::with_protected(ProtectedFolderSet::for_home(dir.path()), false);
        remover.remove_item(&link).unwrap();
        assert!(!link.exists() && fs::symlink_metadata(&link).is_err());
        assert!(target.exists());
    }

    #[test]
    fn deduplicates_hardlinks_in_measure_path() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        fs::write(&a, vec![42u8; 8192]).unwrap();
        fs::hard_link(&a, &b).unwrap();

        let rep = measure_path(dir.path(), &CancellationToken::new());
        assert_eq!(rep.file_count, 1);
        assert_eq!(rep.logical_bytes, 8192);
    }

    #[test]
    fn unique_trash_destination_avoids_same_millisecond_collisions() {
        let dir = tempdir().unwrap();
        let trash = dir.path().join(".Trash");
        fs::create_dir_all(&trash).unwrap();
        let src = dir.path().join("report.pdf");
        fs::write(&src, b"x").unwrap();
        fs::write(trash.join("report.pdf"), b"old").unwrap();

        let first = unique_trash_destination(&trash, &src, src.file_name().unwrap(), 12345).unwrap();
        assert!(!first.exists());
        fs::write(&first, b"one").unwrap();
        let second = unique_trash_destination(&trash, &src, src.file_name().unwrap(), 12345).unwrap();
        assert_ne!(first, second);
        assert!(!second.exists());
    }

    #[test]
    fn rejects_mount_points() {
        let set = ProtectedFolderSet::for_home(Path::new("/Users/testuser"));
        assert!(matches!(
            validate_removable(Path::new("/dev"), &set),
            Err(NocruftError::Protected(_))
        ));
    }

    #[test]
    fn dry_run_records_without_deleting() {
        let dir = tempdir().unwrap();
        let f = dir.path().join("cache.dat");
        fs::write(&f, b"abcde").unwrap();

        let remover = SafeRemover::with_protected(ProtectedFolderSet::for_home(dir.path()), true);
        let ledger = remover.execute_batch(&[(f.clone(), 5, false)], &CancellationToken::new());
        assert_eq!(ledger.removed_count, 1);
        assert_eq!(ledger.freed_bytes, 5);
        assert!(f.exists());
    }

    #[test]
    fn execute_batch_reports_progress() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a.cache");
        let b = dir.path().join("b.cache");
        fs::write(&a, b"a").unwrap();
        fs::write(&b, b"b").unwrap();
        let updates = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = updates.clone();
        let cb: crate::core::ProgressCallback = std::sync::Arc::new(move |u| {
            sink.lock().unwrap().push(u);
        });
        let remover = SafeRemover::with_protected(ProtectedFolderSet::for_home(dir.path()), true);
        let ledger = remover.execute_batch_with_progress(
            &[(a, 1, false), (b, 1, false)],
            &CancellationToken::new(),
            Some(&cb),
        );
        assert_eq!(ledger.removed_count, 2);
        let updates = updates.lock().unwrap();
        assert_eq!(updates.len(), 3);
        assert_eq!(updates[0].phase, "Cleaning");
        assert_eq!(updates[0].current_item, "a.cache");
        assert_eq!(updates.last().unwrap().fraction, 1.0);
    }

    #[test]
    fn root_guard_protects_all_users_homes_and_rejects_symlink_allowed_root() {
        let root_set = ProtectedFolderSet::for_home(Path::new("/var/root"));
        assert!(root_set.is_protected_folder(Path::new("/Users/alice")));
        assert!(root_set.is_protected_folder(Path::new("/Users/alice/Library")));
        assert!(root_set.is_protected_folder(Path::new("/Users/alice/Library/Keychains")));
        assert!(root_set.is_protected_folder(Path::new("/private/etc")));
        assert!(root_set.is_protected_folder(Path::new("/System/Library")));
        assert!(!root_set.is_protected_folder(Path::new("/Users/alice/Library/Caches/com.demo")));

        let dir = tempdir().unwrap();
        let real = dir.path().join("real");
        let outside = dir.path().join("outside");
        fs::create_dir_all(&real).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let sym_root = dir.path().join("sym_root");
        symlink(&outside, &sym_root).unwrap();

        assert!(matches!(
            ensure_within_allowed_root(&sym_root.join("x"), &sym_root),
            Err(NocruftError::SymlinkEscape(_))
        ));
        assert!(matches!(
            ensure_within_allowed_root(&real, &real),
            Err(NocruftError::SymlinkEscape(_))
        ));
    }

    #[test]
    fn inspects_codesign_via_security_framework() {
        let apple_bin = Path::new("/usr/bin/true");
        let apple_info = inspect_codesign(apple_bin, true, false);
        assert!(apple_info.signed);
        assert!(apple_info.valid);
        assert!(apple_info.apple_platform);
        assert!(!apple_info.revoked);

        let dir = tempdir().unwrap();
        let unsigned = dir.path().join("plain.bin");
        fs::write(&unsigned, b"unsigned bytes").unwrap();
        let unsigned_info = inspect_codesign(&unsigned, true, false);
        assert!(!unsigned_info.signed);
        assert!(!unsigned_info.valid);
        assert_eq!(unsigned_info.team_id, None);
    }

    #[test]
    fn apfs_private_size_avoids_double_counting_clones() {
        let dir = tempdir().unwrap();
        let orig_dir = dir.path().join("orig");
        let clone_dir = dir.path().join("cloned");
        fs::create_dir_all(&orig_dir).unwrap();
        fs::create_dir_all(&clone_dir).unwrap();
        let orig = orig_dir.join("data.bin");
        fs::write(&orig, vec![7u8; 65536]).unwrap();

        let clone = clone_dir.join("data.bin");
        let cp_ok = std::process::Command::new("/bin/cp")
            .args(["-c"])
            .arg(&orig)
            .arg(&clone)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if cp_ok {
            let orig_rep = measure_path(&orig_dir, &CancellationToken::new());
            let clone_rep = measure_path(&clone_dir, &CancellationToken::new());
            assert_eq!(orig_rep.logical_bytes, 65536);
            assert_eq!(clone_rep.logical_bytes, 65536);
            // On APFS, ATTR_CMNEXT_PRIVATESIZE reports 0 private bytes for pure clones
            // so total unique storage is not over-reported.
            assert!(
                clone_rep.physical_bytes <= orig_rep.physical_bytes,
                "clone physical={} > orig physical={}",
                clone_rep.physical_bytes,
                orig_rep.physical_bytes
            );
        }
    }

    #[test]
    fn trash_detection_only_matches_real_trash_roots() {
        assert!(!is_already_in_trash(Path::new(
            "/Users/alice/Projects/app/.Trash/file.txt"
        )));
        let uid = unsafe { libc::getuid() };
        assert!(is_already_in_trash(Path::new(&format!(
            "/Volumes/External/.Trashes/{uid}/old.txt"
        ))));
        assert!(is_already_in_trash(&home_dir().join(".Trash/item")));
    }

    #[test]
    fn canceled_native_measurement_stops_early() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("a.bin"), vec![1u8; 4096]).unwrap();
        fs::write(dir.path().join("b.bin"), vec![2u8; 4096]).unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let rep = measure_path_with_progress(dir.path(), &cancel, None, "", "", 0.0);
        assert_eq!(rep.file_count, 0);
    }

    #[test]
    fn symlink_dotdot_escape_is_rejected() {
        let dir = tempdir().unwrap();
        let allowed = dir.path().join("allowed");
        let secret = dir.path().join("secret");
        fs::create_dir_all(&allowed).unwrap();
        fs::create_dir_all(&secret).unwrap();
        fs::write(secret.join("data.txt"), b"secret").unwrap();
        let lnk = allowed.join("lnk");
        std::os::unix::fs::symlink(&secret, &lnk).unwrap();
        let escape = lnk.join("..").join("secret").join("data.txt");
        assert!(ensure_no_symlink_chain(&escape).is_err());
        assert!(ensure_within_allowed_root(&escape, &allowed).is_err());
        let prot = ProtectedFolderSet::for_home(dir.path());
        assert!(validate_removable(&escape, &prot).is_err());
        let remover = SafeRemover::with_protected(prot, false);
        assert!(remover.remove_item(&escape).is_err());
        assert!(remover.move_to_trash(&escape).is_err());
        assert!(secret.join("data.txt").exists());
    }

    #[test]
    fn removes_non_empty_user_immutable_dir_and_preserves_existing_copy_dest() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir().unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("child.txt"), b"hello").unwrap();
        let c_locked = CString::new(locked.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::chflags(c_locked.as_ptr(), UF_IMMUTABLE) }, 0);
        let remover = SafeRemover::with_protected(ProtectedFolderSet::for_home(dir.path()), false);
        remover.remove_item(&locked).unwrap();
        assert!(!locked.exists());

        let prot = ProtectedFolderSet::for_home(dir.path());
        let parent_fd = FdGuard(open_dir_nofollow_chain(dir.path()).unwrap());
        // copy_into_trash_at must not delete a pre-existing dest when AlreadyExists fires.
        let src = dir.path().join("src.txt");
        let existing = dir.path().join("existing.txt");
        fs::write(&src, b"new").unwrap();
        fs::write(&existing, b"keep-me").unwrap();
        let mut created = false;
        assert!(
            copy_into_trash_at(
                parent_fd.0,
                src.file_name().unwrap(),
                &src,
                &existing,
                &prot,
                &mut created,
                0
            )
            .is_err()
        );
        assert!(!created);
        assert_eq!(fs::read(&existing).unwrap(), b"keep-me");

        // copy_into_trash_at must copy read-only (0555) dirs before locking permissions.
        let ro_src = dir.path().join("ro_src");
        fs::create_dir(&ro_src).unwrap();
        fs::write(ro_src.join("inside.txt"), b"ro-data").unwrap();
        fs::set_permissions(&ro_src, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_dst = dir.path().join("ro_dst");
        let mut ro_created = false;
        let res = copy_into_trash_at(
            parent_fd.0,
            ro_src.file_name().unwrap(),
            &ro_src,
            &ro_dst,
            &prot,
            &mut ro_created,
            0,
        );
        let _ = fs::set_permissions(&ro_src, fs::Permissions::from_mode(0o755));
        if ro_dst.exists() {
            let _ = fs::set_permissions(&ro_dst, fs::Permissions::from_mode(0o755));
        }
        res.unwrap();
        assert!(ro_created);
        assert_eq!(fs::read(ro_dst.join("inside.txt")).unwrap(), b"ro-data");
        assert!(open_dir_nofollow_chain(Path::new("/tmp/a/../b")).is_err());

        // copy_into_trash_at strips setuid/setgid bits.
        let suid_src = dir.path().join("suid.bin");
        let suid_dst = dir.path().join("suid_copy.bin");
        fs::write(&suid_src, b"bin").unwrap();
        let _ = fs::set_permissions(&suid_src, fs::Permissions::from_mode(0o4755));
        let mut suid_created = false;
        copy_into_trash_at(
            parent_fd.0,
            suid_src.file_name().unwrap(),
            &suid_src,
            &suid_dst,
            &prot,
            &mut suid_created,
            0,
        )
        .unwrap();
        let copied_mode = fs::metadata(&suid_dst).unwrap().permissions().mode();
        assert_eq!(copied_mode & 0o6000, 0, "setuid/setgid leaked: {copied_mode:#o}");

        // open_sqlite_nofollow_verified rejects symlinked -wal sidecar.
        let db = dir.path().join("state.sqlite");
        fs::write(&db, b"").unwrap();
        let wal = dir.path().join("state.sqlite-wal");
        std::os::unix::fs::symlink(&src, &wal).unwrap();
        assert!(matches!(
            open_sqlite_nofollow_verified(
                &db,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                None
            ),
            Err(NocruftError::SymlinkEscape(_))
        ));

        // move_to_trash refuses paths already inside ~/.Trash.
        let remover = SafeRemover::with_protected(ProtectedFolderSet::for_home(dir.path()), true);
        let in_trash = home_dir().join(".Trash/already-there");
        assert!(remover.move_to_trash(&in_trash).is_err());

        // ensure_within_allowed_root matches case-insensitively on APFS.
        let sub = dir.path().join("Sub");
        fs::create_dir_all(&sub).unwrap();
        let upper = dir.path().join("SUB/file.txt");
        assert!(ensure_within_allowed_root(&upper, dir.path()).is_ok());

        // normalize_macos_aliases rewrites leading /tmp before collapsing `..`.
        assert_eq!(
            normalize_macos_aliases(Path::new("/tmp/../secret/x")),
            PathBuf::from("/private/secret/x")
        );

        // unique_trash_destination truncates long colliding names to <= 255 bytes.
        let long_stem = "a".repeat(250);
        let long_name = format!("{long_stem}.txt");
        let long_src = dir.path().join(&long_name);
        let trash = dir.path().join(".Trash");
        fs::create_dir_all(&trash).unwrap();
        fs::write(&long_src, b"1").unwrap();
        fs::write(trash.join(&long_name), b"old").unwrap();
        let dest =
            unique_trash_destination(&trash, &long_src, long_src.file_name().unwrap(), 999999)
                .unwrap();
        assert!(dest.file_name().unwrap().as_bytes().len() <= 255);

        // open_sqlite_nofollow_verified rejects hardlinked DB files.
        let hl_a = dir.path().join("hl_a.sqlite");
        let hl_b = dir.path().join("hl_b.sqlite");
        fs::write(&hl_a, b"").unwrap();
        fs::hard_link(&hl_a, &hl_b).unwrap();
        assert!(matches!(
            open_sqlite_nofollow_verified(
                &hl_a,
                rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
                None
            ),
            Err(NocruftError::Protected(_))
        ));

        // dry-run batch rejects to_trash=true for paths already inside ~/.Trash.
        let dry_ledger = remover.execute_batch(&[(in_trash, 10, true)], &CancellationToken::new());
        assert_eq!(dry_ledger.failed_count, 1);
    }
}

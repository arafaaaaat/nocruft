use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Cooperative cancellation handle shared across scanning and cleanup tasks.
#[derive(Clone, Default)]
pub struct CancellationToken(Arc<AtomicBool>);

impl CancellationToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Progress update emitted by long-running scan or clean tasks.
#[derive(Debug, Clone)]
pub struct ProgressUpdate {
    pub phase: String,
    pub current_item: String,
    pub fraction: f64,
}

/// Callback sink for task progress reporting.
pub type ProgressCallback = Arc<dyn Fn(ProgressUpdate) + Send + Sync>;

/// Top-level scan categories for nocruft.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanCategory {
    SystemJunk,
    DeveloperJunk,
    AiClutter,
    LocalModels,
    ProjectArtifacts,
    MailAttachments,
    Downloads,
    TrashBins,
    Applications,
    AppLeftovers,
    Installers,
    Updates,
    Duplicates,
    SimilarImages,
    LargeOldFiles,
    Privacy,
    Malware,
    Purgeable,
    SpaceLens,
}

impl ScanCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SystemJunk => "system_junk",
            Self::DeveloperJunk => "developer_junk",
            Self::AiClutter => "ai_clutter",
            Self::LocalModels => "local_models",
            Self::ProjectArtifacts => "project_artifacts",
            Self::MailAttachments => "mail_attachments",
            Self::Downloads => "downloads",
            Self::TrashBins => "trash_bins",
            Self::Applications => "applications",
            Self::AppLeftovers => "app_leftovers",
            Self::Installers => "installers",
            Self::Updates => "updates",
            Self::Duplicates => "duplicates",
            Self::SimilarImages => "similar_images",
            Self::LargeOldFiles => "large_old_files",
            Self::Privacy => "privacy",
            Self::Malware => "malware",
            Self::Purgeable => "purgeable",
            Self::SpaceLens => "space_lens",
        }
    }
}

/// Selection state of a tree node, propagating between parents and leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionState {
    Selected,
    Mixed,
    Deselected,
}

/// How an item should be removed during cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemovalAction {
    DeletePermanent,
    MoveToTrash,
    ExternalCommand,
    ManualOnly,
}

/// Single discoverable item or group node in a scan tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanNode {
    pub id: String,
    pub title: String,
    pub subtitle: Option<String>,
    pub category: ScanCategory,
    pub group_key: String,
    pub path: Option<PathBuf>,
    pub size_bytes: u64,
    pub selected: SelectionState,
    pub can_be_selected: bool,
    pub recommended: bool,
    pub removal_action: RemovalAction,
    pub app_name: Option<String>,
    pub bundle_id: Option<String>,
    pub children: Vec<ScanNode>,
}

impl ScanNode {
    /// Builds a leaf node with a deterministic ID derived from category, group, and path/title.
    pub fn leaf(
        category: ScanCategory,
        group_key: impl Into<String>,
        title: impl Into<String>,
        path: PathBuf,
        size_bytes: u64,
        recommended: bool,
    ) -> Self {
        let group_key = group_key.into();
        let title = title.into();
        let id = deterministic_node_id(category.as_str(), &group_key, &path.to_string_lossy());
        Self {
            id,
            title,
            subtitle: None,
            category,
            group_key,
            path: Some(path),
            size_bytes,
            selected: if recommended {
                SelectionState::Selected
            } else {
                SelectionState::Deselected
            },
            can_be_selected: true,
            recommended,
            removal_action: RemovalAction::DeletePermanent,
            app_name: None,
            bundle_id: None,
            children: Vec::new(),
        }
    }

    /// Recomputes aggregate size and selection state bottom-up from children.
    pub fn recompute(&mut self) {
        if self.children.is_empty() {
            return;
        }
        let mut total = 0u64;
        let mut sel_count = 0usize;
        let mut mixed_count = 0usize;
        for child in &mut self.children {
            child.recompute();
            total = total.saturating_add(child.size_bytes);
            let effective = if child.can_be_selected && child.removal_action != RemovalAction::ManualOnly {
                child.selected
            } else {
                SelectionState::Deselected
            };
            match effective {
                SelectionState::Selected => sel_count += 1,
                SelectionState::Mixed => mixed_count += 1,
                SelectionState::Deselected => {}
            }
        }
        self.size_bytes = total;
        self.selected = if mixed_count > 0 || (sel_count > 0 && sel_count < self.children.len()) {
            SelectionState::Mixed
        } else if sel_count == self.children.len() && !self.children.is_empty() {
            SelectionState::Selected
        } else {
            SelectionState::Deselected
        };
    }

    /// Returns sum of bytes currently selected in this subtree.
    pub fn selected_bytes(&self) -> u64 {
        if self.children.is_empty() {
            return if self.selected == SelectionState::Selected
                && self.can_be_selected
                && self.removal_action != RemovalAction::ManualOnly
            {
                self.size_bytes
            } else {
                0
            };
        }
        self.children.iter().map(Self::selected_bytes).sum()
    }

    /// Collects all selected leaf nodes in depth-first order.
    pub fn selected_leaves(&self) -> Vec<&ScanNode> {
        let mut out = Vec::new();
        self.collect_selected_leaves(&mut out);
        out
    }

    fn collect_selected_leaves<'a>(&'a self, out: &mut Vec<&'a ScanNode>) {
        if self.children.is_empty() {
            if self.selected == SelectionState::Selected
                && self.can_be_selected
                && self.removal_action != RemovalAction::ManualOnly
            {
                out.push(self);
            }
            return;
        }
        for child in &self.children {
            child.collect_selected_leaves(out);
        }
    }
}

/// Top-level scan session matching `scan_id` + `selection_version` optimistic locking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSession {
    pub scan_id: String,
    pub selection_version: u64,
    pub roots: Vec<ScanNode>,
    pub open_apps: Vec<String>,
}

impl ScanSession {
    pub fn new(scan_id: impl Into<String>, mut roots: Vec<ScanNode>) -> Self {
        for r in &mut roots {
            r.recompute();
        }
        Self {
            scan_id: scan_id.into(),
            selection_version: 1,
            roots,
            open_apps: Vec::new(),
        }
    }

    pub fn total_bytes(&self) -> u64 {
        self.roots.iter().map(|r| r.size_bytes).sum()
    }

    pub fn total_selected_bytes(&self) -> u64 {
        self.roots.iter().map(ScanNode::selected_bytes).sum()
    }

    /// Toggles selection for any node IDs and bumps `selection_version`.
    pub fn set_selection(&mut self, ids: &[String], select: bool) -> usize {
        let mut changed = 0usize;
        for root in &mut self.roots {
            changed += apply_selection(root, ids, select);
            root.recompute();
        }
        if changed > 0 {
            self.selection_version += 1;
        }
        changed
    }

    /// Selects every selectable leaf (used by `--force` for groups whose
    /// items are intentionally deselected by default, e.g. local models).
    pub fn select_all(&mut self) -> usize {
        let mut changed = 0usize;
        for root in &mut self.roots {
            changed += select_all_selectable(root);
            root.recompute();
        }
        if changed > 0 {
            self.selection_version += 1;
        }
        changed
    }

    /// Restores recommended selection flags across all nodes.
    pub fn reset_recommended(&mut self) {
        for root in &mut self.roots {
            apply_recommended(root);
            root.recompute();
        }
        self.selection_version += 1;
    }
}

fn apply_selection(node: &mut ScanNode, ids: &[String], select: bool) -> usize {
    if ids.iter().any(|id| id == &node.id)
        && node.can_be_selected
        && (!node.children.is_empty() || node.removal_action != RemovalAction::ManualOnly)
    {
        set_subtree_selection(node, select);
        return 1;
    }
    let mut changed = 0;
    for child in &mut node.children {
        changed += apply_selection(child, ids, select);
    }
    changed
}

pub(crate) fn set_subtree_selection(node: &mut ScanNode, select: bool) {
    if node.children.is_empty() {
        if node.can_be_selected && node.removal_action != RemovalAction::ManualOnly {
            node.selected = if select {
                SelectionState::Selected
            } else {
                SelectionState::Deselected
            };
        }
        return;
    }
    for child in &mut node.children {
        set_subtree_selection(child, select);
    }
}

/// Selects every selectable leaf in a subtree; returns the number changed.
pub fn select_all_selectable(node: &mut ScanNode) -> usize {
    if node.children.is_empty() {
        if node.can_be_selected
            && node.removal_action != RemovalAction::ManualOnly
            && node.selected != SelectionState::Selected
        {
            node.selected = SelectionState::Selected;
            return 1;
        }
        return 0;
    }
    let mut changed = 0;
    for child in &mut node.children {
        changed += select_all_selectable(child);
    }
    changed
}

fn apply_recommended(node: &mut ScanNode) {
    if node.children.is_empty() {
        node.selected = if node.recommended
            && node.can_be_selected
            && node.removal_action != RemovalAction::ManualOnly
        {
            SelectionState::Selected
        } else {
            SelectionState::Deselected
        };
        return;
    }
    for child in &mut node.children {
        apply_recommended(child);
    }
}

/// Deterministic short `sha256[:12]` node/item ID.
pub fn deterministic_node_id(prefix: &str, group: &str, key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(b":");
    hasher.update(group.as_bytes());
    hasher.update(b":");
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let hex: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
    format!("{prefix}.{hex}")
}

/// Outcome recorded for each item processed by a cleanup run (`AnalyzeDeletionLedger`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeletionOutcome {
    Removed,
    Trashed,
    SimulatedDryRun,
    SkippedIgnored,
    SkippedProtected(String),
    SkippedOpenApp(String),
    Failed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub path: PathBuf,
    pub bytes: u64,
    pub outcome: DeletionOutcome,
}

/// Ledger summarizing a cleanup pass.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeletionLedger {
    pub freed_bytes: u64,
    pub removed_count: usize,
    pub failed_count: usize,
    pub entries: Vec<LedgerEntry>,
}

impl DeletionLedger {
    pub fn record(&mut self, path: PathBuf, bytes: u64, outcome: DeletionOutcome) {
        match &outcome {
            DeletionOutcome::Removed
            | DeletionOutcome::Trashed
            | DeletionOutcome::SimulatedDryRun => {
                self.freed_bytes = self.freed_bytes.saturating_add(bytes);
                self.removed_count += 1;
            }
            DeletionOutcome::Failed(_) | DeletionOutcome::SkippedProtected(_) => {
                self.failed_count += 1;
            }
            DeletionOutcome::SkippedIgnored | DeletionOutcome::SkippedOpenApp(_) => {}
        }
        self.entries.push(LedgerEntry {
            path,
            bytes,
            outcome,
        });
    }
}

/// Formats byte counts cleanly using decimal GB/MB/KB/B (matching macOS conventions).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1000 {
        return format!("{bytes} B");
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1000.0 && idx < UNITS.len() - 1 {
        val /= 1000.0;
        idx += 1;
    }
    if val >= 100.0 {
        format!("{val:.0} {}", UNITS[idx])
    } else if val >= 10.0 {
        format!("{val:.1} {}", UNITS[idx])
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

/// Resolves the user's real home directory reliably.
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Expands leading `~/` against `home_dir()` while preserving non-UTF-8 path bytes.
pub fn expand_tilde_path(path: &Path) -> PathBuf {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if bytes == b"~" {
        return home_dir();
    }
    if let Some(rest) = bytes.strip_prefix(b"~/") {
        return home_dir().join(std::ffi::OsStr::from_bytes(rest));
    }
    path.to_path_buf()
}

/// Normalizes a path lexically (collapsing `.` and `..` without following symlinks).
pub fn normalize_lexical(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(out.components().next(), Some(Component::RootDir)) {
                    out.push(Component::ParentDir.as_os_str());
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

/// Makes `path` absolute and lexically normalized without following symlinks.
pub fn absolute_lexical_path(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return normalize_lexical(path);
    }
    match std::env::current_dir() {
        Ok(cwd) => normalize_lexical(&cwd.join(path)),
        Err(_) => normalize_lexical(path),
    }
}

/// Common error type across `nocruft`.
#[derive(Debug)]
pub enum NocruftError {
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    Protected(String),
    SymlinkEscape(String),
    Cancelled,
    InvalidInput(String),
    CommandFailed(String),
}

impl fmt::Display for NocruftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Sqlite(e) => write!(f, "SQLite error: {e}"),
            Self::Protected(msg) => write!(f, "protected path: {msg}"),
            Self::SymlinkEscape(msg) => write!(f, "symlink escape blocked: {msg}"),
            Self::Cancelled => write!(f, "operation cancelled"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::CommandFailed(msg) => write!(f, "command failed: {msg}"),
        }
    }
}

impl std::error::Error for NocruftError {}

impl From<std::io::Error> for NocruftError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for NocruftError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

pub type Result<T> = std::result::Result<T, NocruftError>;

#[cfg(test)]
mod tests {
    #[test]
    fn non_selectable_leaves_are_never_selected_or_counted() {
        use super::*;
        let mut parent = ScanNode::leaf(
            ScanCategory::Applications,
            "applications",
            "Protected (1.0)",
            PathBuf::from("/Applications/Protected.app"),
            0,
            false,
        );
        let mut child = ScanNode::leaf(
            ScanCategory::Applications,
            "app_support",
            "support",
            PathBuf::from("/Users/x/Library/Application Support/Protected"),
            1000,
            true,
        );
        child.can_be_selected = false;
        // Even if selected flag is forced, it must not count or be returned.
        child.selected = SelectionState::Selected;
        parent.children = vec![child];
        parent.recompute();
        assert_eq!(parent.selected, SelectionState::Deselected);
        assert_eq!(parent.selected_bytes(), 0);
        assert!(parent.selected_leaves().is_empty());

        // select_all respects can_be_selectable
        let mut sess = ScanSession::new("t", vec![parent]);
        let changed = sess.select_all();
        assert_eq!(changed, 0);
        assert_eq!(sess.total_selected_bytes(), 0);
    }

    #[test]
    fn select_all_selects_selectable_leaves() {
        use super::*;
        let mut a = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "g",
            "a",
            PathBuf::from("/a"),
            10,
            false,
        );
        a.selected = SelectionState::Deselected;
        let mut b = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "g",
            "b",
            PathBuf::from("/b"),
            20,
            false,
        );
        b.can_be_selected = false;
        b.selected = SelectionState::Selected;
        let mut root = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "g",
            "root",
            PathBuf::from("/r"),
            0,
            false,
        );
        root.children = vec![a, b];
        let mut sess = ScanSession::new("t", vec![root]);
        assert_eq!(sess.select_all(), 1);
        assert_eq!(sess.total_selected_bytes(), 10);
    }

    use super::*;

    #[test]
    fn scan_session_aggregates_and_bumps_selection_version() {
        let a = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "AppA",
            PathBuf::from("/tmp/a"),
            100,
            true,
        );
        let b = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "AppB",
            PathBuf::from("/tmp/b"),
            200,
            false,
        );
        let a_id = a.id.clone();
        let b_id = b.id.clone();
        let mut group = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "User Caches",
            PathBuf::from("/tmp"),
            0,
            true,
        );
        group.children = vec![a, b];

        let mut session = ScanSession::new("scan-1", vec![group]);
        assert_eq!(session.total_bytes(), 300);
        assert_eq!(session.total_selected_bytes(), 100);
        assert_eq!(session.roots[0].selected, SelectionState::Mixed);
        assert_eq!(session.selection_version, 1);

        session.set_selection(&[b_id], true);
        assert_eq!(session.total_selected_bytes(), 300);
        assert_eq!(session.roots[0].selected, SelectionState::Selected);
        assert_eq!(session.selection_version, 2);

        session.set_selection(&[a_id], false);
        assert_eq!(session.total_selected_bytes(), 200);
        assert_eq!(session.selection_version, 3);

        session.reset_recommended();
        assert_eq!(session.total_selected_bytes(), 100);
        assert_eq!(session.selection_version, 4);
    }

    #[test]
    fn normalize_lexical_preserves_leading_parent_dirs_on_relative_paths() {
        assert_eq!(normalize_lexical(Path::new("../sub")), PathBuf::from("../sub"));
        assert_eq!(normalize_lexical(Path::new("../../a/./b/../c")), PathBuf::from("../../a/c"));
        assert_eq!(normalize_lexical(Path::new("/../a/b")), PathBuf::from("/a/b"));
        assert_ne!(
            normalize_lexical(Path::new("./sub")),
            normalize_lexical(Path::new("../sub"))
        );
    }

    #[test]
    fn manual_only_leaf_cannot_be_selected_by_set_selection_or_recommended() {
        let mut manual = ScanNode::leaf(
            ScanCategory::Malware,
            "m",
            "Manual threat",
            PathBuf::from("/tmp/m"),
            100,
            true,
        );
        manual.removal_action = RemovalAction::ManualOnly;
        manual.selected = SelectionState::Deselected;
        let id = manual.id.clone();
        let mut session = ScanSession::new("s1", vec![manual]);
        session.set_selection(std::slice::from_ref(&id), true);
        assert_eq!(session.total_selected_bytes(), 0);
        session.reset_recommended();
        assert_eq!(session.total_selected_bytes(), 0);

        // Even if constructed Selected + can_be_selected=true, ManualOnly is never counted or mutated.
        session.roots[0].selected = SelectionState::Selected;
        session.roots[0].can_be_selected = true;
        let v_before = session.selection_version;
        assert_eq!(session.total_selected_bytes(), 0);
        assert!(session.roots[0].selected_leaves().is_empty());
        assert_eq!(session.set_selection(&[id], false), 0);
        assert_eq!(session.selection_version, v_before);
    }
}

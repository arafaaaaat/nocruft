use crate::core::{ScanNode, SelectionState, format_bytes};
use crate::spacelens::SpaceLensNode;
use ratatui::backend::CrosstermBackend;
use ratatui::crossterm::cursor::{Hide, Show};
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::crossterm::execute;
use ratatui::crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use std::io::{self, IsTerminal, Stdout};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static TERMINATE: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_terminate(_: libc::c_int) {
    TERMINATE.store(true, Ordering::Relaxed);
}

/// RAII terminal session: raw mode + alternate screen are always restored on exit/error.
struct TuiSession {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    prev_signals: [(libc::c_int, libc::sighandler_t); 4],
}

impl TuiSession {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen, Hide) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => {
                TERMINATE.store(false, Ordering::Relaxed);
                let prev_signals =
                    [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGQUIT].map(|sig| {
                        let prev = unsafe {
                            libc::signal(sig, handle_terminate as *const () as libc::sighandler_t)
                        };
                        (sig, prev)
                    });
                Ok(Self {
                    terminal,
                    prev_signals,
                })
            }
            Err(err) => {
                let _ = execute!(io::stdout(), Show, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                Err(err)
            }
        }
    }

    fn draw<F>(&mut self, draw: F) -> io::Result<()>
    where
        F: FnOnce(&mut Frame),
    {
        self.terminal.draw(draw).map(|_| ())
    }
}

impl Drop for TuiSession {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen, Show);
        for (sig, prev) in self.prev_signals {
            unsafe {
                libc::signal(sig, prev);
            }
        }
    }
}

fn read_key_event() -> io::Result<Option<KeyEvent>> {
    loop {
        if TERMINATE.load(Ordering::Relaxed) {
            return Ok(None);
        }
        if !event::poll(Duration::from_millis(100))? {
            continue;
        }
        match event::read()? {
            Event::Key(key) if matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) => {
                return Ok(Some(key));
            }
            Event::Resize(_, _) => return Ok(None),
            _ => {}
        }
    }
}

fn is_ctrl_c(key: &KeyEvent) -> bool {
    key.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(area);
    let horizontal = Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(vertical[1]);
    horizontal[1]
}

fn draw_modal(frame: &mut Frame, area: Rect, title: &str, text: &str) {
    let rect = centered_rect(70, 35, area);
    frame.render_widget(Clear, rect);
    let paragraph = Paragraph::new(text)
        .wrap(Wrap { trim: false })
        .block(Block::default().borders(Borders::ALL).title(title));
    frame.render_widget(paragraph, rect);
}

fn help_text(title: &str, lines: &[&str]) -> String {
    format!("{title}\n\n{}\n\nPress ? or Esc to close", lines.join("\n"))
}

#[derive(Default)]
struct ReviewState {
    breadcrumb: Vec<usize>,
    cursor: usize,
    confirm_clean: bool,
    show_help: bool,
    status: Option<String>,
    list_state: ListState,
}

#[derive(Debug, PartialEq, Eq)]
enum ReviewOutcome {
    Continue,
    Clean,
    Quit,
}

impl ReviewState {
    fn current_nodes<'a>(&self, roots: &'a [ScanNode]) -> &'a [ScanNode] {
        let mut cur = roots;
        for &idx in &self.breadcrumb {
            if let Some(node) = cur.get(idx) {
                cur = node.children.as_slice();
            } else {
                break;
            }
        }
        cur
    }

    fn current_nodes_mut<'a>(&self, roots: &'a mut [ScanNode]) -> &'a mut [ScanNode] {
        fn descend<'a>(nodes: &'a mut [ScanNode], path: &[usize]) -> &'a mut [ScanNode] {
            let Some((&first, rest)) = path.split_first() else {
                return nodes;
            };
            if first >= nodes.len() {
                return nodes;
            }
            let (_, tail) = nodes.split_at_mut(first);
            descend(tail[0].children.as_mut_slice(), rest)
        }
        descend(roots, &self.breadcrumb)
    }

    fn clamp_cursor(&mut self, roots: &[ScanNode]) {
        let len = self.current_nodes(roots).len();
        if len == 0 {
            self.cursor = 0;
        } else if self.cursor >= len {
            self.cursor = len - 1;
        }
    }

    fn total_selected(roots: &[ScanNode]) -> u64 {
        roots
            .iter()
            .flat_map(ScanNode::selected_leaves)
            .filter(|l| l.removal_action != crate::core::RemovalAction::ManualOnly)
            .map(|l| l.size_bytes)
            .sum()
    }

    fn selected_leaf_count(roots: &[ScanNode]) -> usize {
        roots
            .iter()
            .flat_map(ScanNode::selected_leaves)
            .filter(|l| l.removal_action != crate::core::RemovalAction::ManualOnly)
            .count()
    }

    fn move_up(&mut self, roots: &[ScanNode]) {
        self.cursor = self.cursor.saturating_sub(1);
        self.clamp_cursor(roots);
    }

    fn move_down(&mut self, roots: &[ScanNode]) {
        let len = self.current_nodes(roots).len();
        if self.cursor + 1 < len {
            self.cursor += 1;
        }
    }

    fn enter_current(&mut self, roots: &[ScanNode]) {
        let can_enter = self
            .current_nodes(roots)
            .get(self.cursor)
            .is_some_and(|node| !node.children.is_empty());
        if can_enter {
            self.breadcrumb.push(self.cursor);
            self.cursor = 0;
        }
    }

    fn back(&mut self) -> bool {
        if let Some(prev) = self.breadcrumb.pop() {
            self.cursor = prev;
            true
        } else {
            false
        }
    }

    fn toggle_current(&mut self, roots: &mut [ScanNode]) {
        self.clamp_cursor(roots);
        {
            let nodes = self.current_nodes_mut(roots);
            if let Some(node) = nodes.get_mut(self.cursor) {
                let next = has_unselected_toggleable_leaf(node);
                toggle_node_tree(node, next);
            }
        }
        recompute_all(roots);
    }

    fn select_all(roots: &mut [ScanNode]) {
        for node in roots.iter_mut() {
            toggle_node_tree(node, true);
            node.recompute();
        }
    }

    fn deselect_all(roots: &mut [ScanNode]) {
        for node in roots.iter_mut() {
            deselect_tree(node);
            node.recompute();
        }
    }

    fn reveal_current(&self, roots: &[ScanNode]) {
        if let Some(path) = self
            .current_nodes(roots)
            .get(self.cursor)
            .and_then(|node| node.path.clone())
        {
            let _ = std::thread::spawn(move || {
                let _ = std::process::Command::new("/usr/bin/open")
                    .arg("-R")
                    .arg(&path)
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .status();
            });
        }
    }

    fn handle_key(&mut self, key: KeyEvent, roots: &mut [ScanNode]) -> ReviewOutcome {
        self.clamp_cursor(roots);
        if is_ctrl_c(&key) {
            return ReviewOutcome::Quit;
        }
        if self.confirm_clean {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.confirm_clean = false;
                    return ReviewOutcome::Clean;
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                    self.confirm_clean = false;
                    self.status = Some("Clean cancelled".into());
                }
                _ => {}
            }
            return ReviewOutcome::Continue;
        }
        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q')
            ) {
                self.show_help = false;
            }
            return ReviewOutcome::Continue;
        }

        self.status = None;
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.move_up(roots),
            KeyCode::Down | KeyCode::Char('j') => self.move_down(roots),
            KeyCode::PageUp => {
                self.cursor = self.cursor.saturating_sub(10);
                self.clamp_cursor(roots);
            }
            KeyCode::PageDown => {
                let len = self.current_nodes(roots).len();
                if len > 0 {
                    self.cursor = (self.cursor + 10).min(len - 1);
                }
            }
            KeyCode::Home => {
                self.cursor = 0;
            }
            KeyCode::End => {
                let len = self.current_nodes(roots).len();
                self.cursor = len.saturating_sub(1);
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => self.enter_current(roots),
            KeyCode::Left | KeyCode::Backspace | KeyCode::Char('h') => {
                self.back();
            }
            KeyCode::Esc => {
                if !self.back() {
                    return ReviewOutcome::Quit;
                }
            }
            KeyCode::Char(' ') => self.toggle_current(roots),
            KeyCode::Char('a') | KeyCode::Char('A') => Self::select_all(roots),
            KeyCode::Char('n') | KeyCode::Char('N') => Self::deselect_all(roots),
            KeyCode::Char('o') | KeyCode::Char('O') => self.reveal_current(roots),
            KeyCode::Char('c') | KeyCode::Char('C') => {
                if Self::selected_leaf_count(roots) > 0 {
                    self.confirm_clean = true;
                } else {
                    self.status = Some("Nothing selected".into());
                }
            }
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('q') | KeyCode::Char('Q') => return ReviewOutcome::Quit,
            _ => {}
        }
        ReviewOutcome::Continue
    }
}

const LIST_WINDOW: usize = 200;

fn list_window(total: usize, cursor: usize) -> (usize, usize) {
    if total <= LIST_WINDOW {
        (0, total)
    } else {
        let start = cursor
            .saturating_sub(LIST_WINDOW / 2)
            .min(total - LIST_WINDOW);
        (start, (start + LIST_WINDOW).min(total))
    }
}

fn items_title(total: usize, start: usize, end: usize) -> String {
    if total == 0 {
        "Items".into()
    } else if start == 0 && end == total {
        format!("Items ({total})")
    } else {
        format!("Items {}-{} of {total}", start + 1, end)
    }
}

#[cfg(test)]
fn draw_review(frame: &mut Frame, roots: &[ScanNode], state: &mut ReviewState) {
    draw_review_with_mode(frame, roots, state, false);
}

fn draw_review_with_mode(
    frame: &mut Frame,
    roots: &[ScanNode],
    state: &mut ReviewState,
    move_to_trash_default: bool,
) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(5),
    ])
    .split(area);

    let total_selected = ReviewState::total_selected(roots);
    let crumb = {
        let mut parts = Vec::new();
        let mut cur = roots;
        for &idx in &state.breadcrumb {
            if let Some(node) = cur.get(idx) {
                parts.push(node.title.clone());
                cur = node.children.as_slice();
            }
        }
        if parts.is_empty() {
            String::new()
        } else {
            format!("  Path: {}", parts.join(" / "))
        }
    };
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " nocruft Review",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  Selected: {}", format_bytes(total_selected))),
        Span::raw(crumb),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Review"));
    frame.render_widget(header, chunks[0]);

    let nodes = state.current_nodes(roots);
    let (start, end) = list_window(nodes.len(), state.cursor);
    let items: Vec<ListItem> = nodes[start..end]
        .iter()
        .map(|node| {
            let mark = if node.children.is_empty()
                && node.removal_action == crate::core::RemovalAction::ManualOnly
            {
                "[m]"
            } else {
                match node.selected {
                    SelectionState::Selected => "[x]",
                    SelectionState::Mixed => "[-]",
                    SelectionState::Deselected => "[ ]",
                }
            };
            let arrow = if node.children.is_empty() { "" } else { " ▸" };
            let title = truncate(&node.title, 45);
            let line = format!(
                "{mark} {title:<45} {:>10}{arrow}",
                format_bytes(node.size_bytes)
            );
            ListItem::new(Line::from(line))
        })
        .collect();
    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(items_title(nodes.len(), start, end)),
        )
        .highlight_symbol("> ")
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    state.list_state.select(if end > start {
        Some(state.cursor.saturating_sub(start).min(end - start - 1))
    } else {
        None
    });
    frame.render_stateful_widget(list, chunks[1], &mut state.list_state);

    let keys = if state.confirm_clean {
        "y/Enter confirm clean   n/Esc cancel"
    } else if state.show_help {
        "? or Esc close help"
    } else {
        "j/k move  Space toggle  a/n all/none  Enter open  Backspace up  o reveal  c clean  ? help  q quit"
    };
    let status = Paragraph::new(Line::from(state.status.clone().unwrap_or_default()))
        .style(Style::default().fg(Color::Yellow));
    frame.render_widget(status, chunks[2]);
    let footer = Paragraph::new(Line::from(keys))
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title("Keys"));
    frame.render_widget(footer, chunks[3]);

    if state.confirm_clean {
        let count = ReviewState::selected_leaf_count(roots);
        let has_permanent = roots
            .iter()
            .any(|r| node_has_selected_permanent_delete(r, move_to_trash_default));
        let has_external = roots.iter().any(node_has_selected_external_command);
        let verb = if has_permanent {
            "Permanently delete"
        } else if has_external {
            "Clean/modify"
        } else {
            "Move to Trash"
        };
        let text = format!(
            "{verb} {} selected item(s) ({})?\n\nPress y/Enter to confirm, n/Esc to cancel",
            count,
            format_bytes(total_selected)
        );
        draw_modal(frame, area, "Confirm Clean", &text);
    } else if state.show_help {
        let text = help_text(
            "nocruft Review Help",
            &[
                "↑/↓ or j/k       move selection",
                "Space            toggle current item/group",
                "a / n            select all / deselect all",
                "Enter, → or l    open group",
                "←, Backspace, h  go up",
                "Esc              go up, or quit at top level",
                "o                reveal in Finder",
                "c                clean selected items (asks to confirm)",
                "q or Ctrl+C      quit without cleaning",
            ],
        );
        draw_modal(frame, area, "Help", &text);
    }
}

/// Interactive tree reviewer for `clean` / `purge` / `folders delete`.
fn node_has_selected_permanent_delete(node: &ScanNode, move_to_trash_default: bool) -> bool {
    if node.children.is_empty() {
        if !node.can_be_selected
            || node.selected != crate::core::SelectionState::Selected
            || node.removal_action != crate::core::RemovalAction::DeletePermanent
        {
            return false;
        }
        !move_to_trash_default
            || node
                .path
                .as_deref()
                .is_some_and(crate::fs_guard::is_already_in_trash)
    } else {
        node.children
            .iter()
            .any(|c| node_has_selected_permanent_delete(c, move_to_trash_default))
    }
}

fn node_has_selected_external_command(node: &ScanNode) -> bool {
    if node.children.is_empty() {
        node.can_be_selected
            && node.selected == crate::core::SelectionState::Selected
            && node.removal_action == crate::core::RemovalAction::ExternalCommand
    } else {
        node.children.iter().any(node_has_selected_external_command)
    }
}

/// Returns `true` if the user confirmed cleanup, `false` if cancelled.
pub fn run_interactive_review(
    roots: &mut [ScanNode],
    move_to_trash_default: bool,
) -> io::Result<bool> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || roots.is_empty() {
        return Ok(false);
    }
    let mut session = TuiSession::enter()?;
    let mut state = ReviewState::default();
    loop {
        if TERMINATE.load(Ordering::Relaxed) {
            return Ok(false);
        }
        state.clamp_cursor(roots);
        session.draw(|frame| draw_review_with_mode(frame, roots, &mut state, move_to_trash_default))?;
        let Some(key) = read_key_event()? else {
            continue;
        };
        match state.handle_key(key, roots) {
            ReviewOutcome::Continue => {}
            ReviewOutcome::Clean => return Ok(true),
            ReviewOutcome::Quit => return Ok(false),
        }
    }
}

#[derive(Clone)]
struct DeleteTarget {
    path: std::path::PathBuf,
    bytes: u64,
    breadcrumb: Vec<usize>,
    index: usize,
}

#[derive(Default)]
struct SpaceLensState {
    breadcrumb: Vec<usize>,
    cursor: usize,
    confirm_delete: Option<DeleteTarget>,
    show_help: bool,
    status: Option<String>,
    list_state: ListState,
}

#[derive(Debug, PartialEq, Eq)]
enum SpaceLensOutcome {
    Continue,
    Quit,
}

impl SpaceLensState {
    fn current_node<'a>(&self, root: &'a SpaceLensNode) -> &'a SpaceLensNode {
        let mut cur = root;
        for &idx in &self.breadcrumb {
            if let Some(child) = cur.children.get(idx) {
                cur = child;
            } else {
                break;
            }
        }
        cur
    }

    fn clamp_cursor(&mut self, root: &SpaceLensNode) {
        let len = self.current_node(root).children.len();
        if len == 0 {
            self.cursor = 0;
        } else if self.cursor >= len {
            self.cursor = len - 1;
        }
    }

    fn move_up(&mut self, root: &SpaceLensNode) {
        self.cursor = self.cursor.saturating_sub(1);
        self.clamp_cursor(root);
    }

    fn move_down(&mut self, root: &SpaceLensNode) {
        let len = self.current_node(root).children.len();
        if self.cursor + 1 < len {
            self.cursor += 1;
        }
    }

    fn enter_current(&mut self, root: &SpaceLensNode) {
        let can_enter = self
            .current_node(root)
            .children
            .get(self.cursor)
            .is_some_and(|child| child.is_dir && !child.children.is_empty());
        if can_enter {
            self.breadcrumb.push(self.cursor);
            self.cursor = 0;
        }
    }

    fn back(&mut self) -> bool {
        if let Some(prev) = self.breadcrumb.pop() {
            self.cursor = prev;
            true
        } else {
            false
        }
    }

    fn request_delete(&mut self, root: &SpaceLensNode) {
        if let Some(child) = self.current_node(root).children.get(self.cursor) {
            self.confirm_delete = Some(DeleteTarget {
                path: child.path.clone(),
                bytes: child.size_bytes,
                breadcrumb: self.breadcrumb.clone(),
                index: self.cursor,
            });
        }
    }

    fn handle_key(
        &mut self,
        key: KeyEvent,
        root: &mut SpaceLensNode,
        dry_run: bool,
        ignore: &crate::kb::IgnoreMatcher,
    ) -> SpaceLensOutcome {
        self.clamp_cursor(root);
        if is_ctrl_c(&key) {
            return SpaceLensOutcome::Quit;
        }
        if let Some(target) = self.confirm_delete.take() {
            match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') | KeyCode::Enter => {
                    self.status = Some(delete_space_lens_target(&target, root, dry_run, ignore));
                    self.clamp_cursor(root);
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc | KeyCode::Char('q') => {
                    self.status = Some("Delete cancelled".into());
                }
                _ => {
                    self.confirm_delete = Some(target);
                }
            }
            return SpaceLensOutcome::Continue;
        }
        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q')
            ) {
                self.show_help = false;
            }
            return SpaceLensOutcome::Continue;
        }

        self.status = None;
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.move_up(root),
            KeyCode::Down | KeyCode::Char('j') => self.move_down(root),
            KeyCode::PageUp => {
                self.cursor = self.cursor.saturating_sub(10);
                self.clamp_cursor(root);
            }
            KeyCode::PageDown => {
                let len = self.current_node(root).children.len();
                if len > 0 {
                    self.cursor = (self.cursor + 10).min(len - 1);
                }
            }
            KeyCode::Home => {
                self.cursor = 0;
            }
            KeyCode::End => {
                let len = self.current_node(root).children.len();
                self.cursor = len.saturating_sub(1);
            }
            KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => self.enter_current(root),
            KeyCode::Left | KeyCode::Backspace | KeyCode::Char('h') => {
                self.back();
            }
            KeyCode::Esc => {
                if !self.back() {
                    return SpaceLensOutcome::Quit;
                }
            }
            KeyCode::Char('d') | KeyCode::Char('D') => self.request_delete(root),
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Char('q') | KeyCode::Char('Q') => return SpaceLensOutcome::Quit,
            _ => {}
        }
        SpaceLensOutcome::Continue
    }
}

fn delete_space_lens_target(
    target: &DeleteTarget,
    root: &mut SpaceLensNode,
    dry_run: bool,
    ignore: &crate::kb::IgnoreMatcher,
) -> String {
    let protected = crate::fs_guard::ProtectedFolderSet::for_home(&crate::core::home_dir());
    let remover = crate::fs_guard::SafeRemover::with_protected(protected, dry_run);
    let name = target
        .path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("item");
    if ignore.is_ignored(&target.path, Some("space_lens"))
        || ignore.contains_ignored(&target.path, Some("space_lens"))
    {
        return format!("Couldn't move to Trash: {name} is in your ignore list");
    }
    if crate::fs_guard::is_already_in_trash(&target.path) {
        return format!(
            "Couldn't move to Trash: {name} is already in Trash (use `nocruft clean trash` to empty)"
        );
    }
    match remover.move_to_trash(&target.path) {
        Ok(_dest) => {
            if dry_run {
                format!("dry-run: would move {name} to Trash")
            } else {
                remove_space_lens_child(root, &target.breadcrumb, target.index);
                format!("Moved {name} to Trash")
            }
        }
        Err(crate::core::NocruftError::Protected(m)) => {
            format!("Couldn't move to Trash: system item cannot be removed ({m})")
        }
        Err(crate::core::NocruftError::SymlinkEscape(m)) => format!("Couldn't move to Trash: {m}"),
        Err(crate::core::NocruftError::Io(e))
            if e.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            format!("Couldn't move to Trash: {e} (these files need Full Disk Access)")
        }
        Err(e) => format!("Couldn't move to Trash: {e}"),
    }
}

fn draw_spacelens(frame: &mut Frame, root: &SpaceLensNode, state: &mut SpaceLensState) {
    let area = frame.area();
    let chunks = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(5),
    ])
    .split(area);
    let cur = state.current_node(root);

    let warning = if cur.permission_denied_count > 0 {
        format!(
            "  {} folder(s) unreadable — grant Full Disk Access",
            cur.permission_denied_count
        )
    } else {
        String::new()
    };
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " Space Lens",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            "  {}  ({})",
            cur.path.display(),
            format_bytes(cur.size_bytes)
        )),
        Span::styled(warning, Style::default().fg(Color::Yellow)),
    ]))
    .block(Block::default().borders(Borders::ALL).title("Space Lens"));
    frame.render_widget(header, chunks[0]);

    let parent_size = cur.size_bytes.max(1) as f64;
    let (start, end) = list_window(cur.children.len(), state.cursor);
    let items: Vec<ListItem> = cur.children[start..end]
        .iter()
        .map(|child| {
            let pct = (child.size_bytes as f64 / parent_size) * 100.0;
            let bar_len = ((pct / 100.0) * 16.0).round().clamp(0.0, 16.0) as usize;
            let bar = format!(
                "{}{}",
                "█".repeat(bar_len),
                "░".repeat(16usize.saturating_sub(bar_len))
            );
            let kind = if child.is_dir { "/" } else { "" };
            let name = truncate(&format!("{}{}", child.name, kind), 32);
            ListItem::new(Line::from(format!(
                "{name:<32} {:>10} {:>5.1}%  {bar}",
                format_bytes(child.size_bytes),
                pct
            )))
        })
        .collect();
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(items_title(
            cur.children.len(),
            start,
            end,
        )))
        .highlight_symbol("> ")
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );
    state.list_state.select(if end > start {
        Some(state.cursor.saturating_sub(start).min(end - start - 1))
    } else {
        None
    });
    frame.render_stateful_widget(list, chunks[1], &mut state.list_state);

    let keys = if state.confirm_delete.is_some() {
        "y/Enter confirm delete   n/Esc cancel"
    } else if state.show_help {
        "? or Esc close help"
    } else {
        "j/k move  Enter open  Backspace up  d delete  ? help  q quit"
    };
    let status = Paragraph::new(Line::from(state.status.clone().unwrap_or_default()))
        .style(Style::default().fg(Color::Yellow));
    frame.render_widget(status, chunks[2]);
    let footer = Paragraph::new(Line::from(keys))
        .wrap(Wrap { trim: true })
        .block(Block::default().borders(Borders::ALL).title("Keys"));
    frame.render_widget(footer, chunks[3]);

    if let Some(target) = &state.confirm_delete {
        let text = format!(
            "Move {} ({}) to Trash?\n\nPress y/Enter to confirm, n/Esc to cancel\nSystem/protected items cannot be removed.",
            target.path.display(),
            format_bytes(target.bytes)
        );
        draw_modal(frame, area, "Confirm Move to Trash", &text);
    } else if state.show_help {
        let text = help_text(
            "Space Lens Help",
            &[
                "↑/↓ or j/k       move selection",
                "Enter, → or l    open folder",
                "←, Backspace, h  go up",
                "Esc              go up, or quit at top level",
                "d                move selected item to Trash (asks to confirm)",
                "q or Ctrl+C      quit",
            ],
        );
        draw_modal(frame, area, "Help", &text);
    }
}

/// Interactive Space Lens browser (`nocruft analyze [path]`).
/// Supports moving items to Trash with confirmation and re-validation (`d`).
pub fn run_spacelens_tui(
    root: &mut SpaceLensNode,
    dry_run: bool,
    ignore: &crate::kb::IgnoreMatcher,
) -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Ok(());
    }
    let mut session = TuiSession::enter()?;
    let mut state = SpaceLensState::default();
    loop {
        if TERMINATE.load(Ordering::Relaxed) {
            break;
        }
        state.clamp_cursor(root);
        session.draw(|frame| draw_spacelens(frame, root, &mut state))?;
        let Some(key) = read_key_event()? else {
            continue;
        };
        if state.handle_key(key, root, dry_run, ignore) == SpaceLensOutcome::Quit {
            break;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct SpaceLensAggregates {
    size_bytes: u64,
    logical_bytes: u64,
    leaves_count: u64,
    cloud_evicted_count: u64,
    permission_denied_count: u64,
}

fn remove_space_lens_child(root: &mut SpaceLensNode, path: &[usize], idx: usize) {
    fn remove_at(node: &mut SpaceLensNode, path: &[usize], idx: usize) -> Option<SpaceLensAggregates> {
        if let Some((&first, rest)) = path.split_first() {
            return node
                .children
                .get_mut(first)
                .and_then(|c| remove_at(c, rest, idx));
        }
        if idx < node.children.len() {
            let removed = node.children.remove(idx);
            Some(SpaceLensAggregates {
                size_bytes: removed.size_bytes,
                logical_bytes: removed.logical_bytes,
                leaves_count: removed.leaves_count,
                cloud_evicted_count: removed.cloud_evicted_count,
                permission_denied_count: removed.permission_denied_count,
            })
        } else {
            None
        }
    }
    fn subtract(node: &mut SpaceLensNode, path: &[usize], delta: SpaceLensAggregates) {
        node.size_bytes = node.size_bytes.saturating_sub(delta.size_bytes);
        node.logical_bytes = node.logical_bytes.saturating_sub(delta.logical_bytes);
        node.leaves_count = node.leaves_count.saturating_sub(delta.leaves_count);
        node.cloud_evicted_count = node
            .cloud_evicted_count
            .saturating_sub(delta.cloud_evicted_count);
        node.permission_denied_count = node
            .permission_denied_count
            .saturating_sub(delta.permission_denied_count);
        if let Some((&first, rest)) = path.split_first()
            && let Some(child) = node.children.get_mut(first)
        {
            subtract(child, rest, delta);
        }
    }
    if let Some(delta) = remove_at(root, path, idx) {
        subtract(root, path, delta);
    }
}

/// Optional terminal cat animation easter egg.
pub fn run_cat_animation() {
    let frames = [
        r#"  /\___/\  (purr...)"#,
        r#" (=^･ω･^=)  cleaning dust..."#,
        r#" (=^･ｪ･^=)ﾉ  all clean!"#,
    ];
    for frame in frames {
        println!("{frame}");
        std::thread::sleep(std::time::Duration::from_millis(220));
    }
}

fn has_unselected_toggleable_leaf(node: &ScanNode) -> bool {
    if node.children.is_empty() {
        return node.can_be_selected
            && node.removal_action != crate::core::RemovalAction::ManualOnly
            && node.selected != SelectionState::Selected;
    }
    node.children.iter().any(has_unselected_toggleable_leaf)
}

fn toggle_node_tree(node: &mut ScanNode, select: bool) {
    if node.children.is_empty() {
        if node.can_be_selected
            && node.removal_action != crate::core::RemovalAction::ManualOnly
        {
            node.selected = if select {
                SelectionState::Selected
            } else {
                SelectionState::Deselected
            };
        }
        return;
    }
    for c in &mut node.children {
        toggle_node_tree(c, select);
    }
}

fn deselect_tree(node: &mut ScanNode) {
    if node.children.is_empty() {
        if node.can_be_selected
            && node.removal_action != crate::core::RemovalAction::ManualOnly
        {
            node.selected = SelectionState::Deselected;
        }
        return;
    }
    for child in &mut node.children {
        deselect_tree(child);
    }
}

fn recompute_all(roots: &mut [ScanNode]) {
    for r in roots {
        r.recompute();
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{head}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::ScanCategory;
    use std::path::PathBuf;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn review_roots() -> Vec<ScanNode> {
        let leaf_a = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "a.cache",
            PathBuf::from("/tmp/a.cache"),
            10,
            false,
        );
        let leaf_b = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "b.cache",
            PathBuf::from("/tmp/b.cache"),
            20,
            true,
        );
        let mut group = ScanNode::leaf(
            ScanCategory::SystemJunk,
            "user_caches",
            "User Cache Files",
            PathBuf::from("group://system_junk/user_caches"),
            0,
            true,
        );
        group.path = None;
        group.children = vec![leaf_a, leaf_b];
        group.recompute();
        vec![group]
    }

    #[test]
    fn review_navigation_selection_and_confirm() {
        let mut roots = review_roots();
        let mut state = ReviewState::default();

        // Enter the group, move to the second (selected) leaf.
        assert_eq!(
            state.handle_key(key(KeyCode::Enter), &mut roots),
            ReviewOutcome::Continue
        );
        assert_eq!(state.breadcrumb, vec![0]);
        assert_eq!(
            state.handle_key(key(KeyCode::Down), &mut roots),
            ReviewOutcome::Continue
        );
        assert_eq!(state.cursor, 1);

        // Toggle second leaf off, then back on.
        state.handle_key(key(KeyCode::Char(' ')), &mut roots);
        assert_eq!(roots[0].children[1].selected, SelectionState::Deselected);
        state.handle_key(key(KeyCode::Char(' ')), &mut roots);
        assert_eq!(roots[0].children[1].selected, SelectionState::Selected);

        // Select all / deselect all.
        state.handle_key(key(KeyCode::Char('a')), &mut roots);
        assert_eq!(ReviewState::selected_leaf_count(&roots), 2);
        state.handle_key(key(KeyCode::Char('n')), &mut roots);
        assert_eq!(ReviewState::selected_leaf_count(&roots), 0);

        // Back out; Esc at top level quits.
        state.handle_key(key(KeyCode::Esc), &mut roots);
        assert!(state.breadcrumb.is_empty());
        assert_eq!(
            state.handle_key(key(KeyCode::Esc), &mut roots),
            ReviewOutcome::Quit
        );
    }

    #[test]
    fn review_clean_requires_confirmation() {
        let mut roots = review_roots();
        let mut state = ReviewState::default();
        state.handle_key(key(KeyCode::Char('c')), &mut roots);
        assert!(state.confirm_clean);
        assert_eq!(
            state.handle_key(key(KeyCode::Char('n')), &mut roots),
            ReviewOutcome::Continue
        );
        assert!(!state.confirm_clean);

        state.handle_key(key(KeyCode::Char('c')), &mut roots);
        assert_eq!(
            state.handle_key(key(KeyCode::Char('y')), &mut roots),
            ReviewOutcome::Clean
        );
    }

    fn spacelens_root() -> SpaceLensNode {
        let file = SpaceLensNode {
            name: "a.bin".into(),
            path: PathBuf::from("/tmp/a.bin"),
            is_dir: false,
            size_bytes: 100,
            logical_bytes: 100,
            leaves_count: 1,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: Vec::new(),
        };
        SpaceLensNode {
            name: "root".into(),
            path: PathBuf::from("/tmp"),
            is_dir: true,
            size_bytes: 100,
            logical_bytes: 100,
            leaves_count: 1,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: vec![file],
        }
    }

    #[test]
    fn spacelens_delete_confirm_and_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let target_path = dir.path().join("a.bin");
        std::fs::write(&target_path, vec![0u8; 100]).unwrap();
        let file = SpaceLensNode {
            name: "a.bin".into(),
            path: target_path.clone(),
            is_dir: false,
            size_bytes: 100,
            logical_bytes: 100,
            leaves_count: 1,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: Vec::new(),
        };
        let mut root = SpaceLensNode {
            name: "root".into(),
            path: dir.path().to_path_buf(),
            is_dir: true,
            size_bytes: 100,
            logical_bytes: 100,
            leaves_count: 1,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: vec![file],
        };
        let mut state = SpaceLensState::default();
        let ignore = crate::kb::IgnoreMatcher::default();
        state.handle_key(key(KeyCode::Char('d')), &mut root, true, &ignore);
        assert!(state.confirm_delete.is_some());
        state.handle_key(key(KeyCode::Char('n')), &mut root, true, &ignore);
        assert!(state.confirm_delete.is_none());
        assert!(state.status.as_deref().unwrap_or("").contains("cancelled"));

        state.handle_key(key(KeyCode::Char('d')), &mut root, true, &ignore);
        state.handle_key(key(KeyCode::Char('y')), &mut root, true, &ignore);
        assert!(state.confirm_delete.is_none());
        assert!(
            state.status.as_deref().unwrap_or("").contains("dry-run"),
            "status={:?}",
            state.status
        );
        assert!(target_path.exists());
        assert_eq!(root.children.len(), 1);

        let trash_target = DeleteTarget {
            breadcrumb: Vec::new(),
            index: 0,
            path: crate::core::home_dir().join(".Trash/old.zip"),
            bytes: 100,
        };
        let msg = delete_space_lens_target(&trash_target, &mut root, false, &ignore);
        assert!(msg.contains("already in Trash"), "msg={msg}");

        let ignored = crate::kb::IgnoreMatcher::new(vec![crate::kb::IgnoreRule {
            id: 1,
            path: target_path.clone(),
            scope: "all".into(),
            rule_type: "path".into(),
            created_at: 0,
        }]);
        let ig_target = DeleteTarget {
            breadcrumb: Vec::new(),
            index: 0,
            path: target_path.clone(),
            bytes: 100,
        };
        let ig_msg = delete_space_lens_target(&ig_target, &mut root, false, &ignored);
        assert!(ig_msg.contains("ignore list"), "msg={ig_msg}");
        assert!(target_path.exists());
    }

    #[test]
    fn spacelens_navigation_and_quit() {
        let mut root = spacelens_root();
        let mut state = SpaceLensState::default();
        let ignore = crate::kb::IgnoreMatcher::default();
        assert_eq!(
            state.handle_key(key(KeyCode::Down), &mut root, false, &ignore),
            SpaceLensOutcome::Continue
        );
        assert_eq!(state.cursor, 0);
        assert_eq!(
            state.handle_key(key(KeyCode::Char('q')), &mut root, false, &ignore),
            SpaceLensOutcome::Quit
        );
    }

    #[test]
    fn renders_small_terminals_without_panicking() {
        use ratatui::backend::TestBackend;
        let roots = review_roots();
        let mut review = ReviewState::default();
        let mut terminal = Terminal::new(TestBackend::new(20, 5)).unwrap();
        terminal
            .draw(|frame| draw_review(frame, &roots, &mut review))
            .unwrap();

        let root = spacelens_root();
        let mut lens = SpaceLensState::default();
        let mut terminal = Terminal::new(TestBackend::new(20, 5)).unwrap();
        terminal
            .draw(|frame| draw_spacelens(frame, &root, &mut lens))
            .unwrap();
    }

    #[test]
    fn list_window_centers_and_bounds() {
        assert_eq!(list_window(10, 5), (0, 10));
        assert_eq!(list_window(1000, 0), (0, 200));
        assert_eq!(list_window(1000, 500), (400, 600));
        assert_eq!(list_window(1000, 999), (800, 1000));
    }

    #[test]
    fn footer_shows_status_on_narrow_terminals() {
        use ratatui::backend::TestBackend;
        let roots = review_roots();
        let root = spacelens_root();
        for (width, height) in [(80, 24), (40, 15)] {
            let mut review = ReviewState {
                status: Some("Clean cancelled".into()),
                ..Default::default()
            };
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal
                .draw(|frame| draw_review(frame, &roots, &mut review))
                .unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(
                text.contains("Clean cancelled"),
                "review {width}x{height} buffer={text}"
            );

            let mut lens = SpaceLensState {
                status: Some("Delete cancelled".into()),
                ..Default::default()
            };
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal
                .draw(|frame| draw_spacelens(frame, &root, &mut lens))
                .unwrap();
            let text: String = terminal
                .backend()
                .buffer()
                .content()
                .iter()
                .map(|cell| cell.symbol())
                .collect();
            assert!(
                text.contains("Delete cancelled"),
                "spacelens {width}x{height} buffer={text}"
            );
        }
    }

    #[test]
    fn remove_space_lens_child_updates_all_ancestor_aggregates() {
        let doomed = SpaceLensNode {
            name: "doomed".into(),
            path: PathBuf::from("/tmp/sub/doomed"),
            is_dir: true,
            size_bytes: 4096,
            logical_bytes: 1234,
            leaves_count: 3,
            cloud_evicted_count: 2,
            permission_denied_count: 1,
            children: Vec::new(),
        };
        let keep = SpaceLensNode {
            name: "keep".into(),
            path: PathBuf::from("/tmp/sub/keep"),
            is_dir: false,
            size_bytes: 8192,
            logical_bytes: 5000,
            leaves_count: 1,
            cloud_evicted_count: 0,
            permission_denied_count: 0,
            children: Vec::new(),
        };
        let sub = SpaceLensNode {
            name: "sub".into(),
            path: PathBuf::from("/tmp/sub"),
            is_dir: true,
            size_bytes: 12288,
            logical_bytes: 6234,
            leaves_count: 4,
            cloud_evicted_count: 2,
            permission_denied_count: 1,
            children: vec![doomed, keep],
        };
        let mut root = SpaceLensNode {
            name: "root".into(),
            path: PathBuf::from("/tmp"),
            is_dir: true,
            size_bytes: 12288,
            logical_bytes: 6234,
            leaves_count: 4,
            cloud_evicted_count: 2,
            permission_denied_count: 1,
            children: vec![sub],
        };

        remove_space_lens_child(&mut root, &[0], 0);
        for node in [&root, &root.children[0]] {
            assert_eq!(node.size_bytes, 8192);
            assert_eq!(node.logical_bytes, 5000);
            assert_eq!(node.leaves_count, 1);
            assert_eq!(node.cloud_evicted_count, 0);
            assert_eq!(node.permission_denied_count, 0);
        }
        assert_eq!(root.children[0].children.len(), 1);
        assert_eq!(root.children[0].children[0].name, "keep");
    }

    #[test]
    fn toggle_current_turns_off_mixed_group_with_only_manual_unselected() {
        let mut trash_leaf = ScanNode::leaf(
            ScanCategory::Applications,
            "apps",
            "auto",
            PathBuf::from("/tmp/auto"),
            10,
            true,
        );
        trash_leaf.selected = SelectionState::Selected;
        let mut manual_leaf = ScanNode::leaf(
            ScanCategory::Applications,
            "apps",
            "manual",
            PathBuf::from("/tmp/manual"),
            20,
            false,
        );
        manual_leaf.removal_action = crate::core::RemovalAction::ManualOnly;
        let mut grp = ScanNode::leaf(
            ScanCategory::Applications,
            "apps",
            "group",
            PathBuf::from("group://apps"),
            0,
            false,
        );
        grp.children = vec![trash_leaf, manual_leaf];
        grp.recompute();
        assert_eq!(grp.selected, SelectionState::Mixed);

        let mut roots = vec![grp];
        let mut state = ReviewState::default();
        state.toggle_current(&mut roots);
        assert_eq!(roots[0].children[0].selected, SelectionState::Deselected);
        assert_eq!(roots[0].children[1].selected, SelectionState::Deselected);
    }
}

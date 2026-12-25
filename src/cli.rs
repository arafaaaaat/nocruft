use crate::agent::{AgentRequest, DEFAULT_AGENT_SOCKET, call_agent};
use crate::apps::{
    ArchSupport, check_sparkle_updates, scan_app_leftovers, scan_installed_apps, scan_installers,
    uninstall_or_reset_app,
};
use crate::core::{
    DeletionOutcome, RemovalAction, ScanCategory, ScanNode, ScanSession, expand_tilde_path,
    format_bytes,
};
use crate::folder_intel::{
    FolderIntelDb, build_folder_index, find_dormant_space, get_app_footprint, get_mac_profile,
    get_recent_changes, scan_local_cloud_roots, watch_fsevents,
};
use crate::fs_guard::{SafeRemover, measure_path_with_progress, validate_removable};
use crate::kb::StateDb;
use crate::mcp::run_stdio_server;
use crate::optimize::{
    MaintenanceTask, free_purgeable_space, free_up_ram, get_disk_space, list_performance_items,
    remove_background_item, run_maintenance_task,
};
use crate::organize::{
    scan_duplicates, scan_duplicates_with_progress, scan_large_and_old_files, scan_similar_images,
};
use crate::privacy::{clean_privacy_item, scan_browser_privacy};
use crate::protection::{
    MalwareRuleset, MalwareScanConfig, MalwareScanMode, default_open_ruleset,
    scan_malware_with_config,
};
use crate::scanners::dev_ai::{scan_ai_junk, scan_developer_junk, scan_local_models};
use crate::scanners::junk::scan_system_junk;
use crate::scanners::purge::scan_project_artifacts;
use crate::scanners::trash_mail_downloads::{
    scan_downloads, scan_mail_attachments, scan_trash_bins,
};
use crate::scanners::{ScanContext, execute_session_cleanup};
use crate::spacelens::scan_spacelens_with_progress;
use crate::tui::{run_cat_animation, run_interactive_review, run_spacelens_tui};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn parse_positive_finite_f64(s: &str) -> std::result::Result<f64, String> {
    let v = s
        .parse::<f64>()
        .map_err(|_| format!("invalid number: {s}"))?;
    if !v.is_finite() || v <= 0.0 {
        return Err(format!("must be a finite number > 0: {s}"));
    }
    Ok(v)
}

#[derive(Clone, Copy, ValueEnum)]
pub enum RuleFeedKind {
    /// YARA rules merged into custom_yara.json.
    Yara,
    /// Malware ruleset JSON (verified unless --allow-unsigned).
    Malware,
    /// Cleanup/KB rules JSON override.
    Kb,
}

#[derive(Parser)]
#[command(
    name = "nocruft",
    version,
    about = "Fast, safe macOS system cleaner, malware scanner, and storage analyzer.",
    after_help = "Examples:\n  \
  nocruft --dry-run smart-care\n  \
  nocruft --dry-run purge ~/Developer\n  \
  nocruft --json protection ~/Downloads\n  \
  nocruft rules sync"
)]
pub struct Cli {
    /// Preview actions without deleting or modifying files.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub dry_run: bool,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true, help_heading = "Global Options")]
    pub json: bool,

    /// Optional nocruft-agent Unix socket path for privileged operations.
    #[arg(
        long,
        global = true,
        value_name = "SOCKET",
        help_heading = "Global Options"
    )]
    pub agent_sock: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scan and review junk on your Mac.
    Clean(CleanArgs),
    /// Scan and review development build artifacts.
    Purge {
        /// Skip the review step and clean preselected items without confirmation.
        #[arg(long)]
        force: bool,
        /// Folder to scan for dev artifacts (defaults to common developer locations).
        path: Option<PathBuf>,
    },
    /// Visualize and explore disk usage (defaults to startup disk).
    Analyze {
        /// Folder to analyze (defaults to `/`).
        path: Option<PathBuf>,
    },
    /// Run maintenance tasks, free RAM, or reclaim purgeable disk space.
    Optimize(OptimizeArgs),
    /// Manage the ignore list — paths that clean and purge skip.
    Ignore(IgnoreArgs),
    /// Manage CLI preferences.
    Config(ConfigArgs),
    /// Summon a friend.
    Cat,

    // --- Full nocruft Subcommands ---
    /// Run unified Smart Care scan across junk, protection, performance, updates, and clutter.
    SmartCare {
        /// Skip the review step and clean preselected items without confirmation.
        #[arg(long)]
        force: bool,
    },
    /// Uninstall or reset apps, inspect leftovers, 32-bit apps, installers, and updates.
    Apps(AppsArgs),
    /// Find duplicate files, similar images, and large or old files.
    Clutter(ClutterArgs),
    /// Browser privacy scanner and cleaner (Safari, Chrome/Chromium, Firefox).
    Privacy(PrivacyArgs),
    /// Scan files for malware, adware, and persistence threats.
    Protection(ProtectionArgs),
    /// Inspect/manage login & background items and run maintenance tasks.
    Performance(PerfArgs),
    /// Folder intelligence and local cloud storage analysis.
    Folders(FoldersArgs),
    /// Run the 24-tool nocruft MCP server over stdio.
    Mcp {
        /// Serve MCP requests over stdio.
        #[arg(
            long,
            default_value_t = true,
            num_args = 0..=1,
            default_missing_value = "true"
        )]
        stdio: bool,
    },
    /// View, acknowledge, or clear alerts recorded by nocruft-monitor.
    Alerts(AlertsArgs),
    /// Manage, validate, import, sign, sync, and update rule packs.
    Rules(RulesArgs),
}

#[derive(Args)]
pub struct RulesArgs {
    #[command(subcommand)]
    pub action: RulesAction,
}

#[derive(Subcommand)]
pub enum RulesAction {
    /// Show active KB, malware DB, custom YARA, and signing key status.
    Status,
    /// Validate a .yar/.yara file, KB JSON, or rule pack JSON/.json.gz.
    Validate {
        /// Path to a .yar/.yara file, KB JSON, or rule pack JSON/.json.gz.
        path: PathBuf,
        /// Accept unsigned malware rules JSON without failing signature verification.
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// Validate and merge .yar/.yara files into ~/.config/nocruft/rules/custom_yara.json.
    ImportYara {
        /// Path to a .yar/.yara file or directory containing them.
        path: PathBuf,
        /// YARA rule category namespace (macho, shell, python, java_script, perl, apple_script, plist, assets).
        #[arg(long, default_value = "macho")]
        category: String,
    },
    /// Download, validate, back up, and install public HTTPS rule/YARA feeds.
    Update {
        /// One or more HTTPS feed URLs.
        #[arg(long = "url", required = true, value_name = "URL")]
        urls: Vec<String>,
        /// Feed kind to install.
        #[arg(long, value_enum, default_value_t = RuleFeedKind::Yara)]
        kind: RuleFeedKind,
        /// YARA rule category namespace when --kind=yara.
        #[arg(long, default_value = "macho")]
        category: String,
        /// Accept unsigned malware JSON feeds when --kind=malware.
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// Generate a fresh ECDSA P-256 signing keypair for custom rule packs.
    Keygen {
        /// Output directory (defaults to ~/.config/nocruft/rules).
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
    },
    /// Sign a malware rules JSON file with your ECDSA P-256 private key PEM.
    Sign {
        /// Path to the rule pack JSON file to sign.
        path: PathBuf,
        /// Path to the ECDSA P-256 private key PEM file.
        #[arg(long, value_name = "PEM")]
        key: PathBuf,
    },
    /// Check or sync external GitHub rule feeds (Elastic, YARA Forge, Signature Base) with deduplication.
    Sync {
        /// Only check upstream versions without downloading or rewriting packs.
        #[arg(long)]
        check: bool,
        /// Rebuild packs even if upstream commit SHAs / release tag are unchanged.
        #[arg(long)]
        force: bool,
        /// Skip network check if last check was newer than N hours (e.g. 12 or 24).
        #[arg(long, value_parser = parse_positive_finite_f64)]
        interval_hours: Option<f64>,
    },
    /// Manage automatic background rule sync via per-user macOS LaunchAgent.
    Schedule {
        #[command(subcommand)]
        action: RulesScheduleAction,
    },
    /// Add, list, or remove custom GitHub repositories or local YARA files tracked by `rules sync`.
    Source {
        #[command(subcommand)]
        action: RulesSourceAction,
    },
}

#[derive(Subcommand)]
pub enum RulesSourceAction {
    /// Register a public GitHub repository (HTTPS) to sync and deduplicate automatically.
    AddGithub {
        /// HTTPS GitHub repository URL (e.g. https://github.com/org/repo).
        url: String,
        /// Short unique ID (defaults to repo name).
        #[arg(long)]
        id: Option<String>,
        /// Optional subdirectory inside the repo containing .yar/.yara files.
        #[arg(long)]
        subdir: Option<String>,
        /// Optional branch name (defaults to repository HEAD).
        #[arg(long)]
        branch: Option<String>,
        /// Disable strict macOS/cross-platform metadata filtering for this repo.
        #[arg(long)]
        all_os: bool,
    },
    /// Register a local .yar/.yara file or directory to sync and deduplicate automatically.
    AddFile {
        /// Local .yar/.yara file or directory path (no symlinks).
        path: PathBuf,
        /// Short unique ID (defaults to file/directory name).
        #[arg(long)]
        id: Option<String>,
        /// Optional YARA category override (macho, shell, python, java_script, apple_script, plist).
        #[arg(long)]
        category: Option<String>,
    },
    /// List registered custom GitHub and local YARA sources.
    List,
    /// Remove a custom source by ID.
    Remove {
        /// ID of the custom source to remove.
        id: String,
    },
}

#[derive(Subcommand)]
pub enum RulesScheduleAction {
    /// Install/reload the per-user LaunchAgent to check for rule updates automatically.
    Install {
        /// Hours between update checks (default: 12; use 24 for daily).
        #[arg(long, default_value_t = 12, value_parser = clap::value_parser!(u64).range(1..))]
        interval_hours: u64,
    },
    /// Unload and remove the automatic rule sync LaunchAgent.
    Uninstall,
    /// Show LaunchAgent status and last sync state.
    Status,
}

#[derive(Args)]
pub struct AlertsArgs {
    #[command(subcommand)]
    pub action: AlertsAction,
}

#[derive(Subcommand)]
pub enum AlertsAction {
    /// List security alerts (`--all` includes acknowledged).
    List {
        /// Include acknowledged alerts.
        #[arg(long)]
        all: bool,
    },
    /// Acknowledge all active alerts.
    Ack,
    /// Clear all alerts from SQLite history.
    Clear,
}

#[derive(Args)]
pub struct CleanArgs {
    /// Skip the review step and clean preselected items without confirmation.
    #[arg(long, global = true)]
    pub force: bool,
    #[command(subcommand)]
    pub target: Option<CleanTarget>,
}

#[derive(Subcommand)]
pub enum CleanTarget {
    /// Scan and review system junk only.
    Junk,
    /// Scan and review development junk only.
    Dev,
    /// Scan and review AI tool junk only.
    Ai,
    /// Scan and review items in trash bins only.
    Trash,
    /// Scan local AI model weights (unselected by default).
    Models,
    /// Scan Apple Mail attachments.
    Mail,
    /// Scan Safari/Chrome/Slack downloads.
    Downloads,
}

#[derive(Args)]
pub struct OptimizeArgs {
    #[command(subcommand)]
    pub target: Option<OptimizeTarget>,
}

#[derive(Subcommand)]
pub enum OptimizeTarget {
    /// Free up RAM using incompressible VM pressure.
    Ram,
    /// Free purgeable disk space via CoreServices recovery.
    Purgeable,
}

#[derive(Args)]
pub struct IgnoreArgs {
    #[command(subcommand)]
    pub action: IgnoreAction,
}

#[derive(Subcommand)]
pub enum IgnoreAction {
    /// Show ignored paths.
    List,
    /// Add a path to the ignore list.
    Add {
        /// Path to add to the ignore list.
        path: String,
    },
    /// Remove a path from the ignore list.
    Remove {
        /// Path to remove from the ignore list.
        path: String,
    },
}

#[derive(Args)]
pub struct ConfigArgs {
    /// Move removed items to Trash by default instead of deleting permanently.
    #[arg(long)]
    pub trash_default: Option<bool>,
    /// Run clean / purge without the review & confirmation step.
    #[arg(long)]
    pub run_without_confirmation: Option<bool>,
}

#[derive(Args)]
pub struct AppsArgs {
    #[command(subcommand)]
    pub action: AppsAction,
}

#[derive(Subcommand)]
pub enum AppsAction {
    /// List installed applications.
    List {
        /// Show only obsolete 32-bit applications.
        #[arg(long, conflicts_with = "only_intel")]
        only_32bit: bool,
        /// Show only Intel-only (x86_64) applications.
        #[arg(long)]
        only_intel: bool,
    },
    /// Scan for orphaned files left behind by uninstalled apps.
    Leftovers,
    /// Scan for unused app installers (.dmg, .pkg, archives).
    Installers,
    /// Check for available app updates via Sparkle appcasts.
    Updates {
        /// Query remote Sparkle feeds over the network.
        #[arg(long)]
        online: bool,
    },
    /// Uninstall or reset an installed application.
    Uninstall {
        /// Application name or bundle identifier.
        name: String,
        /// Reset app data while keeping the .app bundle.
        #[arg(long)]
        reset: bool,
        /// Execute uninstall or reset without preview-only guard.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Args)]
pub struct ClutterArgs {
    #[command(subcommand)]
    pub action: ClutterAction,
}

#[derive(Subcommand)]
pub enum ClutterAction {
    /// Find exact duplicate files.
    Duplicates {
        /// Directory to scan (defaults to ~/Downloads).
        path: Option<PathBuf>,
        /// Skip the review step and clean preselected duplicates.
        #[arg(long)]
        force: bool,
    },
    /// Find visually similar images.
    Similar {
        /// Directory to scan (defaults to ~/Pictures).
        path: Option<PathBuf>,
    },
    /// Find large and optionally old files.
    Large {
        /// Directory to scan (defaults to home directory).
        path: Option<PathBuf>,
        /// Minimum file size in MB.
        #[arg(long, default_value_t = 50)]
        min_mb: u64,
        /// Minimum age in days since last modification.
        #[arg(long)]
        min_days: Option<u64>,
    },
}

#[derive(Args)]
pub struct PrivacyArgs {
    /// Clear discovered browser privacy data instead of only listing it.
    #[arg(long)]
    pub clean: bool,
    /// Confirm clearing privacy data (required with --clean unless --dry-run).
    #[arg(long)]
    pub force: bool,
    /// Also clear saved passwords (excluded by default).
    #[arg(long)]
    pub include_passwords: bool,
    /// Also clear saved Wi-Fi networks (excluded by default).
    #[arg(long)]
    pub include_wifi: bool,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum MalwareModeArg {
    /// Fast scan focusing on high-risk files.
    Fast,
    /// Balanced default scan.
    Default,
    /// Targeted quick scan used by smart-care.
    Smart,
    /// Stricter background/real-time protection scan.
    Protected,
    /// Deepest scan mode.
    Paranoid,
}

#[derive(Args)]
pub struct ProtectionArgs {
    /// File or directory to scan (defaults to ~/Downloads).
    pub path: Option<PathBuf>,
    /// Path to a custom signed rule pack (.json or .json.gz).
    #[arg(long, value_name = "FILE")]
    pub rules: Option<PathBuf>,
    /// Scan thoroughness mode.
    #[arg(long, value_enum, default_value_t = MalwareModeArg::Default)]
    pub mode: MalwareModeArg,
    /// Scan inside supported archives.
    #[arg(long)]
    pub archive: bool,
    /// Include potentially unwanted applications (PUA).
    #[arg(long)]
    pub pua: bool,
    /// Skip the review step and clean preselected detections.
    #[arg(long)]
    pub force: bool,
    /// Accept a custom `--rules` pack without a valid ECDSA signature
    /// (unsigned/dev packs are rejected by default).
    #[arg(long)]
    pub allow_unsigned_rules: bool,
}

#[derive(Args)]
pub struct PerfArgs {
    #[command(subcommand)]
    pub action: PerfAction,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum MaintenanceArg {
    /// Flush the macOS DNS cache.
    FlushDns,
    /// Reclaim purgeable disk space.
    Purgeable,
    /// Rebuild the Spotlight index.
    Spotlight,
    /// Repair disk permissions.
    Permissions,
    /// Vacuum and speed up Apple Mail databases.
    Mail,
    /// Free up inactive RAM.
    Ram,
    /// Run macOS periodic maintenance scripts.
    Periodic,
    /// Thin local Time Machine APFS snapshots.
    Snapshots,
}

#[derive(Subcommand)]
pub enum PerfAction {
    /// List background, login, and launch items.
    List,
    /// Run a system maintenance task.
    Run {
        /// Maintenance task to execute.
        task: MaintenanceArg,
    },
    /// Disable or remove a background/login item.
    Remove {
        /// Identifier returned by `performance list`.
        id: String,
        /// Execute removal without preview-only guard.
        #[arg(long)]
        force: bool,
    },
    /// Ping a running nocruft-agent privileged daemon over its Unix domain socket.
    PingAgent,
}

#[derive(Args)]
pub struct FoldersArgs {
    #[command(subcommand)]
    pub action: FoldersAction,
}

#[derive(Subcommand)]
pub enum FoldersAction {
    /// Show storage profile summary for the home directory.
    Profile,
    /// Find large folders that have not been modified recently.
    Dormant {
        /// Minimum folder size in MB.
        #[arg(long, default_value_t = 50)]
        min_mb: u64,
        /// Review and move dormant folders to Trash.
        #[arg(long)]
        delete: bool,
        /// Skip the interactive review when used with --delete.
        #[arg(long, requires = "delete")]
        force: bool,
    },
    /// List folders with recent file changes.
    Recent {
        /// Lookback window in days.
        #[arg(long, default_value_t = 7)]
        days: u64,
    },
    /// Show disk footprint grouped by application.
    Footprint,
    /// Inspect local cloud storage provider roots.
    Cloud,
    /// Watch filesystem events for recent changes.
    Watch {
        /// Duration to watch in seconds.
        #[arg(long, default_value_t = 5.0, value_parser = parse_positive_finite_f64)]
        seconds: f64,
        /// Directory to watch (defaults to home directory).
        path: Option<PathBuf>,
    },
    /// Review and move one or more folders to Trash.
    Delete {
        /// One or more folders to move to Trash.
        #[arg(required = true, value_name = "PATH")]
        paths: Vec<PathBuf>,
        /// Skip the interactive review and move immediately.
        #[arg(long)]
        force: bool,
    },
}

/// Installs a live one-line progress reporter on stderr (TTY only).
/// Spinner/scan toolbar for CLI output.
fn install_progress(ctx: &mut ScanContext) {
    use std::io::Write;
    if !std::io::stderr().is_terminal() {
        return;
    }
    static FRAME: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    static WRITE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let cb = std::sync::Arc::new(|u: crate::core::ProgressUpdate| {
        let pct = (u.fraction * 100.0).round() as u32;
        let spin =
            ['|', '/', '-', '\\'][FRAME.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 4];
        let _guard = WRITE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut err = std::io::stderr();
        let _ = write!(
            err,
            "\r\x1b[2K  {spin} {}: {} ({}%)",
            u.phase, u.current_item, pct
        );
        let _ = err.flush();
    });
    ctx.progress = Some(cb);
}

/// Clears the progress line after a scan completes.
fn clear_progress_line() {
    use std::io::Write;
    if std::io::stderr().is_terminal() {
        let mut err = std::io::stderr();
        let _ = write!(err, "\r\x1b[2K");
        let _ = err.flush();
    }
}

pub fn execute_cli(cli: Cli) -> crate::core::Result<()> {
    let db = StateDb::open(&StateDb::default_path())?;
    let ignore = db.load_matcher()?;
    let prefs = db.load_preferences()?;
    let mut ctx = ScanContext::system_default(ignore);
    ctx.move_to_trash_default = prefs.move_to_trash_default;
    install_progress(&mut ctx);

    match cli.command {
        Commands::Cat => {
            run_cat_animation();
        }
        Commands::Ignore(ig) => match ig.action {
            IgnoreAction::List => {
                let rules = db.list_ignores()?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rules).unwrap());
                } else if rules.is_empty() {
                    println!("Ignore list is empty.");
                } else {
                    for r in rules {
                        println!("{}  [{}]", r.path.display(), r.scope);
                    }
                }
            }
            IgnoreAction::Add { path } => {
                let p = expand_tilde_path(Path::new(&path));
                let rule = db.add_ignore(&p, "all", "user")?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&rule).unwrap());
                } else {
                    println!("Added to ignore list: {}", rule.path.display());
                }
            }
            IgnoreAction::Remove { path } => {
                let p = expand_tilde_path(Path::new(&path));
                let removed = db.remove_ignore(&p)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "removed": removed,
                            "path": p
                        }))
                        .unwrap()
                    );
                } else if removed {
                    println!("Removed from ignore list: {}", p.display());
                } else {
                    println!("Path not found in ignore list: {}", p.display());
                }
            }
        },
        Commands::Config(cfg) => {
            let mut prefs = db.load_preferences()?;
            let any_flag = cfg.trash_default.is_some() || cfg.run_without_confirmation.is_some();
            if let Some(t) = cfg.trash_default {
                prefs.move_to_trash_default = t;
            }
            if let Some(r) = cfg.run_without_confirmation {
                prefs.run_without_confirmation = r;
            }
            if !any_flag && std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
                // Interactive Config flow: Run without confirmation / Ignore list
                prefs = interactive_config(&db, prefs)?;
            }
            db.save_preferences(&prefs)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&prefs).unwrap());
            } else {
                println!(
                    "move_to_trash_default: {}\nrun_without_confirmation: {}\nignore_list: {}",
                    prefs.move_to_trash_default,
                    prefs.run_without_confirmation,
                    db.list_ignores().map(|r| r.len()).unwrap_or(0),
                );
            }
        }
        Commands::Clean(c) => {
            let mut roots = Vec::new();
            match c.target {
                None => {
                    roots.extend(scan_system_junk(&ctx, None));
                    if let Some(g) = scan_developer_junk(&ctx) {
                        roots.push(g);
                    }
                    if let Some(g) = scan_ai_junk(&ctx) {
                        roots.push(g);
                    }
                    if let Some(g) = scan_trash_bins(&ctx) {
                        roots.push(g);
                    }
                    crate::scanners::dedup_roots_by_path(&mut roots);
                }
                Some(CleanTarget::Junk) => roots.extend(scan_system_junk(&ctx, None)),
                Some(CleanTarget::Dev) => {
                    if let Some(g) = scan_developer_junk(&ctx) {
                        roots.push(g);
                    }
                }
                Some(CleanTarget::Ai) => {
                    if let Some(g) = scan_ai_junk(&ctx) {
                        roots.push(g);
                    }
                }
                Some(CleanTarget::Trash) => {
                    if let Some(g) = scan_trash_bins(&ctx) {
                        roots.push(g);
                    }
                    crate::scanners::dedup_roots_by_path(&mut roots);
                }
                Some(CleanTarget::Models) => {
                    if let Some(mut g) = scan_local_models(&ctx) {
                        if c.force {
                            // `--force` on an explicitly opted-in group selects every item.
                            crate::core::select_all_selectable(&mut g);
                            g.recompute();
                        }
                        roots.push(g);
                    }
                }
                Some(CleanTarget::Mail) => {
                    if let Some(mut g) = scan_mail_attachments(&ctx) {
                        if c.force {
                            crate::core::select_all_selectable(&mut g);
                            g.recompute();
                        }
                        roots.push(g);
                    }
                }
                Some(CleanTarget::Downloads) => {
                    if let Some(mut g) = scan_downloads(&ctx) {
                        if c.force {
                            crate::core::select_all_selectable(&mut g);
                            g.recompute();
                        }
                        roots.push(g);
                    }
                }
            }
            let force = c.force || prefs.run_without_confirmation;
            handle_scan_and_clean(roots, force, cli.dry_run, cli.json, &ctx)?;
        }
        Commands::Purge { force, path } => {
            let roots: Vec<_> = scan_project_artifacts(&ctx, path.as_deref())
                .into_iter()
                .collect();
            let force = force || prefs.run_without_confirmation;
            handle_scan_and_clean(roots, force, cli.dry_run, cli.json, &ctx)?;
        }
        Commands::Analyze { path } => {
            // Real CLI default: the whole startup disk.
            let root_path = path.unwrap_or_else(|| std::path::PathBuf::from("/"));
            ctx.report_progress("Analyzing", &root_path.to_string_lossy(), 0.0);
            let mut tree = scan_spacelens_with_progress(
                &root_path,
                &ctx.cancel,
                Some(6),
                ctx.progress.as_ref(),
            );
            clear_progress_line();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&tree).unwrap());
            } else if std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
                run_spacelens_tui(&mut tree, cli.dry_run, &ctx.ignore)?;
            } else {
                println!(
                    "{}  ({})",
                    tree.path.display(),
                    format_bytes(tree.size_bytes)
                );
                for c in tree.children.iter().take(20) {
                    println!("  {:<35} {}", c.name, format_bytes(c.size_bytes));
                }
                if tree.permission_denied_count > 0 {
                    eprintln!(
                        "\n{} folder(s) could not be read — grant Full Disk Access to see their sizes.",
                        tree.permission_denied_count
                    );
                }
            }
        }
        Commands::Optimize(opt) => match opt.target {
            Some(OptimizeTarget::Ram) => {
                let res = free_up_ram(&ctx.cancel, None, cli.dry_run)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                } else {
                    println!(
                        "RAM Optimization complete: freed {}, free now {}",
                        format_bytes(res.freed_bytes),
                        format_bytes(res.after.free_bytes)
                    );
                }
            }
            Some(OptimizeTarget::Purgeable) => {
                let res = free_purgeable_space(std::path::Path::new("/"), cli.dry_run)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                } else {
                    println!(
                        "Available: {}, Purgeable: {}",
                        format_bytes(res.available_bytes),
                        format_bytes(res.purgeable_bytes)
                    );
                }
            }
            None => {
                let ram = free_up_ram(&ctx.cancel, None, cli.dry_run)?;
                let disk = match free_purgeable_space(std::path::Path::new("/"), cli.dry_run) {
                    Ok(d) => Some(d),
                    Err(e) => {
                        if !cli.json {
                            eprintln!("Purgeable space check skipped: {e}");
                        }
                        None
                    }
                };
                let dns = dispatch_maintenance(
                    MaintenanceTask::FlushDnsCache,
                    &ctx.home,
                    cli.dry_run,
                    cli.agent_sock.as_deref(),
                );
                let mail = dispatch_maintenance(
                    MaintenanceTask::SpeedUpMail,
                    &ctx.home,
                    cli.dry_run,
                    cli.agent_sock.as_deref(),
                );
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ram": ram,
                            "disk": disk,
                            "maintenance": [dns, mail]
                        }))
                        .unwrap()
                    );
                } else {
                    println!(
                        "Optimize complete: RAM freed {}, Disk available {}, DNS={}, Mail={}",
                        format_bytes(ram.freed_bytes),
                        disk.as_ref()
                            .map(|d| format_bytes(d.available_bytes))
                            .unwrap_or_else(|| "unavailable".into()),
                        dns.succeeded,
                        mail.succeeded
                    );
                }
            }
        },
        Commands::SmartCare { force } => {
            let mut roots = Vec::new();
            ctx.report_progress("Smart Care", "system junk", 0.1);
            roots.extend(scan_system_junk(&ctx, None));
            ctx.report_progress("Smart Care", "developer junk", 0.25);
            if let Some(g) = scan_developer_junk(&ctx) {
                roots.push(g);
            }
            ctx.report_progress("Smart Care", "AI junk", 0.4);
            if let Some(g) = scan_ai_junk(&ctx) {
                roots.push(g);
            }
            ctx.report_progress("Smart Care", "trash bins", 0.5);
            if let Some(g) = scan_trash_bins(&ctx) {
                roots.push(g);
            }
            ctx.report_progress("Smart Care", "malware scan in Downloads", 0.65);
            if let Some(g) = scan_malware_with_config(
                &ctx,
                &[ctx.home.join("Downloads")],
                &default_open_ruleset(),
                &MalwareScanConfig::for_mode(MalwareScanMode::Smart),
                Some(&db),
            ) {
                roots.push(g);
            }
            ctx.report_progress("Smart Care", "duplicates in Downloads", 0.85);
            if let Some(g) = scan_duplicates_with_progress(
                &ctx,
                &[ctx.home.join("Downloads")],
                Some(&crate::organize::default_duplicates_cache_path(&ctx.home)),
                (0.85, 0.95),
            ) {
                roots.push(g);
            }
            ctx.report_progress("Smart Care", "preparing review", 1.0);
            crate::scanners::dedup_roots_by_path(&mut roots);
            handle_scan_and_clean(roots, force, cli.dry_run, cli.json, &ctx)?;
        }
        Commands::Apps(a) => match a.action {
            AppsAction::List {
                only_32bit,
                only_intel,
            } => {
                let mut apps = scan_installed_apps(&ctx);
                if only_32bit {
                    apps.retain(|x| x.arch == ArchSupport::Bit32Obsolete);
                } else if only_intel {
                    apps.retain(|x| x.arch == ArchSupport::Intel64Only);
                }
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&apps).unwrap());
                } else {
                    for app in apps {
                        println!(
                            "{:<30} {:<12} {:>10}  {:?}",
                            app.name,
                            app.version,
                            format_bytes(app.total_bytes()),
                            app.arch
                        );
                    }
                }
            }
            AppsAction::Leftovers => {
                let installed = scan_installed_apps(&ctx);
                let roots: Vec<_> = scan_app_leftovers(&ctx, &installed).into_iter().collect();
                handle_scan_and_clean(roots, false, cli.dry_run, cli.json, &ctx)?;
            }
            AppsAction::Installers => {
                let installed = scan_installed_apps(&ctx);
                let roots: Vec<_> = scan_installers(&ctx, &installed).into_iter().collect();
                handle_scan_and_clean(roots, false, cli.dry_run, cli.json, &ctx)?;
            }
            AppsAction::Updates { online } => {
                let installed = scan_installed_apps(&ctx);
                let updates = check_sparkle_updates(&installed, online);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&updates).unwrap());
                } else if updates.is_empty() {
                    println!("No Sparkle updates found (online={online}).");
                } else {
                    for u in updates {
                        println!(
                            "{} {} -> {}",
                            u.app_name, u.installed_version, u.latest_version
                        );
                    }
                }
            }
            AppsAction::Uninstall { name, reset, force } => {
                let installed = scan_installed_apps(&ctx);
                let q = name.to_ascii_lowercase();
                if let Some(mut app) = installed.into_iter().find(|a| {
                    a.name.to_ascii_lowercase() == q || a.bundle_id.to_ascii_lowercase() == q
                }) {
                    if ctx.is_skipped(&app.app_path, "applications") {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "ok": false,
                                    "ignored": true,
                                    "app": app.name,
                                    "bundle_id": app.bundle_id,
                                    "detail": "ignored by ignore list"
                                }))
                                .unwrap()
                            );
                        } else {
                            println!(
                                "{} is in your ignore list and cannot be uninstalled.",
                                app.name
                            );
                        }
                        std::process::exit(1);
                    }
                    app.related_paths.retain(|p| {
                        !ctx.is_skipped(p, "applications")
                            && !ctx.ignore.contains_ignored(p, Some("applications"))
                    });
                    if app.is_protected_apple || crate::apps::kb_app_protected(&app, reset) {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "ok": false,
                                    "protected": true,
                                    "app": app.name,
                                    "bundle_id": app.bundle_id,
                                    "detail": "protected by macOS"
                                }))
                                .unwrap()
                            );
                        } else {
                            println!(
                                "{} is protected by macOS and cannot be uninstalled.",
                                app.name
                            );
                        }
                        std::process::exit(1);
                    }
                    if !force && !cli.dry_run {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "ok": false,
                                    "requires_force": true,
                                    "action": if reset { "reset" } else { "uninstall" },
                                    "app": app.name,
                                    "bundle_id": app.bundle_id,
                                    "size_bytes": app.total_bytes()
                                }))
                                .unwrap()
                            );
                        } else {
                            println!(
                                "Would {} {} ({}). Pass --force (or --dry-run) to execute.",
                                if reset { "reset" } else { "uninstall" },
                                app.name,
                                format_bytes(app.total_bytes())
                            );
                        }
                        std::process::exit(1);
                    }
                    let remover = SafeRemover::with_protected(ctx.protected.clone(), cli.dry_run);
                    let ledger = uninstall_or_reset_app(&app, reset, &remover, &ctx.cancel);
                    let app_bundle_failure = ledger.entries.iter().find_map(|e| {
                        if !reset && e.path == app.app_path {
                            match &e.outcome {
                                DeletionOutcome::SkippedOpenApp(name) => {
                                    Some(format!("{name} is still open"))
                                }
                                DeletionOutcome::SkippedProtected(m) => Some(m.clone()),
                                DeletionOutcome::Failed(m) => Some(m.clone()),
                                DeletionOutcome::SkippedIgnored => Some("ignored".into()),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    });
                    let skipped_count = ledger
                        .entries
                        .iter()
                        .filter(|e| {
                            matches!(
                                e.outcome,
                                DeletionOutcome::SkippedOpenApp(_)
                                    | DeletionOutcome::SkippedProtected(_)
                                    | DeletionOutcome::Failed(_)
                                    | DeletionOutcome::SkippedIgnored
                            )
                        })
                        .count();
                    let failed = !cli.dry_run
                        && (app_bundle_failure.is_some()
                            || (ledger.removed_count == 0 && skipped_count > 0));
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&ledger).unwrap());
                    } else {
                        let action = if reset { "Reset" } else { "Uninstalled" };
                        if cli.dry_run {
                            println!(
                                "Dry run: would {} {} ({}).",
                                if reset { "reset" } else { "uninstall" },
                                app.name,
                                format_bytes(ledger.freed_bytes)
                            );
                        } else if let Some(reason) = app_bundle_failure {
                            println!(
                                "Did not {} {}: {reason}",
                                if reset { "reset" } else { "uninstall" },
                                app.name
                            );
                        } else if ledger.removed_count == 0 && skipped_count > 0 {
                            let reason = ledger
                                .entries
                                .iter()
                                .find_map(|e| match &e.outcome {
                                    DeletionOutcome::SkippedOpenApp(name) => {
                                        Some(format!("{name} is still open"))
                                    }
                                    DeletionOutcome::SkippedProtected(m) => Some(m.clone()),
                                    DeletionOutcome::Failed(m) => Some(m.clone()),
                                    DeletionOutcome::SkippedIgnored => Some("ignored".into()),
                                    _ => None,
                                })
                                .unwrap_or_else(|| "unknown reason".into());
                            println!(
                                "Did not {} {}: {reason}",
                                if reset { "reset" } else { "uninstall" },
                                app.name
                            );
                        } else if skipped_count > 0 {
                            println!(
                                "{action} {}: freed {} ({skipped_count} protected/skipped item(s) left untouched)",
                                app.name,
                                format_bytes(ledger.freed_bytes)
                            );
                        } else {
                            println!(
                                "{action} {}: freed {}",
                                app.name,
                                format_bytes(ledger.freed_bytes)
                            );
                        }
                    }
                    if failed {
                        std::process::exit(1);
                    }
                } else {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "ok": false,
                                "found": false,
                                "query": name
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("Application not found: {name}");
                    }
                    std::process::exit(1);
                }
            }
        },
        Commands::Clutter(cl) => match cl.action {
            ClutterAction::Duplicates { path, force } => {
                let target = path.unwrap_or_else(|| ctx.home.join("Downloads"));
                let cache_path = crate::organize::default_duplicates_cache_path(&ctx.home);
                let roots: Vec<_> = scan_duplicates(&ctx, &[target], Some(&cache_path))
                    .into_iter()
                    .collect();
                handle_scan_and_clean(roots, force, cli.dry_run, cli.json, &ctx)?;
            }
            ClutterAction::Similar { path } => {
                let target = path.unwrap_or_else(|| ctx.home.join("Pictures"));
                let roots: Vec<_> = scan_similar_images(&ctx, &[target], 8)
                    .into_iter()
                    .collect();
                handle_scan_and_clean(roots, false, cli.dry_run, cli.json, &ctx)?;
            }
            ClutterAction::Large {
                path,
                min_mb,
                min_days,
            } => {
                let target = path.unwrap_or_else(|| ctx.home.clone());
                let min_age = min_days.map(|d| Duration::from_secs(d.saturating_mul(86_400)));
                let roots: Vec<_> = scan_large_and_old_files(
                    &ctx,
                    &[target],
                    min_mb.saturating_mul(1_000_000),
                    min_age,
                )
                .into_iter()
                .collect();
                handle_scan_and_clean(roots, false, cli.dry_run, cli.json, &ctx)?;
            }
        },
        Commands::Privacy(pr) => {
            if pr.clean && !pr.force && !cli.dry_run {
                return Err(crate::core::NocruftError::InvalidInput(
                    "refusing to clear privacy data without --force (use --dry-run to preview)"
                        .into(),
                ));
            }
            let items = scan_browser_privacy(&ctx.home);
            let excluded_reason = |item: &crate::privacy::PrivacyItem| -> Option<&'static str> {
                match item.kind {
                    crate::privacy::PrivacyDataKind::SavedPasswords if !pr.include_passwords => {
                        Some("excluded by default; pass --include-passwords")
                    }
                    crate::privacy::PrivacyDataKind::WifiNetworks if !pr.include_wifi => {
                        Some("excluded by default; pass --include-wifi")
                    }
                    _ => None,
                }
            };
            if cli.json && !pr.clean {
                println!("{}", serde_json::to_string_pretty(&items).unwrap());
                return Ok(());
            }
            if cli.json && pr.clean {
                let mut any_failed = false;
                let results: Vec<serde_json::Value> = items
                    .iter()
                    .map(|item| {
                        if let Some(reason) = excluded_reason(item) {
                            return serde_json::json!({
                                "id": item.id,
                                "browser": item.browser,
                                "kind": item.kind,
                                "ok": false,
                                "skipped": true,
                                "error": reason
                            });
                        }
                        match clean_privacy_item(item, cli.dry_run) {
                            Ok(n) => serde_json::json!({
                                "id": item.id,
                                "browser": item.browser,
                                "kind": item.kind,
                                "ok": true,
                                "cleared": n
                            }),
                            Err(e) => {
                                any_failed = true;
                                serde_json::json!({
                                    "id": item.id,
                                    "browser": item.browser,
                                    "kind": item.kind,
                                    "ok": false,
                                    "error": e.to_string()
                                })
                            }
                        }
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&results).unwrap());
                if any_failed {
                    std::process::exit(1);
                }
                return Ok(());
            }
            let mut any_failed = false;
            for item in &items {
                println!(
                    "{:?} {:?}: {} items (running={})",
                    item.browser, item.kind, item.item_count, item.browser_running
                );
                if pr.clean {
                    if let Some(reason) = excluded_reason(item) {
                        println!("  skipped: {reason}");
                        continue;
                    }
                    match clean_privacy_item(item, cli.dry_run) {
                        Ok(n) => println!("  cleared {n} entries"),
                        Err(e) => {
                            any_failed = true;
                            println!("  skipped: {e}");
                        }
                    }
                }
            }
            if any_failed {
                std::process::exit(1);
            }
        }
        Commands::Protection(prot) => {
            let ruleset: MalwareRuleset = match prot.rules {
                Some(rp) => crate::rule_sign::load_signed_ruleset_from_path(
                    &rp,
                    prot.allow_unsigned_rules,
                )
                .map_err(crate::core::NocruftError::InvalidInput)?,
                None => default_open_ruleset(),
            };
            let mode = match prot.mode {
                MalwareModeArg::Fast => MalwareScanMode::Fast,
                MalwareModeArg::Default => MalwareScanMode::Default,
                MalwareModeArg::Smart => MalwareScanMode::Smart,
                MalwareModeArg::Protected => MalwareScanMode::Protected,
                MalwareModeArg::Paranoid => MalwareScanMode::Paranoid,
            };
            let mut cfg = MalwareScanConfig::for_mode(mode);
            if prot.archive {
                cfg.scan_archives = true;
            }
            if prot.pua {
                cfg.scan_pua = true;
            }
            let target = prot.path.unwrap_or_else(|| ctx.home.join("Downloads"));
            let roots: Vec<_> =
                scan_malware_with_config(&ctx, &[target], &ruleset, &cfg, Some(&db))
                    .into_iter()
                    .collect();
            handle_scan_and_clean(roots, prot.force, cli.dry_run, cli.json, &ctx)?;
        }
        Commands::Performance(perf) => match perf.action {
            PerfAction::List => {
                let items = list_performance_items(&ctx.home, &ctx.system_library);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&items).unwrap());
                } else {
                    for item in items {
                        println!(
                            "{}  {:<38}  mdm={}  {}",
                            item.id,
                            item.name,
                            item.is_mdm_managed,
                            item.path.display()
                        );
                    }
                }
            }
            PerfAction::Run { task } => {
                let mapped = match task {
                    MaintenanceArg::FlushDns => MaintenanceTask::FlushDnsCache,
                    MaintenanceArg::Purgeable => MaintenanceTask::FreeUpPurgeableSpace,
                    MaintenanceArg::Spotlight => MaintenanceTask::ReindexSpotlight,
                    MaintenanceArg::Permissions => MaintenanceTask::RepairDiskPermissions,
                    MaintenanceArg::Mail => MaintenanceTask::SpeedUpMail,
                    MaintenanceArg::Ram => MaintenanceTask::FreeUpRam,
                    MaintenanceArg::Periodic => MaintenanceTask::RunPeriodicScripts,
                    MaintenanceArg::Snapshots => MaintenanceTask::ThinLocalSnapshots,
                };
                let res =
                    dispatch_maintenance(mapped, &ctx.home, cli.dry_run, cli.agent_sock.as_deref());
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                } else {
                    println!("{:?}: ok={} ({})", res.task, res.succeeded, res.detail);
                }
                if !res.succeeded {
                    std::process::exit(1);
                }
            }
            PerfAction::Remove { id, force } => {
                let items = list_performance_items(&ctx.home, &ctx.system_library);
                let remover = SafeRemover::with_protected(ctx.protected.clone(), cli.dry_run);
                if let Some(item) = items.into_iter().find(|i| i.id == id) {
                    if ctx.is_skipped(&item.path, "performance") {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "removed": false,
                                    "ignored": true,
                                    "id": item.id,
                                    "name": item.name,
                                    "path": item.path
                                }))
                                .unwrap()
                            );
                        } else {
                            println!("{} is in your ignore list and was skipped.", item.name);
                        }
                        std::process::exit(1);
                    }
                    if !force && !cli.dry_run {
                        if cli.json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&serde_json::json!({
                                    "removed": false,
                                    "requires_force": true,
                                    "id": item.id,
                                    "name": item.name,
                                    "path": item.path
                                }))
                                .unwrap()
                            );
                        } else {
                            println!(
                                "Would remove {}. Pass --force (or --dry-run) to execute.",
                                item.name
                            );
                        }
                        std::process::exit(1);
                    }
                    remove_background_item(&item, &remover)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "removed": true,
                                "id": item.id,
                                "name": item.name,
                                "path": item.path
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("Removed {}", item.name);
                    }
                } else {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "removed": false,
                                "found": false,
                                "id": id
                            }))
                            .unwrap()
                        );
                    } else {
                        println!("Performance item not found: {id}");
                    }
                    std::process::exit(1);
                }
            }
            PerfAction::PingAgent => {
                let env_sock = std::env::var_os("NOCRUFT_AGENT_SOCK").map(PathBuf::from);
                let sock_storage = cli.agent_sock.or(env_sock);
                let sock = sock_storage
                    .as_deref()
                    .unwrap_or_else(|| std::path::Path::new(DEFAULT_AGENT_SOCKET));
                let resp = call_agent(sock, &AgentRequest::Ping)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&resp).unwrap());
                } else {
                    println!("ok={} euid={} detail={}", resp.ok, resp.euid, resp.detail);
                }
            }
        },
        Commands::Folders(f) => match f.action {
            FoldersAction::Profile => {
                let ds = get_disk_space(std::path::Path::new("/"))?;
                let entries = build_folder_index(&ctx);
                let observed_days = crate::folder_intel::observed_days_for_home(&ctx.home);
                let prof = get_mac_profile(&entries, observed_days);
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({ "disk": ds, "profile": prof })
                        )
                        .unwrap()
                    );
                } else {
                    println!(
                        "Disk free: {} / {} (purgeable {})",
                        format_bytes(ds.available_bytes),
                        format_bytes(ds.total_bytes),
                        format_bytes(ds.purgeable_bytes)
                    );
                    for top in prof.top_folders {
                        println!(
                            "  {:<28} {:>10}  {:?}  ({}d quiet)",
                            top.name,
                            format_bytes(top.size_bytes),
                            top.archetype,
                            top.days_quiet
                        );
                    }
                }
            }
            FoldersAction::Dormant {
                min_mb,
                delete,
                force,
            } => {
                let entries = build_folder_index(&ctx);
                let list = find_dormant_space(&entries, min_mb);
                if delete {
                    let lib_root = ctx.home.join("Library");
                    let blocked_lib_roots: Vec<PathBuf> = [
                        "Library/Mobile Documents",
                        "Library/CloudStorage",
                        "Library/Application Support",
                        "Library/Containers",
                        "Library/Group Containers",
                        "Library/Developer",
                        "Developer",
                        "Projects",
                        "Code",
                    ]
                    .into_iter()
                    .map(|rel| ctx.home.join(rel))
                    .collect();
                    let mut paths = Vec::new();
                    let mut skipped = 0usize;
                    for e in &list {
                        let is_blocked_lib = blocked_lib_roots
                            .iter()
                            .any(|r| crate::fs_guard::path_eq_or_under_icase(&e.path, r));
                        let is_apple_lib =
                            crate::fs_guard::path_eq_or_under_icase(&e.path, &lib_root)
                                && e.path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|n| {
                                    let low = n.to_ascii_lowercase();
                                    low.starts_with("com.apple.")
                                        || low.starts_with("group.com.apple.")
                                });
                        if is_blocked_lib
                            || is_apple_lib
                            || ctx.is_skipped(&e.path, "folders")
                            || validate_removable(&e.path, &ctx.protected).is_err()
                        {
                            skipped += 1;
                            continue;
                        }
                        paths.push(e.path.clone());
                    }
                    if skipped > 0 {
                        eprintln!(
                            "Skipped {skipped} protected, ignored, Apple, developer/project, or cloud-synced dormant folder(s)."
                        );
                    }
                    let roots = folder_delete_nodes(&paths, &ctx, true)?;
                    handle_scan_and_clean(roots, force, cli.dry_run, cli.json, &ctx)?;
                } else if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list).unwrap());
                } else {
                    for e in list {
                        println!(
                            "  {:<28} {:>10}  {}d quiet",
                            e.name,
                            format_bytes(e.size_bytes),
                            e.days_quiet
                        );
                    }
                }
            }
            FoldersAction::Recent { days } => {
                let entries = build_folder_index(&ctx);
                let list = get_recent_changes(&entries, days);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&list).unwrap());
                } else {
                    for e in list.iter().take(20) {
                        println!(
                            "  {:<28} {:>10}  {}d ago",
                            e.name,
                            format_bytes(e.size_bytes),
                            e.days_quiet
                        );
                    }
                }
            }
            FoldersAction::Footprint => {
                let entries = build_folder_index(&ctx);
                let fp = get_app_footprint(&entries);
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&fp).unwrap());
                } else {
                    for f_item in fp {
                        println!(
                            "  {:<30} {:>10}  installed={}",
                            f_item.owner,
                            format_bytes(f_item.total_bytes),
                            f_item.installed
                        );
                    }
                }
            }
            FoldersAction::Cloud => {
                let cloud = scan_local_cloud_roots(&ctx);
                if cli.json {
                    let json_items: Vec<_> = cloud
                        .into_iter()
                        .map(|(name, p, sz)| {
                            serde_json::json!({
                                "name": name,
                                "path": p,
                                "size_bytes": sz
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&json_items).unwrap());
                } else {
                    for (name, p, sz) in cloud {
                        println!("  {:<25} {:>10}  {}", name, format_bytes(sz), p.display());
                    }
                }
            }
            FoldersAction::Watch { seconds, path } => {
                let root = path.unwrap_or_else(|| ctx.home.clone());
                let db = FolderIntelDb::open(&FolderIntelDb::default_path())?;
                if !cli.json {
                    println!(
                        "Watching FSEvents on {} for {:.1}s...",
                        root.display(),
                        seconds
                    );
                }
                let count = watch_fsevents(&root, seconds, &db)?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "path": root,
                            "seconds": seconds,
                            "recorded": count
                        }))
                        .unwrap()
                    );
                } else {
                    println!("Recorded {count} FSEvent updates.");
                }
            }
            FoldersAction::Delete { paths, force } => {
                let roots = folder_delete_nodes(&paths, &ctx, false)?;
                handle_scan_and_clean(roots, force, cli.dry_run, cli.json, &ctx)?;
            }
        },
        Commands::Mcp { stdio } => {
            if !stdio {
                return Err(crate::core::NocruftError::InvalidInput(
                    "only --stdio transport is supported".into(),
                ));
            }
            run_stdio_server(cli.dry_run, cli.agent_sock.clone())?;
        }
        Commands::Alerts(al) => match al.action {
            AlertsAction::List { all } => {
                let alerts = db.list_alerts(!all)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&alerts).unwrap());
                } else if alerts.is_empty() {
                    println!("No security alerts.");
                } else {
                    for a in alerts {
                        println!(
                            "#{} [{}] {}  {}  ack={}  ({})",
                            a.id,
                            a.severity,
                            a.rule_id,
                            a.path.display(),
                            a.acknowledged,
                            a.detail
                        );
                    }
                }
            }
            AlertsAction::Ack => {
                let n = db.acknowledge_alerts()?;
                if cli.json {
                    println!("{}", serde_json::json!({ "acknowledged": n }));
                } else {
                    println!("Acknowledged {n} alerts.");
                }
            }
            AlertsAction::Clear => {
                let n = db.clear_alerts()?;
                if cli.json {
                    println!("{}", serde_json::json!({ "cleared": n }));
                } else {
                    println!("Cleared {n} alerts.");
                }
            }
        },
        Commands::Rules(r) => handle_rules_command(r.action, cli.json)?,
    }
    Ok(())
}

fn write_rule_file_with_backup(path: &Path, bytes: &[u8]) -> crate::core::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| crate::core::NocruftError::InvalidInput("rule path has no parent".into()))?;
    crate::fs_guard::ensure_no_symlink_chain(parent)?;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file()) {
        let mut bak = path.as_os_str().to_os_string();
        bak.push(".bak");
        let bak_path = PathBuf::from(bak);
        crate::fs_guard::ensure_no_symlink_chain(&bak_path)?;
        let _ = std::fs::copy(path, &bak_path);
    }
    crate::yara_engine::write_file_atomic_mode(path, bytes, 0o755, 0o600)?;
    Ok(())
}

fn parse_yara_source_entries(
    src: &str,
    category: &str,
    source_tag: &str,
) -> std::result::Result<Vec<crate::protection::YaraRule>, String> {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(src.as_bytes());
    let short_hash: String = digest.iter().take(6).map(|b| format!("{b:02x}")).collect();
    let entry = crate::protection::YaraRule {
        rule_id: format!("custom.{short_hash}"),
        malware_id: format!("Custom.{source_tag}"),
        category: category.to_string(),
        source: src.to_string(),
        extended: false,
    };
    let engine = crate::yara_engine::YaraEngine::compile(
        std::slice::from_ref(&entry),
        &std::collections::BTreeMap::new(),
    )
    .ok_or_else(|| format!("no valid YARA rules found in {source_tag}"))?;
    if engine.compiled_rules == 0 {
        return Err(format!(
            "YARA validation failed for {source_tag} ({} skipped)",
            engine.skipped_rules
        ));
    }
    Ok(vec![entry])
}

fn merge_custom_yara_rules(
    out_path: &Path,
    new_rules: Vec<crate::protection::YaraRule>,
) -> crate::core::Result<(usize, usize)> {
    let mut existing: Vec<crate::protection::YaraRule> =
        crate::fs_guard::read_file_bytes_bounded_nofollow(out_path, 32 * 1024 * 1024)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
    let mut seen: std::collections::HashSet<(String, String)> = existing
        .iter()
        .map(|r| (r.category.clone(), r.rule_id.clone()))
        .collect();
    let mut added = 0usize;
    for r in new_rules {
        if seen.insert((r.category.clone(), r.rule_id.clone())) {
            existing.push(r);
            added += 1;
        }
    }
    let json = serde_json::to_vec_pretty(&existing)
        .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
    write_rule_file_with_backup(out_path, &json)?;
    Ok((added, existing.len()))
}

fn handle_rules_command(action: RulesAction, as_json: bool) -> crate::core::Result<()> {
    use std::io::Read;
    let rdir = crate::rule_sign::rules_dir();
    match action {
        RulesAction::Status => {
            let (groups, scan_items, apps, app_files, failed) =
                crate::kb::KbCatalog::global().stats();
            let mw = crate::protection::default_open_ruleset();
            let custom_yara_path = rdir.join("custom_yara.json");
            let user_kb_path = rdir.join("kb_rules.json");
            let universal_pack_path = rdir.join("nocruft_rules.json");
            let custom_yara_count =
                crate::fs_guard::read_file_bytes_bounded_nofollow(&custom_yara_path, 32 * 1024 * 1024)
                    .ok()
                    .and_then(|b| serde_json::from_slice::<Vec<crate::protection::YaraRule>>(&b).ok())
                    .map_or(0, |v| v.len());
            let pubkey_src = crate::rule_sign::active_pubkey_pem()
                .map(|(src, _)| src)
                .unwrap_or_else(|| "bundled".into());
            let payload = serde_json::json!({
                "rules_dir": rdir,
                "kb": {
                    "groups": groups,
                    "scan_items": scan_items,
                    "apps": apps,
                    "app_files": app_files,
                    "failed_patterns": failed,
                    "user_override_present": user_kb_path.is_file(),
                },
                "malware": {
                    "base_rules": mw.rules.len(),
                    "extended_rules": mw.extended_rules.len(),
                    "yara_rules": mw.yara_rules.len(),
                    "section_hash_rules": mw.section_hash_rules.len(),
                    "behavior_rules": mw.behavior_rules.len(),
                    "custom_yara_rules": custom_yara_count,
                },
                "universal_pack_present": universal_pack_path.is_file(),
                "signing_pubkey_source": pubkey_src,
            });
            if as_json {
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!("Rules dir: {}", rdir.display());
                println!(
                    "KB: {} groups, {} scan rules, {} apps ({} files), {} failed regexes (override={})",
                    groups,
                    scan_items,
                    apps,
                    app_files,
                    failed,
                    user_kb_path.is_file()
                );
                println!(
                    "Malware DB: {} base, {} extended, {} YARA ({} custom), {} section-hash, {} behavior",
                    mw.rules.len(),
                    mw.extended_rules.len(),
                    mw.yara_rules.len(),
                    custom_yara_count,
                    mw.section_hash_rules.len(),
                    mw.behavior_rules.len()
                );
                println!("Universal pack override: {}", universal_pack_path.is_file());
                println!("Signing public key: {pubkey_src}");
            }
        }
        RulesAction::Validate {
            path,
            allow_unsigned,
        } => {
            let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(&path, 64 * 1024 * 1024)?;
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let summary = if matches!(ext.as_str(), "yar" | "yara") {
                let txt = String::from_utf8(bytes)
                    .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
                let entries = parse_yara_source_entries(&txt, "macho", "validate")
                    .map_err(crate::core::NocruftError::InvalidInput)?;
                serde_json::json!({ "ok": true, "kind": "yara", "rules": entries.len() })
            } else {
                let txt = if ext == "gz" {
                    let dec = flate2::read::GzDecoder::new(bytes.as_slice());
                    let mut s = String::new();
                    dec.take(64 * 1024 * 1024 + 1).read_to_string(&mut s)?;
                    if s.len() as u64 > 64 * 1024 * 1024 {
                        return Err(crate::core::NocruftError::InvalidInput(
                            "decompressed rules exceed 64 MiB limit".into(),
                        ));
                    }
                    s
                } else {
                    String::from_utf8(bytes)
                        .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?
                };
                if let Ok(kb) = crate::kb::KbCatalog::from_json(&txt) {
                    let (g, sc, a, af, failed) = kb.stats();
                    if failed > 0 {
                        return Err(crate::core::NocruftError::InvalidInput(format!(
                            "KB JSON has {failed} failed regex pattern(s)"
                        )));
                    }
                    serde_json::json!({
                        "ok": true, "kind": "kb",
                        "groups": g, "scan_items": sc, "apps": a, "app_files": af
                    })
                } else if crate::rule_pack::is_rule_pack_json(&txt) {
                    let compiled = crate::rule_pack::load_pack_from_path_with_cache(
                        &path,
                        allow_unsigned,
                        None,
                    )
                    .map_err(crate::core::NocruftError::InvalidInput)?;
                    let eng = crate::yara_engine::YaraEngine::compile(
                        &compiled.ruleset.yara_rules,
                        &compiled.ruleset.yara_dependencies,
                    );
                    serde_json::json!({
                        "ok": true,
                        "kind": crate::rule_pack::PACK_FORMAT,
                        "packs": compiled.pack_ids,
                        "active_rules": compiled.active_rules,
                        "disabled_rules": compiled.disabled_rules,
                        "platform_skipped": compiled.platform_skipped,
                        "cleanup_included": compiled.cleanup.is_some(),
                        "yara_compiled": eng.as_ref().map_or(0, |e| e.compiled_rules),
                        "yara_skipped": eng.as_ref().map_or(0, |e| e.skipped_rules),
                        "warnings": compiled.warnings,
                    })
                } else {
                    let rs = crate::rule_sign::load_signed_ruleset(&txt, allow_unsigned)
                        .map_err(crate::core::NocruftError::InvalidInput)?;
                    let eng = crate::yara_engine::YaraEngine::compile(
                        &rs.yara_rules,
                        &rs.yara_dependencies,
                    );
                    serde_json::json!({
                        "ok": true, "kind": "malware_ruleset",
                        "rules": rs.rules.len(),
                        "yara_compiled": eng.as_ref().map_or(0, |e| e.compiled_rules),
                        "yara_skipped": eng.as_ref().map_or(0, |e| e.skipped_rules),
                    })
                }
            };
            if as_json {
                println!("{}", serde_json::to_string_pretty(&summary).unwrap());
            } else {
                println!("Valid: {summary}");
            }
        }
        RulesAction::ImportYara { path, category } => {
            let mut collected = Vec::new();
            let mut files = Vec::new();
            let meta = std::fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                return Err(crate::core::NocruftError::SymlinkEscape(format!(
                    "refused symlink path '{}'",
                    path.display()
                )));
            }
            if meta.is_dir() {
                for ent in walkdir::WalkDir::new(&path).follow_links(false).into_iter().flatten() {
                    if ent.file_type().is_file()
                        && ent.path().extension().and_then(|e| e.to_str()).is_some_and(|e| {
                            e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara")
                        })
                    {
                        files.push(ent.into_path());
                    }
                }
            } else {
                files.push(path);
            }
            if files.is_empty() {
                return Err(crate::core::NocruftError::InvalidInput(
                    "no .yar/.yara files found".into(),
                ));
            }
            for f in files {
                let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(&f, 8 * 1024 * 1024)?;
                let txt = String::from_utf8(bytes)
                    .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
                let tag = f
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("imported")
                    .to_string();
                let entries = parse_yara_source_entries(&txt, &category, &tag)
                    .map_err(crate::core::NocruftError::InvalidInput)?;
                collected.extend(entries);
            }
            let out_path = rdir.join("custom_yara.json");
            let (added, total) = merge_custom_yara_rules(&out_path, collected)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({ "added": added, "total": total, "path": out_path })
                );
            } else {
                println!("Imported {added} new YARA rule file(s) ({total} total) into {}", out_path.display());
            }
        }
        RulesAction::Update {
            urls,
            kind,
            category,
            allow_unsigned,
        } => {
            let mut results = Vec::new();
            for url in urls {
                let body = crate::apps::fetch_https_public_bounded(
                    &url,
                    64 * 1024 * 1024,
                    std::time::Duration::from_secs(30),
                )
                .ok_or_else(|| {
                    crate::core::NocruftError::InvalidInput(format!(
                        "failed to fetch valid HTTPS feed: {url}"
                    ))
                })?;
                match kind {
                    RuleFeedKind::Yara => {
                        let txt = String::from_utf8(body)
                            .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
                        let entries = parse_yara_source_entries(&txt, &category, "feed")
                            .map_err(crate::core::NocruftError::InvalidInput)?;
                        let out_path = rdir.join("custom_yara.json");
                        let (added, total) = merge_custom_yara_rules(&out_path, entries)?;
                        results.push(serde_json::json!({
                            "url": url, "kind": "yara", "added": added, "total": total
                        }));
                    }
                    RuleFeedKind::Kb => {
                        let txt = String::from_utf8(body)
                            .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
                        let kb = crate::kb::KbCatalog::from_json(&txt)?;
                        let (_, scan_items, apps, _, failed) = kb.stats();
                        if failed > 0 {
                            return Err(crate::core::NocruftError::InvalidInput(format!(
                                "refusing KB feed {url}: {failed} failed regex pattern(s)"
                            )));
                        }
                        let out_path = rdir.join("kb_rules.json");
                        write_rule_file_with_backup(&out_path, txt.as_bytes())?;
                        results.push(serde_json::json!({
                            "url": url, "kind": "kb", "scan_items": scan_items, "apps": apps
                        }));
                    }
                    RuleFeedKind::Malware => {
                        let txt = String::from_utf8(body)
                            .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
                        let _rs = crate::rule_sign::load_signed_ruleset(&txt, allow_unsigned)
                            .map_err(crate::core::NocruftError::InvalidInput)?;
                        let out_path = rdir.join("malware_rules.json");
                        write_rule_file_with_backup(&out_path, txt.as_bytes())?;
                        results.push(serde_json::json!({
                            "url": url, "kind": "malware", "path": out_path
                        }));
                    }
                }
            }
            if as_json {
                println!("{}", serde_json::to_string_pretty(&results).unwrap());
            } else {
                for r in results {
                    println!("Updated: {r}");
                }
            }
        }
        RulesAction::Keygen { out } => {
            let dir = out.unwrap_or(rdir);
            let (priv_path, pub_path) = crate::rule_sign::generate_keypair(&dir)
                .map_err(crate::core::NocruftError::InvalidInput)?;
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({ "private_key": priv_path, "public_key": pub_path })
                );
            } else {
                println!("Generated private key: {}", priv_path.display());
                println!("Generated public key:  {}", pub_path.display());
            }
        }
        RulesAction::Sign { path, key } => {
            use p256::pkcs8::DecodePrivateKey;
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("gz"))
            {
                return Err(crate::core::NocruftError::InvalidInput(
                    "compressed .gz packs must be decompressed before signing".into(),
                ));
            }
            let key_bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(&key, 64 * 1024)?;
            let key_pem = String::from_utf8(key_bytes)
                .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
            let signing_key = p256::ecdsa::SigningKey::from_pkcs8_pem(&key_pem)
                .map_err(|e| crate::core::NocruftError::InvalidInput(format!("invalid private key: {e}")))?;
            let raw = crate::fs_guard::read_file_bytes_bounded_nofollow(&path, 64 * 1024 * 1024)?;
            let raw_text = String::from_utf8(raw.clone())
                .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
            let signed_json = if crate::rule_pack::is_rule_pack_json(&raw_text) {
                let mut pack = crate::rule_pack::parse_pack_json(&raw_text)
                    .map_err(crate::core::NocruftError::InvalidInput)?;
                let sig = crate::rule_pack::sign_pack(&pack, &signing_key)
                    .map_err(crate::core::NocruftError::InvalidInput)?;
                pack.signature = Some(sig);
                serde_json::to_vec_pretty(&pack)
                    .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?
            } else {
                let mut rs: crate::protection::MalwareRuleset = serde_json::from_slice(&raw)
                    .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
                let sig = crate::rule_sign::sign_ruleset(&rs, &signing_key)
                    .map_err(crate::core::NocruftError::InvalidInput)?;
                rs.signature = Some(sig);
                serde_json::to_vec_pretty(&rs)
                    .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?
            };
            write_rule_file_with_backup(&path, &signed_json)?;
            if as_json {
                println!("{}", serde_json::json!({ "signed": true, "path": path }));
            } else {
                println!("Signed {}", path.display());
            }
        }
        RulesAction::Sync {
            check,
            force,
            interval_hours,
        } => {
            let script = locate_sync_script(&rdir)?;
            let installed_script = rdir.join("sync_external_rules.py");
            if script != installed_script {
                let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(&script, 1024 * 1024)?;
                write_rule_file_with_backup(&installed_script, &bytes)?;
            }
            let mut cmd = std::process::Command::new(locate_python3());
            cmd.arg(&installed_script).arg("--out-dir").arg(&rdir);
            if let Ok(exe) = std::env::current_exe() {
                if let Some(bp) = locate_bundled_rules_from(Some(&exe)) {
                    cmd.arg("--bundled").arg(bp);
                }
                cmd.arg("--validator").arg(exe);
            }
            if check {
                cmd.arg("--check-only");
            }
            if force {
                cmd.arg("--force");
            }
            if let Some(hours) = interval_hours {
                cmd.arg("--if-stale-hours").arg(hours.to_string());
            }
            if as_json {
                cmd.arg("--json");
            }
            let status = cmd.status().map_err(|e| {
                crate::core::NocruftError::InvalidInput(format!("failed to launch python3 sync: {e}"))
            })?;
            if !status.success() {
                return Err(crate::core::NocruftError::InvalidInput(format!(
                    "rule sync failed with exit code {:?}",
                    status.code()
                )));
            }
        }
        RulesAction::Schedule { action } => {
            handle_rules_schedule(action, &rdir, as_json)?;
        }
        RulesAction::Source { action } => {
            handle_rules_source(action, &rdir, as_json)?;
        }
    }
    Ok(())
}

fn derive_source_id(raw: &str) -> String {
    let cleaned: String = raw
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    cleaned.trim_matches('-').to_string()
}

fn is_valid_github_repo_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("https://github.com/") else {
        return false;
    };
    if rest.chars().any(|c| c.is_whitespace() || c == '?' || c == '#') {
        return false;
    }
    let clean = rest.trim_end_matches('/').trim_end_matches(".git");
    let parts: Vec<&str> = clean.split('/').collect();
    parts.len() == 2 && parts.iter().all(|p| !p.is_empty() && *p != "." && *p != "..")
}

fn handle_rules_source(
    action: RulesSourceAction,
    rdir: &Path,
    as_json: bool,
) -> crate::core::Result<()> {
    let sources_path = rdir.join("sources.json");
    let mut doc: serde_json::Value =
        crate::fs_guard::read_file_bytes_bounded_nofollow(&sources_path, 4 * 1024 * 1024)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_else(|| serde_json::json!({ "github": [], "files": [] }));
    if !doc.get("github").is_some_and(|v| v.is_array()) {
        doc["github"] = serde_json::json!([]);
    }
    if !doc.get("files").is_some_and(|v| v.is_array()) {
        doc["files"] = serde_json::json!([]);
    }

    match action {
        RulesSourceAction::AddGithub {
            url,
            id,
            subdir,
            branch,
            all_os,
        } => {
            let trimmed = url.trim().trim_end_matches('/').to_string();
            if !is_valid_github_repo_url(&trimmed) {
                return Err(crate::core::NocruftError::InvalidInput(
                    "GitHub source URL must match https://github.com/<owner>/<repo>".into(),
                ));
            }
            if let Some(ref sd) = subdir
                && (Path::new(sd).is_absolute() || sd.split('/').any(|p| p == ".."))
            {
                return Err(crate::core::NocruftError::InvalidInput(
                    "invalid --subdir (must be a relative path without '..')".into(),
                ));
            }
            let repo_slug = trimmed
                .rsplit('/')
                .next()
                .unwrap_or("custom");
            let sid = derive_source_id(id.as_deref().unwrap_or(repo_slug));
            if sid.is_empty() {
                return Err(crate::core::NocruftError::InvalidInput("invalid source id".into()));
            }
            let repo_url = if trimmed.ends_with(".git") {
                trimmed.clone()
            } else {
                format!("{trimmed}.git")
            };
            let entry = serde_json::json!({
                "id": sid,
                "repo": repo_url,
                "path": subdir,
                "branch": branch,
                "strict_os": !all_os,
                "enabled": true,
            });
            let arr = doc["github"].as_array_mut().unwrap();
            arr.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(sid.as_str()));
            arr.push(entry.clone());
            let bytes = serde_json::to_vec_pretty(&doc)
                .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
            write_rule_file_with_backup(&sources_path, &bytes)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&entry).unwrap());
            } else {
                println!("Added GitHub source '{sid}' ({repo_url}). Run `nocruft rules sync` to pull & validate.");
            }
        }
        RulesSourceAction::AddFile { path, id, category } => {
            crate::fs_guard::ensure_no_symlink_chain(&path)?;
            let abs = crate::core::absolute_lexical_path(&path);
            let meta = std::fs::symlink_metadata(&abs)?;
            if meta.file_type().is_symlink() {
                return Err(crate::core::NocruftError::SymlinkEscape(format!(
                    "refused symlink path '{}'",
                    abs.display()
                )));
            }
            if meta.is_file() {
                let ok_ext = abs
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
                if !ok_ext {
                    return Err(crate::core::NocruftError::InvalidInput(
                        "local file source must end with .yar or .yara".into(),
                    ));
                }
            } else if !meta.is_dir() {
                return Err(crate::core::NocruftError::InvalidInput(format!(
                    "path '{}' is neither a file nor a directory",
                    abs.display()
                )));
            }
            let default_name = abs
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("local");
            let sid = derive_source_id(id.as_deref().unwrap_or(default_name));
            if sid.is_empty() {
                return Err(crate::core::NocruftError::InvalidInput("invalid source id".into()));
            }
            let entry = serde_json::json!({
                "id": sid,
                "path": abs.display().to_string(),
                "category": category,
                "enabled": true,
            });
            let arr = doc["files"].as_array_mut().unwrap();
            arr.retain(|x| x.get("id").and_then(|v| v.as_str()) != Some(sid.as_str()));
            arr.push(entry.clone());
            let bytes = serde_json::to_vec_pretty(&doc)
                .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
            write_rule_file_with_backup(&sources_path, &bytes)?;
            if as_json {
                println!("{}", serde_json::to_string_pretty(&entry).unwrap());
            } else {
                println!("Added local YARA source '{sid}' ({}). Run `nocruft rules sync` to merge & validate.", abs.display());
            }
        }
        RulesSourceAction::List => {
            if as_json {
                println!("{}", serde_json::to_string_pretty(&doc).unwrap());
            } else {
                let gh = doc["github"].as_array().map_or(0, |a| a.len());
                let fl = doc["files"].as_array().map_or(0, |a| a.len());
                println!("Custom sources ({}): {} GitHub, {} local file/dir", sources_path.display(), gh, fl);
                for x in doc["github"].as_array().unwrap() {
                    println!("  [github] {} -> {}", x["id"], x["repo"]);
                }
                for x in doc["files"].as_array().unwrap() {
                    println!("  [file]   {} -> {}", x["id"], x["path"]);
                }
            }
        }
        RulesSourceAction::Remove { id } => {
            let norm_id = derive_source_id(&id);
            let mut removed = false;
            for key in ["github", "files"] {
                let arr = doc[key].as_array_mut().unwrap();
                let before = arr.len();
                arr.retain(|x| {
                    let stored = x.get("id").and_then(|v| v.as_str()).unwrap_or("");
                    stored != id.as_str() && stored != norm_id.as_str()
                });
                if arr.len() < before {
                    removed = true;
                }
            }
            if !removed {
                return Err(crate::core::NocruftError::InvalidInput(format!(
                    "custom source '{id}' not found"
                )));
            }
            let bytes = serde_json::to_vec_pretty(&doc)
                .map_err(|e| crate::core::NocruftError::InvalidInput(e.to_string()))?;
            write_rule_file_with_backup(&sources_path, &bytes)?;
            if as_json {
                println!("{}", serde_json::json!({ "removed": true, "id": id }));
            } else {
                println!("Removed custom source '{id}'. Run `nocruft rules sync` to rebuild packs.");
            }
        }
    }
    Ok(())
}

const RULES_SYNC_LABEL: &str = "com.nocruft.rules-sync";

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn locate_sync_script_from(
    cwd: Option<&Path>,
    exe: Option<&Path>,
    rdir: &Path,
) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(cwd) = cwd {
        candidates.push(cwd.join("tools/sync_external_rules.py"));
    }
    if let Some(exe) = exe {
        if let Some(prefix) = exe.parent().and_then(|p| p.parent()) {
            candidates.push(prefix.join("share/nocruft/tools/sync_external_rules.py"));
        }
        if let Some(root) = exe
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
        {
            candidates.push(root.join("tools/sync_external_rules.py"));
        }
    }
    candidates.push(rdir.join("sync_external_rules.py"));
    candidates.into_iter().find(|p| p.is_file())
}

fn locate_sync_script(rdir: &Path) -> crate::core::Result<PathBuf> {
    let cwd = std::env::current_dir().ok();
    let exe = std::env::current_exe().ok();
    locate_sync_script_from(cwd.as_deref(), exe.as_deref(), rdir).ok_or_else(|| {
        crate::core::NocruftError::InvalidInput(
            "could not find sync_external_rules.py (expected in ./tools/, <prefix>/share/nocruft/tools/, or ~/.config/nocruft/rules/)"
                .into(),
        )
    })
}

fn locate_bundled_rules_from(exe: Option<&Path>) -> Option<PathBuf> {
    let exe = exe?;
    let mut candidates = Vec::new();
    if let Some(prefix) = exe.parent().and_then(|p| p.parent()) {
        candidates.push(prefix.join("share/nocruft/data/nocruft_rules.json.gz"));
    }
    if let Some(root) = exe
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
    {
        candidates.push(root.join("data/nocruft_rules.json.gz"));
    }
    candidates.into_iter().find(|p| p.is_file())
}

fn rules_sync_plist_path() -> PathBuf {
    crate::core::home_dir()
        .join("Library/LaunchAgents")
        .join(format!("{RULES_SYNC_LABEL}.plist"))
}

fn locate_python3() -> String {
    if let Ok(out) = std::process::Command::new("which").arg("python3").output()
        && out.status.success()
    {
        let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !p.is_empty() && Path::new(&p).is_file() {
            return p;
        }
    }
    for cand in ["/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"] {
        if Path::new(cand).is_file() {
            return cand.to_string();
        }
    }
    "python3".to_string()
}

fn handle_rules_schedule(
    action: RulesScheduleAction,
    rdir: &Path,
    as_json: bool,
) -> crate::core::Result<()> {
    let plist_path = rules_sync_plist_path();
    let uid = unsafe { libc::geteuid() };
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{RULES_SYNC_LABEL}");

    match action {
        RulesScheduleAction::Install { interval_hours } => {
            if interval_hours == 0 || interval_hours > 24 * 30 {
                return Err(crate::core::NocruftError::InvalidInput(
                    "interval_hours must be between 1 and 720".into(),
                ));
            }
            let src_script = locate_sync_script(rdir)?;
            let installed_script = rdir.join("sync_external_rules.py");
            if src_script != installed_script {
                let bytes = crate::fs_guard::read_file_bytes_bounded_nofollow(&src_script, 1024 * 1024)?;
                write_rule_file_with_backup(&installed_script, &bytes)?;
            }
            let validator = std::env::current_exe()
                .ok()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let log_path = rdir.join("sync.log");
            let interval_secs = interval_hours.saturating_mul(3600);
            let mut args = vec![
                locate_python3(),
                installed_script.display().to_string(),
                "--out-dir".to_string(),
                rdir.display().to_string(),
                "--if-stale-hours".to_string(),
                interval_hours.to_string(),
            ];
            if !validator.is_empty() {
                args.push("--validator".to_string());
                args.push(validator);
            }
            let bundled_cand = std::env::current_exe()
                .ok()
                .and_then(|e| locate_bundled_rules_from(Some(&e)));
            if let Some(bp) = bundled_cand {
                args.push("--bundled".to_string());
                args.push(bp.display().to_string());
            }
            let args_xml: String = args
                .iter()
                .map(|a| format!("        <string>{}</string>\n", xml_escape(a)))
                .collect();
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\">\n\
                 <dict>\n\
                     <key>Label</key>\n\
                     <string>{RULES_SYNC_LABEL}</string>\n\
                     <key>ProgramArguments</key>\n\
                     <array>\n\
                 {args_xml}\
                     </array>\n\
                     <key>EnvironmentVariables</key>\n\
                     <dict>\n\
                         <key>PATH</key>\n\
                         <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>\n\
                     </dict>\n\
                     <key>StartInterval</key>\n\
                     <integer>{interval_secs}</integer>\n\
                     <key>RunAtLoad</key>\n\
                     <true/>\n\
                     <key>StandardOutPath</key>\n\
                     <string>{}</string>\n\
                     <key>StandardErrorPath</key>\n\
                     <string>{}</string>\n\
                 </dict>\n\
                 </plist>\n",
                xml_escape(&log_path.display().to_string()),
                xml_escape(&log_path.display().to_string()),
            );
            write_rule_file_with_backup(&plist_path, plist.as_bytes())?;
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", &target])
                .output();
            let boot = std::process::Command::new("launchctl")
                .args(["bootstrap", &domain, &plist_path.to_string_lossy()])
                .output()?;
            if !boot.status.success() {
                return Err(crate::core::NocruftError::InvalidInput(format!(
                    "launchctl bootstrap failed: {}",
                    String::from_utf8_lossy(&boot.stderr).trim()
                )));
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({
                        "installed": true,
                        "label": RULES_SYNC_LABEL,
                        "plist": plist_path,
                        "interval_hours": interval_hours,
                        "log": log_path,
                    })
                );
            } else {
                println!(
                    "Installed LaunchAgent {RULES_SYNC_LABEL} (every {interval_hours}h): {}",
                    plist_path.display()
                );
                println!("Log: {}", log_path.display());
            }
        }
        RulesScheduleAction::Uninstall => {
            let _ = std::process::Command::new("launchctl")
                .args(["bootout", &target])
                .output();
            let removed = if plist_path.exists() {
                std::fs::remove_file(&plist_path)?;
                true
            } else {
                false
            };
            if as_json {
                println!(
                    "{}",
                    serde_json::json!({
                        "uninstalled": true,
                        "label": RULES_SYNC_LABEL,
                        "removed_plist": removed,
                    })
                );
            } else {
                println!("Uninstalled LaunchAgent {RULES_SYNC_LABEL} (removed_plist={removed})");
            }
        }
        RulesScheduleAction::Status => {
            let loaded = std::process::Command::new("launchctl")
                .args(["print", &target])
                .output()
                .is_ok_and(|o| o.status.success());
            let state_path = rdir.join("sync_state.json");
            let state: serde_json::Value =
                crate::fs_guard::read_file_bytes_bounded_nofollow(&state_path, 1024 * 1024)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
                    .unwrap_or(serde_json::Value::Null);
            let payload = serde_json::json!({
                "label": RULES_SYNC_LABEL,
                "plist": plist_path,
                "plist_exists": plist_path.is_file(),
                "loaded": loaded,
                "state": state,
            });
            if as_json {
                println!("{}", serde_json::to_string_pretty(&payload).unwrap());
            } else {
                println!(
                    "LaunchAgent {RULES_SYNC_LABEL}: loaded={loaded}, plist_exists={}",
                    plist_path.is_file()
                );
                if !state.is_null() {
                    println!(
                        "Last sync state: {}",
                        serde_json::to_string_pretty(&state).unwrap()
                    );
                } else {
                    println!("Last sync state: none yet (run `nocruft rules sync` to initialize)");
                }
            }
        }
    }
    Ok(())
}

/// Interactive Config flow: Run without confirmation / Ignore list.
fn interactive_config(
    db: &StateDb,
    mut prefs: crate::kb::CliPreferences,
) -> crate::core::Result<crate::kb::CliPreferences> {
    use std::io::Write;
    loop {
        let ignores = db.list_ignores().map(|r| r.len()).unwrap_or(0);
        println!("nocruft CLI — Config");
        println!(
            "  1. Run without confirmation: {}",
            if prefs.run_without_confirmation {
                "On"
            } else {
                "Off"
            }
        );
        println!("  2. Ignore list: {ignores} items");
        println!("  q. Save & exit");
        print!("Select: ");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            break;
        }
        match line.trim() {
            "1" => prefs.run_without_confirmation = !prefs.run_without_confirmation,
            "2" => {
                for r in db.list_ignores()? {
                    println!("  {} [{}]", r.path.display(), r.scope);
                }
            }
            "q" | "Q" | "" => break,
            _ => println!("Unknown choice."),
        }
    }
    Ok(prefs)
}

fn handle_scan_and_clean(
    mut roots: Vec<ScanNode>,
    force: bool,
    dry_run: bool,
    json_out: bool,
    ctx: &ScanContext,
) -> crate::core::Result<()> {
    clear_progress_line();
    let mut session = ScanSession::new("cli", roots.clone());
    if json_out && !force {
        println!("{}", serde_json::to_string_pretty(&session).unwrap());
        return Ok(());
    }
    if roots.is_empty() {
        if json_out {
            let ledger = execute_session_cleanup(&session, ctx, dry_run);
            println!("{}", serde_json::to_string_pretty(&ledger).unwrap());
        } else {
            println!("Nothing found to clean.");
        }
        return Ok(());
    }

    let proceed = if force {
        true
    } else if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
        let ok = run_interactive_review(&mut roots, ctx.move_to_trash_default)?;
        session = ScanSession::new("cli", roots.clone());
        ok
    } else {
        println!(
            "Found {} ({} selected). Pass --force (or --dry-run --force) in non-interactive mode.",
            format_bytes(session.total_bytes()),
            format_bytes(session.total_selected_bytes())
        );
        for r in &session.roots {
            println!(
                "  - {}: {} ({} items)",
                r.title,
                format_bytes(r.size_bytes),
                r.children.len()
            );
        }
        false
    };

    if !proceed {
        return Ok(());
    }

    let ledger = execute_session_cleanup(&session, ctx, dry_run);
    clear_progress_line();
    if json_out {
        println!("{}", serde_json::to_string_pretty(&ledger).unwrap());
    } else {
        println!(
            "Cleanup complete: {} ({} items removed, {} failed{})",
            format_bytes(ledger.freed_bytes),
            ledger.removed_count,
            ledger.failed_count,
            if dry_run { ", dry-run" } else { "" }
        );
    }
    Ok(())
}

fn make_folder_delete_node(p: PathBuf, sz: u64) -> ScanNode {
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("folder")
        .to_string();
    let mut node = ScanNode::leaf(
        ScanCategory::LargeOldFiles,
        "folder_delete",
        format!("Folder: {name}"),
        p.clone(),
        sz,
        true,
    );
    node.removal_action = RemovalAction::MoveToTrash;
    node.subtitle = Some(p.display().to_string());
    node
}

fn folder_delete_nodes(
    paths: &[PathBuf],
    ctx: &ScanContext,
    skip_missing: bool,
) -> crate::core::Result<Vec<ScanNode>> {
    let mut validated: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for raw in paths {
        let expanded = expand_tilde_path(raw);
        if let Err(e) = std::fs::symlink_metadata(&expanded) {
            if skip_missing && e.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            let msg = if e.kind() == std::io::ErrorKind::NotFound {
                format!("path not found: {}", expanded.display())
            } else {
                format!("cannot inspect {}: {e}", expanded.display())
            };
            return Err(crate::core::NocruftError::InvalidInput(msg));
        }
        // Validate raw expanded components BEFORE lexical normalization collapses `<symlink>/..`.
        validate_removable(&expanded, &ctx.protected)?;
        if ctx.is_skipped(&expanded, "folders")
            || ctx.ignore.contains_ignored(&expanded, Some("folders"))
        {
            continue;
        }
        let dedup_key = crate::fs_guard::norm_path_key_icase(&expanded);
        if !seen.insert(dedup_key.clone()) {
            continue;
        }
        validated.push((expanded, dedup_key));
    }
    validated.sort_by_key(|(_, k)| k.as_os_str().len());
    let mut accepted_keys: Vec<PathBuf> = Vec::new();
    let mut unique_paths: Vec<PathBuf> = Vec::new();
    for (expanded, key) in validated {
        if accepted_keys
            .iter()
            .any(|anc| key == *anc || key.starts_with(anc))
        {
            continue;
        }
        accepted_keys.push(key);
        unique_paths.push(expanded);
    }
    let mut nodes = Vec::new();
    let total = unique_paths.len().max(1);
    for (idx, expanded) in unique_paths.into_iter().enumerate() {
        let name = expanded
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("folder")
            .to_string();
        let item = format!("measuring {name}");
        let fraction = idx as f64 / total as f64;
        ctx.report_progress("Folders", &item, fraction);
        let sz = measure_path_with_progress(
            &expanded,
            &ctx.cancel,
            ctx.progress.as_ref(),
            "Folders",
            &item,
            fraction,
        )
        .physical_bytes;
        ctx.report_progress(
            "Folders",
            &format!("measured {name}"),
            (idx + 1) as f64 / total as f64,
        );
        nodes.push(make_folder_delete_node(expanded, sz));
    }
    Ok(nodes)
}

pub(crate) fn dispatch_maintenance(
    task: MaintenanceTask,
    home: &std::path::Path,
    dry_run: bool,
    explicit_sock: Option<&std::path::Path>,
) -> crate::optimize::MaintenanceOutcome {
    let env_sock = std::env::var_os("NOCRUFT_AGENT_SOCK").map(std::path::PathBuf::from);
    let sock_storage = explicit_sock.map(|p| p.to_path_buf()).or(env_sock);
    let has_explicit_sock = sock_storage.is_some();
    let sock = sock_storage
        .as_deref()
        .unwrap_or_else(|| std::path::Path::new(DEFAULT_AGENT_SOCKET));
    let is_priv = matches!(
        task,
        MaintenanceTask::FlushDnsCache
            | MaintenanceTask::ReindexSpotlight
            | MaintenanceTask::RepairDiskPermissions
            | MaintenanceTask::ThinLocalSnapshots
            | MaintenanceTask::RunPeriodicScripts
    );
    if is_priv && (has_explicit_sock || unsafe { libc::geteuid() != 0 }) {
        if sock.exists() {
            match call_agent(sock, &AgentRequest::RunMaintenance { task, dry_run }) {
                Ok(resp) => {
                    return crate::optimize::MaintenanceOutcome {
                        task,
                        succeeded: resp.ok,
                        requires_privilege: true,
                        detail: format!("via nocruft-agent (euid={}): {}", resp.euid, resp.detail),
                    };
                }
                Err(e) if has_explicit_sock => {
                    return crate::optimize::MaintenanceOutcome {
                        task,
                        succeeded: false,
                        requires_privilege: true,
                        detail: format!("nocruft-agent request failed ({}): {e}", sock.display()),
                    };
                }
                Err(_) => {}
            }
        } else if has_explicit_sock {
            return crate::optimize::MaintenanceOutcome {
                task,
                succeeded: false,
                requires_privilege: true,
                detail: format!("nocruft-agent socket not found: {}", sock.display()),
            };
        }
    }
    run_maintenance_task(task, home, dry_run)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    #[test]
    fn expand_tilde_path_preserves_non_utf8_bytes() {
        let path = PathBuf::from(OsString::from_vec(vec![b'~', b'/', 0xff, b'x']));
        let expanded = expand_tilde_path(&path);
        assert!(expanded.starts_with(crate::core::home_dir()));
        let name = expanded.file_name().unwrap();
        assert_eq!(name.as_bytes(), &[0xff, b'x']);
    }

    #[test]
    fn dedup_roots_drops_singleton_duplicate_group_with_hash_key() {
        let mut malware = ScanNode::leaf(
            ScanCategory::Malware,
            "malware",
            "Threat",
            PathBuf::from("/tmp/dup/a.bin"),
            100,
            true,
        );
        malware.selected = crate::core::SelectionState::Selected;

        let dup_a = ScanNode::leaf(
            ScanCategory::Duplicates,
            "deadbeef1234",
            "a.bin",
            PathBuf::from("/tmp/dup/a.bin"),
            100,
            false,
        );
        let dup_b = ScanNode::leaf(
            ScanCategory::Duplicates,
            "deadbeef1234",
            "b.bin",
            PathBuf::from("/tmp/dup/b.bin"),
            100,
            true,
        );
        let dup_group = crate::scanners::wrap_group(
            ScanCategory::Duplicates,
            "deadbeef1234",
            "Group",
            vec![dup_a, dup_b],
        )
        .unwrap();
        let dup_root = crate::scanners::wrap_group(
            ScanCategory::Duplicates,
            "duplicates",
            "Duplicates",
            vec![dup_group],
        )
        .unwrap();

        let mut roots = vec![malware, dup_root];
        crate::scanners::dedup_roots_by_path(&mut roots);
        assert_eq!(roots.len(), 1, "singleton duplicate group must be dropped");
        assert_eq!(roots[0].category, ScanCategory::Malware);
    }

    #[test]
    fn folder_delete_nodes_rejects_symlink_dotdot() {
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("other");
        let important = dir.path().join("important");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::create_dir_all(&important).unwrap();
        let lnk = dir.path().join("lnk");
        std::os::unix::fs::symlink(&other, &lnk).unwrap();
        let ctx = ScanContext::for_root(dir.path(), crate::kb::IgnoreMatcher::default());
        assert!(folder_delete_nodes(&[lnk.join("..").join("important")], &ctx, false).is_err());

        // Ancestor + descendant overlap collapses to the ancestor once.
        let parent = dir.path().join("Downloads/old");
        let child = parent.join("sub");
        std::fs::create_dir_all(&child).unwrap();
        let nodes = folder_delete_nodes(&[child, parent.clone()], &ctx, false).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(nodes[0].path.as_deref(), Some(parent.as_path()));
    }

    #[test]
    fn rules_yara_import_merge_and_keygen_sign_verify_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let valid_yara = r#"rule NocruftUnitTest { strings: $a = "nocruft_marker" condition: $a }"#;
        let entries = parse_yara_source_entries(valid_yara, "shell", "unit").unwrap();
        assert_eq!(entries.len(), 1);
        assert!(parse_yara_source_entries("rule Broken { condition:", "shell", "bad").is_err());

        let out = dir.path().join("custom_yara.json");
        let (added1, total1) = merge_custom_yara_rules(&out, entries.clone()).unwrap();
        let (added2, total2) = merge_custom_yara_rules(&out, entries).unwrap();
        assert_eq!((added1, total1), (1, 1));
        assert_eq!((added2, total2), (0, 1));

        let (priv_path, pub_path) = crate::rule_sign::generate_keypair(dir.path()).unwrap();
        let priv_pem = std::fs::read_to_string(&priv_path).unwrap();
        let pub_pem = std::fs::read_to_string(&pub_path).unwrap();
        use p256::pkcs8::DecodePrivateKey;
        let sk = p256::ecdsa::SigningKey::from_pkcs8_pem(&priv_pem).unwrap();
        let mut rs = crate::protection::MalwareRuleset::default();
        rs.signature = Some(crate::rule_sign::sign_ruleset(&rs, &sk).unwrap());
        assert!(crate::rule_sign::verify_ruleset(&rs, Some(&pub_pem)).is_ok());
    }

    #[test]
    fn rules_source_validation_normalization_and_roundtrip() {
        assert_eq!(derive_source_id("My_Repo/Name.git"), "my_repo-name");
        assert!(is_valid_github_repo_url("https://github.com/org/repo"));
        assert!(is_valid_github_repo_url("https://github.com/org/repo.git"));
        assert!(!is_valid_github_repo_url("https://github.com/onlyone"));
        assert!(!is_valid_github_repo_url("http://github.com/org/repo"));
        assert_eq!(xml_escape("a&b<c>\"d"), "a&amp;b&lt;c&gt;&quot;d");

        let dir = tempfile::tempdir().unwrap();
        let yar = dir.path().join("sample.yar");
        std::fs::write(&yar, "rule T { condition: false }").unwrap();

        handle_rules_source(
            RulesSourceAction::AddGithub {
                url: "https://github.com/org/repo".into(),
                id: Some("MyRepo".into()),
                subdir: None,
                branch: None,
                all_os: false,
            },
            dir.path(),
            true,
        )
        .unwrap();
        assert!(
            handle_rules_source(
                RulesSourceAction::AddGithub {
                    url: "https://github.com/badonly".into(),
                    id: None,
                    subdir: None,
                    branch: None,
                    all_os: false,
                },
                dir.path(),
                true,
            )
            .is_err()
        );
        handle_rules_source(
            RulesSourceAction::AddFile {
                path: yar,
                id: Some("LocalOne".into()),
                category: Some("macho".into()),
            },
            dir.path(),
            true,
        )
        .unwrap();
        // Normalized removal matches original mixed-case ID.
        handle_rules_source(
            RulesSourceAction::Remove {
                id: "MyRepo".into(),
            },
            dir.path(),
            true,
        )
        .unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("sources.json")).unwrap())
                .unwrap();
        assert_eq!(saved["github"].as_array().unwrap().len(), 0);
        assert_eq!(saved["files"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn locates_sync_script_and_bundled_rules_in_pkgshare_layout() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("Cellar/nocruft/1.0.0");
        let exe = prefix.join("bin/nocruft");
        let script = prefix.join("share/nocruft/tools/sync_external_rules.py");
        let bundle = prefix.join("share/nocruft/data/nocruft_rules.json.gz");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::create_dir_all(script.parent().unwrap()).unwrap();
        std::fs::create_dir_all(bundle.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"").unwrap();
        std::fs::write(&script, b"").unwrap();
        std::fs::write(&bundle, b"").unwrap();

        let empty_rdir = dir.path().join("rules");
        let empty_cwd = dir.path().join("cwd");
        std::fs::create_dir_all(&empty_rdir).unwrap();
        std::fs::create_dir_all(&empty_cwd).unwrap();

        assert_eq!(
            locate_sync_script_from(Some(&empty_cwd), Some(&exe), &empty_rdir).as_deref(),
            Some(script.as_path())
        );
        assert_eq!(
            locate_bundled_rules_from(Some(&exe)).as_deref(),
            Some(bundle.as_path())
        );
    }

    #[test]
    fn cli_definitions_are_valid_and_documented() {
        use clap::CommandFactory;

        fn check_cmd(cmd: &clap::Command, path: &str) {
            assert!(cmd.get_about().is_some(), "missing about on `{path}`");
            for arg in cmd.get_arguments() {
                if matches!(arg.get_id().as_str(), "help" | "version") {
                    continue;
                }
                assert!(
                    arg.get_help().is_some(),
                    "missing help on `{path}` arg `{}`",
                    arg.get_id()
                );
                for pv in arg.get_possible_values() {
                    // Boolean flags (`true`/`false`) don't need value descriptions.
                    if matches!(pv.get_name(), "true" | "false") {
                        continue;
                    }
                    assert!(
                        pv.get_help().is_some(),
                        "missing help on `{path}` arg `{}` value `{}`",
                        arg.get_id(),
                        pv.get_name()
                    );
                }
            }
            for sub in cmd.get_subcommands() {
                if sub.get_name() == "help" {
                    continue;
                }
                check_cmd(sub, &format!("{path} {}", sub.get_name()));
            }
        }

        let cmd = Cli::command();
        check_cmd(&cmd, "nocruft");
        cmd.debug_assert();
    }
}

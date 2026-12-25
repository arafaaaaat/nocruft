use clap::Parser;
use nocruft::cli::MalwareModeArg;
use nocruft::kb::StateDb;
use nocruft::protection::{
    MalwareRuleset, MalwareScanConfig, MalwareScanMode, default_open_ruleset, monitor_cycle,
};
use nocruft::scanners::ScanContext;
use std::path::PathBuf;

fn parse_window_secs(s: &str) -> Result<f64, String> {
    let v = s
        .parse::<f64>()
        .map_err(|_| format!("invalid --window-secs value: {s}"))?;
    if !v.is_finite() || v <= 0.0 || v > 3600.0 {
        return Err(format!("--window-secs must be finite and in (0, 3600]: {s}"));
    }
    Ok(v)
}

#[derive(Parser)]
#[command(
    name = "nocruft-monitor",
    version,
    about = "Background malware and system health monitor for nocruft."
)]
struct MonitorCli {
    /// Directory to monitor (repeatable; defaults to ~/Downloads and ~/Library/LaunchAgents).
    #[arg(long = "watch-dir", value_name = "DIR")]
    watch_dirs: Vec<PathBuf>,

    /// Path to a custom signed rule pack (.json or .json.gz).
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,

    /// Scan thoroughness mode.
    #[arg(long, value_enum, default_value_t = MalwareModeArg::Protected)]
    mode: MalwareModeArg,

    /// Scan polling interval in seconds, in (0, 3600].
    #[arg(
        long,
        value_name = "SECS",
        default_value_t = 2.0,
        value_parser = parse_window_secs
    )]
    window_secs: f64,

    /// Stop after N monitoring cycles.
    #[arg(long, value_name = "N")]
    max_cycles: Option<usize>,

    /// Skip full sweep on the first cycle.
    #[arg(long)]
    no_initial_sweep: bool,

    /// Emit alerts and status snapshots as JSON.
    #[arg(long)]
    json: bool,

    /// Print one system telemetry snapshot (disk, RAM, load, battery) and exit.
    #[arg(long)]
    status: bool,

    /// Include system telemetry snapshots on each monitoring cycle.
    #[arg(long)]
    watch_system: bool,

    /// Accept a custom --rules pack without a valid ECDSA signature.
    #[arg(long)]
    allow_unsigned_rules: bool,
}

/// One system telemetry snapshot: disk, memory pressure, load average, battery.
fn system_snapshot() -> serde_json::Value {
    let disk = nocruft::optimize::get_disk_space(std::path::Path::new("/")).ok();
    let mem = nocruft::optimize::VmMemoryStats::read_current().ok();
    let load = {
        let mut l = [0f64; 3];
        let rc = unsafe { libc::getloadavg(l.as_mut_ptr(), 3) };
        if rc >= 3 {
            Some((l[0], l[1], l[2]))
        } else {
            None
        }
    };
    // Battery: read `pmset -g batt` first line percentage if present (bounded timeout).
    let battery = {
        let mut cmd = std::process::Command::new("/usr/bin/pmset");
        cmd.args(["-g", "batt"]);
        nocruft::protection::run_cmd_stdout_bounded_timeout(
            cmd,
            64 * 1024,
            std::time::Duration::from_secs(5),
        )
        .ok()
        .map(|out| String::from_utf8_lossy(&out).to_string())
        .and_then(|t| parse_battery_status(&t))
    };
    serde_json::json!({
        "kind": "system_status",
        "timestamp": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        "disk": disk.map(|d| serde_json::json!({
            "total_bytes": d.total_bytes,
            "available_bytes": d.available_bytes,
            "purgeable_bytes": d.purgeable_bytes
        })),
        "memory": mem.map(|m| serde_json::json!({
            "free_bytes": m.free_bytes,
            "active_bytes": m.active_bytes,
            "inactive_bytes": m.inactive_bytes,
            "wired_bytes": m.wired_bytes,
            "compressed_bytes": m.compressed_bytes,
            "purgeable_bytes": m.purgeable_bytes
        })),
        "load_average": load.map(|(a,b,c)| serde_json::json!([a,b,c])),
        "battery": battery
    })
}

fn parse_battery_status(t: &str) -> Option<serde_json::Value> {
    let pct = t.split_whitespace().find_map(|w| {
        w.trim_end_matches(';')
            .strip_suffix('%')?
            .parse::<u8>()
            .ok()
    })?;
    let low = t.to_ascii_lowercase();
    Some(serde_json::json!({
        "percent": pct,
        "state": if low.contains("discharging") { "discharging" } else if low.contains("not charging") { "not_charging" } else if low.contains("charging") { "charging" } else { "ac" },
        "raw": t.lines().nth(1).unwrap_or("").to_string()
    }))
}

fn main() {
    nocruft::fs_guard::disable_dataless_materialization();
    let cli = MonitorCli::parse();
    let mode = match cli.mode {
        MalwareModeArg::Fast => MalwareScanMode::Fast,
        MalwareModeArg::Default => MalwareScanMode::Default,
        MalwareModeArg::Smart => MalwareScanMode::Smart,
        MalwareModeArg::Protected => MalwareScanMode::Protected,
        MalwareModeArg::Paranoid => MalwareScanMode::Paranoid,
    };
    let initial_sweep = !cli.no_initial_sweep;

    if cli.status && !cli.watch_system {
        let snap = system_snapshot();
        if cli.json {
            println!(
                "{}",
                serde_json::to_string_pretty(&snap).unwrap_or_else(|e| {
                    serde_json::json!({ "error": e.to_string() }).to_string()
                })
            );
        } else {
            println!("{snap}");
        }
        return;
    }

    let db = match StateDb::open(&StateDb::default_path()) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("nocruft-monitor failed to open state db: {e}");
            std::process::exit(1);
        }
    };
    let ignore = match db.load_matcher() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("nocruft-monitor failed to load ignore list: {e}");
            std::process::exit(1);
        }
    };
    let mut ctx = ScanContext::system_default(ignore);

    let mut watch_dirs = cli.watch_dirs;
    if watch_dirs.is_empty() {
        watch_dirs.push(ctx.home.join("Downloads"));
        watch_dirs.push(ctx.home.join("Library/LaunchAgents"));
    }

    let ruleset: MalwareRuleset = match cli.rules {
        Some(rp) => {
            nocruft::rule_sign::load_signed_ruleset_from_path(&rp, cli.allow_unsigned_rules).unwrap_or_else(|e| {
                eprintln!("nocruft-monitor invalid or unsigned rules JSON {}: {e} (pass --allow-unsigned-rules to accept unsigned packs)", rp.display());
                std::process::exit(2);
            })
        }
        None => default_open_ruleset(),
    };
    let cfg = MalwareScanConfig::for_mode(mode);

    let mut cycle = 0usize;
    loop {
        if let Some(limit) = cli.max_cycles
            && cycle >= limit
        {
            break;
        }
        let secs = if cycle == 0 && initial_sweep {
            0.0
        } else {
            cli.window_secs
        };
        if cli.watch_system {
            let snap = system_snapshot();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&snap).unwrap_or_else(|e| {
                        serde_json::json!({ "error": e.to_string() }).to_string()
                    })
                );
            } else {
                println!("{snap}");
            }
        }
        match db.load_matcher() {
            Ok(fresh) => ctx.ignore = fresh,
            Err(e) => eprintln!("nocruft-monitor warning: keeping prior ignore list ({e})"),
        }
        let started = std::time::Instant::now();
        match monitor_cycle(&ctx, &watch_dirs, &ruleset, &cfg, &db, secs) {
            Ok(alerts) => {
                for a in alerts {
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string(&a).unwrap_or_else(|e| {
                                serde_json::json!({ "error": e.to_string() }).to_string()
                            })
                        );
                    } else {
                        println!(
                            "[ALERT] #{} {} -> {} ({})",
                            a.id,
                            a.rule_id,
                            a.path.display(),
                            a.detail
                        );
                    }
                }
            }
            Err(e) => eprintln!("nocruft-monitor cycle error: {e}"),
        }
        if secs > 0.0 {
            let want = std::time::Duration::from_secs_f64(secs);
            let elapsed = started.elapsed();
            if elapsed < want {
                std::thread::sleep(want - elapsed);
            }
        }
        cycle += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid_and_documented() {
        let cmd = MonitorCli::command();
        assert!(cmd.get_about().is_some());
        for arg in cmd.get_arguments() {
            if matches!(arg.get_id().as_str(), "help" | "version") {
                continue;
            }
            assert!(
                arg.get_help().is_some(),
                "missing help on --{}",
                arg.get_id()
            );
        }
        cmd.debug_assert();
    }

    #[test]
    fn parses_battery_status_percent_and_discharging() {
        let out = "Now drawing from 'Battery Power'\n -InternalBattery-0 (id=1)\t85%; discharging; 4:12 remaining present: true\n";
        let v = parse_battery_status(out).unwrap();
        assert_eq!(v["percent"], 85);
        assert_eq!(v["state"], "discharging");

        let hold = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t80%; AC attached; not charging present: true\n";
        assert_eq!(parse_battery_status(hold).unwrap()["state"], "not_charging");

        let chg = "Now drawing from 'AC Power'\n -InternalBattery-0 (id=1)\t55%; charging; 1:10 remaining present: true\n";
        assert_eq!(parse_battery_status(chg).unwrap()["state"], "charging");
    }
}

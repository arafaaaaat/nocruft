use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};
use tempfile::tempdir;

#[test]
fn cli_help_and_purge_dry_run_and_json_work() {
    let bin = env!("CARGO_BIN_EXE_nocruft");

    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    for cmd in [
        "clean",
        "purge",
        "analyze",
        "optimize",
        "ignore",
        "config",
        "cat",
        "smart-care",
        "apps",
        "clutter",
        "privacy",
        "protection",
        "performance",
        "folders",
        "mcp",
    ] {
        assert!(help_txt.contains(cmd), "missing subcommand {cmd} in --help");
    }

    // Create a synthetic Rust project in tempdir and run `nocruft --dry-run --json purge <dir> --force`
    let dir = tempdir().unwrap();
    let target_dir = dir.path().join("demo_rs/target");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(
        dir.path().join("demo_rs/Cargo.toml"),
        "[package]\nname=\"demo\"\n",
    )
    .unwrap();
    fs::write(target_dir.join("artifact.bin"), vec![7u8; 8192]).unwrap();

    let purge = Command::new(bin)
        .env("HOME", dir.path())
        .args(["--dry-run", "--json", "purge"])
        .arg(dir.path())
        .arg("--force")
        .output()
        .unwrap();
    assert!(
        purge.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&purge.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&purge.stdout).unwrap();
    assert_eq!(val["removed_count"], 1);
    assert!(target_dir.join("artifact.bin").exists());
}

#[test]
fn cli_mcp_stdio_roundtrip_exposes_24_tools() {
    let bin = env!("CARGO_BIN_EXE_nocruft");
    let mcp_home = tempdir().unwrap();
    let mut child = Command::new(bin)
        .env("HOME", mcp_home.path())
        .args(["--dry-run", "mcp", "--stdio"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();

    {
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{{}}}}"#
        )
        .unwrap();
        writeln!(
            stdin,
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"get_status","arguments":{{}}}}}}"#
        )
        .unwrap();
    }

    let stdout = child.stdout.take().unwrap();
    let lines: Vec<serde_json::Value> = BufReader::new(stdout)
        .lines()
        .map_while(|l| l.ok())
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(&l).unwrap())
        .collect();
    let status = child.wait().unwrap();
    assert!(status.success());
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[1]["result"]["tools"].as_array().unwrap().len(), 24);
    let tool_txt = lines[2]["result"]["content"][0]["text"].as_str().unwrap();
    let tool_json: serde_json::Value = serde_json::from_str(tool_txt).unwrap();
    assert_eq!(tool_json["schema_version"], 2);
    assert_eq!(tool_json["kind"], "status");
    assert_eq!(tool_json["is_running"], true);
    assert!(
        tool_json["is_access_enabled"].is_boolean(),
        "expected bool is_access_enabled, got {}",
        tool_json["is_access_enabled"]
    );
    assert_eq!(tool_json["contract_version"], "6.0");
}

#[test]
fn cli_and_nocruft_agent_daemon_roundtrip_dry_run() {
    let agent_bin = env!("CARGO_BIN_EXE_nocruft-agent");
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let sock = dir.path().join("agent.sock");

    let mut agent = Command::new(agent_bin)
        .args([
            "--dry-run",
            "--max-requests",
            "2",
            "--socket",
            &sock.to_string_lossy(),
            "--allow-unsigned-exe",
            nocruft_bin,
        ])
        // Detach stdio so an orphaned daemon can never hold the test harness's pipe open.
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();

    // Cold start of the YARA-X-linked binary can take ~2s on a debug build.
    for _ in 0..300 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    if !sock.exists() {
        let _ = agent.kill();
        panic!("nocruft-agent failed to bind socket");
    }

    let ping = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "--agent-sock"])
        .arg(&sock)
        .args(["performance", "ping-agent"])
        .output()
        .unwrap();
    assert!(
        ping.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ping.stderr)
    );
    let pv: serde_json::Value = serde_json::from_slice(&ping.stdout).unwrap();
    assert_eq!(pv["ok"], true);
    assert!(pv["detail"].as_str().unwrap().contains("dry_run=true"));

    let maint = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--dry-run", "--json", "--agent-sock"])
        .arg(&sock)
        .args(["performance", "run", "flush-dns"])
        .output()
        .unwrap();
    assert!(
        maint.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&maint.stderr)
    );
    let mv: serde_json::Value = serde_json::from_slice(&maint.stdout).unwrap();
    assert_eq!(mv["succeeded"], true);
    assert!(mv["detail"].as_str().unwrap().contains("via nocruft-agent"));

    let st = agent.wait().unwrap();
    assert!(st.success());
}

#[test]
fn cli_monitor_and_alerts_e2e_roundtrip() {
    let monitor_bin = env!("CARGO_BIN_EXE_nocruft-monitor");
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let dl = dir.path().join("Downloads");
    fs::create_dir_all(&dl).unwrap();
    let sample = dl.join("dropper.sh");
    fs::write(&sample, b"#!/bin/sh\necho monitor_e2e_marker\n").unwrap();

    let rules_file = dir.path().join("rules.json");
    fs::write(
        &rules_file,
        serde_json::json!({
            "ignored_team_ids": [],
            "rules": [{
                "kind": "byte_pattern",
                "malware_id": "OSX.MonitorE2E",
                "file_extension": "sh",
                "file_type": "script",
                "hex_or_ascii_substring": "monitor_e2e_marker"
            }]
        })
        .to_string(),
    )
    .unwrap();

    let mon = Command::new(monitor_bin)
        .env("HOME", dir.path())
        .args(["--watch-dir"])
        .arg(&dl)
        .args(["--rules"])
        .arg(&rules_file)
        .args([
            "--allow-unsigned-rules",
            "--mode",
            "protected",
            "--max-cycles",
            "1",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        mon.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mon.stderr)
    );
    let mon_txt = String::from_utf8_lossy(&mon.stdout);
    assert!(mon_txt.contains("OSX.MonitorE2E"), "stdout: {mon_txt}");

    let list_active = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "alerts", "list"])
        .output()
        .unwrap();
    assert!(list_active.status.success());
    let arr: Vec<serde_json::Value> = serde_json::from_slice(&list_active.stdout).unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["rule_id"], "OSX.MonitorE2E");

    let ack = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["alerts", "ack"])
        .output()
        .unwrap();
    assert!(ack.status.success());

    let list_after_ack = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "alerts", "list"])
        .output()
        .unwrap();
    let arr_after: Vec<serde_json::Value> = serde_json::from_slice(&list_after_ack.stdout).unwrap();
    assert!(arr_after.is_empty());

    let list_all = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "alerts", "list", "--all"])
        .output()
        .unwrap();
    let arr_all: Vec<serde_json::Value> = serde_json::from_slice(&list_all.stdout).unwrap();
    assert_eq!(arr_all.len(), 1);
    assert_eq!(arr_all[0]["acknowledged"], true);

    let clr = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["alerts", "clear"])
        .output()
        .unwrap();
    assert!(clr.status.success());

    // Verify protection `--mode paranoid --archive` runs cleanly end-to-end
    let prot = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--dry-run", "--json", "protection"])
        .arg(&dl)
        .args(["--rules"])
        .arg(&rules_file)
        .args([
            "--allow-unsigned-rules",
            "--mode",
            "paranoid",
            "--archive",
            "--pua",
            "--force",
        ])
        .output()
        .unwrap();
    assert!(
        prot.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&prot.stderr)
    );
    let pv: serde_json::Value = serde_json::from_slice(&prot.stdout).unwrap();
    assert_eq!(pv["removed_count"], 1);
    assert!(sample.exists(), "dry-run must preserve file");
}

#[test]
fn cli_rejects_unsigned_custom_rules_by_default() {
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let dl = dir.path().join("Downloads");
    fs::create_dir_all(&dl).unwrap();
    fs::write(dl.join("x.sh"), b"#!/bin/sh\necho x\n").unwrap();
    let rules_file = dir.path().join("unsigned.json");
    fs::write(&rules_file, r#"{"ignored_team_ids":[],"rules":[]}"#).unwrap();

    let out = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--dry-run", "--json", "protection"])
        .arg(&dl)
        .arg("--rules")
        .arg(&rules_file)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "unsigned rules must be rejected by default"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("signature"), "stderr: {err}");

    // With --allow-unsigned-rules the same pack is accepted.
    let ok = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--dry-run", "--json", "protection"])
        .arg(&dl)
        .arg("--rules")
        .arg(&rules_file)
        .arg("--allow-unsigned-rules")
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
}

#[test]
fn cli_folders_delete_moves_folder_to_trash() {
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let folder = dir.path().join("Downloads/old-project");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("notes.txt"), b"old notes").unwrap();

    let out = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "folders", "delete"])
        .arg(&folder)
        .arg("--force")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["removed_count"], 1);
    assert!(!folder.exists());
    assert!(dir.path().join(".Trash/old-project/notes.txt").exists());

    // Protected roots are refused even with --force.
    let bad = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "folders", "delete"])
        .arg(dir.path().join("Downloads"))
        .arg("--force")
        .output()
        .unwrap();
    assert!(!bad.status.success());
}

#[test]
fn cli_rejects_relative_protected_folder_path() {
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let docs = dir.path().join("Documents");
    fs::create_dir_all(&docs).unwrap();
    fs::write(docs.join("keep.txt"), b"keep").unwrap();

    let out = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args([
            "--dry-run",
            "--json",
            "folders",
            "delete",
            "--force",
            "Documents",
        ])
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "relative protected path must be refused; stdout={}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("protected"));
    assert!(docs.join("keep.txt").exists());
}

#[test]
fn cli_trash_default_empties_trash_without_renaming_inside_it() {
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let trash = dir.path().join(".Trash");
    fs::create_dir_all(&trash).unwrap();
    fs::write(trash.join("old.zip"), vec![7u8; 4096]).unwrap();

    let cfg = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["config", "--trash-default", "true"])
        .output()
        .unwrap();
    assert!(cfg.status.success());

    let out = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "clean", "trash", "--force"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let leftovers: Vec<_> = fs::read_dir(&trash)
        .unwrap()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    assert!(leftovers.is_empty(), "trash still contains {leftovers:?}");
}

#[test]
fn cli_ignore_add_stores_absolute_path() {
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let keep = dir.path().join("Documents/keep");
    fs::create_dir_all(&keep).unwrap();
    let out = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args(["ignore", "add", "Documents/keep"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let list = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args(["--json", "ignore", "list"])
        .output()
        .unwrap();
    assert!(list.status.success());
    let rules: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    let path = rules[0]["path"].as_str().unwrap();
    assert!(std::path::Path::new(path).is_absolute(), "path={path}");
    assert!(path.ends_with("Documents/keep"), "path={path}");
}

#[test]
fn cli_global_json_flag_emits_json_for_all_affected_commands() {
    let nocruft_bin = env!("CARGO_BIN_EXE_nocruft");
    let dir = tempdir().unwrap();
    let keep = dir.path().join("Documents/keep_json");
    fs::create_dir_all(&keep).unwrap();

    // ignore add --json
    let add = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args(["--json", "ignore", "add", "Documents/keep_json"])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_json: serde_json::Value = serde_json::from_slice(&add.stdout)
        .unwrap_or_else(|e| panic!("ignore add non-json stdout {:?}: {e}", String::from_utf8_lossy(&add.stdout)));
    assert!(add_json["path"].as_str().unwrap().ends_with("Documents/keep_json"));

    // ignore remove --json
    let rm = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args(["--json", "ignore", "remove", "Documents/keep_json"])
        .output()
        .unwrap();
    assert!(
        rm.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&rm.stderr)
    );
    let rm_json: serde_json::Value = serde_json::from_slice(&rm.stdout)
        .unwrap_or_else(|e| panic!("ignore remove non-json stdout {:?}: {e}", String::from_utf8_lossy(&rm.stdout)));
    assert_eq!(rm_json["removed"], true);

    // folders cloud --json
    let cloud = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "folders", "cloud"])
        .output()
        .unwrap();
    assert!(
        cloud.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cloud.stderr)
    );
    let cloud_json: serde_json::Value = serde_json::from_slice(&cloud.stdout)
        .unwrap_or_else(|e| panic!("folders cloud non-json stdout {:?}: {e}", String::from_utf8_lossy(&cloud.stdout)));
    assert!(cloud_json.is_array());

    // apps uninstall (not found) --json
    let uninst = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "apps", "uninstall", "NoSuchAppXYZ_12345"])
        .output()
        .unwrap();
    assert!(
        !uninst.status.success(),
        "missing app must exit non-zero; stdout={}",
        String::from_utf8_lossy(&uninst.stdout)
    );
    let uninst_json: serde_json::Value = serde_json::from_slice(&uninst.stdout)
        .unwrap_or_else(|e| panic!("apps uninstall non-json stdout {:?}: {e}", String::from_utf8_lossy(&uninst.stdout)));
    assert_eq!(uninst_json["found"], false);

    // performance remove (not found) --json exits non-zero.
    let perf = Command::new(nocruft_bin)
        .env("HOME", dir.path())
        .args(["--json", "performance", "remove", "nonexistent_id_12345"])
        .output()
        .unwrap();
    assert!(!perf.status.success(), "missing performance item must exit non-zero");
    let perf_json: serde_json::Value = serde_json::from_slice(&perf.stdout).unwrap();
    assert_eq!(perf_json["found"], false);
}

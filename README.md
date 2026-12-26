<div align="center">

# nocruft

**Fast, safe macOS system cleaner, YARA-X malware scanner, and storage analyzer written in Rust.**

[![CI](https://github.com/arafaaaaat/nocruft/actions/workflows/ci.yml/badge.svg)](https://github.com/arafaaaaat/nocruft/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/arafaaaaat/nocruft?style=flat-square)](https://github.com/arafaaaaat/nocruft/releases)
[![Homebrew](https://img.shields.io/badge/homebrew-arafaaaaat%2Ftap%2Fnocruft-fbb040?style=flat-square&logo=homebrew)](https://github.com/arafaaaaat/homebrew-tap)
![Platform](https://img.shields.io/badge/platform-macOS-black?style=flat-square&logo=apple)
![Rust](https://img.shields.io/badge/rust-2024-orange?style=flat-square&logo=rust)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

```bash
brew install arafaaaaat/tap/nocruft
```

*On Homebrew 7+, confirm the tap-trust prompt or run `brew trust --formula arafaaaaat/tap/nocruft` first.*

<br />

<img src="docs/demo/demo.gif" alt="nocruft interactive purge review TUI" width="900" />

</div>

---

`nocruft` unifies system cleanup, build-artifact purging, interactive disk analysis, app management, browser privacy cleanup, and YARA-X malware scanning in one native macOS CLI/TUI — with `--dry-run`, `O_NOFOLLOW` symlink guards, Trash-first deletes, protected-root enforcement, and a built-in 24-tool MCP server.

## Why nocruft?

| Guarantee | How It Works |
| :--- | :--- |
| **Safe by default** | `--dry-run` previews mutations, Trash-first deletes where supported, and protected macOS roots are enforced in `src/fs_guard.rs`. |
| **Symlink & TOCTOU guards** | Bounded `O_NOFOLLOW` reads and symlink-chain validation prevent escape attacks during cleanup and privileged actions. |
| **APFS-accurate sizing** | Native macOS `getattrlistbulk` traversal with hardlink deduplication for real on-disk footprint numbers. |
| **Extensible threat engine** | Embedded `nocruft.rules` v1.0 pack (16,448 base, 1,190 extended, 3,047 YARA-X, 82 Mach-O section-hash, and 11 behavior rules) plus ES256-signed custom packs. |
| **Agent & script native** | `--json` output across commands plus a 24-tool stdio MCP server (`nocruft mcp`). |
| **Zero runtime deps** | Single native release binary (bundled SQLite + YARA-X + rules pack) linked only against macOS system frameworks. |

## Visual Tour

### Interactive Storage Explorer (`analyze`)

Drill through directories with proportional usage bars and keyboard navigation (`j`/`k`, `Enter`/`h`, `d` delete, `?` help, `q` quit).

<div align="center">
  <img src="docs/demo/analyze.gif" alt="nocruft SpaceLens storage analyzer TUI" width="880" />
</div>

### Rules, Telemetry & Machine-Readable JSON

Inspect loaded rules, capture system telemetry via `nocruft-monitor`, and pipe structured JSON into scripts or agents.

<div align="center">
  <img src="docs/demo/cli.gif" alt="nocruft CLI rules status, monitor telemetry, and JSON output" width="880" />
</div>

## Install

### Homebrew (recommended)

```bash
brew install arafaaaaat/tap/nocruft
```

Installs three binaries plus rule/sync assets in `$(brew --prefix)/share/nocruft/`:

| Binary | Role |
| :--- | :--- |
| `nocruft` | Main CLI, interactive TUIs, and MCP server |
| `nocruft-agent` | Privileged maintenance helper daemon (Unix domain socket) |
| `nocruft-monitor` | Headless background malware monitor & telemetry snapshotter |

### Build from Source

Requires macOS, a Rust toolchain supporting the 2024 edition (`rustc` 1.85+), and Xcode Command Line Tools.

```bash
git clone https://github.com/arafaaaaat/nocruft.git
cd nocruft
cargo build --release --bins
```

Optional external rule syncing (`nocruft rules sync` / `nocruft rules schedule`) requires **Python 3.11+** (`tomllib`) and `git`.

## Quick Examples

```bash
# Preview a unified scan across junk, protection, performance, updates, and clutter
nocruft --dry-run smart-care

# Interactively review and purge build artifacts (target/, node_modules/, .venv/, .next/, etc.)
nocruft --dry-run purge ~/Developer

# Explore disk usage interactively (SpaceLens TUI)
nocruft analyze ~

# Run a machine-readable malware & persistence scan
nocruft --dry-run --json protection ~/Downloads

# Inspect bundled/synced rules and system telemetry
nocruft rules status
nocruft-monitor --status --json
```

## Benchmarks

Measured locally on Apple Silicon (macOS 27.3.1, Homebrew release build, 26 MB stripped thin-LTO `nocruft` binary; 1 warmup + `n=5` runs against a synthetic demo tree):

| Command | Dataset / Scope | Median | Min – Max |
| :--- | :--- | ---: | ---: |
| `nocruft --dry-run --json purge ~/Developer` | 611 MB tree / 529 MB artifacts | **5.7 ms** | 5.5 – 6.2 ms |
| `nocruft-monitor --status --json` | Disk, VM memory, load, battery | **31.1 ms** | 29.7 – 32.7 ms |
| `nocruft rules status` | 16,448 base + 1,190 ext + 3,047 YARA-X rules | **53.2 ms** | 52.6 – 53.9 ms |
| `nocruft --dry-run --json protection ~/Downloads --mode fast` | Full sweep incl. system persistence & YARA-X | **14.6 s** | 13.7 – 16.3 s |

## MCP Server (AI Agents)

`nocruft mcp` exposes **24 tools** over stdio for MCP-compatible clients (Claude Desktop, Cursor, Antigravity, etc.):

```json
{
  "mcpServers": {
    "nocruft": {
      "command": "nocruft",
      "args": ["mcp"]
    }
  }
}
```

<details>
<summary><strong>View all 24 MCP tools</strong></summary>

- **System & visibility:** `get_status`, `get_disk_space`, `describe_folders`, `get_mac_profile`, `find_dormant_space`, `get_recent_changes`, `get_app_footprint`, `get_performance`
- **Scanning:** `scan_junk`, `scan_app_leftovers`, `scan_apps_32bit`, `scan_applications`, `scan_app_updates`, `scan_duplicates`, `scan_purgeable_space`
- **Review & actions:** `browse_scan`, `select_items`, `clean_up`, `move_items`, `run_maintenance_tasks`, `remove_performance_items`, `finish_run`, `open_nocruft`, `allow_helper`

</details>

<details>
<summary><strong>Full command & flag reference</strong></summary>

### Commands

| Command | Description |
| :--- | :--- |
| `smart-care` | Unified scan across junk, protection, performance, updates, and clutter |
| `clean` | Scan and review caches, logs, trash, and broken preferences |
| `purge [path]` | Find and remove development build artifacts |
| `analyze [path]` | Interactive storage explorer (SpaceLens TUI) |
| `clutter` | Duplicate files, similar images, and large/old files |
| `apps` | Uninstall or reset apps, find leftovers, check 32-bit apps, installers, and updates |
| `privacy` | Clean browser data (Safari, Chrome/Chromium, Firefox) |
| `protection [path]` | Malware and persistence scanner (YARA-X, hashes, heuristics) |
| `performance` | Inspect/manage login & background items and run maintenance tasks |
| `optimize` | Maintenance tasks, RAM cleanup, and purgeable disk space |
| `folders` | Folder intelligence and local cloud storage analysis |
| `alerts` | List, acknowledge, or clear alerts from `nocruft-monitor` |
| `rules` | Manage, validate, import, sign, sync, and schedule rule packs |
| `ignore` | Manage paths skipped by `clean` and `purge` |
| `config` | Configure CLI preferences |
| `mcp` | Run the 24-tool MCP server over stdio |
| `cat` | Summon a friend |

### Global Flags

| Flag | Description |
| :--- | :--- |
| `--dry-run` | Preview actions without modifying or deleting files |
| `--json` | Emit machine-readable JSON |
| `--agent-sock <path>` | Route privileged actions through `nocruft-agent` |

</details>

<details>
<summary><strong>Rules, external feeds & ES256 signing</strong></summary>

`nocruft` uses the composable `nocruft.rules` v1.0 format ([`data/rules.schema.json`](data/rules.schema.json)) with local overrides and feeds stored in `~/.config/nocruft/rules/`.

```bash
nocruft rules status
nocruft rules sync                                    # pull & deduplicate external feeds
nocruft rules schedule install                        # 12h per-user LaunchAgent
nocruft rules source add-github <owner/repo> --path <dir>
nocruft rules source add-file <path/to/rules.yar>
nocruft rules validate <pack.json|.gz> --allow-unsigned
```

Custom `--rules` packs require a valid ECDSA P-256 signature unless `--allow-unsigned-rules` is passed explicitly:

```bash
nocruft rules keygen --out ~/.config/nocruft/rules
nocruft rules sign <pack.json> --key ~/.config/nocruft/rules/nocruft-rules.key
```

Key lookup order: `NOCRUFT_RULES_PUBKEY` → `~/.config/nocruft/rules/nocruft-rules.pub` → bundled `PROD_PUBLIC_KEY_PEM` in [`src/rule_sign.rs`](src/rule_sign.rs). Never commit `nocruft-rules.key`.

### Upstream Feed Licenses

External feeds synced at runtime keep their upstream licenses and attribution:
- `elastic/protections-artifacts` (`behavior/rules/{macos,cross-platform}`, `yara/rules/{MacOS,Macos,Multi}_*`) — Elastic License v2 (`ransomware/artifact.lua` excluded)
- `YARAHQ/yara-forge` (`core` release) — per-rule upstream licenses
- `Neo23x0/signature-base` (`yara/`) — Detection Rule License (DRL) 1.1

</details>

## Contributing & Security

- Report bugs, feature requests, or rule false positives via [GitHub Issues](https://github.com/arafaaaaat/nocruft/issues).
- Report security vulnerabilities privately — see [`SECURITY.md`](SECURITY.md).
- Contribution guidelines and local dev checks — see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- Release history — see [`CHANGELOG.md`](CHANGELOG.md).

<br />

<div align="center">
  <img src="docs/demo/cat.gif" alt="nocruft cat easter egg" width="420" />
</div>

## License

MIT — see [LICENSE](LICENSE).

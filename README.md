<div align="center">

# nocruft

**Fast, safe macOS system cleaner, malware scanner, and storage analyzer written in Rust.**

![Platform](https://img.shields.io/badge/platform-macOS-black?style=flat-square)
![Rust](https://img.shields.io/badge/rust-2024-orange?style=flat-square&logo=rust)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)

</div>

---

`nocruft` brings system cleanup, build-artifact purging, app management, storage exploration, browser privacy cleanup, and YARA-X malware scanning into a single macOS CLI/TUI with safe defaults (`--dry-run`, `O_NOFOLLOW` symlink guards, Trash-first deletes, and protected-root enforcement).

## Highlights

- **Safe by default** — APFS-accurate sizing (`getattrlistbulk`), hardlink deduplication, protected macOS root guards, symlink-escape rejection, and `--dry-run` preview on destructive commands.
- **Fast local scanning** — parallelized traversal (`rayon`), `blake3`-keyed compiled rule caches (`postcard` + YARA-X `.yarc`), and a single native macOS C helper (`disk_recovery.c`).
- **Extensible threat engine** — YARA-X rules, Mach-O section hashes, behavior rules, open heuristics, and ES256-signed custom rule packs (`nocruft.rules` v1.0).
- **Script & agent friendly** — `--json` output across commands plus a built-in 24-tool stdio MCP server.

## Quick Start

Install via Homebrew on macOS:

```bash
brew install arafaaaaat/tap/nocruft
```

Or build from source (requires macOS and a Rust toolchain, 2024 edition):

```bash
cargo build --release --bins
```

Binaries built in `target/release/`:

| Binary | Role |
| :--- | :--- |
| `nocruft` | Main CLI and interactive TUI |
| `nocruft-agent` | Privileged maintenance helper daemon (Unix socket) |
| `nocruft-monitor` | Headless background malware monitor |

Optional external rule syncing (`tools/sync_external_rules.py`) requires Python 3.11+ and `git`.

```bash
# Preview a combined cleanup + protection + optimization scan
nocruft --dry-run smart-care

# Remove build artifacts (target/, node_modules/, etc.) with preview
nocruft --dry-run purge ~/Developer

# Machine-readable malware scan
nocruft --json protection ~/Downloads

# Explore disk usage interactively
nocruft analyze ~
```

## Commands

| Command | Description |
| :--- | :--- |
| `smart-care` | Unified scan across junk, protection, performance, updates, and clutter |
| `clean` | Scan and review caches, logs, trash, and broken preferences |
| `purge [path]` | Find and remove development build artifacts |
| `analyze [path]` | Interactive storage explorer |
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

### Global Flags

| Flag | Description |
| :--- | :--- |
| `--dry-run` | Preview actions without modifying or deleting files |
| `--json` | Emit machine-readable JSON |
| `--agent-sock <path>` | Route privileged actions through `nocruft-agent` |

## Rules & Feeds

`nocruft` uses the composable `nocruft.rules` v1.0 format ([`data/rules.schema.json`](data/rules.schema.json)) with local overrides and feeds stored in `~/.config/nocruft/rules/`.

```bash
nocruft rules status
nocruft rules sync                                    # pull & deduplicate external feeds
nocruft rules schedule install                        # 12h per-user LaunchAgent
nocruft rules source add-github <owner/repo> --path <dir>
nocruft rules source add-file <path/to/rules.yar>
nocruft rules validate <pack.json|.gz> --allow-unsigned
```

### Signing Custom Packs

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

## License

MIT — see [LICENSE](LICENSE).

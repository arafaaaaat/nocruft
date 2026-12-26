# Changelog

All notable changes to `nocruft` will be documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Reproducible VHS terminal demos (`docs/demo/`) and social preview banner (`docs/social-preview.png`).
- GitHub Actions CI (`ci.yml`) and multi-arch macOS release workflow (`release.yml`).
- Community & security docs (`SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and issue templates).
- Redesigned `README.md` with badges, visual tour, safety model, MCP config snippet, and verified benchmarks.

## [1.0.0] - 2026-12-25

### Added
- Initial public release of `nocruft`, `nocruft-agent`, and `nocruft-monitor`.
- Unified system cleaner, `purge` build-artifact scanner, interactive `analyze` SpaceLens TUI, clutter finder, app manager, browser privacy cleaner, folder intelligence, and system optimizer.
- Malware and persistence scanner backed by YARA-X, Mach-O section hashes, behavior rules, open heuristics, and ES256-signed `nocruft.rules` v1.0 packs.
- External rule feed syncing (`tools/sync_external_rules.py`) with optional 12h per-user LaunchAgent scheduling.
- 24-tool stdio MCP server (`nocruft mcp`) and `--json` / `--dry-run` support across commands.
- Homebrew tap distribution (`brew install arafaaaaat/tap/nocruft`) with `<prefix>/share/nocruft/` lookup for bundled rules and sync scripts.

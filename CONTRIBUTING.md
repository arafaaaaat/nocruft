# Contributing to nocruft

Thanks for contributing!

## Development Setup

Requirements:
- macOS (Apple Silicon or Intel)
- Rust toolchain supporting the 2024 edition (`rustc` 1.85+)
- Xcode Command Line Tools (`cc` / Apple frameworks)
- Optional: Python 3.11+ and `git` for `tools/sync_external_rules.py`

```bash
git clone https://github.com/arafaaaaat/nocruft.git
cd nocruft
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release --bins
```

## Safety Guidelines

Any change touching deletion, `nocruft-agent`, `fs_guard.rs`, or rule loading must:
- Respect `--dry-run` and never mutate files during preview.
- Keep `O_NOFOLLOW` / symlink-escape guards and protected macOS root checks intact.
- Preserve signature enforcement for custom `--rules` packs (`--allow-unsigned-rules` must stay opt-in).
- Include focused unit or end-to-end tests (`tests/cli_e2e.rs`) using `tempfile` directories.

## Rule Packs & Upstream Licenses

- Never commit private signing keys (`nocruft-rules.key`).
- External rule feeds pulled by `tools/sync_external_rules.py` must retain their upstream licenses and `meta:` attribution blocks.
- Validate custom packs before submitting changes:
  ```bash
  nocruft rules validate <pack.json|.gz> --allow-unsigned
  ```

## Demo GIFs

Terminal GIFs in `docs/demo/` are generated reproducibly with [VHS](https://github.com/charmbracelet/vhs) from `.tape` scripts against a synthetic demo directory so no personal filenames or usernames appear.

## Pull Requests

1. Keep changes focused and run `cargo clippy --all-targets -- -D warnings` and `cargo test`.
2. Update `README.md` or tests if CLI flags, JSON schemas, or MCP tools change.
3. Open a pull request against `main` describing what changed and how you verified it.

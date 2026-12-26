# Security Policy

Because `nocruft` deletes files, inspects persistence mechanisms, and includes a privileged helper daemon (`nocruft-agent`), security issues are taken seriously.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (such as protected-root bypasses, symlink/TOCTOU escapes, `nocruft-agent` privilege escalation, rule signature verification bypasses, or MCP injection issues).

Instead, report privately via [GitHub Private Vulnerability Reporting](https://github.com/arafaaaaat/nocruft/security/advisories/new).

Include:
- Affected version (`nocruft --version`) and macOS version/architecture.
- Exact reproduction steps using a harmless test directory or `--dry-run` whenever possible.
- Impact assessment (arbitrary delete, privilege escalation, unsigned rule acceptance, etc.).

## Rule False Positives

For non-security false positives or detection gaps in YARA-X / behavior rules, use the **Rule false positive / detection gap** issue template with the rule ID and file SHA-256 only (do not attach live malware).

## Security Design Overview

- **Dry-run & Trash-first defaults:** `--dry-run` previews mutations without deleting or modifying files.
- **Symlink & root guards:** Bounded `O_NOFOLLOW` reads, symlink-chain rejection, and protected macOS system-root enforcement in `src/fs_guard.rs`.
- **Signed custom rule packs:** Custom `--rules` packs require a valid ECDSA P-256 (ES256) signature unless `--allow-unsigned-rules` is passed explicitly.
- **Privileged helper isolation:** `nocruft-agent` authenticates clients over a Unix domain socket with explicit UID / Team ID / root-owned non-writable executable checks.

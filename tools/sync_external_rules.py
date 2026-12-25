#!/usr/bin/env python3
"""Sync, filter, deduplicate, and package external rule feeds into `nocruft.rules` v1.0.0.

Sources (preserves every upstream license and `meta:` block verbatim):
1. Elastic `protections-artifacts`:
   - `behavior/rules/{macos,cross-platform}/*.toml` -> `match.kind: "behavior"` (Elastic License v2)
   - `yara/rules/{MacOS,Macos,Multi}_*.yar` -> `match.kind: "yara"` (Elastic License v2)
   - `ransomware/artifact.lua` is intentionally NOT imported (commercial Elasticsearch license only).
2. YARA Forge (`YARAHQ/yara-forge` latest `core` release zip):
   - YARA-X-compatible macOS & cross-platform rules (excludes PE/dotnet/ELF/unsupported-global rules)
3. Neo23x0 `signature-base` (`yara/`):
   - YARA-X-compatible macOS & cross-platform rules (Detection Rule License 1.1)

Supports manual checks, stale-interval gating (for 12h/daily LaunchAgent runs),
atomic validation-gated installs, `.bak` backups, and `sync_state.json` tracking.

Usage:
    python3 tools/sync_external_rules.py --check-only --json
    python3 tools/sync_external_rules.py --if-stale-hours 12
    python3 tools/sync_external_rules.py --force --out-dir ~/.config/nocruft/rules
"""

from __future__ import annotations

import argparse
import fcntl
import gzip
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BUNDLED = ROOT / "data" / "nocruft_rules.json.gz"
DEFAULT_OUT = Path.home() / ".config" / "nocruft" / "rules"
STATE_FILE = "sync_state.json"
SOURCES_FILE = "sources.json"
LOCK_FILE = ".sync.lock"

ELASTIC_REPO = "https://github.com/elastic/protections-artifacts.git"
SIGBASE_REPO = "https://github.com/Neo23x0/signature-base.git"

# Modules/globals unsupported by nocruft's current YARA-X runner or Windows/Linux-binary-only.
UNSUPPORTED_TOKENS_RE = re.compile(
    r"\b(?:pe|dotnet|elf|cuckoo|androguard|dex|vt|magic|hash|math)\."
    r"|\b(?:filename|filepath|extension|filetype)\b",
)
UNSUPPORTED_IMPORTS_RE = re.compile(
    r'^\s*import\s+"(pe|dotnet|elf|cuckoo|androguard|dex|vt|magic|hash|math)"',
    re.M,
)
RULE_START_RE = re.compile(
    r"^(?P<mods>(?:(?:private|global)\s+)*)rule\s+(?P<name>[A-Za-z_][A-Za-z0-9_]*)\b",
    re.M,
)
WINDOWS_ONLY_COND_RE = re.compile(
    r"uint16\s*\(\s*0\s*\)\s*==\s*0x5[aA]4[dD]"
    r"|uint16be\s*\(\s*0\s*\)\s*==\s*0x4[dD]5[aA]",
)
ELF_ONLY_COND_RE = re.compile(
    r"uint32\s*\(\s*0\s*\)\s*==\s*0x464[cC]457[fF]"
    r"|uint32be\s*\(\s*0\s*\)\s*==\s*0x7[fF]454[cC]46",
)
RULE_ID_BAD_RE = re.compile(r"[^A-Za-z0-9._/-]+")


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    return (dt or utc_now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None


def safe_rule_id(raw: str, fallback: str) -> str:
    cleaned = RULE_ID_BAD_RE.sub("_", raw).strip("._/-")
    if not cleaned or not cleaned[0].isalnum():
        return fallback
    return cleaned[:96]


def normalize_rule_body(src: str) -> str:
    """Hashable canonical form of a YARA rule's logic (ignores rule name & meta whitespace)."""
    brace = src.find("{")
    body = src[brace:] if brace >= 0 else src
    body = re.sub(r"/\*.*?\*/", " ", body, flags=re.S)
    body = re.sub(r"//[^\n]*", " ", body)
    body = re.sub(r"\bmeta\s*:.*?(?=\b(?:strings|condition)\s*:)", " ", body, flags=re.S | re.I)
    return re.sub(r"\s+", " ", body).strip()


def body_sha256(src: str) -> str:
    return hashlib.sha256(normalize_rule_body(src).encode("utf-8", errors="replace")).hexdigest()


def extract_yara_rules(text: str) -> list[tuple[str, bool, str]]:
    """Return list of (rule_name, is_private, full_rule_source) from a YARA file."""
    results: list[tuple[str, bool, str]] = []
    n = len(text)
    for m in RULE_START_RE.finditer(text):
        start = m.start()
        mods = m.group("mods") or ""
        name = m.group("name")
        is_private = "private" in mods.split()
        brace_open = text.find("{", m.end())
        if brace_open < 0:
            continue
        depth = 0
        j = brace_open
        in_str = False
        in_regex = False
        in_sl = False
        in_ml = False
        escaped = False
        end = -1
        while j < n:
            ch = text[j]
            nxt = text[j + 1] if j + 1 < n else ""
            if in_sl:
                if ch == "\n":
                    in_sl = False
                j += 1
                continue
            if in_ml:
                if ch == "*" and nxt == "/":
                    in_ml = False
                    j += 2
                    continue
                j += 1
                continue
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
                j += 1
                continue
            if in_regex:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == "/":
                    in_regex = False
                j += 1
                continue
            if ch == "/" and nxt == "/":
                in_sl = True
                j += 2
                continue
            if ch == "/" and nxt == "*":
                in_ml = True
                j += 2
                continue
            if ch == "/":
                k = j - 1
                while k >= 0 and text[k] in " \t\r\n":
                    k -= 1
                if k >= 0 and text[k] in "=~(,!":
                    in_regex = True
                    j += 1
                    continue
            if ch == '"':
                in_str = True
                j += 1
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = j + 1
                    break
            j += 1
        if end > start:
            chunk = text[start:end].strip()
            if len(RULE_START_RE.findall(chunk)) == 1:
                results.append((name, is_private, chunk))
    return results


def guess_category(name: str, src: str, origin_hint: str = "") -> str:
    combined = f"{origin_hint} {name} {src[:600]}".lower()
    if any(k in combined for k in ("applescript", "apple_script", ".scpt", "osascript")):
        return "apple_script"
    if any(k in combined for k in ("_py_", "python", ".py", "pyinstaller")) and "macho" not in combined:
        return "python"
    if any(k in combined for k in ("javascript", "_js_", "node.js", "nodejs", ".mjs", ".cjs")) and "macho" not in combined:
        return "java_script"
    if any(k in combined for k in ("_pl_", "perl")) and "macho" not in combined:
        return "perl"
    if any(k in combined for k in ("plist", "launchagent", "launchdaemon", "configuration profile")):
        return "plist"
    if any(k in combined for k in ("shell", "_sh_", "bash", "zsh", "cron")) and "macho" not in combined:
        return "shell"
    return "macho"


def is_macos_or_cross_platform(
    name: str, src: str, origin_hint: str, *, strict_os: bool
) -> tuple[bool, str | None]:
    if UNSUPPORTED_IMPORTS_RE.search(src) or UNSUPPORTED_TOKENS_RE.search(src):
        return False, "unsupported_module_or_global"
    if WINDOWS_ONLY_COND_RE.search(src) and not re.search(r"mac|osx|darwin|macho|0xfeedfac", src, re.I):
        return False, "windows_pe_only"
    if ELF_ONLY_COND_RE.search(src) and not re.search(r"mac|osx|darwin|macho|0xfeedfac", src, re.I):
        return False, "linux_elf_only"
    hint_lower = f"{origin_hint} {name}".lower()
    if any(
        tok in hint_lower
        for tok in ("windows_", "win_", "win32", "win64", "msil", "powershell", "linux_", "lnx_", "android_", "apk_")
    ) and not re.search(r"mac|osx|darwin|macho|multi", hint_lower):
        return False, "non_macos_platform"
    if strict_os:
        meta_match = re.search(r"\bmeta\s*:(.*?)(?=\b(?:strings|condition)\s*:)", src, re.S | re.I)
        meta_text = meta_match.group(1) if meta_match else ""
        if re.search(r'\bos\s*=\s*"windows"', meta_text, re.I):
            return False, "non_macos_platform"
        if re.search(r'\b(?:os|platform)\s*=\s*"linux"', meta_text, re.I) and not re.search(
            r"mac|darwin|multi", meta_text, re.I
        ):
            return False, "non_macos_platform"
    return True, None


def extract_meta_field(src: str, key: str) -> str | None:
    m = re.search(rf'^\s*{re.escape(key)}\s*=\s*"([^"]*)"', src, re.M | re.I)
    return m.group(1).strip() if m and m.group(1).strip() else None


def rotate_log_if_large(log_path: Path, max_bytes: int = 1024 * 1024) -> None:
    try:
        if log_path.is_file() and log_path.stat().st_size > max_bytes:
            bak = log_path.with_name(f"{log_path.name}.bak")
            shutil.copy2(log_path, bak)
            tail = log_path.read_bytes()[-(max_bytes // 4):]
            nl = tail.find(b"\n")
            log_path.write_bytes(tail[nl + 1:] if nl >= 0 else tail)
    except OSError:
        pass


def load_sources(out_dir: Path, errors: dict[str, str] | None = None) -> dict:
    p = out_dir / SOURCES_FILE
    if not p.is_file():
        return {"github": [], "files": []}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as err:
        if errors is not None:
            errors["sources.json"] = str(err)
        return {"github": [], "files": []}
    if not isinstance(data, dict):
        if errors is not None:
            errors["sources.json"] = "expected JSON object"
        return {"github": [], "files": []}
    return {
        "github": [x for x in data.get("github", []) if isinstance(x, dict) and x.get("enabled", True)],
        "files": [x for x in data.get("files", []) if isinstance(x, dict) and x.get("enabled", True)],
    }


def hash_local_yara_source(raw_path: str) -> str:
    p = Path(raw_path).expanduser()
    if p.is_symlink() or not p.exists():
        return "missing"
    h = hashlib.sha256()
    targets = (
        sorted(
            list(p.rglob("*.yar")) + list(p.rglob("*.yara"))
        )
        if p.is_dir()
        else [p]
    )
    for t in targets:
        if t.is_symlink() or not t.is_file():
            continue
        h.update(str(t).encode("utf-8"))
        h.update(b"\0")
        h.update(t.read_bytes())
        h.update(b"\0")
    return h.hexdigest()


def check_custom_versions(
    sources: dict,
    prev_gh_shas: dict[str, str],
    errors: dict[str, str],
) -> tuple[dict[str, str], dict[str, str]]:
    gh_shas: dict[str, str] = {}
    for entry in sources.get("github", []):
        sid = str(entry.get("id") or "")
        repo = str(entry.get("repo") or "")
        if not sid or not repo.startswith("https://github.com/"):
            continue
        branch = entry.get("branch")
        ref = f"refs/heads/{branch}" if branch else "HEAD"
        try:
            proc = subprocess.run(
                ["git", "ls-remote", repo, ref],
                capture_output=True,
                text=True,
                timeout=30,
                check=True,
            )
            lines = proc.stdout.strip().splitlines()
            gh_shas[sid] = lines[0].split()[0] if lines else ""
        except Exception as err:
            errors[f"github:{sid}"] = str(err)
            if sid in prev_gh_shas:
                gh_shas[sid] = prev_gh_shas[sid]
    file_hashes: dict[str, str] = {}
    for entry in sources.get("files", []):
        sid = str(entry.get("id") or "")
        raw_path = str(entry.get("path") or "")
        if sid and raw_path:
            try:
                file_hashes[sid] = hash_local_yara_source(raw_path)
            except OSError as err:
                errors[f"file:{sid}"] = str(err)
    return gh_shas, file_hashes


def clone_custom_github(stage: Path, sid: str, entry: dict) -> tuple[Path, list[Path]]:
    repo = str(entry["repo"])
    if not repo.startswith("https://github.com/"):
        raise RuntimeError(f"refusing non-GitHub HTTPS URL for custom source '{sid}': {repo}")
    subdir = str(entry.get("path") or "").strip().strip("/")
    if subdir and (".." in Path(subdir).parts or Path(subdir).is_absolute()):
        raise RuntimeError(f"refusing unsafe subdir '{subdir}' in custom source '{sid}'")
    dest = stage / f"custom_{safe_rule_id(sid, 'repo')}"
    cmd = ["git", "clone", "--depth", "1", "--filter=blob:none"]
    if subdir:
        cmd.append("--sparse")
    if entry.get("branch"):
        cmd.extend(["--branch", str(entry["branch"])])
    cmd.extend([repo, str(dest)])
    subprocess.run(cmd, check=True, capture_output=True, timeout=120)
    if subdir:
        subprocess.run(
            ["git", "-C", str(dest), "sparse-checkout", "set", subdir],
            check=True,
            capture_output=True,
            timeout=60,
        )
    scan_root = dest / subdir if subdir else dest
    files = sorted(scan_root.rglob("*.yar")) + sorted(scan_root.rglob("*.yara"))
    return dest, [f for f in files if f.is_file() and not f.is_symlink()]


def load_state(out_dir: Path) -> dict:
    p = out_dir / STATE_FILE
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_state(out_dir: Path, state: dict) -> None:
    write_atomic(out_dir / STATE_FILE, json.dumps(state, indent=2).encode("utf-8"), backup=False)


def write_atomic(dest: Path, data: bytes, *, backup: bool = True) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if backup and dest.is_file():
        bak = dest.with_name(f"{dest.name}.bak")
        shutil.copy2(dest, bak)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=dest.parent)
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, dest)
    except Exception:
        tmp.unlink(missing_ok=True)
        raise


def git_remote_head(repo_url: str) -> str:
    proc = subprocess.run(
        ["git", "ls-remote", repo_url, "HEAD"],
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    line = proc.stdout.strip().splitlines()[0]
    return line.split()[0]


def fetch_yara_forge_latest() -> tuple[str, str]:
    """Resolve latest YARA Forge tag via github.com redirect (avoids REST API rate limits)."""
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(
        "https://github.com/YARAHQ/yara-forge/releases/latest",
        method="HEAD",
        headers={"User-Agent": "nocruft-rules-sync"},
    )
    try:
        with opener.open(req, timeout=30) as resp:
            final = resp.geturl()
    except urllib.error.HTTPError as err:
        final = err.headers.get("Location", "")
        if not final:
            raise
    m = re.search(r"/releases/tag/([^/?#]+)", final)
    if not m:
        raise RuntimeError(f"could not resolve latest YARA Forge tag from '{final}'")
    tag = m.group(1)
    url = f"https://github.com/YARAHQ/yara-forge/releases/download/{tag}/yara-forge-rules-core.zip"
    return tag, url


def check_remote_versions(
    prev_state: dict,
    errors: dict[str, str],
) -> dict[str, str]:
    out = {
        "elastic_sha": str(prev_state.get("elastic_sha") or ""),
        "sigbase_sha": str(prev_state.get("sigbase_sha") or ""),
        "yara_forge_tag": str(prev_state.get("yara_forge_tag") or ""),
        "yara_forge_url": "",
    }
    try:
        out["elastic_sha"] = git_remote_head(ELASTIC_REPO)
    except Exception as err:
        errors["elastic"] = str(err)
    try:
        out["sigbase_sha"] = git_remote_head(SIGBASE_REPO)
    except Exception as err:
        errors["signature_base"] = str(err)
    try:
        tag, url = fetch_yara_forge_latest()
        out["yara_forge_tag"] = tag
        out["yara_forge_url"] = url
    except Exception as err:
        errors["yara_forge"] = str(err)
    return out


def load_bundled_seen(bundled_path: Path) -> tuple[set[str], set[tuple[str, str]]]:
    seen_hashes: set[str] = set()
    seen_names: set[tuple[str, str]] = set()
    if not bundled_path.is_file():
        return seen_hashes, seen_names
    with gzip.open(bundled_path, "rt", encoding="utf-8") as fh:
        pack = json.load(fh)
    for r in pack.get("rules", []):
        m = r.get("match", {})
        if m.get("kind") == "yara":
            src = m.get("source", "")
            cat = m.get("category", "macho")
            seen_hashes.add(body_sha256(src))
            nm = RULE_START_RE.search(src)
            if nm:
                seen_names.add((cat, nm.group("name")))
    return seen_hashes, seen_names


def clone_sources(
    stage: Path,
    yf_url: str,
    errors: dict[str, str],
) -> dict[str, Path]:
    out: dict[str, Path] = {}
    if "elastic" not in errors:
        try:
            elastic = stage / "elastic"
            subprocess.run(
                [
                    "git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
                    ELASTIC_REPO, str(elastic),
                ],
                check=True,
                capture_output=True,
                timeout=120,
            )
            subprocess.run(
                ["git", "-C", str(elastic), "sparse-checkout", "set", "behavior", "yara"],
                check=True,
                capture_output=True,
                timeout=60,
            )
            out["elastic"] = elastic
        except Exception as err:
            errors["elastic"] = str(err)
    if "signature_base" not in errors:
        try:
            sigbase = stage / "sigbase"
            subprocess.run(
                [
                    "git", "clone", "--depth", "1", "--filter=blob:none", "--sparse",
                    SIGBASE_REPO, str(sigbase),
                ],
                check=True,
                capture_output=True,
                timeout=120,
            )
            subprocess.run(
                ["git", "-C", str(sigbase), "sparse-checkout", "set", "yara"],
                check=True,
                capture_output=True,
                timeout=60,
            )
            out["sigbase"] = sigbase
        except Exception as err:
            errors["signature_base"] = str(err)
    if "yara_forge" not in errors and yf_url:
        try:
            zpath = stage / "yara-forge-rules-core.zip"
            req = urllib.request.Request(yf_url, headers={"User-Agent": "nocruft-rules-sync"})
            with urllib.request.urlopen(req, timeout=60) as resp, open(zpath, "wb") as fh:
                shutil.copyfileobj(resp, fh)
            yf_dir = stage / "yaraforge"
            yf_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(zpath) as zf:
                for info in zf.infolist():
                    member = Path(info.filename)
                    if member.is_absolute() or ".." in member.parts:
                        raise RuntimeError(f"refused unsafe zip member: {info.filename}")
                zf.extractall(yf_dir)
            out["yaraforge"] = yf_dir / "packages" / "core" / "yara-rules-core.yar"
        except Exception as err:
            errors["yara_forge"] = str(err)
    return out


def build_elastic_pack(
    elastic_dir: Path,
    seen_hashes: set[str],
    seen_names: set[tuple[str, str]],
) -> tuple[dict, dict[str, int]]:
    stats: Counter[str] = Counter()
    rules: list[dict] = []
    families: dict[str, dict] = {}
    seen_behavior_ids: set[str] = set()
    seen_behavior_queries: set[str] = set()

    for subdir in ("macos", "cross-platform"):
        folder = elastic_dir / "behavior" / "rules" / subdir
        if not folder.is_dir():
            continue
        for p in sorted(folder.glob("*.toml")):
            try:
                doc = tomllib.loads(p.read_text(encoding="utf-8", errors="replace"))
            except Exception:
                stats["behavior_parse_error"] += 1
                continue
            r = doc.get("rule", {})
            if not isinstance(r, dict):
                continue
            rid = safe_rule_id(f"behavior.{r.get('id') or p.stem}", f"behavior.{len(rules)}")
            q_norm = re.sub(r"\s+", " ", (r.get("query") or "")).strip()
            q_hash = hashlib.sha256(q_norm.encode("utf-8", errors="replace")).hexdigest() if q_norm else ""
            if rid in seen_behavior_ids or (q_hash and q_hash in seen_behavior_queries):
                stats["behavior_dedup"] += 1
                continue
            seen_behavior_ids.add(rid)
            if q_hash:
                seen_behavior_queries.add(q_hash)
            os_list = r.get("os_list") or (["macos"] if subdir == "macos" else ["*"])
            fam_id = f"elastic.behavior.{r.get('id') or p.stem}"
            families[fam_id] = {
                "name": str(r.get("name") or p.stem),
                "category": "behavior",
                "tags": list(r.get("tags") or []) + [subdir],
                "references": list(r.get("reference") or []),
            }
            spec = {
                "engine": "eql",
                "name": r.get("name", p.stem),
                "description": (r.get("description") or "").strip(),
                "version": str(r.get("version", "")),
                "os_list": os_list,
                "license": str(r.get("license", "Elastic License v2")),
                "query": (r.get("query") or "").strip(),
                "threat": r.get("threat", []),
                "source_file": f"behavior/rules/{subdir}/{p.name}",
            }
            rules.append(
                {
                    "id": rid,
                    "family_id": fam_id,
                    "tier": "base",
                    "tags": ["elastic", "behavior", subdir],
                    "platform": {"os": ["macos"] if subdir == "macos" else ["*"]},
                    "match": {"kind": "behavior", "action": "alert", "spec": spec},
                }
            )
            stats[f"behavior_{subdir}"] += 1

    yara_dir = elastic_dir / "yara" / "rules"
    for p in sorted(yara_dir.glob("*.yar")):
        if not re.match(r"^(MacOS|Macos|Multi)_", p.name):
            stats["yara_skipped_other_os"] += 1
            continue
        text = p.read_text(encoding="utf-8", errors="replace")
        for rname, is_priv, src in extract_yara_rules(text):
            if is_priv:
                stats["yara_skipped_private"] += 1
                continue
            ok, reason = is_macos_or_cross_platform(rname, src, p.name, strict_os=False)
            if not ok:
                stats[f"yara_skipped_{reason}"] += 1
                continue
            h = body_sha256(src)
            cat = guess_category(rname, src, p.name)
            if h in seen_hashes:
                stats["yara_dedup_hash"] += 1
                continue
            if (cat, rname) in seen_names:
                stats["yara_dedup_name"] += 1
                continue
            seen_hashes.add(h)
            seen_names.add((cat, rname))
            threat = extract_meta_field(src, "threat_name") or rname
            fam_id = f"elastic.yara.{safe_rule_id(threat, rname)}"
            families.setdefault(
                fam_id,
                {"name": threat, "category": "malware", "tags": ["elastic", "yara"]},
            )
            rules.append(
                {
                    "id": safe_rule_id(f"yara.{rname}", f"yara.{len(rules)}"),
                    "family_id": fam_id,
                    "tier": "base",
                    "tags": ["elastic", "yara", "macos" if p.name.lower().startswith("macos_") else "multi"],
                    "match": {"kind": "yara", "category": cat, "source": src},
                }
            )
            stats["yara_added"] += 1

    pack = {
        "$schema": "https://nocruft.local/schemas/rules-1.0.0.schema.json",
        "format": "nocruft.rules",
        "schema_version": "1.0.0",
        "pack": {
            "id": "elastic.protections",
            "name": "Elastic Protections Artifacts (macOS & Cross-Platform)",
            "version": utc_now().strftime("%Y.%m.%d"),
            "updated_at": utc_iso(),
            "description": "macOS and cross-platform EQL behavior rules and YARA rules from elastic/protections-artifacts. Excludes elastic/ransomware/artifact.lua (commercial license only).",
            "license": "Elastic-2.0",
            "priority": 120,
            "tags": ["elastic", "behavior", "yara", "macos"],
            "platform": {"os": ["macos"]},
        },
        "families": families,
        "rules": rules,
    }
    return pack, dict(stats)


def build_yara_pack(
    pack_id: str,
    pack_name: str,
    version: str,
    license_id: str,
    priority: int,
    files: list[Path],
    seen_hashes: set[str],
    seen_names: set[tuple[str, str]],
    *,
    strict_os: bool,
    tag: str,
) -> tuple[dict, dict[str, int]]:
    stats: Counter[str] = Counter()
    rules: list[dict] = []
    families: dict[str, dict] = {}
    used_ids: set[str] = set()

    for p in files:
        text = p.read_text(encoding="utf-8", errors="replace")
        parsed = extract_yara_rules(text)
        private_names = {nm for nm, is_priv, _ in parsed if is_priv}
        for rname, is_priv, src in parsed:
            stats["total_seen"] += 1
            if is_priv:
                stats["skipped_private"] += 1
                continue
            if private_names and any(re.search(rf"\b{re.escape(pn)}\b", src) for pn in private_names):
                stats["skipped_depends_on_private"] += 1
                continue
            ok, reason = is_macos_or_cross_platform(rname, src, p.name, strict_os=strict_os)
            if not ok:
                stats[f"skipped_{reason}"] += 1
                continue
            h = body_sha256(src)
            cat = guess_category(rname, src, p.name)
            if h in seen_hashes:
                stats["dedup_hash"] += 1
                continue
            if (cat, rname) in seen_names:
                stats["dedup_name"] += 1
                continue
            seen_hashes.add(h)
            seen_names.add((cat, rname))
            base_id = safe_rule_id(f"yara.{rname}", f"yara.{len(rules)}")
            rid = base_id
            suffix = 1
            while rid in used_ids:
                rid = f"{base_id}_{suffix}"
                suffix += 1
            used_ids.add(rid)
            ref = extract_meta_field(src, "reference")
            desc = extract_meta_field(src, "description") or rname
            fam_id = f"{pack_id}.{safe_rule_id(rname, rid)}"
            fam_obj: dict = {"name": desc[:120], "category": "yara", "tags": [tag]}
            if ref:
                fam_obj["references"] = [ref]
            families[fam_id] = fam_obj
            rules.append(
                {
                    "id": rid,
                    "family_id": fam_id,
                    "tier": "base",
                    "tags": [tag, cat],
                    "match": {"kind": "yara", "category": cat, "source": src},
                }
            )
            stats["added"] += 1

    pack = {
        "$schema": "https://nocruft.local/schemas/rules-1.0.0.schema.json",
        "format": "nocruft.rules",
        "schema_version": "1.0.0",
        "pack": {
            "id": pack_id,
            "name": pack_name,
            "version": version,
            "updated_at": utc_iso(),
            "license": license_id,
            "priority": priority,
            "tags": [tag, "yara"],
        },
        "families": families,
        "rules": rules,
    }
    return pack, dict(stats)


def prune_uncompilable_yara(pack: dict, validator_bin: Path) -> int:
    def skipped_count(subset: list[dict]) -> int:
        test_pack = {
            "format": "nocruft.rules",
            "schema_version": "1.0.0",
            "pack": {"id": "check.tmp", "version": "1.0.0"},
            "rules": subset,
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
            json.dump(test_pack, tf)
            tpath = Path(tf.name)
        try:
            proc = subprocess.run(
                [str(validator_bin), "rules", "validate", str(tpath), "--allow-unsigned", "--json"],
                capture_output=True,
                text=True,
            )
            if proc.returncode != 0:
                return len(subset)
            return int(json.loads(proc.stdout).get("yara_skipped", 0))
        finally:
            tpath.unlink(missing_ok=True)

    yara_rules = [r for r in pack["rules"] if r["match"]["kind"] == "yara"]
    if not yara_rules or skipped_count(yara_rules) == 0:
        return 0
    bad_ids: set[str] = set()

    def bisect(batch: list[dict]) -> None:
        if skipped_count(batch) == 0:
            return
        if len(batch) == 1:
            bad_ids.add(batch[0]["id"])
            return
        mid = len(batch) // 2
        bisect(batch[:mid])
        bisect(batch[mid:])

    bisect(yara_rules)
    if bad_ids:
        pack["rules"] = [r for r in pack["rules"] if r["id"] not in bad_ids]
        used_fams = {r.get("family_id") for r in pack["rules"]}
        pack["families"] = {k: v for k, v in pack["families"].items() if k in used_fams}
    return len(bad_ids)


def resolve_validator(explicit: Path | None) -> Path | None:
    if explicit and explicit.is_file():
        return explicit
    for cand in (ROOT / "target" / "release" / "nocruft", shutil.which("nocruft")):
        if cand and Path(cand).is_file():
            return Path(cand)
    return None


def _self_test() -> None:
    sample = '''
// rule FakeInComment { condition: true }
rule RegexQuotes {
    strings:
        $r = /foo"bar{baz}/ ascii
    condition:
        $r
}
rule SecondRule {
    strings:
        $s = "ok"
    condition:
        $s
}
'''
    parsed = extract_yara_rules(sample)
    assert [nm for nm, _, _ in parsed] == ["RegexQuotes", "SecondRule"], parsed
    assert safe_rule_id("a:b c/d", "fb") == "a_b_c/d"
    assert is_macos_or_cross_platform("Windows_Trojan", 'rule W { condition: uint16(0) == 0x5a4d }', "win.yar", strict_os=True)[0] is False
    assert is_macos_or_cross_platform("MacOS_Test", 'rule M { strings: $a = "x" condition: $a }', "mac.yar", strict_os=True)[0] is True
    print("self-test ok")


def main() -> None:
    parser = argparse.ArgumentParser(description="Sync external rules into nocruft.rules v1.0.0 packs")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--bundled", type=Path, default=DEFAULT_BUNDLED)
    parser.add_argument("--validator", type=Path, default=None)
    parser.add_argument("--check-only", action="store_true", help="Check upstream versions without downloading/writing packs")
    parser.add_argument("--force", action="store_true", help="Rebuild packs even if upstream SHAs/tags are unchanged")
    parser.add_argument("--self-test", action="store_true", help="Run built-in parser/filter self-checks")
    parser.add_argument(
        "--if-stale-hours",
        type=float,
        default=0.0,
        help="Skip network check if last_checked_at is newer than N hours",
    )
    parser.add_argument("--json", dest="as_json", action="store_true", help="Print machine-readable JSON result")
    args = parser.parse_args()
    if args.self_test:
        _self_test()
        return

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)
    lock_path = out_dir / LOCK_FILE
    with open(lock_path, "a+", encoding="utf-8") as lock_fh:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            msg = {"status": "locked", "message": "another sync is already running"}
            print(json.dumps(msg) if args.as_json else msg["message"])
            return

        state = load_state(out_dir)
        now = utc_now()
        if args.if_stale_hours > 0 and not args.force:
            last_checked = parse_iso(state.get("last_checked_at"))
            if last_checked is not None:
                age_hours = (now - last_checked).total_seconds() / 3600.0
                if age_hours < args.if_stale_hours:
                    res = {
                        "status": "fresh",
                        "age_hours": round(age_hours, 2),
                        "interval_hours": args.if_stale_hours,
                        "last_checked_at": state.get("last_checked_at"),
                    }
                    print(json.dumps(res) if args.as_json else f"Rules checked {age_hours:.1f}h ago (< {args.if_stale_hours}h); skipping.")
                    return

        rotate_log_if_large(out_dir / "sync.log")
        errors: dict[str, str] = {}
        sources = load_sources(out_dir, errors)
        remote = check_remote_versions(state, errors)
        custom_gh_shas, custom_file_hashes = check_custom_versions(
            sources, state.get("custom_github_shas", {}), errors
        )
        changed = {
            "elastic": remote["elastic_sha"] != state.get("elastic_sha"),
            "signature_base": remote["sigbase_sha"] != state.get("sigbase_sha"),
            "yara_forge": remote["yara_forge_tag"] != state.get("yara_forge_tag"),
            "custom_github": custom_gh_shas != state.get("custom_github_shas", {}),
            "custom_files": custom_file_hashes != state.get("custom_file_hashes", {}),
        }
        expected_custom_files = [
            f"custom_{safe_rule_id(str(e['id']), 'src')}.json"
            for e in sources.get("github", []) + sources.get("files", [])
            if e.get("id")
        ]
        update_available = any(changed.values()) or not all(
            (out_dir / "packs" / fn).is_file()
            for fn in [
                "elastic_protections.json",
                "yara_forge_core.json",
                "signature_base.json",
                *expected_custom_files,
            ]
        )

        if args.check_only:
            res = {
                "status": "update_available" if update_available else "up_to_date",
                "update_available": update_available,
                "changed": changed,
                "remote": {
                    **{k: v for k, v in remote.items() if k != "yara_forge_url"},
                    "custom_github_shas": custom_gh_shas,
                    "custom_file_hashes": custom_file_hashes,
                },
                "current": {
                    "elastic_sha": state.get("elastic_sha"),
                    "sigbase_sha": state.get("sigbase_sha"),
                    "yara_forge_tag": state.get("yara_forge_tag"),
                    "custom_github_shas": state.get("custom_github_shas", {}),
                    "custom_file_hashes": state.get("custom_file_hashes", {}),
                    "last_updated_at": state.get("last_updated_at"),
                },
                "errors": errors,
            }
            print(json.dumps(res, indent=2) if args.as_json else f"{res['status']}: changed={changed}")
            if errors:
                raise SystemExit(1)
            return

        if not update_available and not args.force:
            state["last_checked_at"] = utc_iso(now)
            state["last_status"] = "up_to_date"
            save_state(out_dir, state)
            res = {
                "status": "up_to_date",
                "last_checked_at": state["last_checked_at"],
                "yara_forge_tag": state.get("yara_forge_tag"),
                "rule_counts": state.get("rule_counts", {}),
            }
            print(json.dumps(res, indent=2) if args.as_json else f"[{utc_iso(now)}] Already up to date (yara-forge {state.get('yara_forge_tag')}).")
            return

        validator = resolve_validator(args.validator)
        with tempfile.TemporaryDirectory(prefix="nocruft_sync_") as tmp_dir:
            stage = Path(tmp_dir)
            repos = clone_sources(stage, remote["yara_forge_url"], errors)

            seen_hashes, seen_names = load_bundled_seen(args.bundled)
            if "elastic" in repos:
                elastic_pack, elastic_stats = build_elastic_pack(repos["elastic"], seen_hashes, seen_names)
            else:
                prev_p = out_dir / "packs" / "elastic_protections.json"
                elastic_pack = json.loads(prev_p.read_text(encoding="utf-8")) if prev_p.is_file() else {"format": "nocruft.rules", "schema_version": "1.0.0", "pack": {"id": "elastic.protections", "version": "0.0.0"}, "families": {}, "rules": []}
                elastic_stats = {"reused_previous": 1}
            if "yaraforge" in repos:
                yf_pack, yf_stats = build_yara_pack(
                    "yarahq.yara-forge.core",
                    "YARA Forge Core (Filtered macOS & Cross-Platform)",
                    remote["yara_forge_tag"],
                    "See-Upstream-Meta",
                    110,
                    [repos["yaraforge"]],
                    seen_hashes,
                    seen_names,
                    strict_os=True,
                    tag="yara-forge",
                )
            else:
                prev_p = out_dir / "packs" / "yara_forge_core.json"
                yf_pack = json.loads(prev_p.read_text(encoding="utf-8")) if prev_p.is_file() else {"format": "nocruft.rules", "schema_version": "1.0.0", "pack": {"id": "yarahq.yara-forge.core", "version": "0.0.0"}, "families": {}, "rules": []}
                yf_stats = {"reused_previous": 1}
            if "sigbase" in repos:
                sb_files = sorted((repos["sigbase"] / "yara").rglob("*.yar")) + sorted(
                    (repos["sigbase"] / "yara").rglob("*.yara")
                )
                sb_pack, sb_stats = build_yara_pack(
                    "neo23x0.signature-base",
                    "Neo23x0 Signature Base (Filtered macOS & Cross-Platform)",
                    remote["sigbase_sha"][:12],
                    "DRL-1.1",
                    105,
                    sb_files,
                    seen_hashes,
                    seen_names,
                    strict_os=True,
                    tag="signature-base",
                )
            else:
                prev_p = out_dir / "packs" / "signature_base.json"
                sb_pack = json.loads(prev_p.read_text(encoding="utf-8")) if prev_p.is_file() else {"format": "nocruft.rules", "schema_version": "1.0.0", "pack": {"id": "neo23x0.signature-base", "version": "0.0.0"}, "families": {}, "rules": []}
                sb_stats = {"reused_previous": 1}

            pruned: dict[str, int] = {}
            custom_packs: list[tuple[str, str, dict, Path | None]] = []
            custom_stats: dict[str, dict[str, int]] = {}
            failed_custom_files: set[str] = set()
            # Build user-configured GitHub repositories from sources.json (isolated per source).
            for idx, entry in enumerate(sources.get("github", [])):
                sid = str(entry.get("id") or f"gh.{idx}")
                fname = f"custom_{safe_rule_id(sid, f'gh_{idx}')}.json"
                if f"github:{sid}" in errors:
                    failed_custom_files.add(fname)
                    continue
                try:
                    repo_dir, yfiles = clone_custom_github(stage, sid, entry)
                    strict_os = bool(entry.get("strict_os", True))
                    pk, st = build_yara_pack(
                        f"custom.{safe_rule_id(sid, f'gh_{idx}').lower()}",
                        f"Custom GitHub Source: {sid}",
                        custom_gh_shas.get(sid, "rolling")[:12],
                        "See-Upstream-Meta",
                        102,
                        yfiles,
                        seen_hashes,
                        seen_names,
                        strict_os=strict_os,
                        tag=sid,
                    )
                    lic_cand = next(
                        (
                            p
                            for p in (
                                repo_dir / "LICENSE",
                                repo_dir / "LICENSE.txt",
                                repo_dir / "LICENSE.md",
                            )
                            if p.is_file() and not p.is_symlink()
                        ),
                        None,
                    )
                    custom_packs.append((sid, fname, pk, lic_cand))
                    custom_stats[sid] = st
                except Exception as err:
                    errors[f"github:{sid}"] = str(err)
                    failed_custom_files.add(fname)

            # Build user-configured local .yar/.yara files or folders from sources.json (isolated per source).
            for idx, entry in enumerate(sources.get("files", [])):
                sid = str(entry.get("id") or f"file.{idx}")
                fname = f"custom_{safe_rule_id(sid, f'file_{idx}')}.json"
                if f"file:{sid}" in errors:
                    failed_custom_files.add(fname)
                    continue
                try:
                    raw_path = Path(str(entry["path"])).expanduser()
                    if raw_path.is_symlink() or not raw_path.exists():
                        errors[f"file:{sid}"] = f"missing or symlink path: {raw_path}"
                        failed_custom_files.add(fname)
                        continue
                    yfiles = (
                        sorted(list(raw_path.rglob("*.yar")) + list(raw_path.rglob("*.yara")))
                        if raw_path.is_dir()
                        else [raw_path]
                    )
                    yfiles = [f for f in yfiles if f.is_file() and not f.is_symlink()]
                    cat_override = entry.get("category")
                    pk, st = build_yara_pack(
                        f"local.{safe_rule_id(sid, f'file_{idx}').lower()}",
                        f"Custom Local YARA: {sid}",
                        custom_file_hashes.get(sid, "local")[:12],
                        "User-Supplied",
                        150,
                        yfiles,
                        seen_hashes,
                        seen_names,
                        strict_os=False,
                        tag=sid,
                    )
                    if isinstance(cat_override, str) and cat_override.strip():
                        for r in pk["rules"]:
                            if r["match"]["kind"] == "yara":
                                r["match"]["category"] = cat_override.strip()
                    custom_packs.append((sid, fname, pk, None))
                    custom_stats[sid] = st
                except Exception as err:
                    errors[f"file:{sid}"] = str(err)
                    failed_custom_files.add(fname)

            if validator is not None:
                for label, pk in (
                    ("elastic", elastic_pack),
                    ("yara_forge", yf_pack),
                    ("signature_base", sb_pack),
                    *[(sid, pk) for sid, _, pk, _ in custom_packs],
                ):
                    pruned[label] = prune_uncompilable_yara(pk, validator)

            # Stage and validate the full composite pack before touching live files.
            staged_out = stage / "out"
            (staged_out / "packs").mkdir(parents=True, exist_ok=True)
            for fname, pk in (
                ("elastic_protections.json", elastic_pack),
                ("yara_forge_core.json", yf_pack),
                ("signature_base.json", sb_pack),
                *[(fname, pk) for _, fname, pk, _ in custom_packs],
            ):
                (staged_out / "packs" / fname).write_text(
                    json.dumps(pk, separators=(",", ":"), ensure_ascii=False), encoding="utf-8"
                )
            root_overlay_path = out_dir / "nocruft_rules.json"
            if root_overlay_path.is_file():
                root_overlay = json.loads(root_overlay_path.read_text(encoding="utf-8"))
            else:
                root_overlay = {
                    "$schema": "https://nocruft.local/schemas/rules-1.0.0.schema.json",
                    "format": "nocruft.rules",
                    "schema_version": "1.0.0",
                    "pack": {
                        "id": "local.main",
                        "name": "NoCruft Local Composite Rule Pack",
                        "version": "1.0.0",
                        "description": "Composes external feeds (Elastic protections-artifacts, YARA Forge Core, Neo23x0 Signature Base, and user sources).",
                        "priority": 200,
                        "tags": ["local", "composite"],
                    },
                    "includes": [],
                    "allowlist": {},
                    "disables": [],
                    "overrides": [],
                    "rules": [],
                }
            base_includes = [
                inc
                for inc in root_overlay.get("includes", [])
                if not (
                    isinstance(inc, dict)
                    and str(inc.get("path", "")).startswith("packs/custom_")
                    and Path(str(inc.get("path", ""))).name not in failed_custom_files
                )
            ]
            for builtin_path in (
                "packs/elastic_protections.json",
                "packs/yara_forge_core.json",
                "packs/signature_base.json",
            ):
                if not any(inc.get("path") == builtin_path for inc in base_includes if isinstance(inc, dict)):
                    base_includes.append({"path": builtin_path, "format": "nocruft.rules"})
            for _, fname, _, _ in custom_packs:
                base_includes.append({"path": f"packs/{fname}", "format": "nocruft.rules"})
            root_overlay["includes"] = base_includes
            staged_root = staged_out / "nocruft_rules.json"
            staged_root.write_text(json.dumps(root_overlay, indent=2, ensure_ascii=False), encoding="utf-8")

            validation: dict = {}
            if validator is not None:
                proc = subprocess.run(
                    [str(validator), "rules", "validate", str(staged_root), "--allow-unsigned", "--json"],
                    capture_output=True,
                    text=True,
                )
                if proc.returncode != 0:
                    raise RuntimeError(f"composite validation failed: {proc.stderr.strip() or proc.stdout.strip()}")
                validation = json.loads(proc.stdout)
                if int(validation.get("yara_skipped", 0)) != 0:
                    raise RuntimeError(f"refusing update: {validation['yara_skipped']} YARA rules failed to compile")

            # Atomically install validated packs + licenses + root overlay (keeping .bak).
            lic_dir = out_dir / "licenses"
            if "elastic" in repos:
                write_atomic(lic_dir / "elastic_LICENSE.txt", (repos["elastic"] / "LICENSE.txt").read_bytes(), backup=False)
            if "sigbase" in repos:
                write_atomic(lic_dir / "signature_base_LICENSE.txt", (repos["sigbase"] / "LICENSE").read_bytes(), backup=False)
            for sid, _, _, lic_cand in custom_packs:
                if lic_cand is not None:
                    write_atomic(
                        lic_dir / f"custom_{safe_rule_id(sid, 'lic')}_LICENSE.txt",
                        lic_cand.read_bytes(),
                        backup=False,
                    )
            active_custom_names = {fname for _, fname, _, _ in custom_packs}
            for fname in (
                "elastic_protections.json",
                "yara_forge_core.json",
                "signature_base.json",
                *active_custom_names,
            ):
                new_bytes = (staged_out / "packs" / fname).read_bytes()
                dest_p = out_dir / "packs" / fname
                if not dest_p.is_file() or dest_p.read_bytes() != new_bytes:
                    write_atomic(dest_p, new_bytes, backup=True)
            # Remove stale custom_*.json packs whose source was removed/disabled (keep failed ones intact).
            for existing_p in (out_dir / "packs").glob("custom_*.json"):
                if existing_p.name not in active_custom_names and existing_p.name not in failed_custom_files:
                    existing_p.unlink(missing_ok=True)
            root_bytes = staged_root.read_bytes()
            if not root_overlay_path.is_file() or root_overlay_path.read_bytes() != root_bytes:
                write_atomic(root_overlay_path, root_bytes, backup=True)

            custom_counts = {sid: len(pk["rules"]) for sid, _, pk, _ in custom_packs}
            total_external = (
                len(elastic_pack["rules"])
                + len(yf_pack["rules"])
                + len(sb_pack["rules"])
                + sum(custom_counts.values())
            )
            counts = {
                "elastic": len(elastic_pack["rules"]),
                "yara_forge": len(yf_pack["rules"]),
                "signature_base": len(sb_pack["rules"]),
                "custom": custom_counts,
                "total_external": total_external,
            }
            new_state = {
                "last_checked_at": utc_iso(now),
                "last_updated_at": utc_iso(now),
                "last_status": "updated_with_errors" if errors else "updated",
                "elastic_sha": remote["elastic_sha"],
                "sigbase_sha": remote["sigbase_sha"],
                "yara_forge_tag": remote["yara_forge_tag"],
                "custom_github_shas": custom_gh_shas,
                "custom_file_hashes": custom_file_hashes,
                "rule_counts": counts,
                "pruned_uncompilable": pruned,
                "yara_compiled": validation.get("yara_compiled"),
                "yara_skipped": validation.get("yara_skipped"),
                "errors": errors,
            }
            save_state(out_dir, new_state)
            result = {
                **new_state,
                "stats": {
                    "elastic": elastic_stats,
                    "yara_forge": yf_stats,
                    "signature_base": sb_stats,
                    "custom": custom_stats,
                },
            }
            if args.as_json:
                print(json.dumps(result, indent=2))
            else:
                print(
                    f"[{utc_iso(now)}] Updated external packs: "
                    f"elastic={counts['elastic']}, yara_forge={counts['yara_forge']} ({remote['yara_forge_tag']}), "
                    f"signature_base={counts['signature_base']} (total={counts['total_external']}, yara_skipped={validation.get('yara_skipped', 0)}, errors={len(errors)})"
                )
            if errors:
                raise SystemExit(1)


if __name__ == "__main__":
    main()

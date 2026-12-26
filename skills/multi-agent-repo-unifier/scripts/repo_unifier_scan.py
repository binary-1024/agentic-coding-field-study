#!/usr/bin/env python3
"""SK-02 `multi-agent-repo-unifier` Layer-1 scanner (`repo_unifier_scan.py`).

Audits a repository that is (or may be) driven by several coding agents
(Claude Code, Codex, Cursor, Antigravity/Gemini) with Binary Determinism. Git-ignored trees and
scratch/run folders are not maintained repo state and are skipped.

- `hard_errors` (100% decidable, exit 1 under gating):
    * `bifurcated_agent_config`        : >= 2 host variants of one build/test config (`tsconfig.claude.json`
                                         vs `tsconfig.codex.json`) that still differ after host tokens and
                                         whitespace are normalised, i.e. agents build/test differently.
    * `bloated_rule_file`              : an always-on rule file (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`,
                                         `.cursorrules`, ...) larger than 4,096 bytes.
    * `broken_symlink`                 : a symlink inside the repo whose target does not exist.
    * `severe_shadow_versioning_sprawl`: >= 10 intra-repo shadow-versioned files (`*_v2.py`, `*_bak*`,
                                         `*_YYYYMMDD*`, `D1..D99` scripts) accumulated in place of Git commits.
- `advisories` (`<100%` heuristics, exit 0):
    * `rule_file_over_budget`     : always-on rule file between 2,500 and 4,096 bytes.
    * `per_host_config_lane`      : host variants identical after normalisation (adapter lanes).
    * `host_specific_config`      : a single host-specific build/test config without siblings.
    * `dual_rule_source_drift`    : >= 2 independent rule sources (e.g. `CLAUDE.md` + `AGENTS.md`)
                                    with no symlink / pointer stub declaring a single source.
    * `missing_status_md`         : agent-configured repo without `STATUS.md` hand-off state.
    * `missing_subshell_path_note`: no rule file documents the non-login subshell `PATH`.
    * `version_cloned_siblings`   : `_v2`..`_v11` folder clones used instead of branches.
    * `shadow_versioned_file_cluster`: 2..9 intra-repo shadow-versioned files (`*_v2.py`, `*_bak*`, ...).

Targets: DM-5 x AF-6 / AF-7 (co-degradation loop CL-4).
Python 3.10+ standard library only. Exit codes: 0 ok / 1 hard errors / 2 usage / 3 EPERM fail-closed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

SKILL_ID = "SK-02"
SCANNER = "repo_unifier_scan"
EXIT_HARD = 1
EXIT_USAGE = 2
EXIT_EPERM = 3
RULE_HARD_BYTES = 4096
RULE_SOFT_BYTES = 2500
POINTER_STUB_MAX_BYTES = 1024
SHADOW_HARD_THRESHOLD = 10
SHADOW_ADVISORY_MIN = 2
SHADOW_DNUM_CLUSTER_MIN = 3
DEFAULT_MAX_ENTRIES = 250_000

IGNORE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", ".nox", "dist", "build", "out", ".next", ".nuxt",
    "target", "vendor", "third_party", ".idea", ".vscode", "coverage", "site-packages",
    "tmp", ".tmp", "temp", ".cache",
}
MIGRATION_DIRS = {
    "migrations", "migration", "alembic", "versions", "migrate",
    "schema_migrations", "flyway", "liquibase",
}
FIXTURE_SNAPSHOT_DIRS = {
    "fixtures", "fixture", "testdata", "test_data",
    "snapshots", "__snapshots__", "golden", "cassettes",
}
ARCHIVE_VENDOR_DIRS = {
    "archive", "archived", "archives", "history", "deprecated",
    "vendor", "third_party", "sdk", "platforms",
}
SHADOW_EXEMPT_DIRS = MIGRATION_DIRS | FIXTURE_SNAPSHOT_DIRS | ARCHIVE_VENDOR_DIRS
ROOT_RULE_FILES = ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules", ".windsurfrules")
NESTED_RULE_FILES = (".github/copilot-instructions.md",)
AGENT_DIR_MARKERS = {".claude": "claude_code", ".codex": "codex", ".cursor": "cursor", ".agents": "antigravity", ".gemini": "antigravity"}
RULE_FILE_HOSTS = {
    "CLAUDE.md": "claude_code",
    "GEMINI.md": "antigravity",
    ".cursorrules": "cursor",
    ".windsurfrules": "windsurf",
    "copilot-instructions.md": "copilot",
}
BIFURCATED_RE = re.compile(
    r"^(?P<stem>.+?)\.(?P<host>claude|codex|cursor|gemini|agy)\."
    r"(?:[A-Za-z0-9_-]+\.)*(?P<ext>json|jsonc|js|cjs|mjs|ts|cts|mts|ya?ml|toml|ini|cfg|conf)$",
    re.I,
)
CONFIG_STEM_RE = re.compile(
    r"(tsconfig|jsconfig|vitest|vite|jest|webpack|rollup|babel|eslint|prettier|package|pyproject|"
    r"pytest|setup|tox|playwright|cypress|karma|mocha|turbo|nx|compose|biome|swc|esbuild|tsup|"
    r"build|test|ci|config|lint|make)",
    re.I,
)
HOST_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9])(claude[-_ ]?code|claude|codex|cursor|gemini|antigravity|agy)(?![A-Za-z0-9])",
    re.I,
)
VERSION_CLONE_RE = re.compile(r"^(?P<stem>.+?)[-_]v(?P<ver>\d{1,2})(?:[-_].*)?$", re.I)
PATH_NOTE_RE = re.compile(r"\bPATH\b")
MDC_ALWAYS_RE = re.compile(r"^alwaysApply:\s*true\s*$", re.M | re.I)
JSONC_COMMENT_OR_STR_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(/\*[\s\S]*?\*/|//[^\r\n]*)'
)
HASH_COMMENT_OR_STR_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(#[^\r\n]*)'
)
TRAILING_COMMA_OR_STR_RE = re.compile(
    r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(,\s*(?=[\]}]))'
)
STUB_ANTI_DELEGATE_RE = re.compile(r"\b(?:unlike|instead\s+of|ignore|do\s+not\s+use)\b", re.I)

SHADOW_CODE_EXT_PAT = r"(?:py|ts|tsx|js|jsx|mjs|cjs|go|rs|java|kt|c|cc|cpp|h|rb|php|sql|sh|bash|zsh)"
SHADOW_BACKUP_RE = re.compile(
    rf"^(?:(?P<bstem>.+?)[_.](?:bak\d*|backup\d*|orig\d*)\.(?P<bext>{SHADOW_CODE_EXT_PAT})|"
    rf"(?P<bstem2>.+?)\.(?P<bext2>{SHADOW_CODE_EXT_PAT})\.(?:bak\d*|orig\d*|old))$",
    re.I,
)
SHADOW_SOFT_SUFFIX_RE = re.compile(
    rf"^(?P<stem>.+?)[_.](?:copy\d*|old\d*|final\d*|new\d*|tmp\d*|fixed\d*)\.(?P<ext>{SHADOW_CODE_EXT_PAT})$",
    re.I,
)
SHADOW_VER_PLUS_SUFFIX_RE = re.compile(
    rf"^(?P<vstem>.+?)[_-]v[1-9]\d*[_.](?:bak\d*|backup\d*|orig\d*|copy\d*|old\d*|final\d*|new\d*|tmp\d*|fixed\d*)\.(?P<vext>{SHADOW_CODE_EXT_PAT})$",
    re.I,
)
SHADOW_DATE_RE = re.compile(
    rf"^.+[_.-]\b20\d{{2}}[-_]?(?:0[1-9]|1[0-2])[-_]?(?:0[1-9]|[12]\d|3[01])\b(?:[_-]\d{{4,6}})?(?:[_.-][A-Za-z0-9]+)*\.{SHADOW_CODE_EXT_PAT}$|"
    rf"^.+_(?<!\d)20\d{{2}}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?!\d)(?:[_-]\d{{4,6}})?(?:[_.-][A-Za-z0-9]+)*\.{SHADOW_CODE_EXT_PAT}$",
    re.I,
)
SHADOW_VER_FILE_RE = re.compile(
    rf"^(?P<stem>.+?)[_-](?:v(?P<v>[1-9]\d*)|r(?P<r>[1-9]\d*))\.(?P<ext>{SHADOW_CODE_EXT_PAT})$",
    re.I,
)
SHADOW_DNUM_RE = re.compile(
    r"^D(?P<num>\d{1,3})[a-z]?(?:_r\d+)?(?:[_-].+)?\.(?:py|sql|sh|ts|js)$"
)


class SandboxBlockedError(PermissionError):
    """Raised when a required path cannot be read (EPERM/EACCES)."""


def _raise_walk_error(err: OSError) -> None:
    if isinstance(err, PermissionError):
        raise SandboxBlockedError(str(err))


def _git_ignored_paths(root: Path) -> set[str]:
    """Repo-relative paths git ignores (`--directory` collapsed); empty when git/repo is unavailable.

    Ignored trees (build output, run snapshots, vendored deps) are not maintained repo state.
    """
    if not (root / ".git").exists():
        return set()
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "ls-files", "-oi", "--exclude-standard", "--directory", "-z"],
            capture_output=True, timeout=120,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except (OSError, subprocess.TimeoutExpired):
        return set()
    if proc.returncode != 0:
        return set()
    return {p.rstrip("/") for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p}


def _finding(kind: str, path: str, line: int, target: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "path": path, "line": line, "target": target, "detail": detail}


def _rel(p: Path, root: Path) -> str:
    try:
        return p.relative_to(root).as_posix()
    except ValueError:
        return p.name


def _normalized_config(path: Path) -> str:
    """Config text with JSONC/hash comments, trailing commas, host tokens, and whitespace stripped."""
    text = path.read_text(encoding="utf-8", errors="replace")
    suffix = path.suffix.lower()
    if suffix in {".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf"}:
        cleaned = HASH_COMMENT_OR_STR_RE.sub(lambda m: m.group(1) or "", text)
    else:
        cleaned = JSONC_COMMENT_OR_STR_RE.sub(lambda m: m.group(1) or "", text)
        cleaned = TRAILING_COMMA_OR_STR_RE.sub(lambda m: m.group(1) or "", cleaned)
    masked = HOST_TOKEN_RE.sub("<HOST>", cleaned)
    if suffix in {".json", ".jsonc"}:
        try:
            obj = json.loads(masked)
            return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        except ValueError:
            pass
    return re.sub(r"\s+", "", masked)


def _frontmatter(text: str) -> str:
    """Return the YAML frontmatter block (between the first two `---` lines) or ''."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return ""
    for idx, ln in enumerate(lines[1:], start=1):
        if ln.strip() == "---":
            return "\n".join(lines[1:idx])
    return ""


def _safe_read_text(p: Path) -> str | None:
    try:
        if p.is_symlink() and not p.exists():
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except OSError:
        return None


def _safe_stat(p: Path) -> os.stat_result | None:
    try:
        if p.is_symlink() and not p.exists():
            return None
        return p.stat()
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except OSError:
        return None


def _safe_readlink(p: Path) -> str:
    try:
        return os.readlink(p)
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except OSError:
        return "<unreadable-symlink>"


def _collect_rule_files(root: Path) -> list[Path]:
    rules: list[Path] = []
    for n in ROOT_RULE_FILES + NESTED_RULE_FILES:
        cand = root / n
        if _safe_stat(cand) is not None and cand.is_file():
            rules.append(cand)
    mdc_dir = root / ".cursor" / "rules"
    if _safe_stat(mdc_dir) is not None and mdc_dir.is_dir():
        for mdc in sorted(mdc_dir.glob("*.mdc")):
            txt = _safe_read_text(mdc)
            if txt is not None and MDC_ALWAYS_RE.search(_frontmatter(txt)):
                rules.append(mdc)
    return rules


def _independent_sources(rules: list[Path], root: Path | None = None) -> tuple[list[Path], bool]:
    """Drop symlinks/hardlinks and genuine pointer stubs anchored to an authoritative rule target.

    If >= 2 `<1024 B` files point to each other in a cycle without an authoritative target
    (`>= 1024 B` or an unmarked primary rule file with no outgoing stub reference), neither is
    excused as a stub and `circular_stubs` is set True.
    """
    by_identity: dict[tuple[int, int], Path] = {}
    sizes: dict[Path, int] = {}
    texts: dict[Path, str] = {}
    for r in rules:
        st = _safe_stat(r)
        txt = _safe_read_text(r)
        if st is None or txt is None:
            continue
        ident = (st.st_dev, st.st_ino)
        if ident not in by_identity:
            by_identity[ident] = r
            sizes[r] = st.st_size
            texts[r] = txt
    uniq = list(by_identity.values())
    refs: dict[Path, list[Path]] = {}
    for r in uniq:
        txt = texts[r]
        non_empty = [ln for ln in txt.splitlines() if ln.strip()]
        if sizes[r] <= POINTER_STUB_MAX_BYTES and len(non_empty) <= 10 and not STUB_ANTI_DELEGATE_RE.search(txt):
            refs[r] = [
                o for o in uniq
                if o is not r and (o.name in txt or (root is not None and _rel(o, root) in txt))
            ]
        else:
            refs[r] = []

    def _reaches_authoritative(start: Path) -> bool:
        seen = {start}
        stack = list(refs.get(start, []))
        while stack:
            cur = stack.pop()
            if sizes[cur] >= POINTER_STUB_MAX_BYTES or not refs.get(cur):
                return True
            if cur not in seen:
                seen.add(cur)
                stack.extend(refs.get(cur, []))
        return False

    independent: list[Path] = []
    circular = False
    for r in uniq:
        if refs[r]:
            if _reaches_authoritative(r):
                continue
            circular = True
        independent.append(r)
    return independent, circular


def _has_multi_host_rule_drift(independent: list[Path], circular: bool) -> bool:
    """True when >= 2 independent rule sources represent competing instructions or circular stubs.

    Single-host Cursor modular `.cursor/rules/*.mdc` files (alone or paired solely with cross-host
    `AGENTS.md` and zero competing second-host files like `CLAUDE.md`/`GEMINI.md`/`.windsurfrules`)
    are modular topic rules rather than multi-host SSOT drift.
    """
    if len(independent) < 2:
        return False
    if circular:
        return True
    non_mdc = [p for p in independent if p.suffix.lower() != ".mdc"]
    if len(non_mdc) >= 2:
        return True
    competing_host_files = [p for p in non_mdc if p.name != "AGENTS.md"]
    return bool(competing_host_files)


def _version_clone_groups(names: list[str]) -> dict[str, list[str]]:
    groups: dict[str, list[str]] = defaultdict(list)
    for n in names:
        m = VERSION_CLONE_RE.match(n)
        if m:
            groups[m.group("stem").lower()].append(n)
    for n in names:
        if n.lower() in groups:
            groups[n.lower()].append(n)
    return {k: sorted(set(v)) for k, v in groups.items() if len(set(v)) >= 2}


def _in_shadow_exempt_dir(rel_fp: str) -> bool:
    return any(part.lower() in SHADOW_EXEMPT_DIRS for part in Path(rel_fp).parts[:-1])


def scan(root: Path, max_entries: int = DEFAULT_MAX_ENTRIES) -> dict[str, Any]:
    raw_root = Path(root)
    if not raw_root.exists() or not raw_root.is_dir():
        raise FileNotFoundError(f"root not found: {raw_root}")
    root = raw_root.resolve()
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    hosts: set[str] = set()
    host_lanes: dict[tuple[str, str], list[Path]] = defaultdict(list)
    shadow_direct: set[str] = set()
    dir_files: dict[str, set[str]] = defaultdict(set)
    versioned_stems: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    stem_v_nums: dict[tuple[str, str, str], set[int]] = defaultdict(set)
    stem_has_shadow_or_rev: set[tuple[str, str, str]] = set()
    dnum_candidates: list[tuple[str, str]] = []
    entries = 0
    truncated = False

    ignored = _git_ignored_paths(root)
    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_walk_error, followlinks=False):
        cur = Path(dirpath)
        rel_cur = "" if cur == root else cur.relative_to(root).as_posix() + "/"
        kept = []
        for d in sorted(dirnames):
            dp = cur / d
            if f"{rel_cur}{d}" in ignored:
                continue
            if dp.is_symlink():
                if _safe_stat(dp) is None:
                    hard.append(_finding("broken_symlink", _rel(dp, root), 0, _safe_readlink(dp), "Symlink target does not exist."))
                continue
            if d in IGNORE_DIRS or "venv" in d.lower():
                continue
            if cur == root and d in AGENT_DIR_MARKERS:
                hosts.add(AGENT_DIR_MARKERS[d])
            kept.append(d)
        dirnames[:] = kept
        rel_dir = _rel(cur, root)
        for fn in sorted(filenames):
            if f"{rel_cur}{fn}" in ignored:
                continue
            entries += 1
            fp = cur / fn
            rel_fp = _rel(fp, root)
            if fp.is_symlink() and _safe_stat(fp) is None:
                hard.append(_finding("broken_symlink", rel_fp, 0, _safe_readlink(fp), "Symlink target does not exist."))
                continue
            m = BIFURCATED_RE.match(fn)
            if m and CONFIG_STEM_RE.search(m.group("stem")):
                hosts.add({"claude": "claude_code", "agy": "antigravity", "gemini": "antigravity"}.get(m.group("host").lower(), m.group("host").lower()))
                lane_key = (rel_dir, HOST_TOKEN_RE.sub("<HOST>", fn).lower())
                host_lanes[lane_key].append(fp)
            if not _in_shadow_exempt_dir(rel_fp):
                dir_files[rel_dir].add(fn.lower())
                mvs = SHADOW_VER_PLUS_SUFFIX_RE.match(fn)
                if mvs:
                    shadow_direct.add(rel_fp)
                    skey = (rel_dir, mvs.group("vstem").lower(), mvs.group("vext").lower())
                    versioned_stems[skey].append(rel_fp)
                    stem_has_shadow_or_rev.add(skey)
                mb = SHADOW_BACKUP_RE.match(fn)
                if mb:
                    shadow_direct.add(rel_fp)
                    bstem = (mb.group("bstem") or mb.group("bstem2") or "").lower()
                    bext = (mb.group("bext") or mb.group("bext2") or "").lower()
                    if bstem and bext:
                        skey = (rel_dir, bstem, bext)
                        versioned_stems[skey].append(rel_fp)
                        stem_has_shadow_or_rev.add(skey)
                elif not mvs:
                    ms = SHADOW_SOFT_SUFFIX_RE.match(fn)
                    if ms:
                        skey = (rel_dir, ms.group("stem").lower(), ms.group("ext").lower())
                        versioned_stems[skey].append(rel_fp)
                        stem_has_shadow_or_rev.add(skey)
                if SHADOW_DATE_RE.match(fn):
                    shadow_direct.add(rel_fp)
                mv = SHADOW_VER_FILE_RE.match(fn)
                if mv:
                    skey = (rel_dir, mv.group("stem").lower(), mv.group("ext").lower())
                    versioned_stems[skey].append(rel_fp)
                    if mv.group("v"):
                        stem_v_nums[skey].add(int(mv.group("v")))
                    else:
                        stem_has_shadow_or_rev.add(skey)
                md = SHADOW_DNUM_RE.match(fn)
                if md:
                    dnum_candidates.append((md.group("num"), rel_fp))
        if entries >= max_entries:
            truncated = True
            break

    shadow_files = set(shadow_direct)
    for skey, members in versioned_stems.items():
        rel_dir, stem, ext = skey
        uniq_members = set(members)
        v_nums = stem_v_nums.get(skey, set())
        is_canonical_versioned_api = (
            skey not in stem_has_shadow_or_rev
            and 1 in v_nums
            and len(v_nums) >= 2
        )
        if is_canonical_versioned_api:
            continue
        if len(uniq_members) >= 2 or f"{stem}.{ext}" in dir_files[rel_dir]:
            shadow_files |= uniq_members
    distinct_dnums = {num for num, _ in dnum_candidates}
    if len(distinct_dnums) >= SHADOW_DNUM_CLUSTER_MIN:
        shadow_files |= {rel_fp for _, rel_fp in dnum_candidates}
    ordered_shadow = sorted(shadow_files)
    if len(ordered_shadow) >= SHADOW_HARD_THRESHOLD:
        sample = ", ".join(ordered_shadow[:5])
        hard.append(_finding(
            "severe_shadow_versioning_sprawl", ordered_shadow[0], 0,
            f"{len(ordered_shadow)} shadow-versioned files",
            f"Repository accumulated {len(ordered_shadow)} shadow-versioned files (>= {SHADOW_HARD_THRESHOLD}; e.g. {sample}) in place of Git commits.",
        ))
    elif len(ordered_shadow) >= SHADOW_ADVISORY_MIN:
        sample = ", ".join(ordered_shadow[:5])
        adv.append(_finding(
            "shadow_versioned_file_cluster", ordered_shadow[0], 0,
            f"{len(ordered_shadow)} shadow-versioned files",
            f"Found {len(ordered_shadow)} shadow-versioned files ({sample}); prefer overwriting in place and tracking history via Git.",
        ))

    for (_, lane), files in sorted(host_lanes.items()):
        names = ", ".join(_rel(f, root) for f in sorted(files))
        if len(files) < 2:
            adv.append(_finding("host_specific_config", names, 0, lane, "Single host-specific build/test config; confirm it only parameterises an adapter lane."))
            continue
        variants = {_normalized_config(f) for f in files}
        if len(variants) > 1:
            for f in sorted(files):
                hard.append(_finding(
                    "bifurcated_agent_config", _rel(f, root), 0, f.name,
                    f"Host variants of '{lane}' diverge beyond host tokens ({names}); agents now build/test with different semantics. Converge into one shared config.",
                ))
        else:
            adv.append(_finding("per_host_config_lane", names, 0, lane, "Host variants are identical after host-token normalisation (per-adapter lanes); consider one parameterised config."))

    rules = _collect_rule_files(root)
    for r in rules:
        if r.name in RULE_FILE_HOSTS:
            hosts.add(RULE_FILE_HOSTS[r.name])
    seen_ids: set[tuple[int, int]] = set()
    for r in rules:
        st = _safe_stat(r)
        if st is None or (st.st_dev, st.st_ino) in seen_ids:
            continue
        seen_ids.add((st.st_dev, st.st_ino))
        size = st.st_size
        if size > RULE_HARD_BYTES:
            hard.append(_finding("bloated_rule_file", _rel(r, root), 0, f"{size} B", f"Always-on rule file is {size} B (> {RULE_HARD_BYTES} B hard budget)."))
        elif size > RULE_SOFT_BYTES:
            adv.append(_finding("rule_file_over_budget", _rel(r, root), 0, f"{size} B", f"Always-on rule file is {size} B (> {RULE_SOFT_BYTES} B micro-kernel budget)."))

    independent, circular_stubs = _independent_sources(rules, root) if rules else ([], False)
    if _has_multi_host_rule_drift(independent, circular_stubs):
        names = ", ".join(_rel(p, root) for p in independent)
        detail = (
            "Circular/mutual pointer stubs (<1024 B) lack an authoritative rule target (>=1024 B or unmarked primary AGENTS.md)."
            if circular_stubs
            else "Multiple independent always-on rule sources; keep one source and symlink or stub the rest."
        )
        adv.append(_finding("dual_rule_source_drift", names, 0, names, detail))

    agent_configured = bool(rules) or bool(hosts)
    if agent_configured:
        has_status = any((_safe_stat(root / c) is not None and (root / c).is_file()) for c in ("STATUS.md", "docs/STATUS.md", "status.md"))
        if not has_status:
            adv.append(_finding("missing_status_md", ".", 0, "STATUS.md", "No on-disk STATUS.md single source of hand-off state."))
        if rules and not any(PATH_NOTE_RE.search(_safe_read_text(r) or "") for r in rules):
            adv.append(_finding("missing_subshell_path_note", ".", 0, "PATH", "Rule files never document the non-login subshell PATH (exit=127 risk)."))

    child_dirs = [d.name for d in root.iterdir() if not d.is_symlink() and _safe_stat(d) is not None and d.is_dir()]
    for stem, members in sorted(_version_clone_groups(child_dirs).items()):
        adv.append(_finding("version_cloned_siblings", ".", 0, ", ".join(members), f"Folder clones of '{stem}' replace version control."))
    parent_probe = "skipped"
    m_root = VERSION_CLONE_RE.match(root.name)
    if m_root:
        try:
            siblings = [d.name for d in root.parent.iterdir() if _safe_stat(d) is not None and d.is_dir()]
            parent_probe = "ok"
            groups = _version_clone_groups(siblings)
            stem = m_root.group("stem").lower()
            if stem in groups:
                adv.append(_finding("version_cloned_siblings", "..", 0, f"{len(groups[stem])} sibling clones", f"Repo root is one of {len(groups[stem])} '{stem}' version-cloned sibling folders."))
        except PermissionError:
            parent_probe = "permission_blocked_optional"
        except OSError:
            parent_probe = "skipped"

    if truncated:
        adv.append(_finding("scan_truncated", ".", 0, str(max_entries), "Entry budget reached; results are partial."))
    return {
        "scanner": SCANNER,
        "skill_id": SKILL_ID,
        "summary": {
            "entries_scanned": entries,
            "git_ignored_paths_skipped": len(ignored),
            "shadow_versioned_files": len(ordered_shadow),
            "rule_files": len(rules),
            "independent_rule_sources": len(independent),
            "detected_hosts": sorted(hosts),
            "mixed_agent": len(hosts) >= 2,
            "parent_probe": parent_probe,
            "hard_errors": len(hard),
            "advisories": len(adv),
        },
        "hard_errors": hard,
        "advisories": adv,
    }


def _render_text(report: dict[str, Any], errors_only: bool) -> str:
    out = [f"[{report['skill_id']}] {report['scanner']}: {report['summary']}"]
    for f in report["hard_errors"]:
        out.append(f"ERROR {f['kind']} {f['path']} {f['detail']}")
    if not errors_only:
        for f in report["advisories"]:
            out.append(f"ADVISORY {f['kind']} {f['path']} {f['detail']}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".", help="Repository root to audit (read-only)")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--errors-only", action="store_true", help="Show only hard_errors")
    ap.add_argument("--max-entries", type=int, default=DEFAULT_MAX_ENTRIES)
    args = ap.parse_args(argv)
    try:
        report = scan(Path(args.root), max_entries=args.max_entries)
    except PermissionError as exc:
        print(json.dumps({"scanner": SCANNER, "status": "permission_blocked", "detail": str(exc)}), file=sys.stderr)
        return EXIT_EPERM
    except FileNotFoundError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.errors_only:
        report = dict(report, advisories=[])
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else _render_text(report, args.errors_only))
    return EXIT_HARD if report["hard_errors"] else 0


if __name__ == "__main__":
    sys.exit(main())

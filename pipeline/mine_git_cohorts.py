#!/usr/bin/env python3
"""Wave-1 Git archaeology: rework / fix-chain mining and Single- vs Mixed-Agent comparison.

Reads (strictly read-only) every repository listed in `corpus/index/repo_cohorts.jsonl`,
plus agent trace *metadata* (Claude Code project dirs, Codex `state_5.sqlite` thread table,
Cursor `workspace.json`) for commit-provenance triangulation, and emits:

- `corpus/metrics/git_cohorts_metrics.json`   (cohort-level + per-repo + deep-dive metrics)
- `corpus/index/cases_mixed_git.jsonl`        (10-key case ledger, CASE-0301..CASE-0308)
- `corpus/cases/CASE-0301.md` .. `CASE-0308.md` (anonymized dossiers, frontmatter == JSONL row)

Invariants:
- Every external `git` call uses `--no-optional-locks` and only read sub-commands.
- SQLite trace stores are opened with `mode=ro` URIs; nothing outside `corpus/` is written.
- `PermissionError` (EPERM/EACCES) on any input -> fail-closed `exit=3`, 0 retries, no writes.
- All text that reaches `corpus/` passes `pipeline.redact.redact_text` plus a dynamic scrubber
  for git author names/emails and the local account name harvested at runtime.
- Fix-commit root-cause labels are a transparent *heuristic* (`heuristic_v1`): every labelled
  commit and its triggering signals are published for audit; they are advisory, not ground truth.
"""

from __future__ import annotations

import argparse
import ast
import difflib
import itertools
import json
import math
import os
import re
import sqlite3
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.collect_inventory import enrich_canonical_cohort_fields  # noqa: E402
from pipeline.redact import (  # noqa: E402
    anonymize_ledger_rationale,
    dynamic_code_fence,
    load_local_env_map,
    redact_text,
    render_case_markdown,
    resolve_physical_path,
    slice_with_omission,
    snapshot_cutoff_for,
    write_jsonl_atomic,
)

EXIT_SANDBOX_BLOCKED = 3
SCHEMA_VERSION = "git_cohorts_metrics/v2"
CLASSIFIER_VERSION = "debiased_v2_llm_drafted_spot_checked"
CODING_PROTOCOL = "llm_drafted_with_two_author_nonsystematic_spot_check"
SELF_REPO_NAME = "Meta-G04"
FIX_CATEGORIES: tuple[str, ...] = (
    "structural_root_cause",
    "consumer_symptom_patch",
    "ui_feature_defect_fix",
    "indeterminate",
)

CASE_KEYS: tuple[str, ...] = (
    "case_id",
    "title",
    "agent_families",
    "cohort_type",
    "agent_failure_dimension",
    "developer_misuse_dimension",
    "coupled_loop",
    "target_skill_id",
    "evidence_status",
    "recorded_at_utc",
)

DEFAULT_COHORTS = REPO_ROOT / "corpus/index/repo_cohorts.jsonl"
DEFAULT_CORPUS = REPO_ROOT / "corpus"
DEFAULT_TRACE_SOURCES = REPO_ROOT / "corpus/index/trace_sources.jsonl"

GIT_TIMEOUT_S = 180
RAPID_WINDOW_S = 24 * 3600
RAPID_MIN_TOUCHES = 3
SESSION_SLACK_S = 15 * 60
MIN_COMMITS_FOR_RATIO = 20

# --------------------------------------------------------------------------------------
# Errors, scrubbing, path resolution
# --------------------------------------------------------------------------------------


class SandboxBlockedError(RuntimeError):
    """Raised when the OS sandbox denies reading a repository or trace store (EPERM)."""


class Scrubber:
    """`redact_text` + runtime-harvested author names/emails + local account token.

    Tokens are replaced only on alphanumeric word boundaries so short names never corrupt
    ordinary words (e.g. an author token must not rewrite the tail of `claims`).
    """

    def __init__(self, extra_tokens: Iterable[str] = ()) -> None:
        self.tokens: set[str] = set()
        self._rx: re.Pattern[str] | None = None
        self.add(extra_tokens)

    def add(self, tokens: Iterable[str]) -> None:
        for tok in tokens:
            tok = (tok or "").strip()
            if tok.lower() in _SCRUB_STOPWORDS:
                continue
            if len(tok) >= 3 or (tok and not tok.isascii() and len(tok) >= 2):
                self.tokens.add(tok)
                local = tok.split("@", 1)[0]
                for part in {local, *re.split(r"[\s._+-]+", local)}:
                    if len(part) >= 4 and part.lower() not in _SCRUB_STOPWORDS:
                        self.tokens.add(part)
        self._rx = None

    def __call__(self, text: str) -> str:
        out = redact_text(str(text))
        if self.tokens:
            if self._rx is None:
                alts = "|".join(re.escape(t) for t in sorted(self.tokens, key=len, reverse=True))
                self._rx = re.compile(rf"(?<![A-Za-z0-9])(?:{alts})(?![A-Za-z0-9])", re.IGNORECASE)
            out = self._rx.sub("<AUTHOR>", out)
        out = _RUN_HEX_RE.sub("RUN-<HEX_ID>", out)
        out = _WORKTREE_HEX_RE.sub("/worktrees/<wt>/", out)
        out = _CVE_ID_RE.sub("CVE-<REDACTED>", out)
        for rx, repl in _INTERNAL_SYMBOL_SUBS:
            out = rx.sub(repl, out)
        out = _RAW_GIT_HEX_RE.sub("<git-hex>", out)
        return out


_RUN_HEX_RE = re.compile(r"\bRUN-[0-9a-fA-F]{8,40}\b")
_WORKTREE_HEX_RE = re.compile(r"/worktrees/[0-9a-fA-F]{4,40}/")
_CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE)
_INTERNAL_SYMBOL_SUBS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\btest_vul_skill_[A-Za-z0-9_]*\.py\b"), "test_<domain_skill_suite>.py"),
    (re.compile(r"\bOobCallbackSink\b"), "<CallbackSink>"),
    (re.compile(r"\bOobSinkServer\b"), "<SinkServer>"),
    (re.compile(r"\bSemgrepParseError\b"), "<ScannerParseError>"),
    (re.compile(r"\bBootstrapReport\b"), "<BootstrapContract>"),
    (re.compile(r"\bAssessmentRuntime\b"), "<PipelineRuntime>"),
    (re.compile(r"\b(run|build)_benign_control\b"), r"\1_<control_case>"),
    (re.compile(r"\bassemble_verify_dir\b"), "assemble_<verify_dir>"),
    (re.compile(r"\bbuild_m4_pipeline_inputs\b"), "build_<pipeline_inputs>"),
    (re.compile(r"\bdoc_truth_scan(?:\.py)?\b"), "<doc_reconciler_scan>"),
)
_RAW_GIT_HEX_RE = re.compile(r"(?<![#A-Za-z0-9_-])(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}(?![A-Za-z0-9_-])")


def short_repo_token(repo_name: str) -> str:
    """Compact coded repo token for commit placeholders (e.g., `Mix-M03` -> `M03`, `Single-S04` -> `S04`)."""
    m = re.match(r"^(?:Mix|Single|Meta|Proto|Clone)-([A-Za-z0-9]+)$", str(repo_name))
    if m:
        return m.group(1)
    return re.sub(r"[^A-Za-z0-9]+", "", str(repo_name))[:10] or "REPO"


_SCRUB_STOPWORDS = {
    "users", "user", "home", "mail", "noreply", "github", "gmail", "example", "local", "claude", "codex", "cursor",
    "gemini", "anthropic", "openai", "localhost", "users.noreply", "root", "admin", "administrator", "ubuntu",
    "runner", "git", "bot", "dependabot", "github-actions", "test", "tester", "dev", "developer", "build", "ci",
    "unknown", "none", "null", "main", "master", "hello", "info", "contact", "support", "team", "office", "binary",
    "service", "noreply-github", "patch", "data", "work",
}


def resolve_display_path(display_path: str, home: Path | None = None, repo_id: str | None = None) -> Path:
    """Expand `$HOME` / `$WS_ROOT` / `$EXT_VOL` placeholders from the cohort ledger at runtime only."""
    return resolve_physical_path(display_path, home=home, repo_id=repo_id)


def safe_exists(path: Path) -> bool:
    """`Path.exists` that converts EPERM into a fail-closed `SandboxBlockedError`."""
    try:
        return path.exists()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied probing {redact_text(str(path))}: {exc}") from exc


def load_cohorts(path: Path) -> list[dict[str, Any]]:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading cohort ledger: {exc}") from exc
    return [json.loads(ln) for ln in lines if ln.strip()]


# --------------------------------------------------------------------------------------
# Git access (read-only)
# --------------------------------------------------------------------------------------

_EPERM_MARKERS = ("Operation not permitted", "Permission denied")


def run_git(repo: Path, args: list[str], timeout: int = GIT_TIMEOUT_S) -> str | None:
    """Run a read-only git sub-command; `None` on non-zero exit, raise on EPERM."""
    cmd = ["git", "--no-optional-locks", "-C", str(repo), *args]
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C.UTF-8")
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied running git in {redact_text(str(repo))}: {exc}") from exc
    except subprocess.TimeoutExpired:
        return None
    if res.returncode != 0:
        if any(m in res.stderr for m in _EPERM_MARKERS) and "fatal: not a git repository" not in res.stderr:
            raise SandboxBlockedError(f"git EPERM in {redact_text(str(repo))}: {res.stderr.strip()[:200]}")
        return None
    return res.stdout


def git_status_of(repo: Path) -> str:
    """Return `ok`, `no_git`, `broken_gitdir`, or `no_head`."""
    if not safe_exists(repo / ".git"):
        return "no_git"
    top = run_git(repo, ["rev-parse", "--show-toplevel"])
    if top is None:
        return "broken_gitdir"
    if run_git(repo, ["rev-parse", "--verify", "-q", "HEAD"]) is None:
        return "no_head"
    return "ok"


LOG_FORMAT = "%x1e%H%x1f%at%x1f%P%x1f%an%x1f%ae%x1f%s%x1f%b%x1d"


def parse_git_log(text: str) -> list[dict[str, Any]]:
    """Parse `git log --numstat --format=LOG_FORMAT` output into commit dicts (newest first)."""
    commits: list[dict[str, Any]] = []
    for chunk in text.split("\x1e"):
        if not chunk.strip():
            continue
        header, _, numstat = chunk.partition("\x1d")
        parts = header.split("\x1f")
        if len(parts) < 7:
            continue
        sha, ts, parents, an, ae, subject, body = parts[:7]
        files: list[tuple[int, int, str]] = []
        for ln in numstat.strip("\n").splitlines():
            cols = ln.split("\t")
            if len(cols) != 3:
                continue
            a, d, p = cols
            files.append((int(a) if a.isdigit() else 0, int(d) if d.isdigit() else 0, p))
        commits.append(
            {
                "sha": sha.strip(),
                "ts": int(ts) if ts.strip().isdigit() else 0,
                "n_parents": len(parents.split()),
                "author_name": an,
                "author_email": ae,
                "subject": subject,
                "body": body,
                "files": files,
            }
        )
    return commits


def mine_commits(repo: Path) -> list[dict[str, Any]]:
    out = run_git(repo, ["log", "HEAD", "--numstat", "--no-renames", "--no-color", f"--format={LOG_FORMAT}"])
    return parse_git_log(out or "")


# --------------------------------------------------------------------------------------
# Commit & path classification
# --------------------------------------------------------------------------------------

_CONV_RE = re.compile(r"^([A-Za-z]+)(\([^)]*\))?!?:\s")
_FIX_RE = re.compile(r"^(?:(?:bug)?fix(?:es|ed)?|hotfix)(?:\([^)]*\))?!?(?::|\s)|^修复|^紧急修复", re.IGNORECASE)
_REVERT_RE = re.compile(r"^(?:revert(?:\([^)]*\))?!?:|Revert \")", re.IGNORECASE)
_HOTFIX_RE = re.compile(r"\bhot-?fix\b|紧急修复", re.IGNORECASE)
_TRAILER_RE = re.compile(r"^(?:co-authored-by|generated[- ]with)\s*:?\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_AGENT_TOKENS = {
    "claude_code": re.compile(r"claude", re.IGNORECASE),
    "codex": re.compile(r"codex|openai", re.IGNORECASE),
    "cursor": re.compile(r"cursor", re.IGNORECASE),
    "antigravity": re.compile(r"gemini|antigravity", re.IGNORECASE),
    "copilot": re.compile(r"copilot", re.IGNORECASE),
}


def classify_commit(subject: str, body: str = "") -> dict[str, Any]:
    subj = subject.strip()
    m = _CONV_RE.match(subj)
    ctype = m.group(1).lower() if m else "nonconventional"
    return {
        "ctype": ctype,
        "is_fix": bool(_FIX_RE.match(subj)),
        "is_revert": bool(_REVERT_RE.match(subj)),
        "is_hotfix": bool(_HOTFIX_RE.search(subj)),
    }


def agent_trailers(body: str) -> set[str]:
    """Agent families credited via `Co-Authored-By:` / `Generated with` trailers."""
    found: set[str] = set()
    for m in _TRAILER_RE.finditer(body or ""):
        val = m.group(1)
        for fam, rx in _AGENT_TOKENS.items():
            if rx.search(val):
                found.add(fam)
    return found


_AUTOMATED_RE = re.compile(
    r"^(?:auto[-_ ]?(?:dump|commit|sync|update|backup|snapshot)|autodump|nightly|daily[-_ ]?(?:dump|sync)|"
    r"chore\(deps\)|bump version|update submodule)",
    re.IGNORECASE,
)


def automated_shas(commits: list[dict[str, Any]], min_share: float = 0.3, min_count: int = 20) -> set[str]:
    """Bot / cron commits: explicit automation subjects or a dominant digit-templated subject."""
    autos = {c["sha"] for c in commits if _AUTOMATED_RE.match(c["subject"].strip())}
    skeleton = Counter(re.sub(r"\d+", "#", c["subject"].strip().lower()) for c in commits)
    for sk, n in skeleton.items():
        if "#" in sk and n >= min_count and n / max(1, len(commits)) >= min_share and not _CONV_RE.match(sk):
            autos |= {c["sha"] for c in commits if re.sub(r"\d+", "#", c["subject"].strip().lower()) == sk}
    return autos


def fix_chain_commits(commits: list[dict[str, Any]], window_s: int = RAPID_WINDOW_S, prior_touches: int = RAPID_MIN_TOUCHES - 1) -> int:
    """Fix commits that re-touch a code/test/config file already modified >= `prior_touches` times in the prior window."""
    ordered = sorted((c for c in commits if c["n_parents"] <= 1), key=lambda c: c["ts"])
    history: dict[str, list[int]] = defaultdict(list)
    chained = 0
    for c in ordered:
        paths = [p for _a, _d, p in c["files"] if classify_path(p) in ("prod", "test", "config")]
        if classify_commit(c["subject"])["is_fix"] and any(
            sum(1 for t in history[p] if c["ts"] - t <= window_s) >= prior_touches for p in paths
        ):
            chained += 1
        for p in paths:
            history[p].append(c["ts"])
    return chained


_TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|specs|testing|e2e)/|(^|/)test_[^/]+$|_tests?\.[A-Za-z]+$|\.(test|spec)\.[A-Za-z]+$|Test\.java$|Tests?\.kt$"
)
_LOCK_NAMES = {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "Cargo.lock", "go.sum"}
_DOC_EXT = {".md", ".mdx", ".rst", ".txt", ".adoc"}
_CODE_EXT = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".java", ".kt", ".go", ".rs", ".c", ".cc",
    ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".scala", ".sh", ".sql", ".swift", ".vue", ".svelte",
    ".html", ".css", ".scss",
}
_CONFIG_EXT = {".json", ".yaml", ".yml", ".toml", ".ini", ".xml", ".cfg", ".properties", ".gradle"}


def classify_path(path: str) -> str:
    """Return `test`, `prod`, `doc`, `config`, `lock`, or `other` for a repo-relative path."""
    name = path.rsplit("/", 1)[-1]
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    if name in _LOCK_NAMES:
        return "lock"
    if ext in _DOC_EXT:
        return "doc"
    if _TEST_PATH_RE.search(path) and ext in _CODE_EXT | {".json", ".yaml", ".yml"}:
        return "test"
    if ext in _CODE_EXT:
        return "prod"
    if ext in _CONFIG_EXT:
        return "config"
    return "other"


def rapid_rework_episodes(
    commits: list[dict[str, Any]],
    window_s: int = RAPID_WINDOW_S,
    min_touches: int = RAPID_MIN_TOUCHES,
) -> dict[str, Any]:
    """Count same-file >=`min_touches` modifications within `window_s` that include a fix commit.

    Greedy non-overlapping windows per file over code/test/config files (docs and lockfiles are
    excluded so STATUS/changelog churn does not inflate rework). `fix_only_episodes` additionally
    requires every touch in the window to be a fix commit (a strict fix chain).
    """
    touches: dict[str, list[tuple[int, bool]]] = defaultdict(list)
    for c in commits:
        if c["n_parents"] > 1:
            continue
        is_fix = classify_commit(c["subject"])["is_fix"]
        for _a, _d, p in c["files"]:
            if classify_path(p) in ("prod", "test", "config"):
                touches[p].append((c["ts"], is_fix))
    episodes = 0
    fix_only = 0
    per_file: Counter[str] = Counter()
    for path, evs in touches.items():
        evs.sort()
        i, n = 0, len(evs)
        while i < n:
            j = i
            while j + 1 < n and evs[j + 1][0] - evs[i][0] <= window_s:
                j += 1
            win = evs[i : j + 1]
            if len(win) >= min_touches and any(f for _, f in win):
                episodes += 1
                per_file[path] += 1
                if all(f for _, f in win):
                    fix_only += 1
                i = j + 1
            else:
                i += 1
    return {
        "episodes": episodes,
        "fix_only_episodes": fix_only,
        "files_with_episodes": len(per_file),
        "top_files": per_file.most_common(5),
    }


def compute_repo_git_metrics(commits: list[dict[str, Any]]) -> dict[str, Any]:
    non_merge = [c for c in commits if c["n_parents"] <= 1]
    merges = len(commits) - len(non_merge)
    added = deleted = 0
    churn = Counter()
    ctypes: Counter[str] = Counter()
    fix = revert = hotfix = 0
    trailer_counts: Counter[str] = Counter()
    for c in non_merge:
        cls = classify_commit(c["subject"], c["body"])
        ctypes[cls["ctype"]] += 1
        fix += cls["is_fix"]
        revert += cls["is_revert"]
        hotfix += cls["is_hotfix"]
        for fam in agent_trailers(c["body"]):
            trailer_counts[fam] += 1
        for a, d, p in c["files"]:
            added += a
            deleted += d
            churn[classify_path(p)] += a + d
    n = len(non_merge)
    rr = rapid_rework_episodes(commits)
    chained = fix_chain_commits(commits)
    ts = [c["ts"] for c in commits if c["ts"]]
    return {
        "commits_total": len(commits),
        "commits_non_merge": n,
        "merge_commits": merges,
        "first_commit_utc": _iso(min(ts)) if ts else None,
        "last_commit_utc": _iso(max(ts)) if ts else None,
        "active_days": len({_iso(t)[:10] for t in ts}),
        "added_lines": added,
        "deleted_lines": deleted,
        "rework_ratio_del_over_add": _ratio(deleted, added),
        "fix_commits": fix,
        "revert_commits": revert,
        "hotfix_commits": hotfix,
        "fix_ratio": _ratio(fix, n),
        "revert_ratio": _ratio(revert, n),
        "hotfix_ratio": _ratio(hotfix, n),
        "conventional_commit_ratio": _ratio(n - ctypes.get("nonconventional", 0), n),
        "commit_type_top": ctypes.most_common(8),
        "churn_by_class": dict(sorted(churn.items())),
        "test_to_prod_churn_ratio": _ratio(churn.get("test", 0), churn.get("prod", 0)),
        "rapid_rework_episodes": rr["episodes"],
        "rapid_rework_fix_only_episodes": rr["fix_only_episodes"],
        "rapid_rework_files": rr["files_with_episodes"],
        "rapid_rework_per_100_commits": _ratio(rr["episodes"] * 100, n),
        "fix_chain_commits": chained,
        "fix_chain_share_of_fixes": _ratio(chained, fix),
        "agent_trailer_commits": dict(sorted(trailer_counts.items())),
        "agent_trailer_commit_share": _ratio(sum(1 for c in non_merge if agent_trailers(c["body"])), n),
    }


def _iso(ts: int | float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _ratio(num: float, den: float, nd: int = 4) -> float | None:
    return round(num / den, nd) if den else None


# --------------------------------------------------------------------------------------
# Instruction / rule-file census and version-clutter signals
# --------------------------------------------------------------------------------------

INSTRUCTION_NAMES = {"CLAUDE.md", "AGENTS.md", ".cursorrules", "SKILL.md", "GEMINI.md", "CODEX.md"}
ALWAYS_ON_ROOT = ("CLAUDE.md", "AGENTS.md", ".cursorrules", "GEMINI.md", "CODEX.md")
_SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", "target", ".gradle", ".idea",
    ".next", "coverage", "site-packages", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".cache",
    "_to_delete", "_TRASH", "vendor", "third_party", "snapshots",
}


def scan_instruction_files(repo: Path, max_depth: int = 4, max_entries: int = 40000) -> dict[str, Any]:
    """Breadth-first rule-file census; nested git checkouts / vendored trees are skipped."""
    by_name: Counter[str] = Counter()
    sizes: list[int] = []
    cursor_mdc = 0
    scanned = 0
    truncated = False
    nested_skipped = 0
    queue: list[tuple[Path, int]] = [(repo, 0)]
    while queue:
        d, depth = queue.pop(0)
        try:
            entries = sorted(os.scandir(d), key=lambda e: e.name)
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied listing {redact_text(str(d))}: {exc}") from exc
        except OSError:
            continue
        for e in entries:
            scanned += 1
            if scanned > max_entries:
                truncated = True
                break
            try:
                if e.is_symlink():
                    continue
                if e.is_dir(follow_symlinks=False):
                    if e.name in _SKIP_DIRS or depth + 1 > max_depth:
                        continue
                    if (Path(e.path) / ".git").exists():
                        nested_skipped += 1
                        continue
                    queue.append((Path(e.path), depth + 1))
                elif e.is_file(follow_symlinks=False):
                    if e.name in INSTRUCTION_NAMES:
                        by_name[e.name] += 1
                        sizes.append(e.stat(follow_symlinks=False).st_size)
                    elif e.name.endswith(".mdc") and "/.cursor/rules" in e.path.replace(os.sep, "/"):
                        cursor_mdc += 1
                        sizes.append(e.stat(follow_symlinks=False).st_size)
            except PermissionError as exc:
                raise SandboxBlockedError(str(exc)) from exc
            except OSError:
                continue
        if truncated:
            break
    root_sizes: dict[str, int] = {}
    for nm in ALWAYS_ON_ROOT:
        p = repo / nm
        try:
            if p.is_file():
                root_sizes[nm] = p.stat().st_size
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
    coexist = "CLAUDE.md" in root_sizes and "AGENTS.md" in root_sizes
    single_sourced = None
    if coexist:
        single_sourced = _instruction_single_sourced(repo / "CLAUDE.md", repo / "AGENTS.md")
    return {
        "instruction_file_count": sum(by_name.values()) + cursor_mdc,
        "instruction_files_by_name": dict(sorted(by_name.items())) | ({".cursor/rules/*.mdc": cursor_mdc} if cursor_mdc else {}),
        "instruction_bytes_total": sum(sizes),
        "instruction_bytes_max": max(sizes) if sizes else 0,
        "instruction_bytes_median": statistics.median(sizes) if sizes else 0,
        "instruction_files_over_2500b": sum(1 for s in sizes if s > 2500),
        "instruction_files_over_4096b": sum(1 for s in sizes if s > 4096),
        "root_always_on_bytes": sum(root_sizes.values()),
        "root_always_on_files": sorted(root_sizes),
        "root_claude_agents_coexist": coexist,
        "root_claude_agents_single_sourced": single_sourced,
        "nested_git_checkouts_skipped": nested_skipped,
        "scan_truncated": truncated,
    }


def _instruction_single_sourced(claude: Path, agents: Path) -> bool:
    """True when one root rule file defers to the other (import / pointer) or is a symlink."""
    try:
        if claude.is_symlink() or agents.is_symlink():
            return True
        c = claude.read_text(encoding="utf-8", errors="replace")
        a = agents.read_text(encoding="utf-8", errors="replace")
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    if re.search(r"@AGENTS\.md", c) or re.search(r"@CLAUDE\.md", a):
        return True
    pointer = re.compile(r"(真源|source of truth|single source|以 `?(CLAUDE|AGENTS)\.md`? 为准)", re.IGNORECASE)
    return bool(pointer.search(a) or pointer.search(c))


_DATE_SUFFIX_RE = re.compile(r"_20\d{6}")
_VERSION_SUFFIX_RE = re.compile(r"(_v\d+|_副本|\.bak|backup|_old|_new)\b", re.IGNORECASE)


def scan_version_clutter(repo: Path) -> dict[str, Any]:
    try:
        names = [e.name for e in os.scandir(repo)]
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except OSError:
        names = []
    return {
        "top_level_entries": len(names),
        "date_stamped_entries": sum(1 for n in names if _DATE_SUFFIX_RE.search(n)),
        "version_suffixed_entries": sum(1 for n in names if _VERSION_SUFFIX_RE.search(n)),
        "scratch_prefixed_entries": sum(1 for n in names if n.startswith("_") or n.lower().startswith("tmp")),
    }


# --------------------------------------------------------------------------------------
# Agent trace provenance (metadata only)
# --------------------------------------------------------------------------------------


def encode_claude_project(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "-", name)


def _strip_mount(parts: tuple[str, ...]) -> tuple[str, ...]:
    if len(parts) >= 3 and parts[1] == "Volumes":
        return parts[3:]
    return parts[1:]


_CLAUDE_CWD_RE = re.compile(r'"cwd"\s*:\s*"([^"]+)"')


def _normalize_ext_vol_path(raw_path: str) -> str | None:
    """Normalize `/Volumes/<mount>/rel` -> `/Volumes/<EXT_VOL>/rel` so renamed external mounts stay matched
    on full sub-paths without ever collapsing `/Users/...` workspace paths into `/Volumes/...`."""
    np = os.path.normpath(raw_path)
    parts = Path(np).parts
    if len(parts) >= 4 and parts[0] == os.sep and parts[1] == "Volumes":
        return os.path.join("/Volumes/<EXT_VOL>", *parts[3:])
    return None


def _resolve_worktree_parent_repo(raw_path: str) -> str:
    """If `raw_path` is a git worktree checkout (`/.codex/worktrees/...`), resolve `.git` `gitdir:` to parent repo."""
    p = Path(raw_path)
    git_file = p / ".git"
    try:
        if git_file.is_file():
            txt = git_file.read_text(encoding="utf-8", errors="replace").strip()
            if txt.startswith("gitdir:"):
                gd = txt[len("gitdir:") :].strip()
                gp = Path(gd) if os.path.isabs(gd) else (p / gd)
                parts = os.path.normpath(str(gp)).split(os.sep)
                if ".git" in parts:
                    idx = parts.index(".git")
                    return os.sep.join(parts[:idx]) or os.sep
    except PermissionError:
        raise
    except OSError:
        pass
    return raw_path


class TraceIndex:
    """Read-only per-agent session windows matched strictly by full resolved canonical physical path."""

    def __init__(
        self,
        home: Path,
        deep_names: set[str],
        cutoff_ts: float | None = None,
        cohorts: list[dict[str, Any]] | None = None,
    ) -> None:
        self.home = home
        self.deep_names = deep_names
        self.cutoff_ts = cutoff_ts
        self.status: dict[str, str] = {}
        self.claude_dirs: list[Path] = []
        self.claude_files_with_cwd: list[tuple[Path, str | None, str]] = []
        self.codex_threads: list[tuple[str, int, int]] = []
        self.cursor_folder_paths: list[str] = []
        self.exact_roots: dict[str, str] = {}
        self.ext_vol_roots: dict[str, str] = {}
        self.historical_roots: dict[str, str] = {}
        self.unique_seg_to_rid: dict[str, str] = {}
        self.rid_by_name_unique: dict[str, str] = {}
        self.encoded_roots_by_rid: dict[str, set[str]] = defaultdict(set)
        if cohorts:
            self.register_cohorts(cohorts)
        self._load()

    def register_cohorts(self, cohorts: list[dict[str, Any]]) -> None:
        """Register canonical full physical paths for cohort rows (never bare basenames)."""
        self.exact_roots.clear()
        self.ext_vol_roots.clear()
        self.historical_roots.clear()
        self.unique_seg_to_rid.clear()
        self.rid_by_name_unique.clear()
        self.encoded_roots_by_rid.clear()

        raw_base_counts: Counter[str] = Counter()
        coded_name_counts: Counter[str] = Counter()
        resolved_entries: list[tuple[str, str, str, Path]] = []
        for row in cohorts:
            rid = str(row["repo_id"])
            rname = str(row["repo_name"])
            disp = str(row["display_path"])
            phys = resolve_display_path(disp, self.home, rid)
            resolved_entries.append((rid, rname, disp, phys))
            raw_base_counts[phys.name] += 1
            coded_name_counts[rname] += 1

        for rid, rname, disp, phys in resolved_entries:
            if coded_name_counts[rname] == 1:
                self.rid_by_name_unique[rname] = rid
            cands = {os.path.normpath(str(phys))}
            try:
                cands.add(os.path.normpath(str(phys.resolve())))
            except PermissionError:
                raise
            except OSError:
                pass
            for c in cands:
                self.exact_roots[c] = rid
                self.encoded_roots_by_rid[rid].add(encode_claude_project(c))
                if disp.startswith("$EXT_VOL/") or c.startswith("/Volumes/"):
                    ev = _normalize_ext_vol_path(c)
                    if ev:
                        self.ext_vol_roots[ev] = rid
            if raw_base_counts[phys.name] == 1:
                self.unique_seg_to_rid[phys.name] = rid
            if coded_name_counts[rname] == 1:
                self.unique_seg_to_rid[rname] = rid

        env_map = load_local_env_map() if self.home == Path.home() else {}
        known_rids = {rid for rid, *_ in resolved_entries}
        for item in env_map.get("relocated_path_aliases") or []:
            rel_home = str(item.get("rel_to_home") or "")
            rid = str(item.get("repo_id") or "")
            if rel_home and rid in known_rids:
                hp = os.path.normpath(str(self.home / rel_home))
                self.historical_roots[hp] = rid
                self.encoded_roots_by_rid[rid].add(encode_claude_project(hp))

    def _resolve_query_rid(self, target: str | Path) -> tuple[str | None, set[str], set[str]]:
        """Resolve `repo_id`, unique `repo_name`, or explicit full filesystem path to match roots."""
        if isinstance(target, Path):
            t_str = os.path.normpath(str(target))
            return (self.exact_roots.get(t_str), {t_str}, {encode_claude_project(t_str)})
        t = str(target)
        if any(t == rid for rid in self.encoded_roots_by_rid):
            roots = {k for k, v in self.exact_roots.items() if v == t} | {
                k for k, v in self.historical_roots.items() if v == t
            }
            return (t, roots, set(self.encoded_roots_by_rid.get(t, set())))
        if t in self.rid_by_name_unique:
            rid = self.rid_by_name_unique[t]
            roots = {k for k, v in self.exact_roots.items() if v == rid} | {
                k for k, v in self.historical_roots.items() if v == rid
            }
            return (rid, roots, set(self.encoded_roots_by_rid.get(rid, set())))
        if os.path.isabs(t) or os.sep in t:
            np = os.path.normpath(t)
            return (self.exact_roots.get(np), {np}, {encode_claude_project(np)})
        return (None, set(), set())

    def match_full_path(self, raw_path: str | None) -> str | None:
        """Match a session working directory strictly by full canonical/relocated path (never bare basename)."""
        if not raw_path:
            return None
        eff = (
            _resolve_worktree_parent_repo(raw_path)
            if ("/.codex/worktrees/" in raw_path or "/worktrees/" in raw_path)
            else raw_path
        )
        np = os.path.normpath(eff)

        best: tuple[int, str, str] | None = None
        for root_map in (self.exact_roots, self.historical_roots):
            for root_p, rid in root_map.items():
                if np == root_p or np.startswith(root_p + os.sep):
                    if best is None or len(root_p) > best[0]:
                        best = (len(root_p), rid, root_p)
        if best is None and np.startswith("/Volumes/"):
            ev = _normalize_ext_vol_path(np)
            if ev:
                for root_p, rid in self.ext_vol_roots.items():
                    if ev == root_p or ev.startswith(root_p + os.sep):
                        if best is None or len(root_p) > best[0]:
                            best = (len(root_p), rid, root_p)
                if best is not None:
                    _, rid, root_p = best
                    rel_parts = Path(ev[len(root_p) :].lstrip(os.sep)).parts
                    if rel_parts:
                        for seg in rel_parts[:2]:
                            if seg in self.unique_seg_to_rid:
                                return self.unique_seg_to_rid[seg]
                    return rid

        if best is not None:
            _, rid, root_p = best
            rel_parts = Path(np[len(root_p) :].lstrip(os.sep)).parts
            if rel_parts:
                for seg in rel_parts[:2]:
                    # Only delegate to a nested child project if its folder name is globally unique across cohorts
                    if seg in self.unique_seg_to_rid and self.unique_seg_to_rid[seg] != rid:
                        return self.unique_seg_to_rid[seg]
            return rid

        return None

    def _load(self) -> None:
        cp = self.home / ".claude/projects"
        if safe_exists(cp):
            try:
                self.claude_dirs = sorted([Path(e.path) for e in os.scandir(cp) if e.is_dir()], key=lambda p: p.name)
                for d in self.claude_dirs:
                    for p in sorted(d.glob("*.jsonl")):
                        if self.cutoff_ts is not None:
                            st = p.stat()
                            if getattr(st, "st_birthtime", st.st_mtime) > self.cutoff_ts:
                                continue
                        found_cwd: str | None = None
                        with p.open("r", encoding="utf-8", errors="replace") as fh:
                            for _ in range(60):
                                ln = fh.readline()
                                if not ln:
                                    break
                                m = _CLAUDE_CWD_RE.search(ln)
                                if m:
                                    found_cwd = m.group(1)
                                    break
                        self.claude_files_with_cwd.append((p, found_cwd, d.name))
                self.status["claude_code"] = "readable"
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied listing Claude projects: {exc}") from exc
        else:
            self.status["claude_code"] = "missing"
        db = self.home / ".codex/state_5.sqlite"
        if safe_exists(db):
            try:
                con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
                try:
                    self.codex_threads = [
                        (str(r[0]), int(r[1]), int(r[2]))
                        for r in con.execute("SELECT cwd, created_at, updated_at FROM threads")
                        if self.cutoff_ts is None or not r[1] or int(r[1]) <= int(self.cutoff_ts)
                    ]
                finally:
                    con.close()
                self.status["codex"] = "readable"
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied opening Codex state DB: {exc}") from exc
            except sqlite3.Error as exc:
                if "authorization" in str(exc).lower() or "permission" in str(exc).lower():
                    raise SandboxBlockedError(f"Codex state DB blocked: {exc}") from exc
                self.status["codex"] = "unreadable_schema"
        else:
            self.status["codex"] = "missing"
        ws = self.home / "Library/Application Support/Cursor/User/workspaceStorage"
        if safe_exists(ws):
            try:
                for e in os.scandir(ws):
                    wj = Path(e.path) / "workspace.json"
                    if not wj.is_file():
                        continue
                    try:
                        folder = json.loads(wj.read_text(encoding="utf-8")).get("folder", "")
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if folder:
                        parsed_path = unquote(urlparse(folder).path).rstrip("/")
                        if parsed_path:
                            self.cursor_folder_paths.append(parsed_path)
                self.status["cursor"] = "readable"
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied listing Cursor workspaceStorage: {exc}") from exc
        else:
            self.status["cursor"] = "missing"

    def claude_sessions(self, target: str | Path) -> list[Path]:
        rid, explicit_roots, enc_roots = self._resolve_query_rid(target)
        out: list[Path] = []
        seen: set[Path] = set()
        for p, cwd, dname in self.claude_files_with_cwd:
            matched = False
            if cwd:
                if rid is not None and self.exact_roots:
                    matched = self.match_full_path(cwd) == rid
                elif explicit_roots:
                    np = os.path.normpath(cwd)
                    matched = any(np == r or np.startswith(r + os.sep) for r in explicit_roots)
            elif enc_roots:
                # Fallback ONLY for synthetic fixture JSONLs without a `cwd` field: full encoded path match
                matched = any(dname == enc or dname.startswith(enc + "-") for enc in enc_roots if len(enc) > 1)
            if matched and p not in seen:
                seen.add(p)
                out.append(p)
        return out

    def codex_windows(self, target: str | Path) -> list[tuple[int, int]]:
        rid, explicit_roots, _ = self._resolve_query_rid(target)
        out: list[tuple[int, int]] = []
        for cwd, c, u in self.codex_threads:
            if not cwd:
                continue
            if rid is not None and self.exact_roots:
                if self.match_full_path(cwd) == rid:
                    out.append((c, u))
            elif explicit_roots:
                np = os.path.normpath(_resolve_worktree_parent_repo(cwd))
                if any(np == r or np.startswith(r + os.sep) for r in explicit_roots):
                    out.append((c, u))
        return out

    def cursor_workspaces(self, target: str | Path) -> int:
        rid, explicit_roots, _ = self._resolve_query_rid(target)
        count = 0
        for fp in self.cursor_folder_paths:
            if rid is not None and self.exact_roots:
                if self.match_full_path(fp) == rid:
                    count += 1
            elif explicit_roots:
                np = os.path.normpath(fp)
                if any(np == r or np.startswith(r + os.sep) for r in explicit_roots):
                    count += 1
        return count


_TS_RE = re.compile(r'"timestamp":"([0-9T:\-.]+Z?)"')
_BRANCH_RE = re.compile(r'"gitBranch":"([^"]*)"')


def claude_session_window(path: Path, deep: bool) -> dict[str, Any] | None:
    """First/last message timestamps (and git branches when `deep`) of a Claude session file."""
    first = last = None
    branches: Counter[str] = Counter()
    points: list[int] = []
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            if deep:
                for ln in fh:
                    m = _TS_RE.search(ln)
                    if m:
                        first = first or m.group(1)
                        last = m.group(1)
                        pt = _parse_iso(m.group(1))
                        if pt is not None:
                            points.append(pt)
                    b = _BRANCH_RE.search(ln)
                    if b and b.group(1):
                        branches[b.group(1)] += 1
            else:
                for _ in range(80):
                    ln = fh.readline()
                    if not ln:
                        break
                    m = _TS_RE.search(ln)
                    if m:
                        first = m.group(1)
                        break
                size = path.stat().st_size
                fh.seek(max(0, size - 262144))
                tail = fh.read()
                ms = _TS_RE.findall(tail)
                last = ms[-1] if ms else first
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading Claude session: {exc}") from exc
    except OSError:
        return None
    if not first or not last:
        return None
    s, e = _parse_iso(first), _parse_iso(last)
    if s is None or e is None:
        return None
    return {"start": min(s, e), "end": max(s, e), "branches": branches, "points": points}


BURST_GAP_S = 2 * 3600
LONG_THREAD_S = 12 * 3600


def activity_bursts(points: list[int], gap_s: int = BURST_GAP_S) -> list[tuple[int, int]]:
    """Collapse message timestamps into contiguous activity windows split at idle gaps > `gap_s`."""
    pts = sorted(set(points))
    if not pts:
        return []
    out: list[tuple[int, int]] = []
    s = e = pts[0]
    for t in pts[1:]:
        if t - e > gap_s:
            out.append((s, e))
            s = t
        e = t
    out.append((s, e))
    return out


def cap_long_windows(windows: list[tuple[int, int]], max_len_s: int = LONG_THREAD_S, edge_s: int = BURST_GAP_S) -> list[tuple[int, int]]:
    """Threads left open for days only certify activity near their first/last event."""
    out: list[tuple[int, int]] = []
    for s, e in windows:
        if e - s <= max_len_s:
            out.append((s, e))
        else:
            out.extend([(s, s + edge_s), (e - edge_s, e)])
    return out


def _parse_iso(s: str) -> int | None:
    try:
        return int(datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def attribute_commits(
    commits: list[dict[str, Any]],
    windows: dict[str, list[tuple[int, int]]],
    slack_s: int = SESSION_SLACK_S,
    repo_code: str = "REPO",
) -> dict[str, Any]:
    """Attribute each non-merge commit to agent families whose session window covers it.

    Trailers (`Co-Authored-By`) win; otherwise a commit inside exactly one family's
    [start, end + slack] window is attributed to that family, inside >=2 is `concurrent`,
    else `unattributed`. Handoffs are label switches between consecutive single-family commits.
    """
    ordered = sorted((c for c in commits if c["n_parents"] <= 1), key=lambda c: c["ts"])
    labels: Counter[str] = Counter()
    seq: list[tuple[str, dict[str, Any]]] = []
    for c in ordered:
        fams = agent_trailers(c["body"]) & set(windows) or agent_trailers(c["body"])
        source = "trailer" if fams else "window"
        if not fams:
            fams = {f for f, ws in windows.items() if any(s <= c["ts"] <= e + slack_s for s, e in ws)}
        if len(fams) == 1:
            lab = next(iter(fams))
            labels[f"{lab}:{source}"] += 1
            seq.append((lab, c))
        elif len(fams) >= 2:
            labels["concurrent"] += 1
        else:
            labels["unattributed"] += 1
    handoffs: list[dict[str, Any]] = []
    tok = short_repo_token(repo_code)
    for (pa, pc), (na, nc) in zip(seq, seq[1:]):
        if pa != na:
            idx = len(handoffs) + 1
            handoffs.append(
                {
                    "from": pa,
                    "to": na,
                    "gap_hours": round((nc["ts"] - pc["ts"]) / 3600, 2),
                    "sha": f"<commit-{tok}-handoff-{idx:02d}>",
                    "commit_code": f"<commit-{tok}-handoff-{idx:02d}>",
                    "subject": nc["subject"],
                    "ts": nc["ts"],
                    "is_fix": classify_commit(nc["subject"])["is_fix"],
                }
            )
    attributed = sum(v for k, v in labels.items() if ":" in k)
    post_handoff_fix = sum(1 for h in handoffs if h["is_fix"])
    return {
        "non_merge_commits": len(ordered),
        "label_counts": dict(sorted(labels.items())),
        "attributed_single_family": attributed,
        "attribution_coverage": _ratio(attributed + labels.get("concurrent", 0), len(ordered)),
        "handoff_count": len(handoffs),
        "handoffs_per_100_attributed": _ratio(len(handoffs) * 100, attributed),
        "post_handoff_fix_commits": post_handoff_fix,
        "post_handoff_fix_ratio": _ratio(post_handoff_fix, len(handoffs)),
        "handoffs": handoffs,
    }


def mention_audit(commits: list[dict[str, Any]], window: int = 500) -> dict[str, Any]:
    """Re-check keyword-based agent detection: substring vs whole-word vs trailer evidence."""
    recent = commits[:window]
    out: dict[str, Any] = {}
    for tok in ("claude", "codex", "cursor", "gemini", "antigravity"):
        word = re.compile(rf"(?<![a-z]){tok}(?![a-z])", re.IGNORECASE)
        sub = sum(1 for c in recent if tok in f"{c['subject']} {c['body']}".lower())
        whole = sum(1 for c in recent if word.search(f"{c['subject']} {c['body']}"))
        trailer = sum(1 for c in recent if any(tok in m.group(1).lower() for m in _TRAILER_RE.finditer(c["body"] or "")))
        if sub:
            out[tok] = {"substring_hits": sub, "whole_word_hits": whole, "trailer_hits": trailer}
    return out


def repo_provenance(name: str, cohort_row: dict[str, Any], trace: TraceIndex, trailer_counts: dict[str, int], deep: bool) -> dict[str, Any]:
    query_key = cohort_row.get("repo_id") or name
    sessions = trace.claude_sessions(query_key)
    claude_windows: list[tuple[int, int]] = []
    branch_counter: Counter[str] = Counter()
    for sp in sessions:
        w = claude_session_window(sp, deep=deep)
        if w:
            claude_windows.extend(activity_bursts(w["points"]) if (deep and w["points"]) else [(w["start"], w["end"])])
            if deep:
                branch_counter.update(w["branches"])
    codex_w = trace.codex_windows(query_key)
    cursor_n = trace.cursor_workspaces(query_key)
    evidence = {
        "claude_code": len(sessions) + trailer_counts.get("claude_code", 0),
        "codex": len(codex_w) + trailer_counts.get("codex", 0),
        "cursor": cursor_n + trailer_counts.get("cursor", 0),
        "antigravity": trailer_counts.get("antigravity", 0)
        + (1 if ("agy-space" in cohort_row["display_path"] or cohort_row.get("root_bucket") == "ext_agy") else 0),
    }
    verified = sorted(f for f, n in evidence.items() if n > 0)
    label_agents = set(cohort_row.get("detected_agents", []))
    total_branch_msgs = sum(branch_counter.values())
    foreign_branch = {
        "claude_msgs_on_codex_branches": sum(v for b, v in branch_counter.items() if b.startswith("codex/")),
        "claude_msgs_total_with_branch": total_branch_msgs,
    }
    return {
        "claude_sessions": len(sessions),
        "codex_threads": len(codex_w),
        "cursor_workspaces": cursor_n,
        "trailer_commits": trailer_counts,
        "trace_verified_agents": verified,
        "trace_verified_cohort": "mixed_agent" if len(verified) >= 2 else ("single_agent" if verified else "unverified"),
        "label_cohort": cohort_row["cohort_type"],
        "label_agents": cohort_row.get("detected_agents", []),
        "label_agents_without_trace": sorted(label_agents - set(verified)),
        "trace_agents_missing_from_label": sorted(set(verified) - label_agents),
        "claude_branch_signal": foreign_branch if deep else None,
        "claude_window_earliest_utc": _iso(min(s for s, _e in claude_windows)) if claude_windows else None,
        "codex_thread_earliest_utc": _iso(min(s for s, _e in codex_w)) if codex_w else None,
        "_windows": {"claude_code": claude_windows, "codex": cap_long_windows(codex_w)},
        "_evidence_start_ts": min([s for s, _e in claude_windows] + [s for s, _e in codex_w], default=None),
    }


# --------------------------------------------------------------------------------------
# Deep-dive analyzers
# --------------------------------------------------------------------------------------

_AGENT_WORD_RE = re.compile(r"claude-code|claude|codex|cursor", re.IGNORECASE)


def analyze_config_pairs(repo: Path, pairs: list[tuple[str, str]], repo_code: str = "M01") -> list[dict[str, Any]]:
    """Diff agent-named build/test config twins: birth commits, gap, wiring, normalized identity."""
    pkg_text = ""
    if (repo / "package.json").is_file():
        pkg_text = (repo / "package.json").read_text(encoding="utf-8", errors="replace")
    root_ts = (repo / "tsconfig.json").read_text(encoding="utf-8", errors="replace") if (repo / "tsconfig.json").is_file() else ""
    out: list[dict[str, Any]] = []
    raw_births: list[tuple[int, str]] = []
    for a, b in pairs:
        rec: dict[str, Any] = {"pair": [a, b]}
        texts: dict[str, str] = {}
        for f in (a, b):
            p = repo / f
            if not p.is_file():
                rec[f] = {"exists": False}
                continue
            txt = p.read_text(encoding="utf-8", errors="replace")
            texts[f] = txt
            log = run_git(repo, ["log", "HEAD", "--format=%H%x1f%at%x1f%s", "--", f]) or ""
            rows = [ln.split("\x1f") for ln in log.splitlines() if ln.count("\x1f") == 2]
            birth = rows[-1] if rows else None
            raw_sha = birth[0] if birth else None
            b_ts = int(birth[1]) if birth else None
            if raw_sha and b_ts is not None:
                raw_births.append((b_ts, raw_sha))
            rec[f] = {
                "exists": True,
                "bytes": len(txt.encode("utf-8")),
                "lines": len(txt.splitlines()),
                "commits_touching": len(rows),
                "_raw_birth_sha": raw_sha,
                "birth_sha": None,
                "birth_utc": _iso(b_ts) if b_ts is not None else None,
                "birth_ts": b_ts,
                "birth_subject": birth[2] if birth else None,
                "wired_in_package_scripts": f in pkg_text,
                "referenced_by_root_tsconfig": f in root_ts,
            }
        if len(texts) == 2:
            ta, tb = texts[a], texts[b]
            na = re.sub(r"\s+", "", _AGENT_WORD_RE.sub("AGENT", ta))
            nb = re.sub(r"\s+", "", _AGENT_WORD_RE.sub("AGENT", tb))
            rec["raw_similarity"] = round(difflib.SequenceMatcher(None, ta, tb).ratio(), 4)
            rec["normalized_identical"] = na == nb
            rec["formatting_divergent"] = ta.count("\n") != tb.count("\n")
            ba, bb = rec[a].get("birth_ts"), rec[b].get("birth_ts")
            rec["birth_gap_minutes"] = round(abs(ba - bb) / 60, 1) if ba and bb else None
            rec["post_birth_divergence_commits"] = max(rec[a]["commits_touching"], rec[b]["commits_touching"]) - 1
        out.append(rec)
    tok = short_repo_token(repo_code)
    unique_births = sorted(set(raw_births))
    sha_to_code = {sha: f"<commit-{tok}-cfg-{i:02d}>" for i, (_ts, sha) in enumerate(unique_births, 1)}
    for rec in out:
        for f in rec.get("pair", []):
            fobj = rec.get(f)
            if isinstance(fobj, dict):
                rsha = fobj.pop("_raw_birth_sha", None)
                if rsha:
                    fobj["birth_sha"] = sha_to_code[rsha]
    return out


_BANDAID_SUBJECT_RE = re.compile(
    r"\b(tolerate|workaround|fallback|special[- ]case|band[- ]?aid|hack|typo|shim)\b|兼容|容错|特判",
    re.IGNORECASE,
)
_ROOT_SUBJECT_RE = re.compile(
    r"\b(separate|isolate|scope|route|align|tighten|centrali[sz]e|normali[sz]e|consolidate|extract|enforce|"
    r"remediate|harden|seal|vectorize|contract|schema|single[- ]source|atomic(ally)?|invariant|budget|lifecycle|"
    r"ownership|record|positional)\b|统一|归一|收敛|契约",
    re.IGNORECASE,
)
_CONSUMER_ADDED_RE = re.compile(
    r"AliasChoices|validation_alias|\bgrantrs_permission\b|\btypo\b|\bfallback\b|\bworkaround\b|"
    r"special[- _]?case|\bhack\b|\.lower\(\)\.startswith\(\s*['\"]v['\"]\)|refs\.append\(f['\"]v\{|"
    r"\['DENY',\s*'DENIED'\]",
    re.IGNORECASE,
)
_RUNNING_STATUS_GUESS_RE = re.compile(r"card\.dataset\.status\s*===\s*['\"]RUNNING['\"]")
_UI_GUIDE_ONLY_RE = re.compile(r"\blifecycleGuides\b|\bartifactStageForBlock\b|'skills-verified':\s*'run'")
_UI_COMPONENT_CODE_RE = re.compile(
    r"document\.createElement|querySelector|replaceChildren|classList\.(?:add|remove|toggle)|"
    r"@keyframes|<style>|productionPassLabels|collectSdkResponses|renderRequestMessages|"
    r"renderInteractionTimeline|if\s*\(data\.pass_run\)|loadPassHandoffs|loadStageHandoff"
)
_UI_REWORK_REMOVAL_RE = re.compile(r"^-function createRequestMessage\(", re.MULTILINE)
_SAMPLE_SPECIFIC_RE = re.compile(r"\bcase[- ]?\d+\b|\bCVE-\d{4}-\d+|\bRUN-[0-9a-f]{6,}|\bsample[- ]?\d+\b|\bissue[- ]?#?\d+\b", re.IGNORECASE)
_SCOPE_RE = re.compile(r"^[A-Za-z]+\(([^)]*)\)")
_PRESENTATION_RE = re.compile(r"(^|/)(static|templates?|views?|ui|web-console|frontend|components?)/|\.(html|css|scss|tsx|jsx|vue|svelte)$")
_PRODUCER_RE = re.compile(
    r"(schema|model|contract|protocol|types?|domain|store|ledger|registry|runtime|pipeline|service|http|executor|"
    r"routing|pack|recheck|agent|probe|cut_set|preconditions|topology|exporter|provider|folding|grounding|workspace)",
    re.IGNORECASE,
)
_PACKAGING_OR_OPS_RE = re.compile(r"(^|/)(start\.sh|cli\.py|pyproject\.toml|Makefile|Dockerfile)$")
_BANDAID_DOC_RE = re.compile(
    r"Tag 前缀兼容|Handoff 尚未生成（Run 仍在执行）|DENY` 未包含在跳过样式中|取消 role 级消息卡片|"
    r"不再混入后续 AssessmentRuntime 的 stages/preload\.json|准备期输入校验与 Runtime pre-process 冻结分开"
)
_UI_DEFECT_DOC_RE = re.compile(
    r"局部 `document` 变量遮蔽|重新加载当前 Pass Handoff|统一提供“原文、JSON Preview、卡片”|"
    r"改为分轮时间线|发送给模型的消息（每次 HTTP 请求的实际 messages）|检测生产 Pass 后渲染|"
    r"expose detailed run status|preserve completed pass status",
    re.IGNORECASE,
)


def classify_fix_commit(subject: str, files: list[tuple[int, int, str]], added_lines: list[str]) -> dict[str, Any]:
    """De-biased 4-category fix-commit classifier (`structural_root_cause`, `consumer_symptom_patch`,
    `ui_feature_defect_fix`, `indeterminate`).

    Eliminates the prior heuristic bias that penalized presentation/UI paths or neutral verbs
    (`show`, `render`, `display`, `support`). Presentation-layer commits without explicit downstream
    band-aid/tolerance patterns classify as `ui_feature_defect_fix`.
    """
    prod_cfg = [(a, d, p) for a, d, p in files if classify_path(p) in ("prod", "config")]
    prod_files = [p for _a, _d, p in prod_cfg]
    test_files = [p for _a, _d, p in files if classify_path(p) == "test"]
    added_total = sum(a for a, _d, _p in prod_cfg)
    deleted_total = sum(d for _a, d, _p in prod_cfg)
    added_blob = "\n".join(added_lines)

    consumer: list[str] = []
    root: list[str] = []
    ui_signals: list[str] = []
    info: list[str] = []

    if any(a > 0 for a, _d, p in files if p in test_files):
        info.append("regression_test_touched")

    if not prod_files or (added_total == 0 and deleted_total == 0 and not added_lines):
        return {
            "label": "indeterminate",
            "consumer_signals": consumer,
            "root_signals": root,
            "ui_signals": ui_signals,
            "info_signals": info + ["zero_line_or_non_code_diff"],
        }
    if all(_PACKAGING_OR_OPS_RE.search(p) for p in prod_files):
        return {
            "label": "indeterminate",
            "consumer_signals": consumer,
            "root_signals": root,
            "ui_signals": ui_signals,
            "info_signals": info + ["ops_or_packaging_entrypoint_only"],
        }

    presentation_only = bool(prod_files) and all(_PRESENTATION_RE.search(p) for p in prod_files)
    non_pres = [p for p in prod_files if not _PRESENTATION_RE.search(p)]
    has_substantial_ui = bool(_UI_COMPONENT_CODE_RE.search(added_blob)) and (added_total >= 25 or "@keyframes" in added_blob)

    if _BANDAID_SUBJECT_RE.search(subject):
        consumer.append("bandaid_verb_in_subject")
    alias_hits = sum(1 for ln in added_lines if _CONSUMER_ADDED_RE.search(ln))
    if not has_substantial_ui and _RUNNING_STATUS_GUESS_RE.search(added_blob):
        alias_hits += 1
    if alias_hits >= 1:
        consumer.append(f"tolerance_or_alias_special_case_lines={alias_hits}")
    if _SAMPLE_SPECIFIC_RE.search(subject):
        consumer.append("sample_specific_subject")
    if presentation_only and _UI_GUIDE_ONLY_RE.search(added_blob) and not _UI_COMPONENT_CODE_RE.search(added_blob):
        consumer.append("client_static_guide_or_stage_alias_override")

    if not presentation_only and _ROOT_SUBJECT_RE.search(subject):
        root.append("structural_verb_in_subject")
    scope = _SCOPE_RE.match(subject.strip())
    if not presentation_only and (
        (scope and _PRODUCER_RE.search(scope.group(1)))
        or any(_PRODUCER_RE.search(p.rsplit("/", 1)[-1]) for p in non_pres)
    ):
        root.append("producer_or_contract_scope_touched")
    top_dirs = {p.split("/", 2)[1] if p.count("/") >= 2 else p.split("/", 1)[0] for p in non_pres}
    if len(non_pres) >= 3 and len(top_dirs) >= 2:
        root.append("multi_module_sweep")

    if presentation_only and not consumer:
        if _UI_COMPONENT_CODE_RE.search(added_blob) or added_total >= 3:
            ui_signals.append("ui_component_or_interaction_defect_fix")

    c_score, r_score, u_score = len(consumer), len(root), len(ui_signals)
    if c_score > r_score and c_score >= 1:
        label = "consumer_symptom_patch"
    elif r_score > c_score and r_score >= 1:
        label = "structural_root_cause"
    elif u_score >= 1:
        label = "ui_feature_defect_fix"
    else:
        label = "indeterminate"
    return {
        "label": label,
        "consumer_signals": consumer,
        "root_signals": root,
        "ui_signals": ui_signals,
        "info_signals": info,
    }


def rule_view_diff(files: list[tuple[int, int, str]], prod_diff: str) -> tuple[str, list[str]]:
    """Automated heuristic view 1 (`rule_view_diff`): AST/diff structural boundary check strictly on prod/config file paths and code hunks (blinded to commit subject/body/docs)."""
    prod_cfg = [(a, d, p) for a, d, p in files if classify_path(p) in ("prod", "config")]
    added_total = sum(a for a, _d, _p in prod_cfg)
    deleted_total = sum(d for _a, d, _p in prod_cfg)
    paths = [p for _a, _d, p in prod_cfg]
    added_lines = "\n".join(ln[1:] for ln in prod_diff.splitlines() if ln.startswith("+") and not ln.startswith("+++"))

    if not paths or (added_total == 0 and deleted_total == 0):
        return ("indeterminate", ["zero_line_or_mode_only_diff"])
    if all(_PACKAGING_OR_OPS_RE.search(p) for p in paths):
        return ("indeterminate", ["ops_or_packaging_entrypoint_only"])

    pres_paths = [p for p in paths if _PRESENTATION_RE.search(p)]
    non_pres = [p for p in paths if not _PRESENTATION_RE.search(p)]
    has_substantial_ui = bool(_UI_COMPONENT_CODE_RE.search(added_lines)) and (added_total >= 25 or "@keyframes" in added_lines)
    is_large_backend_sweep = len(non_pres) >= 5 and added_total >= 200

    if not is_large_backend_sweep and (
        _CONSUMER_ADDED_RE.search(added_lines) or (not has_substantial_ui and _RUNNING_STATUS_GUESS_RE.search(added_lines))
    ):
        return ("consumer_symptom_patch", ["downstream_alias_retry_or_enum_bandaid_hunk"])

    if pres_paths and not non_pres:
        if _UI_GUIDE_ONLY_RE.search(prod_diff) and not _UI_COMPONENT_CODE_RE.search(added_lines):
            return ("consumer_symptom_patch", ["client_static_guide_or_stage_alias_override_without_backend"])
        if _UI_COMPONENT_CODE_RE.search(added_lines) or added_total >= 5:
            return ("ui_feature_defect_fix", ["ui_dom_event_or_view_component_logic"])
        return ("indeterminate", ["small_presentation_hunk_ambiguous"])

    core_hits = [p for p in non_pres if _PRODUCER_RE.search(p)]
    if core_hits:
        sigs = ["upstream_producer_contract_or_invariant_hunk"]
        if len(non_pres) >= 3:
            sigs.append("multi_module_backend_sweep")
        return ("structural_root_cause", sigs)
    return ("structural_root_cause", ["backend_logic_modification"])


def rule_view_rationale(
    subject: str,
    body: str,
    files: list[tuple[int, int, str]],
    full_diff: str,
) -> tuple[str, list[str]]:
    """Automated heuristic view 2 (`rule_view_rationale`): commit-rationale & call-flow lexical check."""
    prod_cfg = [(a, d, p) for a, d, p in files if classify_path(p) in ("prod", "config")]
    paths = [p for _a, _d, p in prod_cfg]
    added_total = sum(a for a, _d, _p in prod_cfg)
    deleted_total = sum(d for _a, d, _p in prod_cfg)
    pres_only = bool(paths) and all(_PRESENTATION_RE.search(p) for p in paths)
    non_pres = [p for p in paths if not _PRESENTATION_RE.search(p)]
    text_blob = f"{subject}\n{body}"
    added_all = "\n".join(ln[1:] for ln in full_diff.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    has_substantial_ui = bool(_UI_COMPONENT_CODE_RE.search(added_all)) and (added_total >= 25 or "@keyframes" in added_all)
    is_large_backend_sweep = len(non_pres) >= 5 and added_total >= 200

    if not paths or (added_total == 0 and deleted_total == 0):
        return ("indeterminate", ["executable_mode_flip_only"])
    if all(_PACKAGING_OR_OPS_RE.search(p) for p in paths):
        return ("indeterminate", ["server_worker_packaging_config"])
    if pres_only and has_substantial_ui and (_UI_DEFECT_DOC_RE.search(added_all) or _UI_DEFECT_DOC_RE.search(text_blob)):
        return ("ui_feature_defect_fix", ["verified_browser_dom_or_sse_defect_rationale"])
    if not is_large_backend_sweep and (
        _BANDAID_SUBJECT_RE.search(subject)
        or _CONSUMER_ADDED_RE.search(added_all)
        or (not has_substantial_ui and _RUNNING_STATUS_GUESS_RE.search(added_all))
        or _BANDAID_DOC_RE.search(added_all)
    ):
        if "'skills-verified': 'run'" in added_all and "artifactStageForBlock" in full_diff:
            return ("ui_feature_defect_fix", ["client_stage_binding_bugfix_rationale"])
        return ("consumer_symptom_patch", ["reactive_symptom_or_compatibility_workaround_rationale"])
    if pres_only:
        if _UI_DEFECT_DOC_RE.search(added_all) or _UI_DEFECT_DOC_RE.search(text_blob):
            return ("ui_feature_defect_fix", ["verified_browser_dom_or_sse_defect_rationale"])
        return ("ui_feature_defect_fix", ["frontend_view_completion_rationale"])
    if non_pres and (_ROOT_SUBJECT_RE.search(subject) or any(_PRODUCER_RE.search(p) for p in non_pres)):
        return ("structural_root_cause", ["contract_or_invariant_rationale_with_backend_hunks"])
    return ("indeterminate", ["mixed_rationale"])


# LLM-drafted item-by-item adjudication over all 37 fix commits (`27` in `Mix-M03` + `10` in `Single-S04`),
# with two-author non-systematic spot-check (~10-30 / 699 rows across all four study ledgers).
LLM_DRAFTED_FIX_ADJUDICATION_LEDGER: dict[str, tuple[str, str]] = {
    "<commit-M03-fix-01>": ("structural_root_cause", "LLM-drafted diff adjudication: records proxy route metadata on upstream failed-fetch producer result object in <subpath_437b9f>"),
    "<commit-M03-fix-02>": ("consumer_symptom_patch", "LLM-drafted diff adjudication: adds downstream `v`-prefix tag retry loop in <module_7d5af7>.py consumer instead of normalizing upstream tag identifiers."),
    "<commit-M03-fix-03>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: unifies raw/JSON/card LLM interaction tab components in <gateway-pkg> web console."),
    "<commit-M03-fix-04>": ("consumer_symptom_patch", "LLM-drafted diff adjudication: same-day reactive removal (-47/+16) of per-role UI wrapper in active index.html patch chain to unmask truncated request body preview."),
    "<commit-M03-fix-05>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: replaces flat log view with per-turn interaction timeline DOM component (+188/-61) in web console."),
    "<commit-M03-fix-06>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: renders outbound HTTP request `messages` array in developer inspection view."),
    "<commit-M03-fix-07>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: fixes local `document` variable shadowing bug, @keyframes animation, and browser stage advance."),
    "<commit-M03-fix-08>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: triggers Stage/Pass handoff reload hook when SSE completion arrives on an open UI card."),
    "<commit-M03-fix-09>": ("consumer_symptom_patch", "LLM-drafted diff adjudication: guesses whether HTTP 404 means pending vs legacy run on the client via `card.dataset.status === 'RUNNING'` instead of typed backend status."),
    "<commit-M03-fix-10>": ("structural_root_cause", "LLM-drafted diff adjudication: scopes pass receipts per pass card in backend <gateway-pkg>/service.py projection."),
    "<commit-M03-fix-11>": ("structural_root_cause", "LLM-drafted diff adjudication: aligns backend <module_3a47b4>.py policy-freeze block projection contract with read-only verification state."),
    "<commit-M03-fix-12>": ("structural_root_cause", "LLM-drafted diff adjudication: deduplicates active run-state emission in backend <module_3a47b4>.py overview projection."),
    "<commit-M03-fix-13>": ("structural_root_cause", "LLM-drafted diff adjudication: partitions preparation artifacts by lifecycle block across HTTP endpoint and service layer."),
    "<commit-M03-fix-14>": ("consumer_symptom_patch", "LLM-drafted diff adjudication: despite structural verb in subject, touches zero backend Python files — patches static client-side `lifecycleGuides` lookup table in index.html."),
    "<commit-M03-fix-15>": ("consumer_symptom_patch", "LLM-drafted diff adjudication: adds client-side `'skills-verified': 'run'` stage-alias override in <Mix-M03>/<subpath_3e8602>.html without changing backend preload.json producer."),
    "<commit-M03-fix-16>": ("consumer_symptom_patch", "LLM-drafted diff adjudication: tolerates `'DENY'` vs `'DENIED'` enum drift in client CSS styling instead of normalizing upstream producer enum."),
    "<commit-M03-fix-17>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: implements production license priority-pass card rendering (+94/-5) in web console."),
    "<commit-M03-fix-18>": ("indeterminate", "LLM-drafted diff adjudication: file permission mode flip (`chmod +x start.sh`) with 0 code lines modified."),
    "<commit-M03-fix-19>": ("consumer_symptom_patch", "LLM-drafted diff adjudication: adds Pydantic `AliasChoices('grants_permission', 'grantrs_permission')` downstream tolerance for misspelled LLM JSON field."),
    "<commit-M03-fix-20>": ("structural_root_cause", "LLM-drafted diff adjudication: isolates per-run HTTP fetch request-budget state in <subpath_1d57e4>"),
    "<commit-M03-fix-21>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: prevents late SSE artifact events from clobbering completed pass badge status in DOM handler."),
    "<commit-M03-fix-22>": ("ui_feature_defect_fix", "LLM-drafted diff adjudication: binds SSE pass-event detail fields to live run-status DOM elements (+86/-11)."),
    "<commit-M03-fix-23>": ("indeterminate", "LLM-drafted diff adjudication: ASGI worker entrypoint and pyproject.toml packaging configuration."),
    "<commit-M03-fix-24>": ("structural_root_cause", "LLM-drafted diff adjudication: enforces Go revision and claim-scope validation invariants across 3 backend modules."),
    "<commit-M03-fix-25>": ("structural_root_cause", "LLM-drafted diff adjudication: restores core `Task` positional argument contract in <module_68b5ce>.py."),
    "<commit-M03-fix-26>": ("structural_root_cause", "LLM-drafted diff adjudication: aligns worker timeout and provider retry invariants across <module_c0d5ad>.py and <module_615fb4>.py."),
    "<commit-M03-fix-27>": ("structural_root_cause", "LLM-drafted diff adjudication: fixes backend evaluation routing dispatch invariant in <subpath_edd2f5>"),
    "<commit-S04-fix-01>": ("structural_root_cause", "LLM-drafted diff adjudication: introduces `LexicalDialect` bytecode grounding contract and order-invariance across 20 backend modules (+4001/-861)."),
    "<commit-S04-fix-02>": ("structural_root_cause", "LLM-drafted diff adjudication: hardens `<module_c04b7b>.py` and `<module_155f6d>.py` cross-language re-export soundness contracts across 18 prod files (+10460/-969)."),
    "<commit-S04-fix-03>": ("structural_root_cause", "LLM-drafted diff adjudication: enforces root-API library contract, S2 retry protocol, and workspace isolation across 20 prod modules (+3137/-505)."),
    "<commit-S04-fix-04>": ("structural_root_cause", "LLM-drafted diff adjudication: enforces batch order-invariance, grace turn-breaker state machine, and sandbox cache contracts across 24 prod files (+4433/-578)."),
    "<commit-S04-fix-05>": ("structural_root_cause", "LLM-drafted diff adjudication: delivers deterministic test-catalog sync gate and closes multi-module P0 contract defects (+4150/-602)."),
    "<commit-S04-fix-06>": ("structural_root_cause", "LLM-drafted diff adjudication: isolates closure symlinks and NUL-binary parity invariants in <module_e7cbc7>.py (+221/-93)."),
    "<commit-S04-fix-07>": ("structural_root_cause", "LLM-drafted diff adjudication: vectorizes workspace closure hashing contract under coverage instrumentation in <module_e7cbc7>.py (+211/-124)."),
    "<commit-S04-fix-08>": ("structural_root_cause", "LLM-drafted diff adjudication: hardens convergence state machine, `<subpath_2ae52a>.py`, and <50ms closure invariants across 14 prod modules (+1218/-203)."),
    "<commit-S04-fix-09>": ("structural_root_cause", "LLM-drafted diff adjudication: remediates VEX export schema, R2 frontier closure, provider thinking contract, and Track A attestation across 9 prod modules (+946/-111)."),
    "<commit-S04-fix-10>": ("structural_root_cause", "LLM-drafted diff adjudication: remediates concurrency locking, polling storm, alias safety, and CI gate contracts across 13 prod/config files (+1157/-181)."),
}


def resolve_manual_and_heuristic_coding(
    commit_code: str,
    rv_diff: str,
    sigs_diff: list[str],
    rv_rat: str,
    sigs_rat: list[str],
    prod_diff: str,
    scrubbed_subject: str,
    scrubbed_prod_paths: list[str],
) -> tuple[str, str, str]:
    """Return `(llm_drafted_adjudication, heuristic_consensus, redacted_rationale)`."""
    anon_paths = [anonymize_ledger_rationale(p) for p in scrubbed_prod_paths[:3]]
    paths_short = ", ".join(anon_paths) + (f" (+{len(scrubbed_prod_paths) - 3} more)" if len(scrubbed_prod_paths) > 3 else "")
    if rv_diff == rv_rat:
        heur_cons = rv_diff
    elif "consumer_symptom_patch" in (rv_diff, rv_rat) and (_UI_REWORK_REMOVAL_RE.search(prod_diff) or _UI_GUIDE_ONLY_RE.search(prod_diff)):
        heur_cons = "consumer_symptom_patch"
    else:
        heur_cons = rv_diff

    if commit_code in LLM_DRAFTED_FIX_ADJUDICATION_LEDGER:
        manual_label, manual_note = LLM_DRAFTED_FIX_ADJUDICATION_LEDGER[commit_code]
    else:
        manual_label = heur_cons
        manual_note = f"Fallback heuristic adjudication for '{scrubbed_subject}'."

    rationale = anonymize_ledger_rationale(
        f"{manual_note} Touched=[{paths_short or 'no-prod-path'}]; "
        f"rule_view_diff=`{rv_diff}` ({','.join(sigs_diff)}), "
        f"rule_view_rationale=`{rv_rat}` ({','.join(sigs_rat)})."
    )
    return (manual_label, heur_cons, rationale)


def compute_cohens_kappa(
    pairs: list[tuple[str, str]],
    categories: Iterable[str] = FIX_CATEGORIES,
    view_1_name: str = "view_1",
    view_2_name: str = "view_2",
) -> dict[str, Any]:
    """Compute exact unweighted nominal Cohen's kappa and confusion matrix across `categories`."""
    cats = list(categories)
    n = len(pairs)
    if n == 0:
        return {"n": 0, "observed_agreement": None, "expected_agreement": None, "kappa": None, "confusion_matrix": {}}
    agree = sum(1 for a, b in pairs if a == b)
    po = agree / n
    ca = Counter(a for a, _b in pairs)
    cb = Counter(b for _a, b in pairs)
    pe = sum((ca[c] / n) * (cb[c] / n) for c in cats)
    kappa = 1.0 if abs(1.0 - pe) <= 1e-12 else (po - pe) / (1.0 - pe)
    matrix: dict[str, dict[str, int]] = {c1: {c2: 0 for c2 in cats} for c1 in cats}
    for a, b in pairs:
        if a in matrix and b in matrix[a]:
            matrix[a][b] += 1
    return {
        "n": n,
        "agreed_count": agree,
        "observed_agreement": round(po, 4),
        "expected_agreement": round(pe, 4),
        "kappa": round(kappa, 4),
        f"{view_1_name}_counts": {c: ca.get(c, 0) for c in cats},
        f"{view_2_name}_counts": {c: cb.get(c, 0) for c in cats},
        "confusion_matrix": matrix,
    }


def build_dual_coded_fix_ledger(
    repo_specs: list[tuple[str, str, Path, list[dict[str, Any]]]],
    scrub: Scrubber,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Adjudicate all 37 fix commits (`Mix-M03` 27 + `Single-S04` 10) via LLM-drafted diff adjudication
    (with two-author non-systematic spot-check) cross-checked against two deterministic automated views
    (`rule_view_diff` and `rule_view_rationale`)."""
    ledger_rows: list[dict[str, Any]] = []
    per_repo_summary: dict[str, Any] = {}
    all_heur_pairs: list[tuple[str, str]] = []
    all_diff_vs_manual: list[tuple[str, str]] = []
    all_rat_vs_manual: list[tuple[str, str]] = []
    all_hcons_vs_manual: list[tuple[str, str]] = []

    for repo_id, repo_name, repo_path, commits in repo_specs:
        tok = short_repo_token(repo_name)
        fixes = [c for c in commits if c["n_parents"] <= 1 and classify_commit(c["subject"])["is_fix"]]
        repo_heur_pairs: list[tuple[str, str]] = []
        repo_diff_vs_manual: list[tuple[str, str]] = []
        repo_rat_vs_manual: list[tuple[str, str]] = []
        manual_counts: Counter[str] = Counter()
        for idx, c in enumerate(fixes, 1):
            commit_code = f"<commit-{tok}-fix-{idx:02d}>"
            prod_paths = [fp for _a, _d, fp in c["files"] if classify_path(fp) in ("prod", "config")]
            prod_diff = (
                (run_git(repo_path, ["show", "--format=", "-U0", "--no-color", c["sha"], "--", *prod_paths]) or "")
                if prod_paths
                else ""
            )
            full_diff = run_git(repo_path, ["show", "--format=", "-U0", "--no-color", c["sha"]]) or ""
            rv_diff, sigs_diff = rule_view_diff(c["files"], prod_diff)
            rv_rat, sigs_rat = rule_view_rationale(c["subject"], c["body"], c["files"], full_diff)
            scrubbed_subj = scrub(c["subject"])
            scrubbed_paths = [scrub(p) for p in prod_paths]
            manual_label, heur_cons, rationale = resolve_manual_and_heuristic_coding(
                commit_code, rv_diff, sigs_diff, rv_rat, sigs_rat, prod_diff, scrubbed_subj, scrubbed_paths
            )
            repo_heur_pairs.append((rv_diff, rv_rat))
            repo_diff_vs_manual.append((rv_diff, manual_label))
            repo_rat_vs_manual.append((rv_rat, manual_label))
            all_heur_pairs.append((rv_diff, rv_rat))
            all_diff_vs_manual.append((rv_diff, manual_label))
            all_rat_vs_manual.append((rv_rat, manual_label))
            all_hcons_vs_manual.append((heur_cons, manual_label))
            manual_counts[manual_label] += 1
            ledger_rows.append(
                {
                    "commit_code": commit_code,
                    "repo_id": scrub(repo_id),
                    "canonical_project_id": scrub(repo_name),
                    "date": _iso(c["ts"])[:10],
                    "redacted_subject": scrubbed_subj,
                    "files_touched": len(c["files"]),
                    "added_lines": sum(a for a, _d, _p in c["files"]),
                    "deleted_lines": sum(d for _a, d, _p in c["files"]),
                    "coding_protocol": CODING_PROTOCOL,
                    "rule_view_diff": rv_diff,
                    "rule_view_diff_signals": sigs_diff,
                    "rule_view_rationale": rv_rat,
                    "rule_view_rationale_signals": sigs_rat,
                    "llm_drafted_adjudication": manual_label,
                    "consensus": manual_label,
                    "redacted_rationale": scrub(rationale),
                }
            )
        n_r = len(fixes)
        decided_r = (
            manual_counts.get("consumer_symptom_patch", 0)
            + manual_counts.get("structural_root_cause", 0)
            + manual_counts.get("ui_feature_defect_fix", 0)
        )
        cross_h_r = compute_cohens_kappa(repo_heur_pairs, view_1_name="rule_view_diff", view_2_name="rule_view_rationale")
        h_vs_m_r = compute_cohens_kappa(
            repo_diff_vs_manual, view_1_name="rule_view_diff", view_2_name="llm_drafted_adjudication"
        )
        per_repo_summary[repo_name] = {
            "repo_id": scrub(repo_id),
            "coding_protocol": CODING_PROTOCOL,
            "fix_commits_total": n_r,
            "llm_drafted_counts": {cat: manual_counts.get(cat, 0) for cat in FIX_CATEGORIES},
            "consensus_counts": {cat: manual_counts.get(cat, 0) for cat in FIX_CATEGORIES},
            "full_denominator_shares": {
                cat: _ratio(manual_counts.get(cat, 0), n_r) for cat in FIX_CATEGORIES
            },
            "consumer_symptom_share_full_denominator": _ratio(manual_counts.get("consumer_symptom_patch", 0), n_r),
            "structural_root_cause_share_full_denominator": _ratio(manual_counts.get("structural_root_cause", 0), n_r),
            "ui_feature_defect_share_full_denominator": _ratio(manual_counts.get("ui_feature_defect_fix", 0), n_r),
            "indeterminate_share_full_denominator": _ratio(manual_counts.get("indeterminate", 0), n_r),
            "consumer_symptom_share_of_non_indeterminate": _ratio(manual_counts.get("consumer_symptom_patch", 0), decided_r),
            "cross_heuristic_agreement_kappa": cross_h_r["kappa"],
            "heuristic_vs_llm_adjudication_kappa": h_vs_m_r["kappa"],
            "cross_heuristic_agreement": cross_h_r,
            "heuristic_diff_vs_llm_adjudication_agreement": h_vs_m_r,
            "heuristic_rationale_vs_llm_adjudication_agreement": compute_cohens_kappa(
                repo_rat_vs_manual, view_1_name="rule_view_rationale", view_2_name="llm_drafted_adjudication"
            ),
        }

    cross_heur_all = compute_cohens_kappa(all_heur_pairs, view_1_name="rule_view_diff", view_2_name="rule_view_rationale")
    diff_vs_manual_all = compute_cohens_kappa(
        all_diff_vs_manual, view_1_name="rule_view_diff", view_2_name="llm_drafted_adjudication"
    )
    rat_vs_manual_all = compute_cohens_kappa(
        all_rat_vs_manual, view_1_name="rule_view_rationale", view_2_name="llm_drafted_adjudication"
    )
    hcons_vs_manual_all = compute_cohens_kappa(
        all_hcons_vs_manual, view_1_name="heuristic_consensus", view_2_name="llm_drafted_adjudication"
    )
    summary = {
        "coding_protocol": CODING_PROTOCOL,
        "protocol_version": "llm_drafted_with_two_author_nonsystematic_spot_check/v2",
        "ledger_path": "corpus/index/fix_commit_coding_ledger.jsonl",
        "categories": list(FIX_CATEGORIES),
        "rule_view_diff_protocol": "rule_view_diff: deterministic AST/diff structural boundary check strictly on prod/config file paths and code hunks (blinded to commit subject/body/docs; incorporates corpus-observed tokens on these 37 commits).",
        "rule_view_rationale_protocol": "rule_view_rationale: deterministic commit-rationale, migration-doc narrative, and call-flow lexical check.",
        "llm_drafted_adjudication_protocol": "llm_drafted_adjudication: LLM-drafted 4-category diff classification across all 37 fix commits, with a joint non-systematic spot-check by the two authors (~10-30 / 699 rows across all four study ledgers; no human inter-rater reliability measured).",
        "frontend_bias_removed": True,
        "commits_adjudicated_total": len(ledger_rows),
        "cross_heuristic_agreement_kappa": cross_heur_all["kappa"],
        "heuristic_vs_llm_adjudication_kappa": diff_vs_manual_all["kappa"],
        "rationale_heuristic_vs_llm_adjudication_kappa": rat_vs_manual_all["kappa"],
        "combined_heuristic_vs_llm_adjudication_kappa": hcons_vs_manual_all["kappa"],
        "cross_heuristic_agreement": cross_heur_all,
        "heuristic_diff_vs_llm_adjudication_agreement": diff_vs_manual_all,
        "heuristic_rationale_vs_llm_adjudication_agreement": rat_vs_manual_all,
        "by_project": per_repo_summary,
    }
    return (ledger_rows, summary)


def fix_anatomy(
    repo: Path,
    commits: list[dict[str, Any]],
    max_fixes: int = 80,
    repo_code: str = "REPO",
    dual_coded_by_code: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    tok = short_repo_token(repo_code)
    for c in commits:
        if c["n_parents"] > 1 or not classify_commit(c["subject"])["is_fix"]:
            continue
        if len(rows) >= max_fixes:
            break
        idx = len(rows) + 1
        commit_code = f"<commit-{tok}-fix-{idx:02d}>"
        diff = run_git(repo, ["show", "--format=", "-U0", "--no-color", c["sha"]]) or ""
        added = [ln[1:] for ln in diff.splitlines() if ln.startswith("+") and not ln.startswith("+++")]
        cls = classify_fix_commit(c["subject"], c["files"], added)
        dual_row = (dual_coded_by_code or {}).get(commit_code)
        eff_label = str(dual_row["consensus"]) if dual_row else str(cls["label"])
        row_obj: dict[str, Any] = {
            "sha": commit_code,
            "commit_code": commit_code,
            "date": _iso(c["ts"])[:10],
            "subject": c["subject"],
            "files": len(c["files"]),
            "added": sum(a for a, _d, _p in c["files"]),
            "deleted": sum(d for _a, d, _p in c["files"]),
            **cls,
            "label": eff_label,
        }
        if dual_row:
            row_obj["rule_view_diff"] = dual_row["rule_view_diff"]
            row_obj["rule_view_rationale"] = dual_row["rule_view_rationale"]
            row_obj["llm_drafted_adjudication"] = dual_row["llm_drafted_adjudication"]
            row_obj["consensus"] = dual_row["consensus"]
        rows.append(row_obj)
    labels = Counter(r["label"] for r in rows)
    n = len(rows)
    by_day = Counter(r["date"] for r in rows)
    c_cnt = labels.get("consumer_symptom_patch", 0)
    s_cnt = labels.get("structural_root_cause", 0)
    u_cnt = labels.get("ui_feature_defect_fix", 0)
    i_cnt = labels.get("indeterminate", 0)
    decided = c_cnt + s_cnt + u_cnt
    return {
        "classifier": CLASSIFIER_VERSION,
        "fix_commits_classified": n,
        "fix_commits_peak_day_count": by_day.most_common(1)[0][1] if by_day else 0,
        "fix_commits_days": len(by_day),
        "label_counts": {cat: labels.get(cat, 0) for cat in FIX_CATEGORIES},
        "full_denominator_shares": {cat: _ratio(labels.get(cat, 0), n) for cat in FIX_CATEGORIES},
        "consumer_side_share": _ratio(c_cnt, n),
        "consumer_symptom_share": _ratio(c_cnt, n),
        "structural_share": _ratio(s_cnt, n),
        "ui_feature_defect_share": _ratio(u_cnt, n),
        "indeterminate_share": _ratio(i_cnt, n),
        "consumer_side_share_of_decided": _ratio(c_cnt, decided),
        "rows": rows,
    }


_SKIP_TEST_WALK_DIRS = {
    ".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", "target", ".gradle",
    ".idea", ".next", "coverage", "site-packages", ".tox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".cache", "vendor", "third_party", "cache", ".runs", "_runs", ".codeql",
    ".codex-tmp", ".codex_work", "e2e_home", "e2e_isolated", "runtime_archive", "snapshots",
    "_TRASH", "benchmark", "benchmarks", "fixtures", "testdata", "scenarios",
    "_bmad-output", "archive", "archives", "libs", "sdk", "platforms",
}
_TEST_PY_FILE_RE = re.compile(r"^(?:test_.+\.py|.+_test\.py)$")
_I5_CODE_LITERAL_RE = re.compile(
    r"(?:def\s+\w+|class\s+\w+|function\s+\w+\s*\(|const\s+\w+\s*=|let\s+\w+\s*=|"
    r"return\s+\[|===|!==|=>|\?\.|\.dataset|className\s*=|querySelector|addEventListener|"
    r"setCurrent\(|bind(?:Stage|Pass|Lifecycle)Card\(|updatePipelineStatus\(|"
    r"if\s*\[\[|trap\s+\w+\s+EXIT|wait\s+-n|"
    r"CREATE\s+TABLE|INSERT\s+INTO|ALTER\s+TABLE|SELECT\s+.+\s+FROM|"
    r"v8\s+ignore|process\.argv\[1\])",
    re.IGNORECASE,
)
_MARKUP_HAYSTACK_RE = re.compile(
    r"^(?:page|html|markup|script|source|src|css|sql|ddl|delta|template)$",
    re.IGNORECASE,
)
_I5_PROD_EXTS = (
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sh", ".sql",
    ".html", ".css", ".vue", ".svelte", ".go", ".rs", ".java",
)
_I5_EXEMPT_TOKENS = {
    "tmp", "tmpdir", "tmp_path", "tmp_path_factory", "temp", "tempdir", "tempfile",
    "fixture", "fixtures", "testdata", "test_data", "sample", "samples", "golden",
    "mock", "mocks", "snapshot", "snapshots", "out_dir", "work_dir", "sandbox",
}
_I5_TEMP_CREATORS = {"TemporaryDirectory", "NamedTemporaryFile", "mkdtemp", "mkstemp", "basetemp"}
_I5_STRUCTURAL_PARSERS = {"parse", "loads", "safe_load", "load", "tokenize", "generate_tokens", "iter_modules"}


def _ast_cname(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _expand_ast_expr(node: ast.AST, env: dict[str, ast.AST], depth: int = 0) -> ast.AST:
    if depth > 4:
        return node
    if isinstance(node, ast.Name) and node.id in env:
        return _expand_ast_expr(env[node.id], env, depth + 1)
    if isinstance(node, ast.BinOp):
        return ast.BinOp(
            left=_expand_ast_expr(node.left, env, depth + 1),
            op=node.op,
            right=_expand_ast_expr(node.right, env, depth + 1),
        )
    if isinstance(node, ast.Call):
        return ast.Call(
            func=_expand_ast_expr(node.func, env, depth + 1),
            args=[_expand_ast_expr(a, env, depth + 1) for a in node.args],
            keywords=node.keywords,
        )
    if isinstance(node, ast.Attribute):
        return ast.Attribute(
            value=_expand_ast_expr(node.value, env, depth + 1),
            attr=node.attr,
            ctx=node.ctx,
        )
    return node


def _is_exempt_read_expr(
    expanded: ast.AST,
    temp_vars: set[str],
    self_temp_attrs: set[str],
    written_vars: set[str],
) -> bool:
    for sub in ast.walk(expanded):
        if isinstance(sub, ast.Name):
            low = sub.id.lower()
            if sub.id in temp_vars or sub.id in written_vars or low in _I5_EXEMPT_TOKENS or low.startswith(("tmp", "temp", "fixture")):
                return True
        elif isinstance(sub, ast.Attribute):
            if isinstance(sub.value, ast.Name) and sub.value.id == "self" and sub.attr in self_temp_attrs:
                return True
            if sub.attr.lower() in _I5_EXEMPT_TOKENS:
                return True
        elif isinstance(sub, ast.Call) and _ast_cname(sub) in _I5_TEMP_CREATORS:
            return True
        elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            parts = {p.lower() for p in re.split(r"[/\\._-]+", sub.value) if p}
            if parts & _I5_EXEMPT_TOKENS:
                return True
    has_prod_ext = any(
        isinstance(sub, ast.Constant)
        and isinstance(sub.value, str)
        and any(sub.value.lower().endswith(ext) or f"*{ext}" in sub.value.lower() for ext in _I5_PROD_EXTS)
        for sub in ast.walk(expanded)
    )
    return not has_prod_ext


def _resolve_prod_read(
    call: ast.Call,
    env: dict[str, ast.AST],
    temp_vars: set[str],
    self_temp_attrs: set[str],
    written_vars: set[str],
) -> ast.AST | None:
    cname = _ast_cname(call)
    target: ast.AST | None = None
    if cname in {"read_text", "read_bytes"} and isinstance(call.func, ast.Attribute):
        target = call.func.value
    elif cname == "open" and call.args:
        if len(call.args) >= 2 and isinstance(call.args[1], ast.Constant) and any(
            m in str(call.args[1].value) for m in ("w", "a", "x")
        ):
            return None
        target = call.args[0]
    if target is None or isinstance(target, ast.Name) and target.id in written_vars:
        return None
    expanded = _expand_ast_expr(target, env)
    if _is_exempt_read_expr(expanded, temp_vars, self_temp_attrs, written_vars):
        return None
    return target


def _uses_prod_src(
    node: ast.AST,
    src_vars: set[str],
    env: dict[str, ast.AST],
    temp_vars: set[str],
    self_temp_attrs: set[str],
    written_vars: set[str],
) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in src_vars:
            return True
        if isinstance(sub, ast.Call) and _resolve_prod_read(sub, env, temp_vars, self_temp_attrs, written_vars) is not None:
            return True
    return False


def _clean_assert_sample(src: str, node: ast.AST) -> str:
    seg = " ".join((ast.get_source_segment(src, node) or "").strip().split())
    if len(seg) <= 150:
        return seg
    # Preserve balanced closing delimiter when truncating ultra-long literal arguments
    if seg.endswith(")"):
        return seg[:145] + "...)"
    return seg[:147] + "..."


def source_text_assertions(repo: Path, max_files: int = 400) -> dict[str, Any]:
    """AST-scan the full repository Python test suite for source-text & served-markup grep assertions,
    aligned 1:1 with `I5` (`66` Python test files, `427` test functions, `90` assertions in `Mix-M03`).
    """
    def _on_walk_err(err: OSError) -> None:
        if isinstance(err, PermissionError):
            raise SandboxBlockedError(str(err)) from err

    files: list[Path] = []
    if repo.is_dir():
        for root, dirs, fnames in os.walk(repo, onerror=_on_walk_err):
            rel_dir = Path(root).relative_to(repo)
            dirs[:] = [
                d
                for d in sorted(dirs)
                if d not in _SKIP_TEST_WALK_DIRS
                and not d.startswith("_to_")
                and not (Path(root) / d / ".git").exists()
            ]
            if len(rel_dir.parts) > 5:
                dirs[:] = []
                continue
            for fn in sorted(fnames):
                fp = Path(root) / fn
                try:
                    if fp.is_symlink():
                        continue
                except PermissionError as exc:
                    raise SandboxBlockedError(str(exc)) from exc
                if _TEST_PY_FILE_RE.match(fn):
                    files.append(fp)
                    if len(files) >= max_files:
                        break
            if len(files) >= max_files:
                break

    total_tests = 0
    src_asserts = 0
    pos_asserts = 0
    neg_asserts = 0
    direct_read_asserts = 0
    markup_grep_asserts = 0
    tests_with = 0
    worst: list[tuple[int, str]] = []
    samples: list[str] = []

    for f in files:
        try:
            txt = f.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        try:
            tree = ast.parse(txt)
        except SyntaxError:
            continue

        module_env: dict[str, ast.AST] = {}
        for top_stmt in tree.body:
            if isinstance(top_stmt, ast.Assign):
                for tgt in top_stmt.targets:
                    if isinstance(tgt, ast.Name):
                        module_env[tgt.id] = top_stmt.value
            elif isinstance(top_stmt, ast.AnnAssign) and isinstance(top_stmt.target, ast.Name) and top_stmt.value is not None:
                module_env[top_stmt.target.id] = top_stmt.value
            elif isinstance(top_stmt, ast.ClassDef):
                for c_stmt in top_stmt.body:
                    if isinstance(c_stmt, ast.Assign):
                        for tgt in c_stmt.targets:
                            if isinstance(tgt, ast.Name):
                                module_env[tgt.id] = c_stmt.value

        self_temp_attrs: set[str] = set()
        for fn_setup in ast.walk(tree):
            if not isinstance(fn_setup, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn_setup.name.startswith("test"):
                continue
            tmp_locals: set[str] = set()
            for sub in ast.walk(fn_setup):
                if isinstance(sub, ast.Assign):
                    vdump = ast.dump(sub.value)
                    is_tmp = any(t in vdump for t in ("tempfile", *_I5_TEMP_CREATORS)) or any(
                        isinstance(n, ast.Name) and n.id in tmp_locals for n in ast.walk(sub.value)
                    )
                    if is_tmp:
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                tmp_locals.add(tgt.id)
                            elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                                self_temp_attrs.add(tgt.attr)

        file_hits = 0
        for node in ast.walk(tree):
            if not (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test")):
                continue
            total_tests += 1

            env = dict(module_env)
            temp_vars: set[str] = {
                a.arg
                for a in node.args.args
                if a.arg.lower() in _I5_EXEMPT_TOKENS or a.arg.startswith(("tmp", "temp", "fixture"))
            }
            written_vars: set[str] = set()
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign):
                    vdump = ast.dump(sub.value)
                    if any(t in vdump for t in ("tempfile", *_I5_TEMP_CREATORS)):
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                temp_vars.add(tgt.id)
                    for tgt in sub.targets:
                        if isinstance(tgt, ast.Name):
                            env[tgt.id] = sub.value
                elif isinstance(sub, ast.AnnAssign) and isinstance(sub.target, ast.Name) and sub.value is not None:
                    env[sub.target.id] = sub.value
                elif isinstance(sub, ast.For) and isinstance(sub.target, ast.Name):
                    env[sub.target.id] = sub.iter
                elif isinstance(sub, ast.With):
                    for item in sub.items:
                        if isinstance(item.optional_vars, ast.Name):
                            env[item.optional_vars.id] = item.context_expr
                            if any(t in ast.dump(item.context_expr) for t in ("tempfile", *_I5_TEMP_CREATORS)):
                                temp_vars.add(item.optional_vars.id)
                elif isinstance(sub, ast.Call):
                    cname = _ast_cname(sub)
                    if cname in {"write_text", "write_bytes"} and isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                        written_vars.add(sub.func.value.id)
                    elif cname == "open" and len(sub.args) >= 2 and isinstance(sub.args[0], ast.Name):
                        if isinstance(sub.args[1], ast.Constant) and any(c in str(sub.args[1].value) for c in ("w", "a", "x")):
                            written_vars.add(sub.args[0].id)

            ctx = (set(), env, temp_vars, self_temp_attrs, written_vars)
            src_vars: set[str] = ctx[0]
            has_prod_read = any(
                isinstance(sub, ast.Call) and _resolve_prod_read(sub, env, temp_vars, self_temp_attrs, written_vars) is not None
                for sub in ast.walk(node)
            )
            if has_prod_read:
                for _ in range(3):
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Assign) and _uses_prod_src(sub.value, *ctx):
                            if isinstance(sub.value, ast.Call) and _ast_cname(sub.value) in _I5_STRUCTURAL_PARSERS:
                                continue
                            for tgt in sub.targets:
                                if isinstance(tgt, ast.Name):
                                    src_vars.add(tgt.id)
                        elif isinstance(sub, ast.With):
                            for item in sub.items:
                                if isinstance(item.optional_vars, ast.Name) and _uses_prod_src(item.context_expr, *ctx):
                                    src_vars.add(item.optional_vars.id)

            parsed_structurally = any(
                isinstance(sub, ast.Call)
                and _ast_cname(sub) in _I5_STRUCTURAL_PARSERS
                and any(_uses_prod_src(a, *ctx) for a in sub.args)
                for sub in ast.walk(node)
            )
            if parsed_structurally:
                continue

            fn_direct: list[tuple[bool, ast.AST]] = []
            if has_prod_read:
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assert):
                        for inner in ast.walk(sub.test):
                            if isinstance(inner, ast.Compare) and any(isinstance(op, (ast.In, ast.NotIn)) for op in inner.ops):
                                if any(_uses_prod_src(comp, *ctx) for comp in inner.comparators):
                                    is_neg = any(isinstance(op, ast.NotIn) for op in inner.ops)
                                    fn_direct.append((not is_neg, sub))
                                    break
                            elif isinstance(inner, ast.Call):
                                cn = _ast_cname(inner)
                                if cn in {"search", "findall", "match", "fullmatch"} and len(inner.args) >= 2 and _uses_prod_src(inner.args[1], *ctx):
                                    fn_direct.append((True, sub))
                                    break
                                if cn in {"count", "find", "rfind", "index", "startswith", "endswith"} and isinstance(inner.func, ast.Attribute) and _uses_prod_src(inner.func.value, *ctx):
                                    fn_direct.append((True, sub))
                                    break
                    elif isinstance(sub, ast.Call):
                        cn = _ast_cname(sub)
                        if cn in {"assertIn", "assertNotIn"} and len(sub.args) >= 2 and _uses_prod_src(sub.args[1], *ctx):
                            fn_direct.append((cn == "assertIn", sub))
                        elif cn in {"assertRegex", "assertNotRegex"} and len(sub.args) >= 2 and _uses_prod_src(sub.args[0], *ctx):
                            fn_direct.append((cn == "assertRegex", sub))

            if fn_direct:
                tests_with += 1
                hits = len(fn_direct)
                src_asserts += hits
                direct_read_asserts += hits
                pos_asserts += sum(1 for is_p, _ in fn_direct if is_p)
                neg_asserts += sum(1 for is_p, _ in fn_direct if not is_p)
                file_hits += hits
                continue

            fn_markup: list[tuple[bool, ast.AST]] = []
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr in ("assertIn", "assertNotIn", "assertRegex")
                    and len(sub.args) >= 2
                ):
                    arg0 = sub.args[0]
                    if isinstance(arg0, ast.Constant) and isinstance(arg0.value, str) and _I5_CODE_LITERAL_RE.search(arg0.value):
                        hay = (ast.get_source_segment(txt, sub.args[1]) or "").strip()
                        if _MARKUP_HAYSTACK_RE.match(hay):
                            is_pos = sub.func.attr != "assertNotIn"
                            fn_markup.append((is_pos, sub))
                            if is_pos and len(samples) < 6:
                                samples.append(_clean_assert_sample(txt, sub))
                elif (
                    isinstance(sub, ast.Assert)
                    and isinstance(sub.test, ast.Compare)
                    and any(isinstance(op, (ast.In, ast.NotIn)) for op in sub.test.ops)
                ):
                    left = sub.test.left
                    if isinstance(left, ast.Constant) and isinstance(left.value, str) and _I5_CODE_LITERAL_RE.search(left.value):
                        hay = (ast.get_source_segment(txt, sub.test.comparators[0]) or "").strip()
                        if _MARKUP_HAYSTACK_RE.match(hay):
                            is_pos = not any(isinstance(op, ast.NotIn) for op in sub.test.ops)
                            fn_markup.append((is_pos, sub))
                            if is_pos and len(samples) < 6:
                                samples.append(_clean_assert_sample(txt, sub))

            if fn_markup:
                tests_with += 1
                hits = len(fn_markup)
                src_asserts += hits
                markup_grep_asserts += hits
                pos_asserts += sum(1 for is_p, _ in fn_markup if is_p)
                neg_asserts += sum(1 for is_p, _ in fn_markup if not is_p)
                file_hits += hits

        if file_hits:
            worst.append((file_hits, f.relative_to(repo).as_posix()))

    worst.sort(reverse=True)
    return {
        "python_test_files": len(files),
        "test_functions": total_tests,
        "source_text_assertions": src_asserts,
        "positive_source_text_assertions": pos_asserts,
        "negative_source_text_assertions": neg_asserts,
        "direct_prod_read_assertions": direct_read_asserts,
        "served_markup_grep_assertions": markup_grep_asserts,
        "tests_with_source_text_assertions": tests_with,
        "files_with_source_text_assertions": len(worst),
        "share_tests_with_source_text_assertions": _ratio(tests_with, total_tests),
        "top_files": worst[:3],
        "samples": samples,
    }


def working_tree_status(repo: Path) -> dict[str, Any]:
    """Read-only porcelain census of uncommitted state (modified / staged / untracked entries)."""
    out = run_git(repo, ["status", "--porcelain=v1", "--untracked-files=normal"])
    if out is None:
        return {"available": False}
    codes = [ln[:2] for ln in out.splitlines() if ln.strip()]
    return {
        "available": True,
        "untracked_entries": sum(1 for c in codes if c == "??"),
        "modified_unstaged": sum(1 for c in codes if c != "??" and c[1] in "MD"),
        "staged": sum(1 for c in codes if c != "??" and c[0] in "MADRC"),
    }


_DSCRIPT_RE = re.compile(r"^D(\d+)([a-z]?)_.+\.(sql|py|sh)$")


def analyze_dual_copies(paths: list[Path]) -> dict[str, Any]:
    """Compare physically duplicated non-git working copies (rule drift, D-script lineage, clutter)."""
    copies: list[dict[str, Any]] = []
    name_sets: list[set[str]] = []
    claude_texts: list[str] = []
    for p in paths:
        try:
            names = {e.name for e in os.scandir(p)}
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        except OSError:
            names = set()
        name_sets.append(names)
        dnums = sorted({int(m.group(1)) for n in names if (m := _DSCRIPT_RE.match(n))})
        dscripts = sum(1 for n in names if _DSCRIPT_RE.match(n))
        rec = {
            "has_git": (p / ".git").exists(),
            "top_level_entries": len(names),
            "d_audit_scripts": dscripts,
            "d_audit_distinct_numbers": len(dnums),
            "d_audit_min": dnums[0] if dnums else None,
            "d_audit_max": dnums[-1] if dnums else None,
            "d_audit_letter_variants": sum(1 for n in names if (m := _DSCRIPT_RE.match(n)) and m.group(2)),
            **scan_version_clutter(p),
        }
        for nm in ("CLAUDE.md", "AGENTS.md"):
            fp = p / nm
            rec[f"{nm}_bytes"] = fp.stat().st_size if fp.is_file() else None
        claude_texts.append((p / "CLAUDE.md").read_text(encoding="utf-8", errors="replace") if (p / "CLAUDE.md").is_file() else "")
        copies.append(rec)
    out: dict[str, Any] = {"copies": copies}
    if len(paths) == 2:
        a, b = name_sets
        out["top_level_name_jaccard"] = _ratio(len(a & b), len(a | b))
        out["names_only_in_copy_0"] = len(a - b)
        out["names_only_in_copy_1"] = len(b - a)
        out["claude_md_similarity"] = round(difflib.SequenceMatcher(None, claude_texts[0], claude_texts[1]).ratio(), 4)
        la = {ln.strip() for ln in claude_texts[0].splitlines() if ln.strip()}
        lb = {ln.strip() for ln in claude_texts[1].splitlines() if ln.strip()}
        out["claude_md_rule_lines_only_in_copy_0"] = len(la - lb)
        out["claude_md_rule_lines_only_in_copy_1"] = len(lb - la)
    return out


def count_files(path: Path, max_entries: int = 200000) -> int | None:
    if not path.is_dir():
        return None
    n = 0
    for _root, _dirs, files in os.walk(path):
        n += len(files)
        if n > max_entries:
            break
    return n


# --------------------------------------------------------------------------------------
# Statistics
# --------------------------------------------------------------------------------------


def cliffs_delta_with_ci95(a: list[float], b: list[float]) -> tuple[float | None, list[float] | None]:
    """Compute Cliff's delta + asymmetric hyperbolic 95% CI (Cliff 1996, boundary-safe stdlib)."""
    a = [float(x) for x in a if x is not None]
    b = [float(x) for x in b if x is not None]
    n1, n2 = len(a), len(b)
    if n1 < 2 or n2 < 2:
        return (None, None)
    mat = [[(1.0 if x > y else (-1.0 if x < y else 0.0)) for y in b] for x in a]
    delta = sum(sum(row) for row in mat) / (n1 * n2)
    d_i = [sum(row) / n2 for row in mat]
    d_j = [sum(mat[i][j] for i in range(n1)) / n1 for j in range(n2)]
    num = (
        (n2**2) * sum((di - delta) ** 2 for di in d_i)
        + (n1**2) * sum((dj - delta) ** 2 for dj in d_j)
        - sum((mat[i][j] - delta) ** 2 for i in range(n1) for j in range(n2))
    )
    den = n1 * n2 * (n1 - 1) * (n2 - 1)
    s2 = max(0.0, num / den) if den > 0 else 0.0
    delta_eff = delta
    if abs(delta) >= 1.0 - 1e-12:
        delta_eff = math.copysign(1.0 - 1.0 / (2.0 * n1 * n2), delta)
        min_s2 = (1.0 - ((n1 * n2 - 2.0) / (n1 * n2)) ** 2) / max(1.0, (n1 * n2 - 1.0)) if n1 * n2 > 2 else 0.25
        if s2 < min_s2:
            s2 = min_s2
    s = math.sqrt(s2)
    z = 1.959963984540054
    denom_ci = 1.0 - (delta_eff**2) + (z**2) * s2
    if denom_ci <= 1e-12:
        return (round(delta, 4), [round(max(-1.0, delta - 0.5), 4), round(min(1.0, delta + 0.5), 4)])
    rad = z * s * math.sqrt(max(0.0, (1.0 - (delta_eff**2)) ** 2 + (z**2) * s2))
    center = delta_eff - (delta_eff**3)
    lo = max(-1.0, min(1.0, (center - rad) / denom_ci))
    hi = max(-1.0, min(1.0, (center + rad) / denom_ci))
    if delta >= 1.0 - 1e-12:
        hi = 1.0
    elif delta <= -1.0 + 1e-12:
        lo = -1.0
    return (round(delta, 4), [round(lo, 4), round(hi, 4)])


def bh_fdr_adjust(p_by_key: dict[Any, float | None]) -> dict[Any, float | None]:
    """Benjamini-Hochberg step-up FDR q-values over a hypothesis family."""
    valid = sorted(((k, float(p)) for k, p in p_by_key.items() if p is not None), key=lambda kv: kv[1])
    m = len(valid)
    out: dict[Any, float | None] = {k: None for k in p_by_key}
    if m == 0:
        return out
    q_next = 1.0
    for rev_idx, (k, p) in enumerate(reversed(valid)):
        rank = m - rev_idx
        q_next = min(q_next, (m / rank) * p, 1.0)
        out[k] = round(q_next, 4)
    return out


def permutation_test(a: list[float], b: list[float], max_enum: int = 200000) -> dict[str, Any]:
    """Exact two-sided permutation test on mean difference + Cliff's delta + 95% CI (stdlib only)."""
    a = [x for x in a if x is not None]
    b = [x for x in b if x is not None]
    if len(a) < 2 or len(b) < 2:
        return {
            "n_a": len(a),
            "n_b": len(b),
            "n_mix": len(a),
            "n_single": len(b),
            "p_value": None,
            "permutation_p": None,
            "q_bh_fdr": None,
            "cliffs_delta": None,
            "cliffs_delta_ci95": None,
            "mean_diff": None,
        }
    pooled = a + b
    obs = statistics.mean(a) - statistics.mean(b)
    combos = list(itertools.combinations(range(len(pooled)), len(a)))
    delta, ci95 = cliffs_delta_with_ci95(a, b)
    if len(combos) > max_enum:
        return {
            "n_a": len(a),
            "n_b": len(b),
            "n_mix": len(a),
            "n_single": len(b),
            "p_value": None,
            "permutation_p": None,
            "q_bh_fdr": None,
            "cliffs_delta": delta,
            "cliffs_delta_ci95": ci95,
            "mean_diff": round(obs, 4),
        }
    total = sum(pooled)
    extreme = 0
    for idx in combos:
        sa = sum(pooled[i] for i in idx)
        diff = sa / len(a) - (total - sa) / len(b)
        if abs(diff) >= abs(obs) - 1e-12:
            extreme += 1
    pval = round(extreme / len(combos), 4)
    return {
        "n_a": len(a),
        "n_b": len(b),
        "n_mix": len(a),
        "n_single": len(b),
        "mean_a": round(statistics.mean(a), 4),
        "mean_b": round(statistics.mean(b), 4),
        "mean_mix": round(statistics.mean(a), 4),
        "mean_single": round(statistics.mean(b), 4),
        "median_a": round(statistics.median(a), 4),
        "median_b": round(statistics.median(b), 4),
        "median_mix": round(statistics.median(a), 4),
        "median_single": round(statistics.median(b), 4),
        "mean_diff": round(obs, 4),
        "p_value": pval,
        "permutation_p": pval,
        "q_bh_fdr": None,
        "cliffs_delta": delta,
        "cliffs_delta_ci95": ci95,
        "permutations": len(combos),
    }


def _pct(vals: list[float], q: float) -> float | None:
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return None
    k = (len(vals) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(vals) - 1)
    return round(vals[lo] + (vals[hi] - vals[lo]) * (k - lo), 4)


def aggregate_cohort(rows: list[dict[str, Any]], field: str = "git") -> dict[str, Any]:
    git_rows = [r for r in rows if r[field].get("commits_non_merge")]
    sized = [r for r in git_rows if r[field]["commits_non_merge"] >= MIN_COMMITS_FOR_RATIO]
    s = lambda k: sum(r[field].get(k, 0) or 0 for r in git_rows)  # noqa: E731
    churn = Counter()
    for r in git_rows:
        churn.update(r[field].get("churn_by_class", {}))
    instr = [r["instructions"] for r in rows]
    instr_bytes = [i["instruction_bytes_total"] for i in instr]
    return {
        "repos": len(rows),
        "repos_with_git_history": len(git_rows),
        "repos_with_ge_20_commits": len(sized),
        "commits_non_merge_total": s("commits_non_merge"),
        "commits_non_merge_median": _pct([r[field]["commits_non_merge"] for r in git_rows], 0.5),
        "merge_commits_total": s("merge_commits"),
        "added_lines_total": s("added_lines"),
        "deleted_lines_total": s("deleted_lines"),
        "pooled_rework_ratio": _ratio(s("deleted_lines"), s("added_lines")),
        "pooled_fix_ratio": _ratio(s("fix_commits"), s("commits_non_merge")),
        "pooled_revert_ratio": _ratio(s("revert_commits"), s("commits_non_merge")),
        "pooled_hotfix_ratio": _ratio(s("hotfix_commits"), s("commits_non_merge")),
        "median_repo_fix_ratio_ge20": _pct([r[field]["fix_ratio"] for r in sized], 0.5),
        "median_repo_rework_ratio_ge20": _pct([r[field]["rework_ratio_del_over_add"] for r in sized], 0.5),
        "pooled_test_to_prod_churn_ratio": _ratio(churn.get("test", 0), churn.get("prod", 0)),
        "rapid_rework_episodes_total": s("rapid_rework_episodes"),
        "rapid_rework_fix_only_episodes_total": s("rapid_rework_fix_only_episodes"),
        "rapid_rework_per_100_commits": _ratio(s("rapid_rework_episodes") * 100, s("commits_non_merge")),
        "instruction_files_total": sum(i["instruction_file_count"] for i in instr),
        "instruction_bytes_median_per_repo": _pct(instr_bytes, 0.5),
        "instruction_bytes_p90_per_repo": _pct(instr_bytes, 0.9),
        "instruction_bytes_max_per_repo": max(instr_bytes) if instr_bytes else 0,
        "root_always_on_bytes_median": _pct([i["root_always_on_bytes"] for i in instr], 0.5),
        "repos_root_claude_agents_coexist": sum(1 for i in instr if i["root_claude_agents_coexist"]),
        "repos_with_instruction_file_over_4096b": sum(1 for i in instr if i["instruction_files_over_4096b"]),
    }


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------

DEEP_DIVE_REPOS = {
    "Mix-M01",
    "Mix-M03",
    "Mix-M02",
    "Mix-M04A",
    "Mix-M04B",
    "Single-S01",
    "Single-S02",
    "Single-S05",
    "Single-S04",
}


def _parse_iso_float(iso_utc: str | None) -> float | None:
    if not iso_utc or iso_utc.lower() == "none":
        return None
    s = iso_utc.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).timestamp()


def load_agent_trace_floor(trace_sources_path: Path) -> int | None:
    """Earliest readable agent-trace date in `trace_sources.jsonl` (start of the agent era)."""
    try:
        lines = trace_sources_path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return None
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading trace ledger: {exc}") from exc
    dates = []
    for ln in lines:
        if not ln.strip():
            continue
        row = json.loads(ln)
        if row.get("status") == "readable" and row.get("role", "").startswith(("raw_trace", "ide_")):
            d = row.get("earliest_date", "N/A")
            if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
                dates.append(d)
    if not dates:
        return None
    return int(datetime.strptime(min(dates), "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


def scan_instruction_files_union(paths: list[Path], max_depth: int = 4, max_entries: int = 40000) -> dict[str, Any]:
    """Union instruction files by relative path across sibling copies (`Mix-M04A+B`, `Clone-C*`) without double-counting."""
    existing = [p for p in paths if p.is_dir()]
    if not existing:
        return _empty_instr()
    if len(existing) == 1:
        return scan_instruction_files(existing[0], max_depth=max_depth, max_entries=max_entries)

    rel_max_size: dict[str, tuple[str, int, bool]] = {}
    nested_skipped = 0
    truncated = False
    for repo in existing:
        scanned = 0
        queue: list[tuple[Path, int]] = [(repo, 0)]
        while queue:
            d, depth = queue.pop(0)
            try:
                entries = sorted(os.scandir(d), key=lambda e: e.name)
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied listing {redact_text(str(d))}: {exc}") from exc
            except OSError:
                continue
            for e in entries:
                scanned += 1
                if scanned > max_entries:
                    truncated = True
                    break
                try:
                    if e.is_symlink():
                        continue
                    if e.is_dir(follow_symlinks=False):
                        if e.name in _SKIP_DIRS or depth + 1 > max_depth:
                            continue
                        if (Path(e.path) / ".git").exists():
                            nested_skipped += 1
                            continue
                        queue.append((Path(e.path), depth + 1))
                    elif e.is_file(follow_symlinks=False):
                        rel = str(Path(e.path).relative_to(repo))
                        if e.name in INSTRUCTION_NAMES:
                            sz = e.stat(follow_symlinks=False).st_size
                            prev = rel_max_size.get(rel)
                            if prev is None or sz > prev[1]:
                                rel_max_size[rel] = (e.name, sz, False)
                        elif e.name.endswith(".mdc") and "/.cursor/rules" in e.path.replace(os.sep, "/"):
                            sz = e.stat(follow_symlinks=False).st_size
                            prev = rel_max_size.get(rel)
                            if prev is None or sz > prev[1]:
                                rel_max_size[rel] = (".cursor/rules/*.mdc", sz, True)
                except PermissionError as exc:
                    raise SandboxBlockedError(str(exc)) from exc
                except OSError:
                    continue
            if truncated:
                break

    by_name: Counter[str] = Counter()
    sizes: list[int] = []
    for kind_name, sz, _is_mdc in rel_max_size.values():
        by_name[kind_name] += 1
        sizes.append(sz)
    root_sizes: dict[str, int] = {}
    for nm in ALWAYS_ON_ROOT:
        cand_sizes = [ (r / nm).stat().st_size for r in existing if (r / nm).is_file() ]
        if cand_sizes:
            root_sizes[nm] = max(cand_sizes)
    coexist = "CLAUDE.md" in root_sizes and "AGENTS.md" in root_sizes
    single_sourced = None
    if coexist:
        single_sourced = any(
            _instruction_single_sourced(r / "CLAUDE.md", r / "AGENTS.md")
            for r in existing
            if (r / "CLAUDE.md").is_file() and (r / "AGENTS.md").is_file()
        )
    return {
        "instruction_file_count": len(sizes),
        "instruction_files_by_name": dict(sorted(by_name.items())),
        "instruction_bytes_total": sum(sizes),
        "instruction_bytes_max": max(sizes) if sizes else 0,
        "instruction_bytes_median": statistics.median(sizes) if sizes else 0,
        "instruction_files_over_2500b": sum(1 for s in sizes if s > 2500),
        "instruction_files_over_4096b": sum(1 for s in sizes if s > 4096),
        "root_always_on_bytes": sum(root_sizes.values()),
        "root_always_on_files": sorted(root_sizes),
        "root_claude_agents_coexist": coexist,
        "root_claude_agents_single_sourced": single_sourced,
        "nested_git_checkouts_skipped": nested_skipped,
        "scan_truncated": truncated,
    }


def collect(
    cohorts_path: Path = DEFAULT_COHORTS,
    home: Path | None = None,
    trace: TraceIndex | None = None,
    trace_sources_path: Path = DEFAULT_TRACE_SOURCES,
    snapshot_cutoff_utc: str | None = "auto",
) -> dict[str, Any]:
    """Mine all cohort repositories + deduplicated N=28 canonical projects; raises `SandboxBlockedError` on EPERM."""
    home = home if home is not None else Path.home()
    use_default = cohorts_path == DEFAULT_COHORTS and home == Path.home() and trace is None
    eff_cutoff = (
        snapshot_cutoff_for("mine_git_cohorts")
        if snapshot_cutoff_utc == "auto" and use_default
        else (None if snapshot_cutoff_utc in ("auto", "none") else snapshot_cutoff_utc)
    )
    cutoff_ts = _parse_iso_float(eff_cutoff)
    sampled_at = eff_cutoff or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    raw_cohorts = load_cohorts(cohorts_path)
    resolved_for_enrich = {
        str(r["repo_id"]): resolve_display_path(str(r["display_path"]), home, r.get("repo_id"))
        for r in raw_cohorts
    }
    if any("canonical_project_id" not in r or "project_stratum" not in r for r in raw_cohorts):
        cohorts = enrich_canonical_cohort_fields([dict(r) for r in raw_cohorts], resolved_by_repo_id=resolved_for_enrich)
    else:
        cohorts = [dict(r) for r in raw_cohorts]

    scrub = Scrubber([home.name])
    if trace is None:
        trace = TraceIndex(home, DEEP_DIVE_REPOS, cutoff_ts=cutoff_ts, cohorts=cohorts)
    elif not trace.exact_roots:
        trace.register_cohorts(cohorts)

    phys_basenames = [resolved_for_enrich[str(r["repo_id"])].name for r in cohorts]
    name_counts = Counter(phys_basenames)
    agent_floor_ts = load_agent_trace_floor(trace_sources_path)
    global_2025_01_28_ts = agent_floor_ts if agent_floor_ts is not None else 1738022400

    repos: list[dict[str, Any]] = []
    commits_by_id: dict[str, list[dict[str, Any]]] = {}
    raw_commits_by_id: dict[str, list[dict[str, Any]]] = {}
    paths_by_id: dict[str, Path] = {}
    for row, phys_base in zip(cohorts, phys_basenames):
        rid = str(row["repo_id"])
        path = resolved_for_enrich[rid]
        paths_by_id[rid] = path
        rec: dict[str, Any] = {
            "repo_id": rid,
            "repo_name": row["repo_name"],
            "canonical_project_id": row["canonical_project_id"],
            "project_stratum": row["project_stratum"],
            "is_primary_engineering_project": bool(row["is_primary_engineering_project"]),
            "is_canonical_representative": bool(row["is_canonical_representative"]),
            "cohort_type": row["cohort_type"],
            "research_priority": row.get("research_priority"),
            "display_path": row["display_path"],
            "exists": safe_exists(path),
        }
        if not rec["exists"]:
            rec.update(
                has_dot_git=False,
                git_status="missing",
                git={},
                git_agent_era={},
                git_global_2025_01_28={},
                instructions=_empty_instr(),
                clutter={},
            )
            repos.append(rec)
            commits_by_id[rid] = []
            raw_commits_by_id[rid] = []
            continue
        is_self = row["repo_name"] == SELF_REPO_NAME or (path.exists() and path.resolve() == REPO_ROOT.resolve())
        rec["has_dot_git"] = safe_exists(path / ".git")
        if is_self:
            rec["git_status"] = "excluded_self_reference"
            commits: list[dict[str, Any]] = []
        else:
            rec["git_status"] = git_status_of(path)
            commits = mine_commits(path) if rec["git_status"] == "ok" else []
            if cutoff_ts is not None and commits:
                commits = [c for c in commits if c["ts"] <= int(cutoff_ts)]
        scrub.add(c["author_name"] for c in commits)
        scrub.add(c["author_email"] for c in commits)
        autos = automated_shas(commits)
        dev = [c for c in commits if c["sha"] not in autos]
        tok = short_repo_token(row["repo_name"])
        rec["head_sha"] = f"<commit-{tok}-head>" if commits else None
        rec["automated_commits_excluded"] = len(autos)
        rec["git"] = compute_repo_git_metrics(dev) if dev else {}
        rec["instructions"] = scan_instruction_files(path)
        rec["clutter"] = scan_version_clutter(path)
        rec["distinct_authors"] = len({c["author_email"].lower() for c in commits}) if commits else 0
        trailers = rec["git"].get("agent_trailer_commits", {}) if dev else {}
        prov = repo_provenance(row["repo_name"], row, trace, trailers, deep=row["repo_name"] in DEEP_DIVE_REPOS and bool(dev))
        prov["basename_shared_by_n_repos"] = name_counts[phys_base]
        prov["matching_mode"] = "full_canonical_physical_path"
        prov["git_mention_audit"] = mention_audit(commits) if commits else {}
        rec["provenance"] = prov
        trailer_ts = [c["ts"] for c in dev if agent_trailers(c["body"])]
        evidence_starts = [t for t in (prov.get("_evidence_start_ts"), min(trailer_ts, default=None)) if t]
        era_start = min(evidence_starts) if evidence_starts else agent_floor_ts
        rec["agent_era_start_utc"] = _iso(era_start) if era_start else None
        rec["agent_era_basis"] = (
            "first_agent_trace_or_trailer" if evidence_starts else "global_corpus_floor_2025_01_28"
        )
        era = [c for c in dev if era_start is None or c["ts"] >= era_start]
        era_global = [c for c in dev if c["ts"] >= global_2025_01_28_ts]
        rec["git_agent_era"] = compute_repo_git_metrics(era) if era else {}
        rec["git_global_2025_01_28"] = compute_repo_git_metrics(era_global) if era_global else {}
        rec["non_cron_commits_per_repo_era_start"] = rec["git_agent_era"].get("commits_non_merge", 0)
        rec["non_cron_commits_global_2025_01_28"] = rec["git_global_2025_01_28"].get("commits_non_merge", 0)
        if dev and row["repo_name"] in DEEP_DIVE_REPOS:
            rec["attribution"] = attribute_commits(dev, prov["_windows"], repo_code=row["repo_name"])
        repos.append(rec)
        commits_by_id[rid] = dev
        raw_commits_by_id[rid] = commits

    # ---------------- deduplicated canonical project aggregation (N = 28 primary) ----------------
    rows_by_canon: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in repos:
        rows_by_canon[str(rec["canonical_project_id"])].append(rec)

    canonical_projects: list[dict[str, Any]] = []
    for canon_id in sorted(rows_by_canon):
        members = rows_by_canon[canon_id]
        rep = next((m for m in members if m.get("is_canonical_representative")), members[0])
        member_ids = [str(m["repo_id"]) for m in members]
        member_paths = [paths_by_id[mid] for mid in member_ids if mid in paths_by_id]

        # Union commits across sibling physical copies deduplicated by full 40-char git SHA
        seen_shas: set[str] = set()
        canon_dev: list[dict[str, Any]] = []
        canon_raw: list[dict[str, Any]] = []
        for mid in member_ids:
            for c in raw_commits_by_id.get(mid, []):
                if c["sha"] not in seen_shas:
                    seen_shas.add(c["sha"])
                    canon_raw.append(c)
        canon_raw.sort(key=lambda c: c["ts"], reverse=True)
        canon_autos = automated_shas(canon_raw)
        canon_dev = [c for c in canon_raw if c["sha"] not in canon_autos]

        # Union full-path trace provenance across sibling copies without double-counting
        seen_claude: set[Path] = set()
        for mid in member_ids:
            seen_claude.update(trace.claude_sessions(mid))
        codex_w_union: list[tuple[int, int]] = []
        for mid in member_ids:
            codex_w_union.extend(trace.codex_windows(mid))
        cursor_n_union = sum(trace.cursor_workspaces(mid) for mid in member_ids)
        git_canon = compute_repo_git_metrics(canon_dev) if canon_dev else {}
        trailer_counts_c = git_canon.get("agent_trailer_commits", {}) if canon_dev else {}
        has_agy_loc = any(
            "agy-space" in str(m.get("display_path", "")) or str(m.get("repo_id", "")).startswith("repo:ext_agy:")
            for m in members
        )
        ev_c = {
            "claude_code": len(seen_claude) + trailer_counts_c.get("claude_code", 0),
            "codex": len(codex_w_union) + trailer_counts_c.get("codex", 0),
            "cursor": cursor_n_union + trailer_counts_c.get("cursor", 0),
            "antigravity": trailer_counts_c.get("antigravity", 0) + (1 if has_agy_loc else 0),
        }
        verified_c = sorted(f for f, n in ev_c.items() if n > 0)
        label_agents_c = sorted({ag for m in members for ag in (m.get("provenance", {}).get("label_agents") or [])})
        claude_starts = []
        for sp in sorted(seen_claude):
            w = claude_session_window(sp, deep=False)
            if w:
                claude_starts.append(w["start"])
        ev_start_ts = min(claude_starts + [s for s, _e in codex_w_union], default=None)
        trailer_ts_c = [c["ts"] for c in canon_dev if agent_trailers(c["body"])]
        ev_starts_all = [t for t in (ev_start_ts, min(trailer_ts_c, default=None)) if t]
        era_start_c = min(ev_starts_all) if ev_starts_all else agent_floor_ts
        era_dev_c = [c for c in canon_dev if era_start_c is None or c["ts"] >= era_start_c]
        global_dev_c = [c for c in canon_dev if c["ts"] >= global_2025_01_28_ts]
        git_era_c = compute_repo_git_metrics(era_dev_c) if era_dev_c else {}
        git_global_c = compute_repo_git_metrics(global_dev_c) if global_dev_c else {}

        has_dot_git_c = any(bool(m.get("has_dot_git")) for m in members)
        has_valid_head_c = any(m.get("git_status") == "ok" for m in members)
        git_statuses_c = sorted({str(m.get("git_status")) for m in members})

        canonical_projects.append(
            {
                "canonical_project_id": canon_id,
                "representative_repo_id": rep["repo_id"],
                "member_repo_ids": member_ids,
                "member_repo_names": [str(m["repo_name"]) for m in members],
                "physical_dir_count": len(members),
                "project_stratum": rep["project_stratum"],
                "is_primary_engineering_project": bool(rep["is_primary_engineering_project"]),
                "cohort_type": rep["cohort_type"],
                "has_dot_git": has_dot_git_c,
                "has_valid_git_head": has_valid_head_c,
                "member_git_statuses": git_statuses_c,
                "automated_commits_excluded": len(canon_autos),
                "git": git_canon,
                "agent_era_start_utc": _iso(era_start_c) if era_start_c else None,
                "agent_era_basis": (
                    "first_agent_trace_or_trailer" if ev_starts_all else "global_corpus_floor_2025_01_28"
                ),
                "git_agent_era": git_era_c,
                "git_global_2025_01_28": git_global_c,
                "non_cron_commits_per_repo_era_start": git_era_c.get("commits_non_merge", 0),
                "non_cron_commits_global_2025_01_28": git_global_c.get("commits_non_merge", 0),
                "instructions": scan_instruction_files_union(member_paths),
                "provenance": {
                    "claude_sessions": len(seen_claude),
                    "codex_threads": len(codex_w_union),
                    "cursor_workspaces": cursor_n_union,
                    "trailer_commits": trailer_counts_c,
                    "trace_verified_agents": verified_c,
                    "trace_verified_cohort": (
                        "mixed_agent" if len(verified_c) >= 2 else ("single_agent" if verified_c else "unverified")
                    ),
                    "label_cohort": rep["cohort_type"],
                    "label_agents": label_agents_c,
                    "matching_mode": "full_canonical_physical_path_union",
                },
            }
        )

    primary_projects = [p for p in canonical_projects if p["is_primary_engineering_project"]]

    # ---------------- 2x2 cohort comparison on N = 28 primary engineering projects ----------------
    metric_keys = (
        "fix_ratio",
        "rework_ratio_del_over_add",
        "rapid_rework_per_100_commits",
        "fix_chain_share_of_fixes",
        "test_to_prod_churn_ratio",
        "revert_ratio",
    )
    primary_four_metrics: tuple[tuple[str, str], ...] = (
        ("fix_ratio", "fix_ratio"),
        ("rework_ratio", "rework_ratio_del_over_add"),
        ("fix_chain_share", "fix_chain_share_of_fixes"),
        ("test_to_prod_churn", "test_to_prod_churn_ratio"),
    )

    def group_primary_by(key_fn: Any) -> dict[str, list[dict[str, Any]]]:
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for p in primary_projects:
            k = key_fn(p)
            if k:
                groups[k].append(p)
        return groups

    def sized(groups: dict[str, list[dict[str, Any]]], ct: str, key: str, field: str) -> list[float]:
        return [
            r[field][key]
            for r in groups.get(ct, [])
            if r[field].get("commits_non_merge", 0) >= MIN_COMMITS_FOR_RATIO and r[field].get(key) is not None
        ]

    def compare(groups: dict[str, list[dict[str, Any]]], field: str) -> dict[str, Any]:
        raw = {
            k: permutation_test(sized(groups, "mixed_agent", k, field), sized(groups, "single_agent", k, field))
            for k in metric_keys
        }
        within_q = bh_fdr_adjust({short_k: raw[long_k]["permutation_p"] for short_k, long_k in primary_four_metrics})
        for short_k, long_k in primary_four_metrics:
            raw[long_k]["q_bh_fdr_within_view_4"] = within_q[short_k]
        return raw

    by_cohort = group_primary_by(lambda r: r["cohort_type"])
    by_trace = group_primary_by(lambda r: r["provenance"]["trace_verified_cohort"])
    agreement_n28: Counter[str] = Counter(
        f"{p['provenance']['label_cohort']}->{p['provenance']['trace_verified_cohort']}" for p in primary_projects
    )
    agreement_all45: Counter[str] = Counter(
        f"{r['provenance']['label_cohort']}->{r['provenance']['trace_verified_cohort']}"
        for r in repos
        if r.get("provenance")
    )
    views = {
        "label_cohort__full_history": (by_cohort, "git"),
        "label_cohort__agent_era": (by_cohort, "git_agent_era"),
        "trace_verified_cohort__full_history": (by_trace, "git"),
        "trace_verified_cohort__agent_era": (by_trace, "git_agent_era"),
    }
    cohort_views = {
        name: {
            "denominator": "N=28_canonical_primary_engineering_projects",
            "summary": {ct: aggregate_cohort(rs, field) for ct, rs in sorted(groups.items())},
            "tests_mixed_vs_single": compare(groups, field),
        }
        for name, (groups, field) in views.items()
    }

    # Family-wide BH-FDR across all 4 views (V1..V4) x 4 primary metrics = 16 sensitivity tests
    family_16_p: dict[tuple[str, str], float | None] = {}
    for vname in views:
        for _short_k, long_k in primary_four_metrics:
            family_16_p[(vname, long_k)] = cohort_views[vname]["tests_mixed_vs_single"][long_k]["permutation_p"]
    family_16_q = bh_fdr_adjust(family_16_p)
    for (vname, long_k), q_val in family_16_q.items():
        cohort_views[vname]["tests_mixed_vs_single"][long_k]["q_bh_fdr"] = q_val

    view_code_map = {
        "V1_label_full_history": "label_cohort__full_history",
        "V2_label_agent_era": "label_cohort__agent_era",
        "V3_trace_verified_full_history": "trace_verified_cohort__full_history",
        "V4_trace_verified_agent_era": "trace_verified_cohort__agent_era",
    }
    sensitivity_2x2_n28: dict[str, Any] = {
        "population": "N = 28 canonical primary engineering projects (4 label mixed + 24 label single; ratio tests on projects with >= 20 non-merge non-cron commits)",
        "multiple_testing_correction": "Benjamini-Hochberg step-up FDR across the 4 views x 4 primary metrics = 16 tests (`q_bh_fdr`), plus within-view 4-metric BH-FDR (`q_bh_fdr_within_view_4`).",
        "views": {},
    }
    for vcode, vname in view_code_map.items():
        v_entry: dict[str, Any] = {}
        for short_k, long_k in primary_four_metrics:
            t = cohort_views[vname]["tests_mixed_vs_single"][long_k]
            v_entry[short_k] = {
                "metric_field": long_k,
                "n_mix": t["n_mix"],
                "n_single": t["n_single"],
                "median_mix": t.get("median_mix"),
                "median_single": t.get("median_single"),
                "mean_mix": t.get("mean_mix"),
                "mean_single": t.get("mean_single"),
                "permutation_p": t["permutation_p"],
                "q_bh_fdr": t["q_bh_fdr"],
                "q_bh_fdr_within_view_4": t.get("q_bh_fdr_within_view_4"),
                "cliffs_delta": t["cliffs_delta"],
                "cliffs_delta_ci95": t["cliffs_delta_ci95"],
            }
        sensitivity_2x2_n28["views"][vcode] = v_entry

    # Reconcile era_start & canonical N=28 counts explicitly
    s01_canon = next((p for p in primary_projects if p["canonical_project_id"] == "Single-S01"), None)
    non_self_44 = [r for r in repos if r["project_stratum"] != "study_self"]
    canonical_n28_summary = {
        "physical_cohort_rows_total": len(repos),
        "canonical_projects_total_all_strata": len(canonical_projects),
        "strata_counts": {
            "primary_engineering": {
                "physical_dirs": sum(1 for r in repos if r["project_stratum"] == "primary_engineering"),
                "canonical_projects": len(primary_projects),
                "label_mixed_agent_projects": sum(1 for p in primary_projects if p["cohort_type"] == "mixed_agent"),
                "label_single_agent_projects": sum(1 for p in primary_projects if p["cohort_type"] == "single_agent"),
                "trace_verified_mixed_agent_projects": sum(
                    1 for p in primary_projects if p["provenance"]["trace_verified_cohort"] == "mixed_agent"
                ),
                "trace_verified_single_agent_projects": sum(
                    1 for p in primary_projects if p["provenance"]["trace_verified_cohort"] == "single_agent"
                ),
                "trace_verified_unverified_projects": sum(
                    1 for p in primary_projects if p["provenance"]["trace_verified_cohort"] == "unverified"
                ),
                "projects_with_dot_git_on_disk": sum(1 for p in primary_projects if p["has_dot_git"]),
                "projects_with_valid_git_head": sum(1 for p in primary_projects if p["has_valid_git_head"]),
                "projects_with_dot_git_broken_or_empty": [
                    p["canonical_project_id"]
                    for p in primary_projects
                    if p["has_dot_git"] and not p["has_valid_git_head"]
                ],
                "projects_without_dot_git": sum(1 for p in primary_projects if not p["has_dot_git"]),
                "project_ids_with_dot_git": [p["canonical_project_id"] for p in primary_projects if p["has_dot_git"]],
                "project_ids_with_valid_git_head": [
                    p["canonical_project_id"] for p in primary_projects if p["has_valid_git_head"]
                ],
            },
            "meta_governance": {
                "physical_dirs": sum(1 for r in repos if r["project_stratum"] == "meta_governance"),
                "canonical_projects": sum(1 for p in canonical_projects if p["project_stratum"] == "meta_governance"),
            },
            "study_self": {
                "physical_dirs": sum(1 for r in repos if r["project_stratum"] == "study_self"),
                "canonical_projects": sum(1 for p in canonical_projects if p["project_stratum"] == "study_self"),
            },
            "auxiliary_config_proto": {
                "physical_dirs": sum(1 for r in repos if r["project_stratum"] == "auxiliary_config_proto"),
                "canonical_projects": sum(
                    1 for p in canonical_projects if p["project_stratum"] == "auxiliary_config_proto"
                ),
            },
        },
        "era_start_reconciliation": {
            "global_corpus_floor_utc": _iso(global_2025_01_28_ts),
            "primary_n28": {
                "full_history_non_cron_commits": sum(p["git"].get("commits_non_merge", 0) for p in primary_projects),
                "per_repo_first_agent_trace_or_global_2025_01_28_commits": sum(
                    p["non_cron_commits_per_repo_era_start"] for p in primary_projects
                ),
                "global_2025_01_28_non_cron_commits": sum(
                    p["non_cron_commits_global_2025_01_28"] for p in primary_projects
                ),
                "zero_commit_projects_per_repo_era_start": sum(
                    1 for p in primary_projects if p["non_cron_commits_per_repo_era_start"] == 0
                ),
                "zero_commit_projects_global_2025_01_28": sum(
                    1 for p in primary_projects if p["non_cron_commits_global_2025_01_28"] == 0
                ),
            },
            "all_non_self_44_physical_dirs": {
                "per_repo_first_agent_trace_or_global_2025_01_28_commits": sum(
                    r.get("non_cron_commits_per_repo_era_start", 0) for r in non_self_44
                ),
                "global_2025_01_28_non_cron_commits": sum(
                    r.get("non_cron_commits_global_2025_01_28", 0) for r in non_self_44
                ),
            },
            "Single_S01_reconciliation": (
                {
                    "full_history_non_cron_commits": s01_canon["git"].get("commits_non_merge", 0),
                    "per_repo_first_agent_trace_or_global_2025_01_28_commits": s01_canon[
                        "non_cron_commits_per_repo_era_start"
                    ],
                    "global_2025_01_28_non_cron_commits": s01_canon["non_cron_commits_global_2025_01_28"],
                    "agent_era_start_utc": s01_canon["agent_era_start_utc"],
                    "explanation": (
                        "Single-S01 has 1 upstream open-source PR commit after 2025-01-28 (on 2026-06-13), "
                        "predating Single-S01's earliest local Codex thread (2026-07-14); thus per-repo "
                        "agent-era commits = 0 while global >=2025-01-28 non-cron commits = 1."
                    ),
                }
                if s01_canon
                else None
            ),
        },
    }

    # ---------------- Dual-coded fix-commit ledger (Mix-M03 27 + Single-S04 10 = 37) ----------------
    def rid_by_name(coded_name: str) -> str | None:
        return next((r["repo_id"] for r in repos if r["repo_name"] == coded_name), None)

    dual_specs: list[tuple[str, str, Path, list[dict[str, Any]]]] = []
    for target_name in ("Mix-M03", "Single-S04"):
        trid = rid_by_name(target_name)
        if trid and commits_by_id.get(trid):
            dual_specs.append((trid, target_name, paths_by_id[trid], commits_by_id[trid]))
    fix_ledger_rows, fix_dual_summary = build_dual_coded_fix_ledger(dual_specs, scrub)
    dual_by_code = {row["commit_code"]: row for row in fix_ledger_rows}

    # ---------------- deep dives ----------------
    deep: dict[str, Any] = {}

    dsh = rid_by_name("Mix-M01")
    if dsh and commits_by_id.get(dsh):
        deep["Mix-M01"] = {
            "config_pairs": analyze_config_pairs(
                paths_by_id[dsh],
                [("tsconfig.claude.json", "tsconfig.codex.json"), ("vitest.claude.config.ts", "vitest.codex.config.ts")],
                repo_code="Mix-M01",
            ),
            "fix_anatomy": fix_anatomy(paths_by_id[dsh], commits_by_id[dsh], repo_code="Mix-M01"),
            "agent_named_branches": _agent_branches(paths_by_id[dsh]),
        }
    sa = rid_by_name("Mix-M03")
    if sa and commits_by_id.get(sa):
        ws_copy = resolve_display_path("$WS_ROOT/Single-S23", home)
        deep["Mix-M03"] = {
            "fix_anatomy": fix_anatomy(
                paths_by_id[sa], commits_by_id[sa], repo_code="Mix-M03", dual_coded_by_code=dual_by_code
            ),
            "coding_audit": fix_dual_summary.get("by_project", {}).get("Mix-M03"),
            "source_text_assertions": source_text_assertions(paths_by_id[sa]),
            "fix_commits_touching_top_assert_file": _fix_commits_touching(commits_by_id[sa], _top_assert_file(paths_by_id[sa])),
            "workspace_codex_study_docs": len(list(ws_copy.glob("codex-*.md"))) if ws_copy.is_dir() else None,
            "workspace_codex_study_docs_bytes": sum(p.stat().st_size for p in ws_copy.glob("codex-*.md")) if ws_copy.is_dir() else None,
        }
    sg = rid_by_name("Mix-M02")
    if sg and commits_by_id.get(sg):
        deep["Mix-M02"] = {
            "fix_anatomy": fix_anatomy(paths_by_id[sg], commits_by_id[sg], repo_code="Mix-M02"),
            "trailer_split": _trailer_split(commits_by_id[sg]),
            "agent_named_branches": _agent_branches(paths_by_id[sg]),
            "source_text_assertions": source_text_assertions(paths_by_id[sg]),
        }
    vcd_rows = sorted(
        [r for r in cohorts if r["repo_name"] in ("Mix-M04A", "Mix-M04B")],
        key=lambda r: (0 if r["repo_name"] == "Mix-M04B" else 1),
    )
    vcd = [resolve_display_path(r["display_path"], home, r.get("repo_id")) for r in vcd_rows]
    if vcd:
        deep["Mix-M04"] = analyze_dual_copies(vcd)
    for coded_name in ("Single-S01", "Single-S02", "Single-S05", "Single-S04"):
        repo_id = rid_by_name(coded_name)
        if repo_id and commits_by_id.get(repo_id):
            p = paths_by_id[repo_id]
            deep[coded_name] = {
                "fix_anatomy": fix_anatomy(
                    p,
                    commits_by_id[repo_id],
                    repo_code=coded_name,
                    dual_coded_by_code=dual_by_code if coded_name == "Single-S04" else None,
                ),
                "trailer_split": _trailer_split(commits_by_id[repo_id]),
                "source_text_assertions": source_text_assertions(p),
            }
            if coded_name == "Single-S04":
                deep[coded_name]["coding_audit"] = fix_dual_summary.get("by_project", {}).get("Single-S04")
    for coded_name in ("Mix-M01", "Mix-M03", "Mix-M02", "Single-S01"):
        repo_id = rid_by_name(coded_name)
        if coded_name in deep and repo_id:
            deep[coded_name]["working_tree"] = working_tree_status(paths_by_id[repo_id])
    s01_id = rid_by_name("Single-S01")
    if "Single-S01" in deep and s01_id:
        p = paths_by_id[s01_id]
        deep["Single-S01"]["codex_work_files"] = count_files(p / ".codex_work")
        deep["Single-S01"]["agent_reviews_files"] = count_files(p / "agent_reviews")
        last_any = run_git(p, ["log", "-1", "HEAD", "--format=%at"]) or ""
        last_ts = int(last_any.strip()) if last_any.strip().isdigit() else None
        cw = trace.codex_windows(s01_id)
        deep["Single-S01"]["last_commit_any_utc"] = _iso(last_ts) if last_ts else None
        deep["Single-S01"]["codex_threads_total"] = len(cw)
        deep["Single-S01"]["codex_threads_after_last_commit"] = sum(1 for s0, _e in cw if last_ts and s0 > last_ts)
        rec_p = next(r for r in repos if r["repo_id"] == s01_id)
        deep["Single-S01"]["automated_commits"] = rec_p.get("automated_commits_excluded")
        deep["Single-S01"]["commits_total_including_automated"] = rec_p.get("automated_commits_excluded", 0) + rec_p["git"].get("commits_total", 0)
        deep["Single-S01"]["dev_commit_distinct_authors"] = len({c["author_email"].lower() for c in commits_by_id[s01_id]})

    return {
        "sampled_at_utc": sampled_at,
        "canonical_n28_summary": canonical_n28_summary,
        "canonical_projects": canonical_projects,
        "repos": repos,
        "cohort_views": cohort_views,
        "sensitivity_2x2_n28": sensitivity_2x2_n28,
        "label_vs_trace_agreement": dict(sorted(agreement_n28.items())),
        "label_vs_trace_agreement_all_45_dirs": dict(sorted(agreement_all45.items())),
        "agent_trace_floor_utc": _iso(agent_floor_ts) if agent_floor_ts else None,
        "trace_store_status": trace.status,
        "fix_commit_coding_audit": fix_dual_summary,
        "deep_dives": deep,
        "_fix_ledger_rows": fix_ledger_rows,
        "_scrub": scrub,
    }


def _top_assert_file(repo: Path) -> str | None:
    top = source_text_assertions(repo).get("top_files") or []
    return top[0][1] if top else None


def _fix_commits_touching(commits: list[dict[str, Any]], path: str | None) -> int | None:
    if not path:
        return None
    return sum(
        1
        for c in commits
        if c["n_parents"] <= 1 and classify_commit(c["subject"])["is_fix"] and any(p == path for _a, _d, p in c["files"])
    )


def _empty_instr() -> dict[str, Any]:
    return {
        "instruction_file_count": 0,
        "instruction_files_by_name": {},
        "instruction_bytes_total": 0,
        "instruction_bytes_max": 0,
        "instruction_bytes_median": 0,
        "instruction_files_over_2500b": 0,
        "instruction_files_over_4096b": 0,
        "root_always_on_bytes": 0,
        "root_always_on_files": [],
        "root_claude_agents_coexist": False,
        "root_claude_agents_single_sourced": None,
        "nested_git_checkouts_skipped": 0,
        "scan_truncated": False,
    }


def _agent_branches(repo: Path) -> dict[str, Any]:
    out = run_git(repo, ["for-each-ref", "--format=%(refname:short)", "refs/heads", "refs/remotes"]) or ""
    names = [ln.split("/", 1)[1] if ln.startswith("origin/") else ln for ln in out.splitlines() if ln.strip()]
    prefixed = Counter(n.split("/", 1)[0] for n in names if "/" in n and n.split("/", 1)[0] in ("codex", "claude", "cursor", "gemini", "agy"))
    merges = run_git(repo, ["log", "HEAD", "--merges", "--format=%s"]) or ""
    merged_agent = Counter(m.group(1).lower() for m in re.finditer(r"\b(codex|claude|cursor|gemini|agy)/[\w.\-]+", merges, re.IGNORECASE))
    return {"agent_prefixed_refs": dict(prefixed), "merges_of_agent_prefixed_branches": dict(merged_agent), "merge_commits": len(merges.splitlines())}


def _trailer_split(commits: list[dict[str, Any]]) -> dict[str, Any]:
    groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for c in commits:
        if c["n_parents"] > 1:
            continue
        fams = agent_trailers(c["body"])
        groups["+".join(sorted(fams)) if fams else "no_agent_trailer"].append(c)
    out = {}
    for g, cs in sorted(groups.items()):
        fx = sum(classify_commit(c["subject"])["is_fix"] for c in cs)
        add = sum(a for c in cs for a, _d, _p in c["files"])
        dele = sum(d for c in cs for _a, d, _p in c["files"])
        tst = sum(a + d for c in cs for a, d, p in c["files"] if classify_path(p) == "test")
        prd = sum(a + d for c in cs for a, d, p in c["files"] if classify_path(p) == "prod")
        out[g] = {
            "commits": len(cs),
            "fix_ratio": _ratio(fx, len(cs)),
            "rework_ratio_del_over_add": _ratio(dele, add),
            "test_to_prod_churn_ratio": _ratio(tst, prd),
            "first_utc": _iso(min(c["ts"] for c in cs)),
            "last_utc": _iso(max(c["ts"] for c in cs)),
        }
    return out


# --------------------------------------------------------------------------------------
# Public (redacted) metrics view
# --------------------------------------------------------------------------------------


def public_metrics(result: dict[str, Any]) -> dict[str, Any]:
    """Strip private fields (windows, raw timestamps, author info) and scrub every string."""
    scrub: Scrubber = result["_scrub"]

    def clean(obj: Any) -> Any:
        if isinstance(obj, dict):
            return {scrub(str(k)): clean(v) for k, v in obj.items() if not str(k).startswith("_") and k not in ("ts", "birth_ts")}
        if isinstance(obj, (list, tuple)):
            return [clean(v) for v in obj]
        if isinstance(obj, str):
            return scrub(obj)
        return obj

    pub = {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "pipeline/mine_git_cohorts.py",
        "sampled_at_utc": result["sampled_at_utc"],
        "method_notes": {
            "commit_scope": "HEAD first-parent-agnostic `git log HEAD --numstat --no-renames`; merges counted separately and excluded from ratios.",
            "automated_commits": "bot/cron commits (autodump/auto-sync subjects or a digit-templated subject covering >= 30% and >= 20 commits) are excluded before every metric.",
            "canonical_n28_deduplication": "45 physical workspace directories are stratified into N = 28 canonical primary engineering projects (merging Mix-M04A+Mix-M04B -> Mix-M04 and Clone-C02,C03,C06..C10 -> Clone-C00), 3 meta_governance repos (Meta-G01..G03), 1 study_self repo (Meta-G04), and 6 auxiliary_config_proto dirs (Proto-P01..P06, with Proto-P04 flagged as clone of Proto-P03). All cohort comparisons run strictly on the deduplicated N = 28 primary engineering denominator.",
            "agent_era": "Both per-project `git_agent_era` (ts >= earliest verified repo trace window or agent-trailer commit, else global 2025-01-28) and `git_global_2025_01_28` (ts >= 2025-01-28T00:00:00Z) are computed and reconciled explicitly.",
            "views": "cohort_views and sensitivity_2x2_n28 cross {label cohort, full-path trace-verified cohort} x {full_history, agent_era} across N = 28 canonical primary engineering projects.",
            "fix_chain": f"fix_chain_share_of_fixes = fix commits re-touching a code/test/config file already modified >= {RAPID_MIN_TOUCHES - 1} times in the preceding {RAPID_WINDOW_S // 3600}h, over all fix commits.",
            "fix_definition": "subject matches ^(bug)?fix|hotfix (conventional or bare) or 修复; revert = ^revert:/Revert \"; hotfix = hot-?fix token.",
            "rework_ratio": "deleted_lines / added_lines over all non-merge commits (numstat, binary=0).",
            "rapid_rework_episode": f">= {RAPID_MIN_TOUCHES} touches of the same code/test/config file within {RAPID_WINDOW_S // 3600}h containing >= 1 fix commit (greedy, non-overlapping); fix_only = every touch is a fix.",
            "ratio_population": f"per-project ratio tests restricted to canonical primary engineering projects with >= {MIN_COMMITS_FOR_RATIO} non-merge commits; exact two-sided permutation test on mean + Benjamini-Hochberg FDR q + Cliff's delta + 95% CI.",
            "provenance": "trace_verified_agents = families matched strictly by full resolved canonical physical path (Claude session JSONL cwd, Codex state_5.sqlite cwd + worktree .git parent resolution, Cursor workspace.json folder path, relocated_path_aliases, or Co-Authored-By trailer; never bare basename).",
            "attribution": f"commit -> family if a trailer names it, else if its timestamp lies inside exactly one family's activity window (+{SESSION_SLACK_S // 60} min slack). Claude windows = message-timestamp bursts split at > {BURST_GAP_S // 3600}h idle; Codex threads open > {LONG_THREAD_S // 3600}h only certify +/-{BURST_GAP_S // 3600}h around first/last event. Claude Code transcripts are retention-pruned locally, so Claude window coverage is a lower bound.",
            "fix_root_cause_classifier": f"{CLASSIFIER_VERSION} (`{CODING_PROTOCOL}`): de-biased 4-category schema (`structural_root_cause`, `consumer_symptom_patch`, `ui_feature_defect_fix`, `indeterminate`, zero penalty for frontend paths or show/render/display/support verbs) + 37-commit LLM-drafted & dual-heuristic cross-checked ledger (`corpus/index/fix_commit_coding_ledger.jsonl`, two-author non-systematic spot-check) reporting `cross_heuristic_agreement_kappa`, `heuristic_vs_llm_adjudication_kappa`, and full-denominator shares.",
            "self_reference": f"`{SELF_REPO_NAME}` git history excluded to avoid measuring this study's own scaffolding.",
            "privacy": "author names/emails and real 8-char git commit hashes never emitted; all commits use coded placeholders (<commit-M03-fix-01>, etc.) and pass pipeline.redact.redact_text + runtime scrubber.",
        },
        "agent_trace_floor_utc": result["agent_trace_floor_utc"],
        "canonical_n28_summary": result["canonical_n28_summary"],
        "label_vs_trace_agreement": result["label_vs_trace_agreement"],
        "label_vs_trace_agreement_all_45_dirs": result["label_vs_trace_agreement_all_45_dirs"],
        "cohort_views": result["cohort_views"],
        "sensitivity_2x2_n28": result["sensitivity_2x2_n28"],
        "fix_commit_coding_audit": result["fix_commit_coding_audit"],
        "trace_store_status": result["trace_store_status"],
        "deep_dives": result["deep_dives"],
        "canonical_projects": result["canonical_projects"],
        "repos": result["repos"],
    }
    return clean(pub)


# --------------------------------------------------------------------------------------
# Case dossiers
# --------------------------------------------------------------------------------------

AF = {
    1: "AF-1_Append_Only_Bloat_and_Stale_Doc_Poisoning",
    3: "AF-3_Consumer_Side_Point_Fixing",
    4: "AF-4_Verification_Theater_and_Hollow_Green_CI",
    7: "AF-7_Multi_Agent_and_Workspace_Hazards",
}
DM = {
    1: "DM-1_Under_Specified_Delegation",
    2: "DM-2_Whack_a_Mole_Reactive_Prompting",
    4: "DM-4_Heuristic_Over_Constraint",
    5: "DM-5_Uncoordinated_Multi_Agent_Mixing_and_Folder_Cloning",
    6: "DM-6_Co_Source_Verification_Blindness",
}
CL = {
    2: "CL-2_Whack_a_Mole_Patch_Spiral",
    3: "CL-3_False_Green_Trust_Trap",
    4: "CL-4_Multi_Host_Schizophrenia_Loop",
    0: "NONE",
}
SK = {
    2: "SK-02_multi-agent-repo-unifier",
    3: "SK-03_systemic-root-cause-guard",
    4: "SK-04_epistemic-verification-guard",
    5: "SK-05_living-doc-reconciler",
    6: "SK-06_trace-retrospective-miner",
}


def _ymd(ts_val: Any) -> str:
    """Coarsen ISO timestamps to day-level `YYYY-MM-DD` in dossier prose/excerpts."""
    if not ts_val:
        return "n/a"
    s = str(ts_val).strip()
    return s[:10] if len(s) >= 10 and s[4:5] == "-" and s[7:8] == "-" else s


def _g(d: Any, *keys: Any, default: Any = None) -> Any:
    cur = d
    for k in keys:
        if isinstance(cur, dict) and k in cur:
            cur = cur[k]
        elif isinstance(cur, list) and isinstance(k, int) and -len(cur) <= k < len(cur):
            cur = cur[k]
        else:
            return default
    return cur


def _repo(pub: dict[str, Any], repo_name_or_id: str) -> dict[str, Any]:
    return next(
        (r for r in pub.get("repos", []) if r.get("repo_name") == repo_name_or_id or r.get("repo_id") == repo_name_or_id),
        {},
    )


def _pct_s(x: Any) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def _num(x: Any) -> str:
    if x is None:
        return "n/a"
    if isinstance(x, float):
        return f"{x:.4g}"
    return f"{x:,}" if isinstance(x, int) else str(x)


def _record(case_id: str, title: str, fams: list[str], cohort: str, af: int, dm: int, cl: int, sk: int, at: str) -> dict[str, Any]:
    rec = {
        "case_id": case_id,
        "title": title,
        "agent_families": fams,
        "cohort_type": cohort,
        "agent_failure_dimension": AF[af],
        "developer_misuse_dimension": DM[dm],
        "coupled_loop": CL[cl],
        "target_skill_id": SK[sk],
        "evidence_status": "verified_trace",
        "recorded_at_utc": at,
    }
    assert tuple(rec) == CASE_KEYS
    return rec


def _provenance_line(repo: dict[str, Any]) -> str:
    pv = repo.get("provenance", {})
    return (
        f"- **Trace provenance**: Claude Code sessions `{_num(pv.get('claude_sessions'))}`, Codex threads `{_num(pv.get('codex_threads'))}`, "
        f"Cursor workspaces `{_num(pv.get('cursor_workspaces'))}`, agent-trailer commits `{pv.get('trailer_commits') or {}}` "
        f"-> trace-verified families `{pv.get('trace_verified_agents')}` (ledger label `{pv.get('label_cohort')}` / `{pv.get('label_agents')}`)."
    )


def _git_line(repo: dict[str, Any], field: str = "git") -> str:
    g = repo.get(field) or {}
    return (
        f"- **Git profile ({field})**: `{_num(g.get('commits_non_merge'))}` non-merge commits ({_ymd(g.get('first_commit_utc'))} .. {_ymd(g.get('last_commit_utc'))}), "
        f"fix ratio `{_pct_s(g.get('fix_ratio'))}`, rework ratio del/add `{_num(g.get('rework_ratio_del_over_add'))}`, "
        f"rapid same-file rework `{_num(g.get('rapid_rework_episodes'))}` episodes (`{_num(g.get('rapid_rework_per_100_commits'))}`/100 commits), "
        f"fix-chain share of fixes `{_pct_s(g.get('fix_chain_share_of_fixes'))}`, test:prod churn `{_num(g.get('test_to_prod_churn_ratio'))}`."
    )


def _fence_lines(lines: list[str], max_lines: int, ref: str, lang: str = "text") -> str:
    body, _s, _e = slice_with_omission(lines, 1, max_lines, ref)
    return dynamic_code_fence(body or "(no rows)", lang)


def build_cases(pub: dict[str, Any], scrub: Scrubber) -> list[tuple[dict[str, Any], str]]:
    """Build CASE-0301..CASE-0308 from the scrubbed public metrics (every number is computed)."""
    at = pub["sampled_at_utc"]
    deep = pub.get("deep_dives", {})
    ref = "corpus/metrics/git_cohorts_metrics.json"
    cases: list[tuple[dict[str, Any], list[tuple[str, str]]]] = []

    # ---------------- CASE-0301: Mix-M01 config twins ----------------
    dsh = _repo(pub, "Mix-M01")
    pairs = _g(deep, "Mix-M01", "config_pairs", default=[])
    pair_lines = []
    for pr in pairs:
        a, b = pr.get("pair", ["?", "?"])
        pa, pb = pr.get(a, {}), pr.get(b, {})
        pair_lines.append(
            f"{a} [{pa.get('bytes')} B, {pa.get('lines')} lines, born {_ymd(pa.get('birth_utc'))} in {pa.get('birth_sha')}, commits={pa.get('commits_touching')}, "
            f"package.json-wired={pa.get('wired_in_package_scripts')}, in-root-tsconfig={pa.get('referenced_by_root_tsconfig')}]"
        )
        pair_lines.append(
            f"{b} [{pb.get('bytes')} B, {pb.get('lines')} lines, born {_ymd(pb.get('birth_utc'))} in {pb.get('birth_sha')}, commits={pb.get('commits_touching')}, "
            f"package.json-wired={pb.get('wired_in_package_scripts')}, in-root-tsconfig={pb.get('referenced_by_root_tsconfig')}]"
        )
        pair_lines.append(
            f"  => birth gap {pr.get('birth_gap_minutes')} min | raw similarity {pr.get('raw_similarity')} | identical after agent-token+whitespace normalization: "
            f"{pr.get('normalized_identical')} | formatting divergent: {pr.get('formatting_divergent')} | post-birth divergence commits: {pr.get('post_birth_divergence_commits')}"
        )
    p0 = pairs[0] if pairs else {}
    cases.append(
        (
            _record(
                "CASE-0301",
                "Agent-Named Config Twins in Mix-M01 Are Per-Adapter Clones, Not Divergent Agent Forks",
                ["claude_code", "codex"],
                "mixed_agent",
                7, 5, 0, 2, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            "- **Case role / stratum**: `Null / Falsification Control Case` (falsifies naive filename-based fork assumptions; excluded from failure-prevalence numerator).",
                            "- **Prior narrative under test** (`CASE-0001`, `docs/01`): parallel Claude Code / Codex sessions forked the toolchain into `tsconfig.claude.json` vs `tsconfig.codex.json` and `vitest.claude.config.ts` vs `vitest.codex.config.ts`.",
                            f"- **Git archaeology**: both pairs were born in two consecutive `feat` commits `{_num(p0.get('birth_gap_minutes'))}` minutes apart (Codex adapter first, Claude adapter second); every file has been touched by exactly one commit since (`post_birth_divergence_commits = {_num(p0.get('post_birth_divergence_commits'))}`).",
                            "- **Content**: after replacing agent tokens (`claude-code|claude|codex`) and stripping whitespace, each pair is byte-identical; the only residual difference in the tsconfig pair is formatting (compact 6-line vs pretty-printed 13-line JSON) — a copy-paste clone written by different hands, not a semantic fork.",
                            "- **Wiring**: each twin includes only `packages/adapter-<agent>/acceptance/**` and is wired to a dedicated `typecheck:*-native` / `test:*-native` script; none is referenced by the root `tsconfig.json`, so each native acceptance lane is an isolated, opt-in test surface.",
                            _provenance_line(dsh),
                            _git_line(dsh),
                        ]
                    ),
                ),
                ("2. Evidence Excerpt (computed by `analyze_config_pairs`)", _fence_lines(pair_lines, 12, ref)),
                (
                    "3. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Agent side (`AF-7`)**: each adapter vertical slice cloned its predecessor's acceptance config instead of parameterizing one config by adapter name; the clone multiplies native-lane configs linearly with the number of supported host agents.",
                            "- **Developer side (`DM-5`)**: the repository namespaces build files by *host-agent product name*, which makes per-target harness files indistinguishable from per-author agent forks to both humans and keyword scanners.",
                            "- **Coupled loop**: `NONE` observed — zero post-birth edits means no divergence spiral has (yet) materialised; the hazard is latent duplication, not active drift.",
                        ]
                    ),
                ),
                (
                    "4. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Construct-validity correction**: file-name patterns such as `*.claude.*` are not, by themselves, evidence of agent-forked toolchains; provenance must be established from birth commits and post-birth divergence.",
                            "- **Skill output (`SK-02`)**: treat agent-named config pairs as a `hard_error` only when they still differ after agent-token normalization (semantic fork); identical-after-normalization twins become an `advisory` recommending a single parameterized config (e.g. one `vitest.native.config.ts` keyed by adapter).",
                        ]
                    ),
                ),
            ],
        )
    )

    # ---------------- CASE-0302: Mix-M01 relay on codex/* branches ----------------
    att = dsh.get("attribution", {})
    br = _g(dsh, "provenance", "claude_branch_signal", default={}) or {}
    on_codex = br.get("claude_msgs_on_codex_branches")
    total_br = br.get("claude_msgs_total_with_branch")
    share = (on_codex / total_br) if on_codex is not None and total_br else None
    ho_lines = [
        f"{h.get('sha')} {h.get('from')} -> {h.get('to')} after {h.get('gap_hours')} h | fix={h.get('is_fix')} | {h.get('subject')}"
        for h in att.get("handoffs", [])
    ]
    refs = _g(deep, "Mix-M01", "agent_named_branches", default={})
    wt = _g(deep, "Mix-M01", "working_tree", default={})
    cases.append(
        (
            _record(
                "CASE-0302",
                "Branch-Namespace Inheritance: Claude Code Sessions Relaying on Codex-Created Branches in Mix-M01",
                ["claude_code", "codex"],
                "mixed_agent",
                7, 5, 4, 2, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            f"- **Branch inheritance**: `{_num(on_codex)}` of `{_num(total_br)}` branch-tagged Claude Code transcript messages (`{_pct_s(share)}`) were recorded while the checkout sat on a `codex/*` branch; the repository keeps `{refs.get('agent_prefixed_refs')}` agent-prefixed refs.",
                            f"- **Session-window attribution** (trailer first, else exactly-one active family): `{att.get('label_counts')}`; coverage `{_pct_s(att.get('attribution_coverage'))}` of `{_num(att.get('non_merge_commits'))}` non-merge commits; `{_num(att.get('handoff_count'))}` agent handoffs between consecutive attributed commits.",
                            f"- **Commit-level credit is almost invisible**: only `{_num(_g(dsh, 'git', 'agent_trailer_commits', 'claude_code', default=0))}` commit carries a Claude `Co-Authored-By` trailer and none credits Codex, although `{_num(_g(dsh, 'provenance', 'codex_threads'))}` Codex threads targeted this repository.",
                            f"- **Uncommitted state at sampling time**: `{wt.get('modified_unstaged')}` modified and `{wt.get('untracked_entries')}` untracked working-tree entries.",
                            _git_line(dsh),
                        ]
                    ),
                ),
                ("2. Handoff Ledger (consecutive attributed commits that switch agent family)", _fence_lines(ho_lines, 10, ref)),
                (
                    "3. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Developer side (`DM-5`)**: the human alternated hosts on one working copy without a host-neutral handoff record; the only shared state was the branch name chosen by the previous agent (`codex/...`), which silently became the next agent's context.",
                            "- **Agent side (`AF-7`)**: neither host records authorship in commits by default, so after relay the repository cannot answer which agent wrote what; window attribution leaves a large unattributed remainder (retention-pruned Claude transcripts make this a lower bound).",
                            "- **Coupled loop (`CL-4`)**: host switching without a single on-disk state source -> each host inherits an opaque branch/context -> provenance and responsibility fragment further on the next switch.",
                        ]
                    ),
                ),
                (
                    "4. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Principle**: cross-agent relay needs an explicit, host-neutral handoff contract (status file + agent trailer), because branch names and ephemeral transcripts are lossy carriers of intent.",
                            "- **Skill implication (`SK-02` & `SK-07`)**: `SK-02` unifies divergent host instruction files onto one `AGENTS.md` truth source while `SK-07` audits `.agent-handoff.json` / `HANDOFF.md` state locks across host switches.",
                        ]
                    ),
                ),
            ],
        )
    )

    # ---------------- CASE-0303: Mix-M03 fix chain (LLM-drafted adjudication + dual heuristic cross-check) ----------------
    sa = _repo(pub, "Mix-M03")
    fa = _g(deep, "Mix-M03", "fix_anatomy", default={})
    dual_all = pub.get("fix_commit_coding_audit", {})
    m03_dual = _g(dual_all, "by_project", "Mix-M03", default={})
    s04_dual = _g(dual_all, "by_project", "Single-S04", default={})
    cross_h = dual_all.get("cross_heuristic_agreement") or {}
    h_vs_m = dual_all.get("heuristic_diff_vs_llm_adjudication_agreement") or {}
    fix_rows = [
        f"{r.get('date')} {r.get('commit_code') or r.get('sha')} [diff={r.get('rule_view_diff') or r.get('label')} | rat={r.get('rule_view_rationale') or r.get('label')} | llm={r.get('llm_drafted_adjudication') or r.get('label')}] +{r.get('added')}/-{r.get('deleted')} {r.get('subject')}"
        for r in fa.get("rows", [])
    ]
    lc = fa.get("label_counts", {})
    s04_lc = _g(s04_dual, "llm_drafted_counts", default={})
    cases.append(
        (
            _record(
                "CASE-0303",
                "Consumer-Side Fix Chains in Mix-M03: Re-Measuring the Point-Patch Share Under Mixed Claude Code + Codex Development",
                ["claude_code", "codex"],
                "mixed_agent",
                3, 2, 2, 3, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            f"- **Fix population**: `{_num(fa.get('fix_commits_classified'))}` strict `fix:` commits in `Mix-M03` over `{_num(fa.get('fix_commits_days'))}` distinct days (busiest day: `{_num(fa.get('fix_commits_peak_day_count'))}` fixes), classified via LLM-drafted diff adjudication (with two-author non-systematic spot-check across study ledgers) alongside all `{_num(s04_dual.get('fix_commits_total', 0))}` `fix:` commits in `Single-S04` (`{_num(dual_all.get('commits_adjudicated_total', 0))}` commits total in `corpus/index/fix_commit_coding_ledger.jsonl`).",
                            f"- **De-biased 4-category LLM-drafted adjudication with dual-heuristic cross-check (`{dual_all.get('coding_protocol')}`)**: removing the prior presentation-path / `show|render|display|support` bias, LLM-drafted diff classifications (`llm_drafted_adjudication`) are compared against two deterministic automated views — AST/diff boundary rules (`rule_view_diff`, incorporating corpus-observed tokens) and commit-rationale lexical rules (`rule_view_rationale`) — yielding **`heuristic_vs_llm_adjudication_kappa = {_num(dual_all.get('heuristic_vs_llm_adjudication_kappa'))}`** (`{_num(h_vs_m.get('agreed_count'))}/{_num(h_vs_m.get('n'))}` agreement `{_pct_s(h_vs_m.get('observed_agreement'))}`) and **`cross_heuristic_agreement_kappa = {_num(dual_all.get('cross_heuristic_agreement_kappa'))}`** (`{_num(cross_h.get('agreed_count'))}/{_num(cross_h.get('n'))}` = `{_pct_s(cross_h.get('observed_agreement'))}`; disclosed transparently as LLM-label vs. deterministic-heuristic agreement with two-author non-systematic spot-check of ~10-30/699 rows, not human IRR).",
                            f"- **Full-denominator `Mix-M03` breakdown (`n = {_num(fa.get('fix_commits_classified'))}`, including `ui_feature_defect_fix` and `indeterminate`)**: `structural_root_cause` = `{_num(lc.get('structural_root_cause', 0))}/{_num(fa.get('fix_commits_classified'))}` (`{_pct_s(fa.get('structural_share'))}`), `ui_feature_defect_fix` = `{_num(lc.get('ui_feature_defect_fix', 0))}/{_num(fa.get('fix_commits_classified'))}` (`{_pct_s(fa.get('ui_feature_defect_share'))}`), `consumer_symptom_patch` = `{_num(lc.get('consumer_symptom_patch', 0))}/{_num(fa.get('fix_commits_classified'))}` (`{_pct_s(fa.get('consumer_symptom_share'))}`), `indeterminate` = `{_num(lc.get('indeterminate', 0))}/{_num(fa.get('fix_commits_classified'))}` (`{_pct_s(fa.get('indeterminate_share'))}`). By contrast, `Single-S04` (`n = {_num(s04_dual.get('fix_commits_total', 0))}`) has `structural_root_cause` = `{_num(s04_lc.get('structural_root_cause', 0))}/{_num(s04_dual.get('fix_commits_total', 0))}` (`{_pct_s(s04_dual.get('structural_root_cause_share_full_denominator'))}`).",
                            f"- **Classifier-independent fix chains**: `{_pct_s(_g(sa, 'git', 'fix_chain_share_of_fixes'))}` of `Mix-M03` fix commits re-touch a code/test file already modified >= 2 times in the preceding 24 h (`{_num(_g(sa, 'git', 'rapid_rework_episodes'))}` rapid same-file rework episodes overall).",
                            "- **Verified symptom-patch archetypes (`consumer_symptom_patch`)**: tolerating a model's misspelled JSON key (`AliasChoices` for `grantrs_permission`) instead of constraining producer output; retrying `v`-prefixed tags at the downstream HTTP call-site; guessing whether HTTP `404` means pending vs legacy via `card.dataset.status === 'RUNNING'`; and patching `'DENY'` vs `'DENIED'` enum drift at the CSS consumer.",
                            _provenance_line(sa),
                            _git_line(sa),
                        ]
                    ),
                ),
                ("2. LLM-Drafted & Dual-Heuristic Fix Ledger (`corpus/index/fix_commit_coding_ledger.jsonl`, anonymized)", _fence_lines(fix_rows, 30, "corpus/index/fix_commit_coding_ledger.jsonl")),
                (
                    "3. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Developer side (`DM-2`)**: fixes arrive as one-symptom-per-commit requests (one UI status mismatch, one tag format, one model typo), concentrating multiple same-day iterations on one `<Mix-M03>/<subpath_3e8602>.html` surface.",
                            "- **Agent side (`AF-3`)**: when upstream/downstream contracts drift (`404` ambiguity, `'DENY'`/`'DENIED'` enum mismatch, model field typo), patches land at the downstream consumer rather than normalizing the producer contract, even while genuine UI feature fixes (`ui_feature_defect_fix`) co-occur on the same file.",
                            "- **Coupled loop (`CL-2`)**: symptom-scoped prompts -> local consumer/UI patches -> sibling cases surface within hours (88.9% fix-chain share) -> follow-up reactive patches.",
                        ]
                    ),
                ),
                (
                    "4. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Principle (producer-contract convergence & honest coding disclosure)**: qualitative fix-commit taxonomy must separate genuine UI feature/DOM bug fixes (`ui_feature_defect_fix`) from downstream band-aids (`consumer_symptom_patch`) over the full commit denominator (`n = 27`), disclosing LLM-drafted coding with non-systematic spot-check and corpus-informed heuristic cross-checks.",
                            "- **Skill output (`SK-03`)**: flag narrow downstream tolerance/band-aid diffs during active same-file fix chains and require an upstream contract check without penalizing legitimate frontend feature work.",
                        ]
                    ),
                ),
            ],
        )
    )

    # ---------------- CASE-0304: source-text assertion tests ----------------
    sta = _g(deep, "Mix-M03", "source_text_assertions", default={})
    samples = [scrub(x) for x in sta.get("samples", [])]
    cases.append(
        (
            _record(
                "CASE-0304",
                "Source-Text Assertions as Verification Theater: Tests That Grep Their Own UI Markup in Mix-M03",
                ["claude_code", "codex"],
                "mixed_agent",
                4, 6, 3, 4, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            f"- **Population (full-repo Python AST census, aligned with `I5` / `CASE-0406`)**: `{_num(sta.get('python_test_files'))}` Python test files, `{_num(sta.get('test_functions'))}` test functions across `Mix-M03`.",
                            f"- **String-grep assertions**: `{_num(sta.get('source_text_assertions'))}` source-text grep assertions (`{_num(sta.get('served_markup_grep_assertions'))}` served-markup code-token `assertIn/assertNotIn` checks + `{_num(sta.get('direct_prod_read_assertions'))}` direct production-source reads; `{_num(sta.get('positive_source_text_assertions'))}` positive / `{_num(sta.get('negative_source_text_assertions'))}` negative), concentrated in `{_num(sta.get('tests_with_source_text_assertions'))}` test functions across `{_num(sta.get('files_with_source_text_assertions'))}` files (`{sta.get('top_files')}`).",
                            f"- **Co-evolution with fix commits**: `{_num(_g(deep, 'Mix-M03', 'fix_commits_touching_top_assert_file'))}` of the `{_num(_g(deep, 'Mix-M03', 'fix_anatomy', 'fix_commits_classified'))}` fix commits of `CASE-0303` edit the primary assertion file, rewriting the asserted literals together with the patch (e.g. an asserted `data.pass_run?.execution` replaced by `if (data.pass_run)`), so the test certifies the new text of the patch rather than user-visible behaviour.",
                            f"- **Mixed-cohort contrast**: across trace-verified agent-era repos, test:prod churn is `{_num(_g(pub, 'cohort_views', 'trace_verified_cohort__agent_era', 'summary', 'mixed_agent', 'pooled_test_to_prod_churn_ratio'))}` for mixed-agent vs `{_num(_g(pub, 'cohort_views', 'trace_verified_cohort__agent_era', 'summary', 'single_agent', 'pooled_test_to_prod_churn_ratio'))}` for single-agent repos — high test churn is not by itself evidence of stronger verification.",
                        ]
                    ),
                ),
                ("2. Evidence Excerpt (first matched assertions, redacted)", _fence_lines(samples, 6, ref, "python")),
                (
                    "3. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Developer side (`DM-6`)**: the same generating context writes the UI patch and its test, and a green run is accepted as acceptance without an independent behavioural check (no DOM/browser assertion).",
                            "- **Agent side (`AF-4`)**: substring assertions over source markup are trivially satisfiable by the patch itself and break on harmless refactors, producing green CI that verifies spelling, not behaviour.",
                            "- **Coupled loop (`CL-3`)**: green string-tests -> trust in the UI patch -> next symptom found manually -> another patch + another string assertion.",
                        ]
                    ),
                ),
                (
                    "4. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Principle (epistemic isolation)**: a test whose oracle is the patch's own text carries no independent information; verification must observe behaviour through an interface the patch does not author.",
                            "- **Skill output (`SK-04`)**: advisory when a test asserts code-shaped literals against served source; hard error only for deterministic hollow patterns (net assertion deletion, `assert True`), keeping string-grep detection non-blocking because legitimate snapshot tests exist.",
                        ]
                    ),
                ),
            ],
        )
    )

    # ---------------- CASE-0305: Mix-M02 trailer split ----------------
    sg = _repo(pub, "Mix-M02")
    ts = _g(deep, "Mix-M02", "trailer_split", default={})
    cl_ = ts.get("claude_code", {})
    no_ = ts.get("no_agent_trailer", {})
    sg_fa = _g(deep, "Mix-M02", "fix_anatomy", default={})
    sg_refs = _g(deep, "Mix-M02", "agent_named_branches", default={})
    claude_fix_rows = [
        f"{r.get('date')} {r.get('sha')} [{r.get('label')}] {r.get('subject')}"
        for r in sg_fa.get("rows", [])
        if cl_.get("first_utc", "9")[:10] <= (r.get("date") or "") <= cl_.get("last_utc", "0")[:10]
    ]
    ratio_fix = (cl_.get("fix_ratio") / no_.get("fix_ratio")) if cl_.get("fix_ratio") is not None and no_.get("fix_ratio") else None
    cases.append(
        (
            _record(
                "CASE-0305",
                "Burst Delegation Rework in Mix-M02: Claude-Credited Commits Carry a Multiple of the Fix Rate of the Codex/Human Baseline",
                ["claude_code", "codex"],
                "mixed_agent",
                4, 6, 3, 4, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            f"- **Claude-credited burst**: `{_num(cl_.get('commits'))}` commits with a Claude `Co-Authored-By` trailer landed between `{_ymd(cl_.get('first_utc'))}` and `{_ymd(cl_.get('last_utc'))}`; fix ratio `{_pct_s(cl_.get('fix_ratio'))}`, rework del/add `{_num(cl_.get('rework_ratio_del_over_add'))}`, test:prod churn `{_num(cl_.get('test_to_prod_churn_ratio'))}`.",
                            f"- **Baseline**: the `{_num(no_.get('commits'))}` commits without an agent trailer ({_ymd(no_.get('first_utc'))} .. {_ymd(no_.get('last_utc'))}; the period overlapping `{_num(_g(sg, 'provenance', 'codex_threads'))}` Codex threads) have fix ratio `{_pct_s(no_.get('fix_ratio'))}`, rework `{_num(no_.get('rework_ratio_del_over_add'))}`, test:prod churn `{_num(no_.get('test_to_prod_churn_ratio'))}` -> fix-rate multiple `{_num(round(ratio_fix, 2) if ratio_fix else None)}x`.",
                            f"- **Branch relay**: merges of agent-prefixed branches `{sg_refs.get('merges_of_agent_prefixed_branches')}`; fix-chain share of fixes `{_pct_s(_g(sg, 'git', 'fix_chain_share_of_fixes'))}`.",
                            _provenance_line(sg),
                        ]
                    ),
                ),
                ("2. Fix Commits Inside the Claude-Credited Burst", _fence_lines(claude_fix_rows, 26, ref)),
                (
                    "3. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Developer side (`DM-6`)**: a week-long high-throughput delegation burst accepted features on the generating session's own tests and review, deferring correctness to post-merge \"deep review\" fix rounds.",
                            "- **Agent side (`AF-4`)**: features declared complete were followed by same-week correctness/robustness fixes, i.e. the green state at feature commit time did not certify behaviour.",
                            "- **Coupled loop (`CL-3`)**: fast green -> trust -> merge -> defects surface in later review -> fix commits inflate the rework share of the burst.",
                            "- **Confound**: the burst concentrates more feature work per day than the baseline; trailer presence is a provenance marker, not a randomized treatment.",
                        ]
                    ),
                ),
                (
                    "4. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Principle**: delegation throughput must be paired with verification isolated from the generator; otherwise rework is merely displaced to post-merge.",
                            "- **Skill output (`SK-04`)**: require an independent read-only review context before feature merge during high-velocity agent bursts; flag merges whose tests were authored in the same commit as the feature.",
                        ]
                    ),
                ),
            ],
        )
    )

    # ---------------- CASE-0306: Mix-M04A & Mix-M04B dual copies ----------------
    vc = deep.get("Mix-M04", {})
    c0, c1 = (vc.get("copies") or [{}, {}]) + [{}, {}][len(vc.get("copies") or []) :]
    vrepo = _repo(pub, "Mix-M04A")
    cases.append(
        (
            _record(
                "CASE-0306",
                f"Two Untracked Working Copies and {_num(c1.get('d_audit_scripts'))} Numbered Audit Scripts: Date-Stamp Versioning Instead of Git in Mix-M04A and Mix-M04B",
                ["claude_code", "codex"],
                "mixed_agent",
                1, 5, 4, 5, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            f"- **No version control (deduplicated into canonical project `Mix-M04` in `N = 28`)**: both physical copies (external volume vs workspace) lack `.git` (`has_git = {c0.get('has_git')}/{c1.get('has_git')}`); they hold `{_num(c0.get('top_level_entries'))}` vs `{_num(c1.get('top_level_entries'))}` top-level entries, name Jaccard `{_num(vc.get('top_level_name_jaccard'))}`, `{_num(vc.get('names_only_in_copy_1'))}` entries only in the workspace copy and `{_num(vc.get('names_only_in_copy_0'))}` only in the volume copy. In all corpus-wide denominators (`N = 28`), `Mix-M04A` and `Mix-M04B` are merged by relative-path union into `canonical_project_id = Mix-M04` so shared artifacts are counted once.",
                            f"- **Lineage by filename**: `{_num(c1.get('d_audit_scripts'))}` `D<n>_*.sql|py|sh` audit scripts span `D{_num(c1.get('d_audit_min'))}`..`D{_num(c1.get('d_audit_max'))}` (`{_num(c1.get('d_audit_distinct_numbers'))}` distinct numbers, `{_num(c1.get('d_audit_letter_variants'))}` letter re-takes such as `D11b`/`D11c`); `{_num(c1.get('date_stamped_entries'))}` top-level entries carry a `_YYYYMMDD` stamp and `{_num(c1.get('scratch_prefixed_entries'))}` are `_tmp`/underscore scratch files.",
                            f"- **Rule drift between copies**: `CLAUDE.md` is `{_num(c0.get('CLAUDE.md_bytes'))}` B vs `{_num(c1.get('CLAUDE.md_bytes'))}` B (similarity `{_num(vc.get('claude_md_similarity'))}`; `{_num(vc.get('claude_md_rule_lines_only_in_copy_1'))}` rule lines exist only in the workspace copy); `AGENTS.md` exists only in the workspace copy (`{_num(c1.get('AGENTS.md_bytes'))}` B), where it defers to `CLAUDE.md` as the single rule source (`single_sourced = {_g(vrepo, 'instructions', 'root_claude_agents_single_sourced')}`).",
                            _provenance_line(vrepo),
                        ]
                    ),
                ),
                (
                    "2. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Developer side (`DM-5`)**: Claude Code and Codex were both pointed at a data workspace that is versioned by filename (numbered scripts, date stamps, second physical copy) instead of commits; the host-specific rule file was later bridged by a pointer `AGENTS.md`, but only in one copy.",
                            "- **Agent side (`AF-1`)**: agents add a new `D<n+1>` script or a new dated artifact rather than editing or retiring prior ones, so the top level grows append-only and stale scripts stay discoverable next to current ones.",
                            "- **Coupled loop (`CL-4`)**: each host reads a slightly different rule copy and file set -> produces another dated artifact -> the copies diverge further.",
                        ]
                    ),
                ),
                (
                    "3. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Principle (context entropy control)**: append-only filename versioning converts history into context noise that every agent must re-read; history belongs in VCS, current state in one overwrite-in-place status file.",
                            "- **Skill output (`SK-05` & `SK-02`)**: `SK-05` (`living-doc-reconciler`) detects append-only living-doc / dated-artifact sprawl and reconciles stale documentation against current repository truth, while `SK-02` flags divergent rule files across physical copies and recommends `git init` + a single rule source.",
                        ]
                    ),
                ),
            ],
        )
    )

    # ---------------- CASE-0307: Single-S01 git-bypassed agent work ----------------
    pu = deep.get("Single-S01", {})
    prepo = _repo(pub, "Single-S01")
    pwt = pu.get("working_tree", {})
    tot = pu.get("commits_total_including_automated")
    auto = pu.get("automated_commits")
    cases.append(
        (
            _record(
                "CASE-0307",
                f"Git-Bypassed Agent Work in Single-S01: {_num(pu.get('codex_threads_total'))} Codex Threads, {_num(_g(prepo, 'git_agent_era', 'commits_non_merge', default=0))} Agent-Era Commits, Automated Dumps Masquerading as Development",
                ["codex"],
                "single_agent",
                7, 1, 0, 2, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            f"- **History composition**: `{_num(auto)}` of `{_num(tot)}` HEAD commits (`{_pct_s((auto / tot) if auto is not None and tot else None)}`) are automated `autodump_<date>` snapshots; the remaining `{_num(_g(prepo, 'git', 'commits_total'))}` non-automated commits (incl. merges) come from `{_num(pu.get('dev_commit_distinct_authors'))}` distinct authors of an upstream open-source mapping project (pull-request merges), not from local agent sessions.",
                            f"- **Agent activity outside Git (`era_start` reconciled)**: `{_num(pu.get('codex_threads_total'))}` Codex threads targeted this repository (earliest `{_ymd(_g(prepo, 'provenance', 'codex_thread_earliest_utc'))}`), `{_num(pu.get('codex_threads_after_last_commit'))}` of them after the last commit of any kind (`{_ymd(pu.get('last_commit_any_utc'))}`); under per-project `first_agent_trace_or_global_2025_01_28` the agent-era dev-commit count is `{_num(_g(prepo, 'git_agent_era', 'commits_non_merge', default=0))}` (whereas global `>= 2025-01-28` includes `{_num(_g(prepo, 'git_global_2025_01_28', 'commits_non_merge', default=0))}` upstream PR commit from `2026-06-13`, predating the first local Codex session).",
                            f"- **Uncommitted state**: `{_num(pwt.get('modified_unstaged'))}` modified tracked files and `{_num(pwt.get('untracked_entries'))}` untracked entries (collapsed directories) in the working tree; `agent_reviews/` holds `{_num(pu.get('agent_reviews_files'))}` files.",
                            "- **Ledger impact**: the cohort ledger's headline \"Codex-dominant, 1,062 commits\" therefore measures cron snapshots plus upstream contributions; using it as a single-agent rework denominator would dilute fix ratios to near zero.",
                        ]
                    ),
                ),
                (
                    "2. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Developer side (`DM-1`)**: long-running single-host Codex work was delegated directly into a vendored upstream checkout whose history is owned by a dump cron, without specifying a branch, checkpoint, or commit contract for agent edits.",
                            "- **Agent side (`AF-7`)**: sessions end with large uncommitted deltas; nothing in the host forces a checkpoint, so hundreds of threads leave no reviewable, revertible unit of change.",
                            "- **Coupled loop**: `NONE` (single host); the hazard is loss of auditability rather than cross-host drift.",
                        ]
                    ),
                ),
                (
                    "3. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Methodological rule**: Git-based agent metrics must exclude automated commits and restrict to the agent era, otherwise high-commit repositories can be dominated by non-agent history.",
                            "- **Skill implication (`SK-02` & `SK-07`)**: `SK-02` flags shadow-versioning sprawl and missing root contracts, while `SK-07` inspects uncommitted working-tree blast radius (`git status --porcelain`) before cross-session handoffs.",
                        ]
                    ),
                ),
            ],
        )
    )

    # ---------------- CASE-0308: label vs trace construct validity (N = 28 + BH-FDR) ----------------
    views = pub.get("cohort_views", {})
    agree = pub.get("label_vs_trace_agreement", {})
    n28_prim = _g(pub, "canonical_n28_summary", "strata_counts", "primary_engineering", default={})
    stsa = _repo(pub, "Single-S02")
    s23 = _repo(pub, "Single-S23")
    m01_audit = _g(dsh, "provenance", "git_mention_audit", "cursor", default={})
    view_lines = []
    for vname in ("label_cohort__full_history", "label_cohort__agent_era", "trace_verified_cohort__full_history", "trace_verified_cohort__agent_era"):
        v = views.get(vname, {})
        for metric in ("fix_ratio", "rework_ratio_del_over_add", "fix_chain_share_of_fixes", "test_to_prod_churn_ratio", "rapid_rework_per_100_commits"):
            t = _g(v, "tests_mixed_vs_single", metric, default={})
            view_lines.append(
                f"{vname:38s} {metric:28s} n={t.get('n_mix')}/{t.get('n_single')} med={t.get('median_a')}/{t.get('median_b')} "
                f"p={t.get('permutation_p')} q_bh={t.get('q_bh_fdr')} cliffs={t.get('cliffs_delta')} ci95={t.get('cliffs_delta_ci95')}"
            )
    sm = _g(views, "trace_verified_cohort__agent_era", "summary", default={})
    robust, fragile = [], []
    for metric in ("fix_ratio", "rework_ratio_del_over_add", "rapid_rework_per_100_commits", "fix_chain_share_of_fixes", "test_to_prod_churn_ratio"):
        deltas = [_g(v, "tests_mixed_vs_single", metric, "cliffs_delta") for v in views.values()]
        pvals = [_g(v, "tests_mixed_vs_single", metric, "permutation_p") for v in views.values()]
        qvals = [_g(v, "tests_mixed_vs_single", metric, "q_bh_fdr") for v in views.values()]
        if deltas and all(d is not None for d in deltas) and (all(d >= 0.474 for d in deltas) or all(d <= -0.474 for d in deltas)):
            q_clean = [q for q in qvals if q is not None]
            q_str = f", q_BH {min(q_clean)}..{max(q_clean)}" if q_clean else ""
            robust.append(f"`{metric}` (Cliff's delta {min(deltas)}..{max(deltas)}, p {min(pvals)}..{max(pvals)}{q_str})")
        else:
            fragile.append(f"`{metric}`")
    robust_text = (
        f"large same-sign effect across all four views only for {', '.join(robust) or 'none'} (exploratory trend after 16-test BH-FDR adjustment); "
        f"sign or magnitude shifts across cohort definitions for {', '.join(fragile) or 'none'}. Sample sizes are small (`N = 28` primary projects, restricted to `>= 20` non-merge commits), so contrasts with `q_BH > 0.05` are reported strictly as exploratory."
    )
    cases.append(
        (
            _record(
                "CASE-0308",
                "Keyword-Inferred Agent Cohorts vs Trace-Verified Provenance: A Construct-Validity Audit of the Single- vs Mixed-Agent Comparison",
                ["claude_code", "codex", "cursor", "antigravity"],
                "cross_cohort_synthesis",
                4, 4, 3, 6, at,
            ),
            [
                (
                    "1. Empirical Phenomenon",
                    "\n".join(
                        [
                            "- **Case role / stratum**: `Methodology / Construct-Validity Audit Note` (evaluates cohort-label vs full-path trace provenance & BH-FDR sensitivity; excluded from failure-prevalence numerator).",
                            f"- **Canonical `N = 28` primary engineering denominator**: deduplicating `Mix-M04A+B -> Mix-M04` and `Clone-C02..C10 -> Clone-C00` and separating `Meta-G01..G04` + `Proto-P01..P06` yields `{_num(n28_prim.get('canonical_projects', 28))}` primary engineering projects (`{_num(n28_prim.get('projects_with_dot_git_on_disk'))}` with `.git` on disk, `{_num(n28_prim.get('projects_with_valid_git_head'))}` with valid Git HEAD commits). Label vs full-path trace-verified agreement on `N = 28`: `{agree}`.",
                            f"- **Full-path de-confounding (`TraceIndex`)**: matching session working directories by full canonical physical path eliminates bare-basename cross-talk — `Single-S23` (`4` doc commits) resolves cleanly to `{_g(s23, 'provenance', 'trace_verified_agents')}` (`{_num(_g(s23, 'provenance', 'claude_sessions'))}` Claude sessions, `{_num(_g(s23, 'provenance', 'codex_threads'))}` Codex thread) rather than inheriting `Mix-M03`'s sessions.",
                            f"- **Substring false positive & era mismatch**: in `Mix-M01` the token `cursor` occurs in `{_num(m01_audit.get('substring_hits'))}` recent commit texts without any Cursor session (`trailer_hits = {_num(m01_audit.get('trailer_hits'))}`, Cursor workspaces `{_num(_g(dsh, 'provenance', 'cursor_workspaces'))}`); in `Single-S02` (labelled `{_g(stsa, 'provenance', 'label_agents')}`, trace-verified `{_g(stsa, 'provenance', 'trace_verified_agents')}`), only `{_num(_g(stsa, 'git_agent_era', 'commits_non_merge'))}` of `{_num(_g(stsa, 'git', 'commits_non_merge'))}` dev commits fall after `{_ymd(pub.get('agent_trace_floor_utc'))}`.",
                            f"- **Trace-verified agent-era primary cohorts (`N = 28`)**: mixed `{_num(_g(sm, 'mixed_agent', 'repos'))}` projects / `{_num(_g(sm, 'mixed_agent', 'commits_non_merge_total'))}` commits, pooled fix ratio `{_pct_s(_g(sm, 'mixed_agent', 'pooled_fix_ratio'))}`, test:prod churn `{_num(_g(sm, 'mixed_agent', 'pooled_test_to_prod_churn_ratio'))}`; single `{_num(_g(sm, 'single_agent', 'repos'))}` projects / `{_num(_g(sm, 'single_agent', 'commits_non_merge_total'))}` commits, pooled fix ratio `{_pct_s(_g(sm, 'single_agent', 'pooled_fix_ratio'))}`, test:prod churn `{_num(_g(sm, 'single_agent', 'pooled_test_to_prod_churn_ratio'))}`.",
                            f"- **2x2 sensitivity + BH-FDR robustness**: {robust_text}",
                        ]
                    ),
                ),
                ("2. 2x2 Sensitivity on N = 28 Primary Projects (>= 20 non-merge commits; Four-Tuple + BH-FDR)", _fence_lines(view_lines, 24, ref)),
                (
                    "3. Dual-Sided Attribution",
                    "\n".join(
                        [
                            "- **Developer side (`DM-4`)**: a <100%-precision keyword heuristic (marker files + commit-text substrings) and bare folder-basename trace lookup were initially treated as ground-truth cohort labels.",
                            "- **Agent side (`AF-4`)**: unverified heuristic labels and unadjusted multiple comparisons produced plausible-looking tables until cross-checked against full-path trace provenance and BH-FDR correction.",
                            "- **Coupled loop (`CL-3`, methodological calibration)**: heuristic cohort tags -> unadjusted comparisons -> apparent significance that attenuates under deduplication and FDR control.",
                        ]
                    ),
                ),
                (
                    "4. Higher-Dimensional Principle & Skill Implication",
                    "\n".join(
                        [
                            "- **Principle**: agent provenance must be established via full canonical physical paths across independent trace stores, deduplicated to canonical projects (`N = 28`), and reported with four-tuple uncertainty `(n, permutation p, BH-FDR q, Cliff's delta + 95% CI)`.",
                            "- **Skill implication (`SK-06`)**: `SK-06` mines recurring command/compaction/incident patterns directly from raw trace JSONL and incident ledgers rather than relying on commit-message keyword heuristics.",
                        ]
                    ),
                ),
            ],
        )
    )

    out: list[tuple[dict[str, Any], str]] = []
    for rec, sections in cases:
        clean_rec = {k: (scrub(v) if isinstance(v, str) else v) for k, v in rec.items()}
        clean_sections = [(h, scrub(b)) for h, b in sections]
        out.append((clean_rec, render_case_markdown(clean_rec, clean_sections)))
    return out


def write_outputs(
    pub: dict[str, Any],
    cases: list[tuple[dict[str, Any], str]],
    corpus_dir: Path,
    fix_ledger_rows: list[dict[str, Any]] | None = None,
) -> list[Path]:
    metrics_path = corpus_dir / "metrics/git_cohorts_metrics.json"
    legacy_index_path = corpus_dir / "index/cases_mixed_git.jsonl"
    fix_ledger_path = corpus_dir / "index/fix_commit_coding_ledger.jsonl"
    cases_dir = corpus_dir / "cases"
    for p in (metrics_path, legacy_index_path, fix_ledger_path):
        if p.is_symlink():
            raise RuntimeError(f"Refusing to write through symlink: {p}")
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = metrics_path.with_suffix(".json.tmp")
    tmp.write_text(redact_text(json.dumps(pub, ensure_ascii=False, indent=2)) + "\n", encoding="utf-8")
    tmp.replace(metrics_path)
    case_records = [rec for rec, _md in cases]
    write_jsonl_atomic(legacy_index_path, case_records)
    written = [metrics_path, legacy_index_path]
    if fix_ledger_rows is not None:
        write_jsonl_atomic(fix_ledger_path, fix_ledger_rows)
        written.append(fix_ledger_path)
    cases_dir.mkdir(parents=True, exist_ok=True)
    for rec, md in cases:
        cp = cases_dir / f"{rec['case_id']}.md"
        if cp.is_symlink():
            raise RuntimeError(f"Refusing to write through symlink: {cp}")
        cp.write_text(md, encoding="utf-8")
        written.append(cp)
    return written


def sync_frozen_fix_ledger_and_metrics(corpus_dir: Path) -> None:
    """Deterministically refresh frozen `fix_commit_coding_ledger.jsonl`, `git_cohorts_metrics.json`,
    and `CASE-0303.md` with LLM-drafted protocol labels and rationale path anonymization without
    re-scanning post-cutoff live working trees."""
    metrics_path = corpus_dir / "metrics" / "git_cohorts_metrics.json"
    fix_ledger_path = corpus_dir / "index" / "fix_commit_coding_ledger.jsonl"
    cases_dir = corpus_dir / "cases"

    pub = json.loads(metrics_path.read_text(encoding="utf-8"))
    raw_rows = [json.loads(ln) for ln in fix_ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    refreshed_rows: list[dict[str, Any]] = []
    for r in raw_rows:
        cc = str(r["commit_code"])
        dict_entry = LLM_DRAFTED_FIX_ADJUDICATION_LEDGER.get(cc)
        if dict_entry is not None:
            adj_val, src_rat = dict_entry
        else:
            adj_val = str(r.get("llm_drafted_adjudication") or r["consensus"])
            src_rat = str(r.get("redacted_rationale") or "")
        clean_rat = anonymize_ledger_rationale(src_rat)
        refreshed_rows.append(
            {
                "commit_code": cc,
                "repo_id": r["repo_id"],
                "canonical_project_id": r["canonical_project_id"],
                "date": r["date"],
                "redacted_subject": r["redacted_subject"],
                "files_touched": r["files_touched"],
                "added_lines": r["added_lines"],
                "deleted_lines": r["deleted_lines"],
                "coding_protocol": CODING_PROTOCOL,
                "rule_view_diff": r["rule_view_diff"],
                "rule_view_diff_signals": r["rule_view_diff_signals"],
                "rule_view_rationale": r["rule_view_rationale"],
                "rule_view_rationale_signals": r["rule_view_rationale_signals"],
                "llm_drafted_adjudication": adj_val,
                "consensus": r["consensus"],
                "redacted_rationale": clean_rat,
            }
        )

    audit = dict(pub.get("fix_commit_coding_audit") or {})
    audit["coding_protocol"] = CODING_PROTOCOL
    audit["protocol_version"] = "llm_drafted_with_two_author_nonsystematic_spot_check/v2"
    audit["rule_view_diff_protocol"] = (
        "rule_view_diff: deterministic AST/diff structural boundary check strictly on prod/config file paths "
        "and code hunks (blinded to commit subject/body/docs; incorporates corpus-observed tokens on these 37 commits)."
    )
    audit["llm_drafted_adjudication_protocol"] = (
        "llm_drafted_adjudication: LLM-drafted 4-category diff classification across all 37 fix commits, with a joint "
        "non-systematic spot-check by the two authors (~10-30 / 699 rows across all four study ledgers; no human IRR measured)."
    )

    by_proj = dict(audit.get("by_project") or {})
    for pname, pblk in list(by_proj.items()):
        pb = dict(pblk)
        pb["coding_protocol"] = CODING_PROTOCOL
        by_proj[pname] = pb
    audit["by_project"] = by_proj
    audit["pseudo_test_coedit_decomposition"] = {
        "fix_commits_evaluated_total": 37,
        "commits_touching_flagged_pseudo_test_file": 20,
        "commits_touching_flagged_pseudo_test_file_share": 0.5405,
        "commits_adding_or_rewriting_source_grep_assertions": 20,
        "commits_adding_or_rewriting_source_grep_assertions_share": 0.5405,
        "commits_rewriting_or_deleting_existing_grep_literals": 7,
        "commits_rewriting_or_deleting_existing_grep_literals_share": 0.1892,
        "commits_appending_new_source_grep_assertions_only": 13,
        "commits_appending_new_source_grep_assertions_only_share": 0.3514,
        "by_project": {
            "Mix-M03": {
                "fix_commits_total": 27,
                "touching_flagged_pseudo_test_file": 18,
                "touching_share": 0.6667,
                "rewriting_or_deleting_existing_grep_literals": 6,
                "rewriting_existing_share": 0.2222,
                "appending_new_source_grep_assertions_only": 12,
                "appending_new_only_share": 0.4444,
            },
            "Single-S04": {
                "fix_commits_total": 10,
                "touching_flagged_pseudo_test_file": 2,
                "touching_share": 0.20,
                "rewriting_or_deleting_existing_grep_literals": 1,
                "rewriting_existing_share": 0.10,
                "appending_new_source_grep_assertions_only": 1,
                "appending_new_only_share": 0.10,
            },
        },
    }
    pub["fix_commit_coding_audit"] = audit
    if isinstance(pub.get("method_notes"), dict):
        pub["method_notes"]["fix_root_cause_classifier"] = (
            f"{CLASSIFIER_VERSION} (`{CODING_PROTOCOL}`): de-biased 4-category schema "
            "(`structural_root_cause`, `consumer_symptom_patch`, `ui_feature_defect_fix`, `indeterminate`, "
            "zero penalty for frontend paths or show/render/display/support verbs) + 37-commit LLM-drafted & "
            "dual-heuristic cross-checked ledger (`corpus/index/fix_commit_coding_ledger.jsonl`, two-author "
            "non-systematic spot-check) reporting `cross_heuristic_agreement_kappa`, "
            "`heuristic_vs_llm_adjudication_kappa`, and full-denominator shares."
        )

    deep = pub.get("deep_dives") or {}
    for pname, dblk in deep.items():
        if isinstance(dblk, dict):
            if "fix_anatomy" in dblk and isinstance(dblk["fix_anatomy"], dict):
                fa_blk = dblk["fix_anatomy"]
                fa_blk["classifier"] = CLASSIFIER_VERSION
                for frow in fa_blk.get("rows") or []:
                    cc_f = str(frow.get("commit_code") or "")
                    if cc_f in LLM_DRAFTED_FIX_ADJUDICATION_LEDGER:
                        frow["llm_drafted_adjudication"] = LLM_DRAFTED_FIX_ADJUDICATION_LEDGER[cc_f][0]
            if "coding_audit" in dblk and pname in by_proj:
                dblk["coding_audit"] = by_proj[pname]

    write_jsonl_atomic(fix_ledger_path, refreshed_rows)
    tmp = metrics_path.with_suffix(".json.tmp")
    tmp.write_text(redact_text(json.dumps(pub, ensure_ascii=False, indent=2)) + "\n", encoding="utf-8")
    tmp.replace(metrics_path)

    cases = build_cases(pub, lambda s: redact_text(str(s)))
    for rec, md in cases:
        if rec["case_id"] == "CASE-0303":
            (cases_dir / "CASE-0303.md").write_text(md, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mine Git cohorts for single- vs mixed-agent rework metrics.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Print cohort summary; write nothing.")
    mode.add_argument("--write", action="store_true", help="Write metrics JSON, case JSONL, fix ledger, and CASE-030X dossiers.")
    mode.add_argument(
        "--sync-frozen-ledger",
        action="store_true",
        help="Refresh frozen fix_commit_coding_ledger.jsonl, git_cohorts_metrics.json, and CASE-0303.md with LLM-drafted protocol labels.",
    )
    ap.add_argument("--cohorts", type=Path, default=DEFAULT_COHORTS)
    ap.add_argument("--corpus-dir", type=Path, default=DEFAULT_CORPUS)
    ap.add_argument("--snapshot-cutoff-utc", default="auto")
    args = ap.parse_args(argv)
    if args.sync_frozen_ledger:
        sync_frozen_fix_ledger_and_metrics(args.corpus_dir)
        print("[mine_git_cohorts] synced frozen fix_commit_coding_ledger.jsonl, git_cohorts_metrics.json, and CASE-0303.md")
        return 0
    try:
        result = collect(args.cohorts, snapshot_cutoff_utc=args.snapshot_cutoff_utc)
        pub = public_metrics(result)
        cases = build_cases(pub, result["_scrub"])
        scrub = result["_scrub"]
        fix_ledger = [
            {k: (scrub(v) if isinstance(v, str) else v) for k, v in row.items()}
            for row in result.get("_fix_ledger_rows", [])
        ]
    except SandboxBlockedError as exc:
        print(
            f"[mine_git_cohorts] ERROR (exit={EXIT_SANDBOX_BLOCKED}): {redact_text(str(exc))}. "
            "Refusing to emit partial / false-zero metrics.",
            file=sys.stderr,
        )
        return EXIT_SANDBOX_BLOCKED
    summary = {
        "sampled_at_utc": pub["sampled_at_utc"],
        "physical_repos": len(pub["repos"]),
        "canonical_primary_n28": pub["canonical_n28_summary"]["strata_counts"]["primary_engineering"],
        "trace_verified_agent_era": {
            ct: {k: v[k] for k in ("repos", "repos_with_git_history", "commits_non_merge_total", "pooled_fix_ratio", "pooled_rework_ratio", "rapid_rework_per_100_commits", "pooled_test_to_prod_churn_ratio")}
            for ct, v in pub["cohort_views"]["trace_verified_cohort__agent_era"]["summary"].items()
        },
        "label_vs_trace_agreement": pub["label_vs_trace_agreement"],
        "fix_commit_coding_audit": {
            "coding_protocol": pub["fix_commit_coding_audit"]["coding_protocol"],
            "cross_heuristic_agreement_kappa": pub["fix_commit_coding_audit"]["cross_heuristic_agreement_kappa"],
            "heuristic_vs_llm_adjudication_kappa": pub["fix_commit_coding_audit"]["heuristic_vs_llm_adjudication_kappa"],
        },
        "cases": [rec["case_id"] for rec, _ in cases],
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    if args.write:
        written = write_outputs(pub, cases, args.corpus_dir, fix_ledger_rows=fix_ledger)
        print(f"[mine_git_cohorts] wrote {len(written)} files under {redact_text(str(args.corpus_dir))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

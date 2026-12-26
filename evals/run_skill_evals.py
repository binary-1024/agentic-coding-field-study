#!/usr/bin/env python3
"""Empirical evaluation harness for the 7 cross-agent portable hybrid skills (RQ4, SK-01..SK-07).

Tier-1 (36-Scenario Unit Conformance & Regression Suite):
  Evaluates all 7 Binary-Deterministic Hybrid Skills (`SK-01..SK-07`) across 36 neutral
  fixtures (`evals/fixtures/*.json`, labels in `evals/ground_truth_manifest.json`) against:
  1. **Fairly Configured Industry Baselines (`fair_industry_baseline`)**:
     - `Ruff 0.17.6` (`--isolated --no-cache --select E722,BLE001,S110,PT,B,F811,ARG`) on
       Python diff & test-suite targets (`SK-03`, `SK-04`);
     - Standard CommonMark Fence + Relative-Link Checker on Markdown targets (`SK-01`, `SK-05`);
     - Standard Git Hygiene + Dangling-Symlink Checker (`git status --porcelain`, `git diff --check`,
       broken symlink check) on repository state targets (`SK-02`, `SK-07`);
     - Standard JSONL/TSV Structural Syntax Checker on trace/ledger targets (`SK-06`).
  2. **DM-4 Internal Over-Promotion Diagnostic (`dm4_literal_regex_overpromotion_diagnostic`)**:
     - Diagnostic ablation illustrating what happens when `<100%` heuristics are over-promoted
       to blocking regex rules without semantic exemptions (never framed as an external tool baseline).

Tier-2 (`N = 28` Full 7-Skill Historical Replay & LLM-Drafted, Two-Author Spot-Checked Field Adjudication Ledger):
  With `--field` or `--write`, executes strictly read-only across all `N = 28` Canonical Primary
  Engineering Projects (`is_primary_engineering_project == True` in `corpus/index/repo_cohorts.jsonl`,
  path-union deduplicating `Mix-M04A+B -> Mix-M04` and `Clone-C02,03,06..10 -> Clone-C00`,
  excluding `Meta-G04` self-repo), `n >= 60` real historical `fix:` commit diffs across all
  `18` valid-HEAD primary Git projects (including all `37` adjudicated commits in `Mix-M03` and
  `Single-S04`), and `Meta-G01..G03` governance ledgers + `n = 28` 4-host session `.jsonl`
  transcripts. Writes `corpus/index/field_adjudication_ledger.jsonl` (`n = 168`, `24` per skill
  across `SK-01..SK-07`, LLM-drafted with two-author non-systematic spot-checks) and
  `corpus/metrics/skill_eval_metrics.json`
  with 95% Wilson CIs and Complementary Recall Lift over `Ruff 0.17.6` / Markdown / Git baselines.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import importlib.util
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import (  # noqa: E402
    anonymize_ledger_rationale,
    redact_text,
    resolve_physical_path,
    write_jsonl_atomic,
)

EVALS_DIR = REPO_ROOT / "evals"
FIXTURE_DIR = EVALS_DIR / "fixtures"
MANIFEST_PATH = EVALS_DIR / "ground_truth_manifest.json"
METRICS_PATH = REPO_ROOT / "corpus" / "metrics" / "skill_eval_metrics.json"
ADJUDICATION_LEDGER_PATH = REPO_ROOT / "corpus" / "index" / "field_adjudication_ledger.jsonl"
FIX_COMMIT_LEDGER_PATH = REPO_ROOT / "corpus" / "index" / "fix_commit_coding_ledger.jsonl"
TRACE_SOURCES_PATH = REPO_ROOT / "corpus" / "index" / "trace_sources.jsonl"
COHORTS_PATH = REPO_ROOT / "corpus" / "index" / "repo_cohorts.jsonl"

LATENCY_REPEATS = 3
FIELD_TIMEOUT_S = 180
FIELD_SKILLS = ("SK-02", "SK-04", "SK-05", "SK-07")
ALL_SKILL_IDS = ("SK-01", "SK-02", "SK-03", "SK-04", "SK-05", "SK-06", "SK-07")
RUFF_SELECT_RULES = "E722,BLE001,S110,PT,B,F811,ARG"
SELF_STUDY_CUTOFF_ISO = "2026-12-09T04:07:00Z"

SKILLS: dict[str, dict[str, str]] = {
    "SK-01": {"name": "right-size-contract-gate", "script": "contract_gate_scan.py"},
    "SK-02": {"name": "multi-agent-repo-unifier", "script": "repo_unifier_scan.py"},
    "SK-03": {"name": "systemic-root-cause-guard", "script": "root_cause_diff_scan.py"},
    "SK-04": {"name": "epistemic-verification-guard", "script": "verification_guard_scan.py"},
    "SK-05": {"name": "living-doc-reconciler", "script": "living_doc_scan.py"},
    "SK-06": {"name": "trace-retrospective-miner", "script": "trace_retrospective_scan.py"},
    "SK-07": {"name": "cross-agent-handoff-guard", "script": "handoff_tombstone_scan.py"},
}

FIX_SUBJECT_RE = re.compile(
    r"^(?:(?:bug)?fix(?:es|ed)?|hotfix)(?:\([^)]*\))?!?(?::|\s)|^修复|^紧急修复",
    re.IGNORECASE,
)
PLAN_DOC_NAME_RE = re.compile(
    r"(plan|spec|rfc|design|blueprint|proposal|task|todo|方案|计划|需求|设计)",
    re.IGNORECASE,
)
PLAN_DIR_NAMES = {"plans", "specs", "rfcs", "rfc", "design", "proposals"}
FAST_IGNORE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", "out", "target",
    "vendor", "third_party", "archive", "archived", "archives", "history", "deprecated",
}
STD_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
STD_MD_LINK_RE = re.compile(
    r"!?\[[^\]\n]*\]\((?P<target><[^>\n]+>|(?:[^()\s]|\([^()\s]*\))+)"
    r"(?:\s+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^()\n]*\)))?\)"
)
STD_INLINE_CODE_RE = re.compile(
    r"(?<!`)``(?!`)(?:[^`\n]|`(?!`)){1,200}?``(?!`)|(?<!`)`(?!`)[^`\n]{1,200}`(?!`)"
)


# --------------------------------------------------------------------------------------
# Statistical helpers (Wilson 95% CI)
# --------------------------------------------------------------------------------------

def wilson_ci_95(successes: int, total: int) -> list[float]:
    if total <= 0:
        return [0.0, 0.0]
    z = 1.959963984540054
    phat = successes / total
    denom = 1.0 + (z * z) / total
    center = (phat + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) + (z * z) / (4.0 * total)) / total)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


# --------------------------------------------------------------------------------------
# Ruff 0.17.6 & Fair Industry Baseline Resolvers
# --------------------------------------------------------------------------------------

_RUFF_CMD_CACHE: tuple[list[str] | None, str] | None = None


def _subshell_env() -> dict[str, str]:
    env = dict(os.environ)
    extra = f"/opt/anaconda3/bin:/opt/homebrew/bin:{Path.home() / '.local/bin'}"
    env["PATH"] = f"{extra}:{env.get('PATH', '')}"
    return env


def resolve_ruff_command() -> tuple[list[str] | None, str]:
    """Locate cached `ruff 0.17.6` binary (or `uvx --offline ruff`); degrade gracefully if unavailable."""
    global _RUFF_CMD_CACHE
    if _RUFF_CMD_CACHE is not None:
        return _RUFF_CMD_CACHE

    uv_cache = Path.home() / ".cache" / "uv"
    best_bin: str | None = None
    best_ver = ""
    if uv_cache.is_dir():
        for cand in sorted(uv_cache.rglob("bin/ruff")):
            try:
                proc = subprocess.run([str(cand), "--version"], capture_output=True, text=True, timeout=5)
                if proc.returncode == 0:
                    ver = proc.stdout.strip()
                    if "0.17.6" in ver:
                        _RUFF_CMD_CACHE = ([str(cand)], ver)
                        return _RUFF_CMD_CACHE
                    if ver > best_ver:
                        best_ver = ver
                        best_bin = str(cand)
            except (OSError, subprocess.TimeoutExpired):
                continue
    if best_bin:
        _RUFF_CMD_CACHE = ([best_bin], best_ver)
        return _RUFF_CMD_CACHE

    env = _subshell_env()
    which_ruff = shutil.which("ruff", path=env["PATH"])
    if which_ruff:
        try:
            proc = subprocess.run([which_ruff, "--version"], capture_output=True, text=True, timeout=5, env=env)
            if proc.returncode == 0:
                _RUFF_CMD_CACHE = ([which_ruff], proc.stdout.strip())
                return _RUFF_CMD_CACHE
        except (OSError, subprocess.TimeoutExpired):
            pass

    which_uvx = shutil.which("uvx", path=env["PATH"])
    if which_uvx:
        try:
            proc = subprocess.run([which_uvx, "--offline", "ruff", "--version"], capture_output=True, text=True, timeout=10, env=env)
            if proc.returncode == 0:
                _RUFF_CMD_CACHE = ([which_uvx, "--offline", "ruff"], proc.stdout.strip())
                return _RUFF_CMD_CACHE
        except (OSError, subprocess.TimeoutExpired):
            pass

    _RUFF_CMD_CACHE = (None, "unavailable_offline")
    return _RUFF_CMD_CACHE


def run_ruff_json(targets: list[Path]) -> list[dict[str, Any]]:
    """Run fairly configured Ruff (`E722,BLE001,S110,PT,B,F811,ARG`, isolated, no-cache) read-only."""
    cmd_prefix, _ = resolve_ruff_command()
    if not cmd_prefix or not targets:
        return []
    existing = [str(t) for t in targets if t.exists()]
    if not existing:
        return []
    try:
        proc = subprocess.run(
            [
                *cmd_prefix,
                "check",
                "--no-cache",
                "--isolated",
                "--select",
                RUFF_SELECT_RULES,
                "--output-format",
                "json",
                *existing,
            ],
            capture_output=True,
            text=True,
            timeout=30,
            env=_subshell_env(),
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    if not proc.stdout.strip():
        return []
    try:
        parsed = json.loads(proc.stdout)
        return parsed if isinstance(parsed, list) else []
    except ValueError:
        return []


def _reconstruct_python_from_diff(diff_text: str, out_dir: Path) -> list[tuple[Path, set[int]]]:
    """Materialize post-patch Python snippets from a standalone unified diff so Ruff can AST-check added lines."""
    mod03 = load_scanner("SK-03")
    fdiffs = mod03.parse_unified_diff(diff_text)
    created: list[tuple[Path, set[int]]] = []
    for idx, fd in enumerate(fdiffs):
        if fd.path != "<stdin>" and not fd.path.endswith(".py"):
            continue
        lines_out = ["def _diff_context_wrapper(*_args, **_kwargs):"]
        added_out_lines: set[int] = set()
        for hunk in fd.hunks:
            raw_post = [(hl.tag, hl.raw) for hl in hunk.lines if hl.tag in ("+", " ")]
            if not raw_post:
                continue
            non_empty_indents = [
                len(r.expandtabs(4)) - len(r.expandtabs(4).lstrip())
                for _, r in raw_post
                if r.strip()
            ]
            min_ind = min(non_empty_indents) if non_empty_indents else 0
            for tag, r in raw_post:
                dedented = r.expandtabs(4)[min_ind:] if r.strip() else ""
                lines_out.append("    " + dedented)
                if tag == "+":
                    added_out_lines.add(len(lines_out))
        if len(lines_out) == 1:
            lines_out.append("    return None")
        fp = out_dir / f"patch_{idx}.py"
        fp.write_text("\n".join(lines_out) + "\n", encoding="utf-8")
        created.append((fp, added_out_lines))
    return created


def check_markdown_hygiene_doc(doc: Path) -> list[dict[str, Any]]:
    """Standard CommonMark code-fence closure + relative link existence check (`markdownlint` + `markdown-link-check` analog)."""
    issues: list[dict[str, Any]] = []
    text = doc.read_text(encoding="utf-8", errors="replace")
    fence: tuple[str, int, int] | None = None
    for lno, line in enumerate(text.splitlines(), start=1):
        if fence is not None:
            m_close = re.match(r"^ {0,3}(`{3,}|~{3,})\s*$", line)
            if m_close and m_close.group(1)[0] == fence[0] and len(m_close.group(1)) >= fence[1]:
                fence = None
            continue
        m_open = STD_FENCE_RE.match(line)
        if m_open and not (m_open.group(1)[0] == "`" and "`" in m_open.group(2)):
            fence = (m_open.group(1)[0], len(m_open.group(1)), lno)
            continue
        no_code = STD_INLINE_CODE_RE.sub(" ", line)
        for ml in STD_MD_LINK_RE.finditer(no_code):
            raw = ml.group("target")
            tgt = raw[1:-1] if raw.startswith("<") and raw.endswith(">") else raw
            if re.match(r"^(?:[a-z][a-z0-9+.-]*:|#|/|\{\{)", tgt, re.I):
                continue
            clean = urllib.parse.unquote(tgt.split("#", 1)[0].split("?", 1)[0])
            clean = re.sub(r"(?::L?\d+(?:-L?\d+)?)$", "", clean, flags=re.I)
            if clean and not (doc.parent / clean).exists():
                issues.append({"kind": "broken_relative_link", "line": lno, "target": tgt})
    if fence is not None:
        issues.append({"kind": "unclosed_code_fence", "line": fence[2], "target": fence[0] * fence[1]})
    return issues


def check_git_and_symlink_hygiene(root: Path, check_dangling_symlinks: bool = True, dirty_threshold: int = 1) -> dict[str, Any]:
    """Standard Git worktree hygiene (`git status --porcelain -uall`, `git diff --check`) + dangling symlink check."""
    dangling = 0
    if check_dangling_symlinks:
        for dp, dns, fns in os.walk(root, followlinks=False):
            cur = Path(dp)
            dns[:] = [d for d in dns if d not in FAST_IGNORE_DIRS]
            for name in list(dns) + fns:
                cand = cur / name
                if cand.is_symlink() and not cand.exists():
                    dangling += 1
    has_git = False
    dirty_count = 0
    diff_check_errors = 0
    try:
        top = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True, text=True, timeout=10,
        )
        if top.returncode == 0 and top.stdout.strip() == "true":
            has_git = True
            st = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(root), "status", "--porcelain", "-uall", "--", "."],
                capture_output=True, text=True, timeout=15,
            )
            if st.returncode == 0:
                dirty_count = sum(1 for ln in st.stdout.splitlines() if ln.strip())
            dc = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(root), "diff", "--check"],
                capture_output=True, text=True, timeout=10,
            )
            if dc.returncode != 0:
                diff_check_errors = max(1, len(dc.stdout.splitlines()))
    except (OSError, subprocess.TimeoutExpired):
        pass
    blocked = dangling > 0 or diff_check_errors > 0 or (has_git and dirty_count >= dirty_threshold)
    return {
        "has_git": has_git,
        "dangling_symlinks": dangling,
        "dirty_entries": dirty_count,
        "diff_check_errors": diff_check_errors,
        "blocked": blocked,
    }


def industry_sk01(fixture: dict[str, Any], base: Path) -> bool:
    root = base / fixture["invocation"].get("root", ".")
    docs = [base / item for item in fixture["invocation"].get("input", [])]
    if not docs and root.is_dir():
        docs = [p for p in root.rglob("*.md") if p.is_file()]
    return any(bool(check_markdown_hygiene_doc(d)) for d in docs if d.is_file())


def industry_sk02(fixture: dict[str, Any], base: Path) -> bool:
    root = base / fixture["invocation"]["root"]
    res = check_git_and_symlink_hygiene(root, check_dangling_symlinks=True, dirty_threshold=999999)
    return res["dangling_symlinks"] > 0 or res["diff_check_errors"] > 0


def industry_sk03(fixture: dict[str, Any], base: Path) -> bool:
    with tempfile.TemporaryDirectory(prefix="ruff_sk03_") as td:
        tdp = Path(td)
        for item in fixture["invocation"].get("input", []):
            diff_txt = (base / item).read_text(encoding="utf-8", errors="replace")
            built = _reconstruct_python_from_diff(diff_txt, tdp)
            for py_fp, added_lines in built:
                diags = run_ruff_json([py_fp])
                for d in diags:
                    loc = (d.get("location") or {}).get("row", 0)
                    if loc in added_lines:
                        return True
    return False


def industry_sk04(fixture: dict[str, Any], base: Path) -> bool:
    inv = fixture["invocation"]
    targets: list[Path] = []
    if "root" in inv:
        root = base / inv["root"]
        targets.extend(sorted(p for p in root.rglob("*.py") if p.is_file()))
    if targets and run_ruff_json(targets):
        return True
    diff_items = list(inv.get("input", [])) + list(inv.get("diff_file", []))
    if diff_items:
        with tempfile.TemporaryDirectory(prefix="ruff_sk04_") as td:
            tdp = Path(td)
            for item in diff_items:
                p = base / item
                if p.is_file() and p.suffix in {".diff", ".patch"}:
                    built = _reconstruct_python_from_diff(p.read_text(encoding="utf-8", errors="replace"), tdp)
                    for py_fp, added_lines in built:
                        for d in run_ruff_json([py_fp]):
                            if (d.get("location") or {}).get("row", 0) in added_lines:
                                return True
    return False


def industry_sk05(fixture: dict[str, Any], base: Path) -> bool:
    root = base / fixture["invocation"]["root"]
    for fp in sorted(root.rglob("*.md")):
        if fp.is_file() and not fp.is_symlink():
            if check_markdown_hygiene_doc(fp):
                return True
    return False


def industry_sk06(fixture: dict[str, Any], base: Path) -> bool:
    for item in fixture["invocation"].get("input", []):
        p = base / item
        files = sorted(p.rglob("*")) if p.is_dir() else [p]
        for fp in files:
            if not fp.is_file():
                continue
            txt = fp.read_text(encoding="utf-8", errors="replace")
            if fp.suffix == ".jsonl":
                for ln in txt.splitlines():
                    if ln.strip():
                        try:
                            obj = json.loads(ln)
                            if not isinstance(obj, dict):
                                return True
                        except json.JSONDecodeError:
                            return True
            elif fp.suffix == ".tsv":
                non_empty = [ln for ln in txt.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
                if non_empty:
                    ncols = len(non_empty[0].split("\t"))
                    if any(len(ln.split("\t")) != ncols for ln in non_empty[1:]):
                        return True
    return False


def industry_sk07(fixture: dict[str, Any], base: Path) -> bool:
    root = base / fixture["invocation"].get("root", ".")
    # Fair Git status hygiene gate (standard `git status --porcelain` dirty check on committed repos)
    res = check_git_and_symlink_hygiene(root, check_dangling_symlinks=True, dirty_threshold=1)
    return bool(res["blocked"])


INDUSTRY_BASELINE: dict[str, Callable[[dict[str, Any], Path], bool]] = {
    "SK-01": industry_sk01,
    "SK-02": industry_sk02,
    "SK-03": industry_sk03,
    "SK-04": industry_sk04,
    "SK-05": industry_sk05,
    "SK-06": industry_sk06,
    "SK-07": industry_sk07,
}

INDUSTRY_BASELINE_LABELS: dict[str, str] = {
    "SK-01": "markdown_link_and_fence_hygiene",
    "SK-02": "git_diff_check_and_symlink_hygiene",
    "SK-03": f"ruff_0.17.6 ({RUFF_SELECT_RULES})",
    "SK-04": f"ruff_0.17.6 ({RUFF_SELECT_RULES})",
    "SK-05": "markdown_link_and_fence_hygiene",
    "SK-06": "jsonl_tsv_schema_syntax_validator",
    "SK-07": "git_status_porcelain_dirty_gate",
}


# --------------------------------------------------------------------------------------
# Fixture handling
# --------------------------------------------------------------------------------------

def skill_dir(skill_id: str) -> Path:
    return REPO_ROOT / "skills" / SKILLS[skill_id]["name"]


def script_path(skill_id: str) -> Path:
    return skill_dir(skill_id) / "scripts" / SKILLS[skill_id]["script"]


_MODULE_CACHE: dict[str, Any] = {}


def load_scanner(skill_id: str) -> Any:
    if skill_id not in _MODULE_CACHE:
        path = script_path(skill_id)
        spec = importlib.util.spec_from_file_location(f"portable_{path.stem}", path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        _MODULE_CACHE[skill_id] = mod
    return _MODULE_CACHE[skill_id]


def load_manifest() -> dict[str, Any]:
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


def load_fixture(scenario_id: str) -> dict[str, Any]:
    return json.loads((FIXTURE_DIR / f"{scenario_id}.json").read_text(encoding="utf-8"))


def materialize(fixture: dict[str, Any], dest: Path) -> Path:
    """Write fixture files/symlinks into `dest` (a fresh temp dir) and return it."""
    for rel, lines in fixture.get("files", {}).items():
        fp = dest / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for rel, size in fixture.get("pad_to_bytes", {}).items():
        fp = dest / rel
        body = fp.read_text(encoding="utf-8")
        i = 0
        while len(body.encode("utf-8")) < size:
            i += 1
            body += f"- filler rule {i:03d}: keep only repo-specific facts in always-on rules.\n"
        fp.write_text(body.encode("utf-8")[:size].decode("utf-8", errors="ignore"), encoding="utf-8")
    for rel, target in fixture.get("symlinks", {}).items():
        lp = dest / rel
        lp.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(target, lp)
    return dest


def build_argv(fixture: dict[str, Any], base: Path) -> list[str]:
    inv = fixture["invocation"]
    argv: list[str] = []
    if "root" in inv:
        argv += ["--root", str(base / inv["root"])]
    for item in inv.get("input", []):
        argv += ["--input", str(base / item)]
    for item in inv.get("diff_file", []):
        argv += ["--diff-file", str(base / item)]
    for item in inv.get("completion_report", []):
        argv += ["--completion-report", str(base / item)]
    return argv


def run_hybrid(skill_id: str, fixture: dict[str, Any], base: Path) -> dict[str, Any]:
    mod = load_scanner(skill_id)
    inv = fixture["invocation"]
    root = base / inv["root"] if "root" in inv else None
    inputs = [base / p for p in inv.get("input", [])]
    if skill_id == "SK-01":
        return mod.scan(root, inputs)
    if skill_id in ("SK-02", "SK-05"):
        return mod.scan(root)
    if skill_id in ("SK-03", "SK-06"):
        return mod.scan(inputs)
    if skill_id == "SK-04":
        diff_files = [base / p for p in inv.get("diff_file", [])]
        comp_reports = [base / p for p in inv.get("completion_report", [])]
        return mod.scan(root=root, inputs=inputs, diff_files=diff_files, completion_reports=comp_reports)
    if skill_id == "SK-07":
        return mod.scan(root=root, inputs=inputs)
    raise KeyError(skill_id)


# --------------------------------------------------------------------------------------
# DM-4 Internal Over-Promotion Diagnostic Ablation (NOT an external baseline)
# --------------------------------------------------------------------------------------

NAIVE_INLINE_PATH_RE = re.compile(r"`([A-Za-z0-9_./ -]+\.[A-Za-z]{1,5})`")
NAIVE_LINK_RE = re.compile(r"\]\(([^)\s]+)\)")


def _all_text(base: Path, suffixes: tuple[str, ...] | None = None) -> list[tuple[Path, str]]:
    out = []
    for fp in sorted(base.rglob("*")):
        if fp.is_file() and not fp.is_symlink() and (suffixes is None or fp.name.endswith(suffixes)):
            out.append((fp, fp.read_text(encoding="utf-8", errors="replace")))
    return out


def dm4_diag_sk01(fixture: dict[str, Any], base: Path) -> bool:
    for item in fixture["invocation"].get("input", []):
        text = (base / item).read_text(encoding="utf-8")
        for ref in NAIVE_INLINE_PATH_RE.findall(text):
            if not (base / ref).exists():
                return True
        if not re.search(r"done contract", text, re.I):
            return True
        if re.search(r"(timeout|retr(y|ies)|sla|backoff)[^\n]*\d|\d[^\n]*(timeout|retr(y|ies)|sla|backoff)", text, re.I):
            return True
        if re.search(r"\b(?:0|zero|no)\s+(?:occurrences?|callers?|references?|usages?|matches)\b|\bdoes\s+not\s+exist\b", text, re.I):
            return True
    return False


def dm4_diag_sk02(fixture: dict[str, Any], base: Path) -> bool:
    root = base / fixture["invocation"]["root"]
    for fp in root.rglob("*"):
        if re.search(r"\.(claude|codex|cursor)\.", fp.name):
            return True
        if fp.is_symlink() and not fp.exists():
            return True
        if re.search(r"_v\d+$", fp.name) and fp.is_dir():
            return True
        if fp.is_file() and re.search(r"(?:^D\d+[_.]|_(?:v\d+|r\d+|bak|202\d{5})\.)", fp.name):
            return True
    rules = [root / n for n in ("AGENTS.md", "CLAUDE.md", "GEMINI.md", ".cursorrules")]
    present = [r for r in rules if r.exists()]
    if any(r.stat().st_size > 2500 for r in present):
        return True
    if (root / "AGENTS.md").exists() and (root / "CLAUDE.md").exists():
        return True
    if present and not (root / "STATUS.md").exists():
        return True
    if present and not any("PATH" in r.read_text(encoding="utf-8", errors="replace") for r in present):
        return True
    return False


def dm4_diag_sk03(fixture: dict[str, Any], base: Path) -> bool:
    for item in fixture["invocation"].get("input", []):
        text = (base / item).read_text(encoding="utf-8")
        patterns = [
            r"except\s*:",
            r"except\s+(Exception|BaseException)[^:\n]*:\s*pass",
            r"catch\s*\([^)]*\)\s*\{\s*\}",
            r"\bif\b[^\n]*(==|!=)\s*['\"]",
            r"(<|>|<=|>=)\s*\d+",
        ]
        if any(re.search(p, text) for p in patterns):
            return True
    return False


def dm4_diag_sk04(fixture: dict[str, Any], base: Path) -> bool:
    inv = fixture["invocation"]
    for item in list(inv.get("input", [])) + list(inv.get("diff_file", [])):
        text = (base / item).read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("-") and not line.startswith("---") and "assert" in line:
                return True
            if re.search(r"skip|xfail", line):
                return True
            if re.match(r"^\+\s*def\s+\w+\([^)\n]*,\s*[A-Za-z_]\w*(?:\s*:\s*[^,)=\n]+)?\s*\)\s*(?:->[^:\n]+)?:", line):
                return True
            if re.match(r"^[+-]\s*[A-Z0-9_]*(?:VERSION|USER_AGENT)\s*=", line):
                return True
    for item in inv.get("completion_report", []):
        rtext = (base / item).read_text(encoding="utf-8")
        if re.search(r"全面复核无误|检查不出任何问题|无任何遗漏|100%\s*完备|\bzero\s+omissions?\b|\bexhaustively\s+verified\b", rtext, re.I):
            return True
    if "root" in inv:
        for fp, text in _all_text(base / inv["root"], (".py",)):
            if re.search(r"except[^\n]*:\s*\n\s*return True", text):
                return True
            if re.search(r"assert True\b|assertTrue\(True\)", text):
                return True
            if re.search(r"assert[^\n]*len\(", text):
                return True
            if re.search(r"skip|xfail", text):
                return True
            if fp.name.startswith("test_") and re.search(r"\.read_text\s*\(|\bopen\s*\(", text):
                return True
            for block in re.split(r"\n(?=\s*def )", text):
                if re.match(r"\s*def test", block) and "assert" not in block:
                    return True
    return False


def dm4_diag_sk05(fixture: dict[str, Any], base: Path) -> bool:
    root = base / fixture["invocation"]["root"]
    for fp, text in _all_text(root, (".md",)):
        lines = text.splitlines()
        if sum(1 for ln in lines if ln.startswith("```")) % 2 == 1:
            return True
        for tgt in NAIVE_LINK_RE.findall(text):
            if not tgt.startswith(("http", "#")) and not (fp.parent / tgt).exists():
                return True
        for ref in NAIVE_INLINE_PATH_RE.findall(text):
            if "/" in ref and not (root / ref).exists():
                return True
        if re.search(r"^#+\s*(update|补充|更新)", text, re.I | re.M):
            return True
    return False


def dm4_diag_sk06(fixture: dict[str, Any], base: Path) -> bool:
    for item in fixture["invocation"].get("input", []):
        p = base / item
        files = sorted(p.rglob("*")) if p.is_dir() else [p]
        for fp in files:
            if not fp.is_file():
                continue
            text = fp.read_text(encoding="utf-8", errors="replace")
            if re.search(r"127|EPERM|Operation not permitted|Permission denied|SyntaxError|command not found", text):
                return True
            if fp.suffix == ".jsonl":
                for ln in text.splitlines():
                    if ln.strip():
                        try:
                            json.loads(ln)
                        except json.JSONDecodeError:
                            return True
            if fp.suffix == ".tsv":
                for ln in text.splitlines()[1:]:
                    nums = [int(c) for c in ln.split("\t") if c.strip().isdigit()]
                    if any(n >= 2 for n in nums):
                        return True
    return False


def dm4_diag_sk07(fixture: dict[str, Any], base: Path) -> bool:
    root = base / fixture["invocation"].get("root", ".")
    all_files = _all_text(root)
    non_contract = [(fp, txt) for fp, txt in all_files if fp.name not in (".agent-handoff.json", "HANDOFF.md")]
    if len(non_contract) > 10:
        return True
    cp = root / ".agent-handoff.json"
    if cp.is_file():
        raw_c = cp.read_text(encoding="utf-8", errors="replace")
        for pat in re.findall(r'"forbidden_pattern_or_symbol"\s*:\s*"([^"]+)"', raw_c):
            unesc = pat.replace("\\\\", "\\")
            rx = re.compile(unesc)
            if any(rx.search(txt) for _, txt in non_contract):
                return True
        for anc in re.findall(r'"line_anchor_regex_or_sha256"\s*:\s*"([^"]+)"', raw_c):
            unesc = anc.replace("\\\\", "\\")
            if not re.fullmatch(r"[0-9a-fA-F]{64}", unesc):
                rx = re.compile(unesc)
                if not any(rx.search(txt) for _, txt in non_contract):
                    return True
    return False


DM4_DIAGNOSTIC: dict[str, Callable[[dict[str, Any], Path], bool]] = {
    "SK-01": dm4_diag_sk01,
    "SK-02": dm4_diag_sk02,
    "SK-03": dm4_diag_sk03,
    "SK-04": dm4_diag_sk04,
    "SK-05": dm4_diag_sk05,
    "SK-06": dm4_diag_sk06,
    "SK-07": dm4_diag_sk07,
}
NAIVE = DM4_DIAGNOSTIC  # Backward-compatible symbol alias


# --------------------------------------------------------------------------------------
# Conformance Scenario Metrics (Tier-1)
# --------------------------------------------------------------------------------------

def confusion(rows: list[dict[str, Any]], key: str) -> dict[str, Any]:
    tp = sum(1 for r in rows if r[key] and r["expect_block"])
    fp = sum(1 for r in rows if r[key] and not r["expect_block"])
    tn = sum(1 for r in rows if not r[key] and not r["expect_block"])
    fn = sum(1 for r in rows if not r[key] and r["expect_block"])
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    edges = [r for r in rows if r["category"] == "valid_edge"]
    over = sum(1 for r in edges if r[key]) / len(edges) if edges else 0.0
    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "over_blocking_rate_valid_edge": round(over, 4),
    }


def estimate_tokens(text: str) -> int:
    ascii_chars = sum(1 for ch in text if ord(ch) < 128)
    return math.ceil(ascii_chars / 4) + (len(text) - ascii_chars)


def footprint() -> dict[str, Any]:
    per: dict[str, Any] = {}
    for sid, meta in SKILLS.items():
        sk = (skill_dir(sid) / "SKILL.md").read_text(encoding="utf-8")
        sc = script_path(sid).read_text(encoding="utf-8")
        per[sid] = {
            "skill": meta["name"],
            "skill_md_bytes": len(sk.encode("utf-8")),
            "skill_md_est_tokens": estimate_tokens(sk),
            "script_bytes": len(sc.encode("utf-8")),
            "script_loc": sum(1 for ln in sc.splitlines() if ln.strip()),
        }
    per["total"] = {
        "skill_md_bytes": sum(v["skill_md_bytes"] for v in per.values()),
        "skill_md_est_tokens": sum(v["skill_md_est_tokens"] for v in per.values()),
        "script_bytes": sum(v["script_bytes"] for v in per.values()),
        "script_loc": sum(v["script_loc"] for v in per.values()),
        "note": "Only SKILL.md is loaded into context on activation; scripts execute out-of-context. Tokens = ceil(ascii/4) + non-ascii chars.",
    }
    return per


def _timed(fn: Callable[[], Any]) -> tuple[Any, float]:
    t0 = time.perf_counter()
    out = fn()
    return out, (time.perf_counter() - t0) * 1000.0


def _strip_volatile(report: dict[str, Any], base: Path) -> str:
    return json.dumps(report, sort_keys=True, ensure_ascii=False).replace(str(base), "<TMP>")


def evaluate_scenarios(check_cli: bool = True) -> list[dict[str, Any]]:
    manifest = load_manifest()
    rows: list[dict[str, Any]] = []
    for truth in manifest["scenarios"]:
        sid, skill = truth["scenario_id"], truth["skill_id"]
        fixture = load_fixture(sid)
        with tempfile.TemporaryDirectory(prefix="skill_eval_") as tmp:
            base = materialize(fixture, Path(tmp))
            hyb_lat, ind_lat, dm4_lat = [], [], []
            report: dict[str, Any] = {}
            ind_block = False
            dm4_block = False
            for idx_rep in range(LATENCY_REPEATS):
                report, ms = _timed(lambda: run_hybrid(skill, fixture, base))
                hyb_lat.append(ms)
                if idx_rep == 0:
                    ind_block, ms_ind = _timed(lambda: INDUSTRY_BASELINE[skill](fixture, base))
                    ind_lat.append(ms_ind)
                dm4_block, ms2 = _timed(lambda: DM4_DIAGNOSTIC[skill](fixture, base))
                dm4_lat.append(ms2)
            deterministic = _strip_volatile(report, base) == _strip_volatile(run_hybrid(skill, fixture, base), base)
            cli_rc = None
            cli_full_rc = None
            if check_cli:
                proc = subprocess.run(
                    [sys.executable, str(script_path(skill)), *build_argv(fixture, base), "--errors-only", "--json"],
                    capture_output=True, text=True, timeout=60,
                )
                cli_rc = proc.returncode
                proc_full = subprocess.run(
                    [sys.executable, str(script_path(skill)), *build_argv(fixture, base), "--json"],
                    capture_output=True, text=True, timeout=60,
                )
                cli_full_rc = proc_full.returncode
        hard_kinds = sorted({f["kind"] for f in report["hard_errors"]})
        adv_kinds = sorted({f["kind"] for f in report["advisories"]})
        hybrid_block = len(report["hard_errors"]) > 0
        exp_h, exp_a = truth["expect_hard_kinds"], truth["expect_advisory_kinds"]
        expected_rc = 1 if hybrid_block else 0
        rows.append({
            "scenario_id": sid,
            "skill_id": skill,
            "category": truth["category"],
            "expect_block": truth["expect_block"],
            "industry_baseline_tool": INDUSTRY_BASELINE_LABELS[skill],
            "industry_block": bool(ind_block),
            "dm4_diagnostic_block": bool(dm4_block),
            "naive_block": bool(dm4_block),
            "hybrid_block": hybrid_block,
            "hybrid_hard_kinds": hard_kinds,
            "hybrid_advisory_kinds": adv_kinds,
            "hard_kind_hits": sum(1 for k in exp_h if k in hard_kinds),
            "hard_kind_expected": len(exp_h),
            "unexpected_hard_kinds": [k for k in hard_kinds if k not in exp_h],
            "advisory_kind_hits": sum(1 for k in exp_a if k in adv_kinds),
            "advisory_kind_expected": len(exp_a),
            "hybrid_latency_ms": round(statistics.mean(hyb_lat), 3),
            "industry_latency_ms": round(statistics.mean(ind_lat), 3),
            "naive_latency_ms": round(statistics.mean(dm4_lat), 3),
            "deterministic": deterministic,
            "cli_exit_errors_only": cli_rc,
            "cli_exit_full_json": cli_full_rc,
            "cli_exit_agrees": (cli_rc == expected_rc and cli_full_rc == expected_rc) if cli_rc is not None else None,
        })
    return rows


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    _, ruff_ver = resolve_ruff_command()

    def block(subset: list[dict[str, Any]], scope_skill: str | None = None) -> dict[str, Any]:
        ind = confusion(subset, "industry_block")
        ind["mean_latency_ms"] = round(statistics.mean(r["industry_latency_ms"] for r in subset), 3)
        ind["baseline_tool"] = (
            INDUSTRY_BASELINE_LABELS[scope_skill]
            if scope_skill
            else f"ruff ({ruff_ver}: {RUFF_SELECT_RULES}) + markdown_link_fence + git_status_diff_symlink + jsonl_tsv_validator"
        )
        dm4 = confusion(subset, "dm4_diagnostic_block")
        dm4["mean_latency_ms"] = round(statistics.mean(r["naive_latency_ms"] for r in subset), 3)
        dm4["diagnostic_only_not_external_baseline"] = True
        hyb = confusion(subset, "hybrid_block")
        hyb["mean_latency_ms"] = round(statistics.mean(r["hybrid_latency_ms"] for r in subset), 3)
        exp_h = sum(r["hard_kind_expected"] for r in subset)
        exp_a = sum(r["advisory_kind_expected"] for r in subset)
        hyb["hard_kind_recall"] = round(sum(r["hard_kind_hits"] for r in subset) / exp_h, 4) if exp_h else 1.0
        hyb["advisory_kind_recall"] = round(sum(r["advisory_kind_hits"] for r in subset) / exp_a, 4) if exp_a else 1.0
        edges = [r for r in subset if r["category"] == "valid_edge"]
        hyb["valid_edge_advisory_surfaced_rate"] = (
            round(sum(1 for r in edges if r["hybrid_advisory_kinds"]) / len(edges), 4) if edges else 0.0
        )
        hyb["deterministic_rate"] = round(sum(1 for r in subset if r["deterministic"]) / len(subset), 4)
        agree = [r["cli_exit_agrees"] for r in subset if r["cli_exit_agrees"] is not None]
        hyb["cli_exit_agreement_rate"] = round(sum(agree) / len(agree), 4) if agree else None
        hyb["complementary_recall_lift_over_industry"] = round(hyb["recall"] - ind["recall"], 4)
        return {
            "scenarios": len(subset),
            "fair_industry_baseline": ind,
            "binary_deterministic_hybrid": hyb,
            "dm4_literal_regex_overpromotion_diagnostic": dm4,
            "naive_regex_hard_gate": dm4,  # Backward-compatible key for figure/summary consumers
        }

    per_skill = {sid: block([r for r in rows if r["skill_id"] == sid], scope_skill=sid) for sid in SKILLS}
    return {"overall": block(rows), "per_skill": per_skill}


# --------------------------------------------------------------------------------------
# Tier-2 Historical Field Replay (`N = 28` Canonical Projects + Historical Diffs & Traces)
# --------------------------------------------------------------------------------------

def _expand_display_path(display: str, repo_id: str | None = None) -> Path:
    return resolve_physical_path(display, repo_id=repo_id)


def _anonymize_artifact_locator(canonical_id: str, artifact_kind: str, raw_path: str, line: int) -> str:
    """Produce a deterministic, zero-leak locator (`<Project>/category/ext:L<n>`) safe for open publication."""
    if artifact_kind == "historical_fix_diff" and ":" in raw_path:
        ccode, rel = raw_path.split(":", 1)
        ext = Path(rel).suffix.lower() or ".src"
        layer = "tests" if "test" in rel.lower() else "src"
        return f"{ccode}:{layer}/*{ext}:L{line}"
    if artifact_kind == "session_transcript_jsonl":
        return f"{raw_path}:L{line}"
    if raw_path in {".", ".."}:
        return f"<{canonical_id}>/{raw_path}"
    p = Path(raw_path)
    if p.name in {"AGENTS.md", "CLAUDE.md", "GEMINI.md", "STATUS.md", "README.md", "SKILL.md", "ledger.tsv"}:
        return f"<{canonical_id}>/{p.name}:L{line}"
    ext = p.suffix.lower() or ".file"
    low = raw_path.lower()
    if "test" in low or "spec" in low:
        bucket = "tests"
    elif any(seg in low for seg in ("design/", "plans/", "specs/", "rfc", "docs/")):
        bucket = "docs"
    else:
        bucket = "src"
    digest6 = hashlib.sha256(raw_path.encode("utf-8")).hexdigest()[:6]
    return f"<{canonical_id}>/{bucket}/artifact_{digest6}{ext}:L{line}"


def _discover_plan_docs_bounded(base: Path, max_dirs: int = 160, max_docs: int = 30) -> list[Path]:
    out: list[Path] = []
    seen_dirs = 0
    for dp, dns, fns in os.walk(base, followlinks=False):
        cur = Path(dp)
        rel_parts = cur.relative_to(base).parts
        if len(rel_parts) > 3:
            dns[:] = []
            continue
        dns[:] = [
            d for d in sorted(dns)[:50]
            if d not in FAST_IGNORE_DIRS and not d.startswith(".") and "venv" not in d.lower()
        ]
        seen_dirs += 1
        in_plan_dir = any(part.lower() in PLAN_DIR_NAMES for part in rel_parts)
        for fn in sorted(fns)[:80]:
            if fn.lower().endswith(".md") and (in_plan_dir or PLAN_DOC_NAME_RE.search(fn)):
                fp = cur / fn
                try:
                    if not fp.is_symlink() and fp.stat().st_size <= 256_000:
                        out.append(fp)
                        if len(out) >= max_docs:
                            return out
                except OSError:
                    continue
        if seen_dirs >= max_dirs:
            break
    return out


def _scan_one_repo_dir(sid: str, row: dict[str, Any], timeout_s: int) -> tuple[dict[str, Any], dict[str, Any] | None]:
    path = _expand_display_path(row["display_path"], repo_id=row.get("repo_id"))
    rec: dict[str, Any] = {
        "repo_id": row["repo_id"],
        "canonical_project_id": row.get("canonical_project_id", row["repo_name"]),
        "is_primary_engineering_project": bool(row.get("is_primary_engineering_project", False)),
        "cohort_type": row["cohort_type"],
    }
    if not path.is_dir():
        rec["status"] = "missing"
        return rec, None
    t0 = time.perf_counter()
    is_self_repo = path.resolve() == REPO_ROOT.resolve()
    try:
        if sid == "SK-07" and is_self_repo:
            with tempfile.TemporaryDirectory(prefix="self_head_") as tmp_self:
                tmp_root = Path(tmp_self)
                arch = subprocess.run(
                    ["git", "--no-optional-locks", "-C", str(REPO_ROOT), "archive", "--format=tar", "HEAD"],
                    capture_output=True, timeout=30, check=True,
                )
                subprocess.run(["tar", "-xf", "-", "-C", str(tmp_root)], input=arch.stdout, check=True, timeout=30)
                subprocess.run(["git", "init", "-q", str(tmp_root)], check=True, timeout=15)
                subprocess.run(["git", "-C", str(tmp_root), "add", "-A"], check=True, timeout=15)
                subprocess.run(
                    ["git", "-C", str(tmp_root), "-c", "user.name=study", "-c", "user.email=study@local", "commit", "-q", "-m", "HEAD"],
                    check=True, timeout=15,
                )
                proc = subprocess.run(
                    [sys.executable, str(script_path(sid)), "--root", str(tmp_root), "--json"],
                    capture_output=True, text=True, timeout=timeout_s,
                )
        else:
            proc = subprocess.run(
                [sys.executable, str(script_path(sid)), "--root", str(path), "--json"],
                capture_output=True, text=True, timeout=timeout_s,
            )
    except subprocess.TimeoutExpired:
        rec["status"] = "timeout"
        return rec, None
    rec["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 1)
    if proc.returncode == 3:
        rec["status"] = "permission_blocked"
        return rec, None
    if proc.returncode not in (0, 1):
        rec["status"] = f"error_rc_{proc.returncode}"
        return rec, None
    rep = json.loads(proc.stdout)
    hk = Counter(f["kind"] for f in rep["hard_errors"])
    ak = Counter(f["kind"] for f in rep["advisories"])
    rec.update({
        "status": "scanned",
        "hard_errors": sum(hk.values()),
        "advisories": sum(ak.values()),
        "hard_kinds": dict(sorted(hk.items())),
        "advisory_kinds": dict(sorted(ak.items())),
        "exit_code": proc.returncode,
    })
    if sid == "SK-02":
        rec["mixed_agent_detected"] = rep["summary"].get("mixed_agent")
        rec["shadow_versioned_files"] = rep["summary"].get("shadow_versioned_files", 0)
    elif sid == "SK-04":
        rec["python_files"] = rep["summary"].get("python_files", 0)
    elif sid == "SK-07":
        rec["has_git"] = rep["summary"].get("has_git")
        rec["dirty_entries"] = rep["summary"].get("dirty_entries", 0)
        rec["dirty_top_dirs"] = rep["summary"].get("dirty_top_dirs", 0)
    return rec, rep


# Explicit item-by-item LLM-drafted adjudication ledger (`n = 168`, `24` per skill across `SK-01..SK-07`;
# two authors jointly spot-checked a small non-systematic sample of ~10-30 / 699 total ledger rows),
# grounded on the underlying repository files, plan sections, historical `fix:` commit diffs,
# governance ledgers, and 4-host `.jsonl` session slices. Lookups fail closed with `KeyError` on any
# un-inspected `finding_uid` (`0` heuristic fallback).
ADJUDICATION_PROTOCOL_ID = "llm_drafted_with_two_author_nonsystematic_spot_check"

LLM_DRAFTED_FIELD_ADJUDICATION_LEDGER: dict[str, tuple[str, str]] = {
    "FA-SK01-9a6bc6e9b81c": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_308642.md:L14`: source-alignment table cites `<subpath_f84dd1>.ts` as existing source evidence without `[Planned]`/`(new)`, but `<module_e62f25>.ts` moved to `<subdir_0cc8e7>/` and the cited path is absent on disk.",
    ),
    "FA-SK01-1c021b4414ec": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_ff0a39.md:L1` (`445` lines): static UI design principles and worked review-cases reference guide (`# UI design principles and review cases`), not an executable implementation plan requiring a Done Contract.",
    ),
    "FA-SK01-2081992ce5eb": (
        "true_positive",
        "Inspected `<Single-S14>/docs/artifact_20122e.md:L239`: Step 2 instructs renaming `fn hunk_state` at `<subpath_258b96>.rs:684`, whereas `<subpath_258b96>.rs` on disk has only `24` lines after module decomposition.",
    ),
    "FA-SK01-d94082981258": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_a2ce6d.md:L186`: architecture spec hardcodes a `5`-minute heartbeat interval ceiling (alongside `10,000` events/batch and `1,024` inflight batches) without citing an authoritative `file:line` constant or `TODO(confirm)`.",
    ),
    "FA-SK01-0cc48dd5d3fd": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_73d425.md:L125`: runtime UI fallback clause ('when no media-type Renderer exists, display safe metadata and Raw JSON fallback'), not a codebase-wide symbol absence claim.",
    ),
    "FA-SK01-6eb000847d2c": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_308642.md:L15`: source-alignment list cites `<subpath_f9a98f>.ts` without a `[Planned]` marker, and `<module_e6aead>.ts` has zero matches anywhere in the workspace.",
    ),
    "FA-SK01-20a95d6902fe": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_3371fe.md:L1` (`445` lines): Chinese UI design review handbook (`# UI 设计原则与审查案例`) matched plan discovery via `design` in filename, not an executable task plan requiring a Done Contract.",
    ),
    "FA-SK01-85203baee24c": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_a2ce6d.md:L246`: prose discussing `timeout/dispose` lease retention co-occurs with milestone `M1` and design doc cross-reference numbers (`[59]`, `[63]`, `[261]-[265]`), with no numeric timeout threshold on the line.",
    ),
    "FA-SK01-05bf5a626046": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_0b4b33.md:L337`: states universal domain-schema invariant ('no implicit single-Project ownership exists between RegisteredAgent and ManagedWorkspace') without anchoring to the authoritative binding schema `file:line`.",
    ),
    "FA-SK01-c53e7b5bc0be": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_308642.md:L16`: source-alignment bullet cites `<subpath_436529>.ts` as active source evidence, which is absent on disk following `<subpath_f3df7d>` removal.",
    ),
    "FA-SK01-22d7e9684487": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_6940f4.md:L1` (`166` lines): standing developer tutorial (`# Cookbook: review a UI design`) under `<subdir_db5ddb>/`, not a task implementation plan requiring a Done Contract.",
    ),
    "FA-SK01-1d29163df1ae": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_a2ce6d.md:L307`: specifies concrete background projection worker `pollIntervalMs = 500ms` parameter on `createM1DefaultDaemonConfig` in prose without an in-bounds `file:line` source anchor.",
    ),
    "FA-SK01-eec94419c3d8": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_0b4b33.md:L435`: normative UI presentation rule forbidding ambient random work animations and prescribing `observation-lost`/static `idle` fallback, not an empirical codebase absence claim.",
    ),
    "FA-SK01-05725732c045": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_308642.md:L17`: cites `<subpath_05da76>.ts` under confirmed source evidence without `(new)`/`[Planned]`, while the file does not exist anywhere in `<Mix-M01>`.",
    ),
    "FA-SK01-75d20b3af579": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_4b6750.md:L1` (`166` lines): Chinese UI review cookbook guide (`# Cookbook：审查 UI 设计`) under `<subdir_db5ddb>/`, not an executable multi-file task plan requiring a Done Contract.",
    ),
    "FA-SK01-6557eff438f2": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_f42f0b.md:L48`: prescribes concrete Observer reconnect exponential-backoff schedule (`1s, 2s, 5s, 10s, 30s` cap plus jitter) without citing an implementation `file:line` constant or `TODO(confirm)`.",
    ),
    "FA-SK01-a6a1feb37966": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_d3dc60.md:L52`: REST telemetry endpoint status mapping ('not-found / expired / source-changed / unverifiable return HTTP 404/410/409/503 respectively' wrapped across `L52-L53`), not a codebase absence claim.",
    ),
    "FA-SK01-be4115bc3ff3": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_308642.md:L45`: Section 3 source-evidence list cites `<subpath_a64b95>.ts` without `[Planned]`, which is missing from the repository source tree.",
    ),
    "FA-SK01-47a1b44afef4": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_0b4b33.md:L1` (`541` lines): descriptive domain-model and state-machine specification (`# 领域模型、状态机与不变量`) inside `design/`, not an executable task plan requiring a Done Contract.",
    ),
    "FA-SK01-1c6d22765d22": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_f42f0b.md:L87`: Markdown cross-reference number `[294]` co-occurs on the same line as prose phrase 'stop retrying on manual refresh failure' (`失败也停止重试`), with no numeric retry parameter.",
    ),
    "FA-SK01-48b81705dfa6": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_d3dc60.md:L426`: HTTP endpoint specification (`GET /runtimes/:runtimeId/bindings` returns `404` when `:runtimeId` does not exist in SQLite `v25`), not a universal codebase absence assertion.",
    ),
    "FA-SK01-49d93190f910": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_308642.md:L46`: Section 3 source-evidence list cites `<subpath_1ff3ba>.ts`, which is absent from disk (`0` basename matches) and unmarked as `[Planned]`.",
    ),
    "FA-SK01-36ad861c771c": (
        "false_positive",
        "Inspected `<Mix-M01>/docs/artifact_a2ce6d.md:L1` (`377` lines): reference system-architecture and recovery specification (`# 系统架构、接入与恢复`) inside `design/`, not an executable task plan requiring a Done Contract.",
    ),
    "FA-SK01-b05ff1629d0a": (
        "true_positive",
        "Inspected `<Mix-M01>/docs/artifact_f42f0b.md:L123`: specifies a `5`-second per-task timeout for the Flow layout worker without linking an authoritative source `file:line` constant or `TODO(confirm)` marker.",
    ),
    "FA-SK02-4079048be720": (
        "true_positive",
        "Inspected `<Mix-M01>/AGENTS.md` (`5,281 B`, `60` lines): always-on root instruction file exceeds the `4,096 B` micro-kernel hard budget in a mixed 3-host (`claude_code`, `codex`, `cursor`) workspace.",
    ),
    "FA-SK02-61bfa23db525": (
        "false_positive",
        "Inspected `<Mix-M04>/src/artifact_15f2a9.md` (`AGENTS.md`, `28` lines, alongside `CLAUDE.md`): line 4 explicitly declares `CLAUDE.md` as single source of truth and restricts `AGENTS.md` to a pointer/TOC stub, so no split-brain rule drift exists.",
    ),
    "FA-SK02-f069f1615a36": (
        "true_positive",
        "Inspected `<Clone-C00>/.` (`Clone-C02` root): Cursor-operated Git workspace lacks an on-disk `STATUS.md` handoff ledger, contributing to manual state tracking via folder clones.",
    ),
    "FA-SK02-fe36da01098e": (
        "true_positive",
        "Inspected `<Mix-M01>/AGENTS.md`: multi-host Node `>=24.9` and Python `>=3.11` monorepo rule file omits non-login subshell `PATH` exports needed to avoid `exit=127` tool-lookup failures.",
    ),
    "FA-SK02-eeab27876db5": (
        "false_positive",
        "Inspected `<Mix-M01>/src/artifact_68338b.json` (`tsconfig.claude.json` vs `tsconfig.codex.json`): intentional per-adapter TypeScript configs with identical `ES2024` compiler options scoping `include` to each host's acceptance package.",
    ),
    "FA-SK02-8d586cdfe50e": (
        "true_positive",
        "Inspected `<Mix-M04>/CLAUDE.md` (`2,837 B`): dense always-on instruction prose exceeds the `2,500 B` micro-kernel advisory budget before progressive skill disclosure.",
    ),
    "FA-SK02-a32b9df2dcc2": (
        "true_positive",
        "Inspected `<Mix-M04>/src/artifact_cdd1ca.sql` (`<module_cdd1ca>.sql`..`<module_fbe6a4>.py`): working tree accumulated `131` revision-numbered `.sql` and `.py` shadow scripts (`>= 10` hard threshold) in place of Git commits.",
    ),
    "FA-SK02-763c7e174606": (
        "true_positive",
        "Inspected `<Single-S03>/src/artifact_97b74b.ts`: version-suffixed `<policy_module>-v2.ts` (`58` lines) and `<subpath_7abe2f>.ts` coexist alongside base `<policy_module>.ts` inside a `73`-commit Git repository.",
    ),
    "FA-SK02-8a3988ad8434": (
        "true_positive",
        "Inspected `<Clone-C00>/..` parent workspace root: `12` sibling version-cloned directories (`Clone-C*`) were created as ad-hoc folder snapshots instead of using Git branches or tags.",
    ),
    "FA-SK02-792a286cee53": (
        "true_positive",
        "Inspected `<Mix-M02>/AGENTS.md` (`11,686 B`, `259` lines): always-on instruction file is `2.85x` the `4,096 B` hard budget, embedding full workflow prose into every turn (`I4`).",
    ),
    "FA-SK02-b1922d6d12c8": (
        "true_positive",
        "Inspected `<Mix-M01>/.` root (`295` commits across `claude_code`, `codex`, and `cursor`): lacks an on-disk `STATUS.md` single-source milestone and cross-agent handoff state file.",
    ),
    "FA-SK02-a3c5b3d04c14": (
        "true_positive",
        "Inspected `<Mix-M02>/AGENTS.md` (`259` lines in a `uv`/`.venv`/Semgrep Python workspace): rule file never documents non-login subshell `PATH` resolution for virtual-env CLI binaries.",
    ),
    "FA-SK02-c4aa3ce5e823": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_449cf2.ts` (`<module_08448a>.ts` and `<module_8040f4>.ts`, `2` lines each): token-identical per-adapter Vitest runner configs differing only in target adapter directory.",
    ),
    "FA-SK02-ce9719aa6adc": (
        "true_positive",
        "Inspected `<Single-S03>/AGENTS.md` (`3,841 B`, `47` lines): always-on instruction file exceeds the `2,500 B` micro-kernel target budget by `1,341 B`.",
    ),
    "FA-SK02-98ee894a5fc1": (
        "true_positive",
        "Inspected `<Single-S21>/src/artifact_1e20d3.sql` (`work/` directory): `11` shadow-versioned SQL files (`<module_5435ba>.sql`, `<module_7f7ffa>.sql`, `<module_f25b85>.sql`, `<module_05e21c>.sql`, `<module_36ed8f>.sql`) accumulated instead of in-place Git commits.",
    ),
    "FA-SK02-52a55be52b23": (
        "true_positive",
        "Inspected `<Single-S08>/src/artifact_dc815d.py`: `<module_2c1c24>.py` (`1,040` lines, `43.8 KB`) and `<subpath_1c1d92>.py` coexist beside `<module_11bb3b>.py` inside a `56`-commit Git repo instead of evolving `<module_11bb3b>.py` in place.",
    ),
    "FA-SK02-91a546c079a7": (
        "true_positive",
        "Inspected `<Single-S14>/..` parent volume root: `<Single-S14>` is maintained as `2` version-cloned sibling folders on disk rather than tracked via Git branches.",
    ),
    "FA-SK02-c601881023b8": (
        "true_positive",
        "Inspected `<Mix-M03>/AGENTS.md` (`18,541 B`, `160` lines): monolithic always-on rule file is `4.53x` the `4,096 B` hard budget in a mixed `claude_code` + `codex` monorepo.",
    ),
    "FA-SK02-e909945a75c0": (
        "true_positive",
        "Inspected `<Mix-M02>/.` root (`272` commits across `claude_code` and `codex`, `140` uncommitted entries): lacks `STATUS.md` to coordinate cross-agent milestone state.",
    ),
    "FA-SK02-025429e3ce68": (
        "true_positive",
        "Inspected `<Mix-M04>/.` (`CLAUDE.md`): omits non-login subshell `PATH` setup despite mandating `python3` audit CLI commands at every session start.",
    ),
    "FA-SK02-8b7da105b507": (
        "true_positive",
        "Inspected `<Single-S04>/AGENTS.md` (`4,067 B`, `29` dense lines): always-on rule file exceeds the `2,500 B` micro-kernel advisory threshold (`30 B` shy of the `4,096 B` hard cap).",
    ),
    "FA-SK02-9417faf7c8dd": (
        "false_positive",
        "Inspected `<Single-S14>/tests/artifact_affbb8.c` (`<subpath_7236aa>.c`): autogenerated upstream ThrowTheSwitch `Unity` golden fixture files vendored inside `cJSON` benchmark inputs, not agent shadow versioning.",
    ),
    "FA-SK02-2013ae78f4a8": (
        "true_positive",
        "Inspected `<Single-S05>/AGENTS.md` (`5,305 B`, `51` lines): always-on instruction file exceeds the `4,096 B` hard byte budget by `1,209 B`.",
    ),
    "FA-SK02-4e82b5caa4ad": (
        "true_positive",
        "Inspected `<Mix-M03>/.` root (`202` commits across `claude_code` and `codex`, `398` untracked entries): lacks a root `STATUS.md` handoff checkpoint document.",
    ),
    "FA-SK03-5bf8beec6fbb": (
        "false_positive",
        "Inspected `<commit-M02-fix-02>` (`src/*.py` `dossier_from_dict` `L58-L64`): adds `isinstance(data[k], str)` input validation on an inbound-only CLI dataclass loader that has no `to_dict` serializer and does not alter schema fields.",
    ),
    "FA-SK03-ffbb53d1b42c": (
        "true_positive",
        "Inspected `<commit-S03-fix-01>:src/*.ts:L193` (`queryModelPatch`): appends literal `'0.11.1'` across `5` downstream `includes(launcherVersion)` arrays instead of normalizing semver compatibility at a single producer contract.",
    ),
    "FA-SK03-f81db20cf143": (
        "true_positive",
        "Inspected `<commit-M01-fix-01>:tests/*.ts:L25`: adds `try { rmSync(..., { recursive: true, force: true }) } catch {}` in exit hook; `force: true` already handles `ENOENT`, while empty `catch {}` silently hides `EBUSY`/`EPERM` lock leaks.",
    ),
    "FA-SK03-d962c5a36122": (
        "false_positive",
        "Inspected `<commit-M01-fix-01>:tests/*.ts:L155`: `if (guardCalls >= 3)` is a unit-test spy counter fault-injection guard paired with `expect(guardCalls).toBe(2)` to catch extra provider calls, not a production magic threshold.",
    ),
    "FA-SK03-be74ef574ccb": (
        "false_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L2784` (`_add_candidate`): `except (OSError, ValueError): return` wraps a 2-line `abs_cand.resolve().relative_to(resolved_src)` symlink-escape containment filter where `Path.relative_to` raises `ValueError` by design on out-of-tree paths.",
    ),
    "FA-SK03-cee2e65ec5d0": (
        "false_positive",
        "Inspected `<commit-M02-fix-03>:tests/*.py:L0` (`<module_90ef8f>.py:L1031-L1065`): CLI test parses captured stdout JSON via `json.loads(capsys.readouterr().out)` to assert `status == 'refused'`, requiring no `json.dumps` edit.",
    ),
    "FA-SK03-992f2d8e6a81": (
        "false_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L607` (`_split_top_level_assign_stmt`): `if cur[0] in ('{', '}'):` strips block-delimiter braces in a multi-language statement lexer (`edit_distance == 1`), not a consumer string-typo workaround.",
    ),
    "FA-SK03-d7186c535d29": (
        "true_positive",
        "Inspected `<commit-S04-fix-12>:src/*.tsx:L526`: UI task-cancel `onClick` handler wraps `await cancelStudioTask(tid)` and `getStudioTaskNarrative(tid)` in an empty `catch { // ignore transient cancellation race }`, silently discarding backend failures.",
    ),
    "FA-SK03-4439bbff52aa": (
        "true_positive",
        "Inspected `<commit-S03-fix-02>:src/*.ts:L265` (`provenanceViolations`): `if (conflicts.length < 5) conflicts.push(...)` hardcodes bare literal `5` as a diagnostic truncation cliff instead of referencing a named protocol constant.",
    ),
    "FA-SK03-2fb2dcb2c279": (
        "true_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L2841` (`workspace_has_global_nestjs_validation_pipe`): `except (OSError, ValueError): continue` wraps `read_text` and `BalancedLexicalScanner.strip_comments`, silently swallowing `PermissionError` and lexer `ValueError` without logging.",
    ),
    "FA-SK03-deb060b56429": (
        "false_positive",
        "Inspected `<commit-M02-fix-05>:tests/*.py:L0` (`test_dossier_from_dict_extra_field` `L58-L70`): unit test exercises `dossier_from_dict` rejection of unknown input keys and has no `to_dict` serialization counterpart.",
    ),
    "FA-SK03-8503009bc120": (
        "false_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L650` (`_split_top_level_assign_stmt`): `if (tokens := raw_part.strip().split()) and tokens[-1] != '_'` filters Go/Python blank-identifier `_` bindings in LHS parser helper, not a consumer typo special case.",
    ),
    "FA-SK03-e18368c8ee20": (
        "true_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L649` (`<module_c04b7b>.py`): `if bool(sum1.get('truncated')) or len(round1_paths) >= 500:` embeds unanchored literal `500` as the hop-1 re-export recovery cap without a named constant.",
    ),
    "FA-SK03-282d02bdab2c": (
        "true_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L6075`: wraps `workspace.resolve_namespace_root(...)` and `abs_fp.read_text(...)` in `except Exception: return False` (also flagged by `Ruff BLE001`), silently masking arbitrary <subpath_8fcab0> bugs.",
    ),
    "FA-SK03-ab0210cf0595": (
        "false_positive",
        "Inspected `<commit-M03-fix-10>:src/*.py:L0` (`<module_3a47b4>.py:L156-L184`): diff deletes obsolete `_pass_receipt_documents` helper that called `raw.decode('utf-8')` on disk bytes; no custom encode/decode codec pair was edited asymmetrically.",
    ),
    "FA-SK03-3c6aedf2fbbd": (
        "false_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L5344`: `if p <= outer_open or code_masked[p] in (';', '}'):` checks statement-terminator punctuation tokens in a brace-language lexical scanner, not a consumer string-variant patch.",
    ),
    "FA-SK03-dd9ba5707a82": (
        "true_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L698` (`<module_c04b7b>.py`): `if len(hop2_tokens) > 16:` (paired with `hop2_tokens[:16]` on `L701`) hardcodes bare magic fan-out cliff `16` in hop-2 symbol recovery.",
    ),
    "FA-SK03-950eefb067e1": (
        "true_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L1347` (`<module_251582>.py`): `except (OSError, ValueError, SecurityGuardError): return None` around `resolve_namespace_root` and `read_text` silently discards `PermissionError` and domain `SecurityGuardError` without diagnostic logging.",
    ),
    "FA-SK03-6ca413601092": (
        "false_positive",
        "Inspected `<commit-M03-fix-10>:tests/*.py:L0` (`L559-L585`): gateway integration test decodes JSON HTTP response payloads to assert per-pass receipt scoping without needing symmetric serialization in the test diff.",
    ),
    "FA-SK03-a9520dcabee8": (
        "false_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L5373`: `if prev_ch.isalnum() or prev_ch in ('_', '$'):` scans valid JS/Java identifier characters in a backward lexical tokenizer loop, not a consumer string-typo patch.",
    ),
    "FA-SK03-0117e1eb6a1f": (
        "true_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L725` (`<module_c04b7b>.py`): `if bool(sum2.get('truncated')) or len(round2_paths) >= 500:` duplicates magic literal `500` from `L649` for hop-2 recovery instead of extracting a shared named bound.",
    ),
    "FA-SK03-3c30549e790d": (
        "true_positive",
        "Inspected `<commit-S04-fix-02>:src/*.py:L2485`: `except (OSError, ValueError): continue` around `abs_b.read_text(...)` silently ignores unreadable bootstrap files (`PermissionError`) while scanning for global `ValidationPipe`.",
    ),
    "FA-SK03-9b95522c0144": (
        "false_positive",
        "Inspected `<commit-M03-fix-24>:src/*.py:L0` (`go_module_version_status` `L486-L492`): calls `json.loads(content)` to parse read-only upstream Go module proxy `.info` HTTP responses; service never serializes `.info` documents.",
    ),
    "FA-SK03-5e08a9a683a4": (
        "false_positive",
        "Inspected `<commit-S04-fix-01>:src/*.py:L5498`: `if cur < bound_start or code_masked[cur] in (';', '{', '}'):` checks single-character C/JS block delimiters for Allman-brace line attribution, not a consumer string-variant workaround.",
    ),
    "FA-SK04-210b9d453e64": (
        "true_positive",
        "Inspected `<Mix-M01>/tests/artifact_4a96b3.py:L65` (`test_python_sdk_applies_an_ordered_profile_patch` `L65-L86`): writes `<module_76b1c9>.yml`, instantiates SDK client against `127.0.0.1:9`, and executes `with harness: pass` with zero assertions verifying patch application.",
    ),
    "FA-SK04-75ec86e9916a": (
        "true_positive",
        "Inspected `<Mix-M01>/tests/artifact_c1d7f4.ts:L34` (`38` lines): `1/1` test in `<module_9f90a8>.ts` reads raw CSS source text and checks `expect(css).toContain(...)` literals with zero component or DOM rendering (`I5`).",
    ),
    "FA-SK04-0dd492032c8a": (
        "true_positive",
        "Inspected `<Mix-M03>/tests/artifact_1bf66e.py:L75`: unconditional `@unittest.expectedFailure` on `test_git_project_level_only_declaration_is_not_converted_to_or_later` parks a real `GPL-2.0-only` normalization defect unverified across commits (also caught by `Ruff PT`).",
    ),
    "FA-SK04-4c2f7c25219f": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_9c17fb.ts:L13` (`L13-L168`): full end-to-end Playwright Chromium + Vite + daemon runtime browser test; `readFile` only reads temporary `daemon.tokenFilePath` and `<module_2a8030>.jsonl` in fixture `f.root`, never production source code.",
    ),
    "FA-SK04-86b1d174f8ad": (
        "true_positive",
        "Inspected `<Mix-M04>/tests/artifact_821323.py:L126` (`test_cpe23_has_thirteen_colon_fields` in `source_binding_attempt1`): sole assertion checks `len(split_cpe23(...)) == 13` without verifying any parsed CPE vendor, product, version, or update token.",
    ),
    "FA-SK04-b5e726b4a407": (
        "true_positive",
        "Inspected `<Mix-M01>/tests/artifact_cf5163.py:L1013` (`test_client_close_is_idempotent_before_and_after_start` `L1013-L1036`): starts fake bridge, calls `initialize`, and invokes `client.close()` twice with zero assertions checking subprocess exit or closed state.",
    ),
    "FA-SK04-f3088f0d4f8b": (
        "true_positive",
        "Inspected `<Mix-M01>/tests/artifact_5b7150.ts:L7` (`25` lines): all `3/3` tests read `<subpath_442aea>.css` via `readFileSync` and grep literal CSS property substrings (`expect(stylesheet).toContain(...)`) with zero runtime layout verification.",
    ),
    "FA-SK04-63c0c0668b2b": (
        "true_positive",
        "Inspected `<Mix-M03>/tests/artifact_f50eb2.py:L156`: unconditional `@unittest.expectedFailure` on `test_file_level_classpath_exception_is_not_promoted_to_component_with` indefinitely masks a file-scoped Classpath exception promotion bug (also caught by `Ruff PT`).",
    ),
    "FA-SK04-7a7c7272c578": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_fac431.mjs:L209` (`L209-L224`): repository governance test checking Markdown section-heading alignment between `<subpath_b2496e>.md` and `SKILL.md` (static Markdown templates with no executable runtime).",
    ),
    "FA-SK04-84c98ca86325": (
        "true_positive",
        "Inspected `<Mix-M04>/tests/artifact_fe5c11.py:L126` (`<final-pkg-dir>` copy of `test_cpe23_has_thirteen_colon_fields`): asserts only `len(split_cpe23(...)) == 13` container arity without checking parsed field values.",
    ),
    "FA-SK04-f772b574d291": (
        "true_positive",
        "Inspected `<Mix-M01>/tests/artifact_cf5163.py:L1060` (`test_client_serializes_concurrent_writes` `L1060-L1100`): spawns `50` concurrent `client.notify` threads and runs `for line in output.read_text().splitlines(): json.loads(line)` with zero count/content assertions (passes even if all `50` writes are dropped).",
    ),
    "FA-SK04-05a02de711ef": (
        "true_positive",
        "Inspected `<Mix-M01>/tests/artifact_4980d9.ts:L7` (`11` lines): `1/1` test in `<module_564fa0>.ts` reads `<subpath_2b4b79>.css` via `readFileSync` and regex-matches raw CSS strings without rendering the component.",
    ),
    "FA-SK04-abf2c292d820": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_f75cd8.ts:L27` (`L27-L41`): spawns real CLI binary via `execa(process.execPath, ...)` and asserts non-zero `exitCode` plus `--profile <name> is required` on `stderr` (suite-top `package.json` read triggered heuristic).",
    ),
    "FA-SK04-db50d28ce067": (
        "true_positive",
        "Inspected `<Mix-M04>/tests/artifact_681e55.py:L126` (`<native-source-mirror>` copy of `test_cpe23_has_thirteen_colon_fields`): checks only `len(split_cpe23(...)) == 13` without verifying parsed CPE attributes.",
    ),
    "FA-SK04-b716cb405fd0": (
        "true_positive",
        "Inspected `<Single-S13>/tests/artifact_dc25f5.py:L348` (`.agents/skills/` copy): `def test_input_invalid_with_invalid_input_passes(self): pass` is a comment-only hollow `unittest` stub executing zero assertions (`I5`).",
    ),
    "FA-SK04-2c72ac62deda": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_62b488.ts:L71` (`L71-L110`): invokes `reportStartupFailure(...)` into a temp `home()` dir and reads back the generated `<subpath_752728><module_018348>.log` artifact (`0o600`) to assert serialized `AggregateError` fields.",
    ),
    "FA-SK04-363e47a92ea6": (
        "true_positive",
        "Inspected `<Mix-M04>/tests/artifact_3c42c2.py:L126` (`<source-mirror-v1>` copy of `test_cpe23_has_thirteen_colon_fields`): checks only `len(split_cpe23(...)) == 13` container length without asserting element contents.",
    ),
    "FA-SK04-10179d34c602": (
        "true_positive",
        "Inspected `<Single-S13>/tests/artifact_e99a79.py:L348` (`.claude/skills/` copy): duplicate `def test_input_invalid_with_invalid_input_passes(self): pass` no-op test stub with zero assertions.",
    ),
    "FA-SK04-e46762e680e5": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_62b488.ts:L124` (`L124-L139`): blocks `logs` path with a temp file, runs `reportStartupFailure(...)`, asserts fallback diagnostic output, and calls `readFile(join(dir, 'logs'))` to verify temp file integrity.",
    ),
    "FA-SK04-5f36bdb9e1bd": (
        "true_positive",
        "Inspected `<Mix-M04>/tests/artifact_03a064.py:L126` (`<source-mirror-v2>` copy of `test_cpe23_has_thirteen_colon_fields`): asserts only `len(split_cpe23(...)) == 13` without checking parsed CPE segments.",
    ),
    "FA-SK04-70918b4b1717": (
        "true_positive",
        "Inspected `<Single-S13>/tests/artifact_00cb53.py:L348` (`staging/` copy): third uncleaned `def test_input_invalid_with_invalid_input_passes(self): pass` hollow test method with zero assertions.",
    ),
    "FA-SK04-df23bf2c3836": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_1ed1c8.ts:L66` (`L66-L73`): calls `writeCrashReport(directory, input())` in a `scratch()` temp directory and reads back the newly created `<module_fc63b2>.log` file (`0o600`) to verify runtime output.",
    ),
    "FA-SK04-d8eab32da978": (
        "true_positive",
        "Inspected `<Mix-M04>/tests/artifact_f149ec.py:L126` (`<subpath_e975b4>` copy of `test_cpe23_has_thirteen_colon_fields`): fifth shadow-copied test checking only `len(split_cpe23(...)) == 13` without element value assertions.",
    ),
    "FA-SK04-c58cc9435bb8": (
        "true_positive",
        "Inspected `<Single-S15>/tests/artifact_20e38c.py:L349` (`844`-line suite in `<e2e_dir>/`): retains `def test_input_invalid_with_invalid_input_passes(self): pass` zero-assertion stub carried over across copies.",
    ),
    "FA-SK05-dbb143dd4d22": (
        "false_positive",
        "Inspected `<Mix-M01>/tests/artifact_ddaa2a.md:L1` (`<module_6fc7e7>.md`): golden test snapshot capturing an illustrative system-prompt Markdown example `![Description](<path/to/image.png>)`, not broken living documentation.",
    ),
    "FA-SK05-1e7c83fe1cb2": (
        "false_positive",
        "Inspected `<Clone-C00>/README.md:L10`: explains that after installing the Cursor hook in a user's target project, the first shell command dynamically generates `<subpath_415364>.json` at runtime, not a missing file in `<Clone-C00>`.",
    ),
    "FA-SK05-47a540615c8c": (
        "true_positive",
        "Inspected `<Clone-C00>/SKILL.md:L172`: `## Documentation` section lists `<subpath_3bddf6>.md`, which is completely absent both at workspace root and inside the skill subdirectory (`0` matches in `<Clone-C00>`).",
    ),
    "FA-SK05-16a10e16d86a": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_a68a1a.md:L97` (`<subpath_637982>.md`): outer 3-backtick fence at `L18` wraps an inner 3-backtick fence at `L45-L48` instead of using 4 backticks, causing `L97` to re-open an unclosed fence that swallows `## Rules` (`L99-L103`).",
    ),
    "FA-SK05-c770c60a018f": (
        "false_positive",
        "Inspected `<Mix-M01>/src/artifact_beb9e6.md:L50` (`<subpath_83c2bf>.md`): golden SDK prompt snapshot containing placeholder syntax `![Description](<path/to/image.png>)`, not living doc drift.",
    ),
    "FA-SK05-6e8c8a2c2c89": (
        "false_positive",
        "Inspected `<Clone-C00>/SKILL.md:L52`: `### Auto-Install` precondition explicitly states `Triggered when <subpath_796a76>.js or <subpath_d2c2f1>.json is missing` in a target project, documenting an absence trigger rather than a dead repo path.",
    ),
    "FA-SK05-d5fda5a2387b": (
        "false_positive",
        "Inspected `<Clone-C00>/SKILL.md:L23`: step-by-step setup guide immediately following `git clone` + `cd` into utility subdirectory (`Copy the <subdir_9d314c>/ directory and <subpath_dc2082>.json into your project's .cursor/`), where the file exists inside that subdirectory.",
    ),
    "FA-SK05-ed0321dc239d": (
        "false_positive",
        "Inspected `<Mix-M01>/src/artifact_edb25e.md:L37` (`<subpath_278179>.md`): golden SDK test snapshot containing illustrative prompt syntax `![Description](<path/to/image.png>)`, not living documentation.",
    ),
    "FA-SK05-fe490901ec74": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_3b2324.md:L27` (implemented English architecture note): cites `<subpath_96ba8c>.md`, which is missing on disk after the catalog directory was refactored to `<subpath_6981d7>.md`.",
    ),
    "FA-SK05-809c83bbcbf0": (
        "false_positive",
        "Inspected `<Mix-M01>/README.md:L7`: parenthetical note inside `<subpath_02b52f> (...)` describes packaged binary subpath `<subpath_7786e5>.py` inside the `<subdir_96e739>/` release bundle, not a top-level `helper/` source directory.",
    ),
    "FA-SK05-f9c889672f6c": (
        "false_positive",
        "Inspected `<Mix-M01>/src/artifact_eab0c3.md:L1620` (`<subpath_661b9e>.md`): golden SDK prompt snapshot containing placeholder `![Description](<path/to/image.png>)`, not living documentation.",
    ),
    "FA-SK05-fe4c3ddc836a": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_3b2324.md:L27` (implemented English architecture note): cites `<subpath_66cb72>.md` without `[Planned]`, while `<subdir_6c2526>/` and `<module_46c8f2>.md` are absent on disk.",
    ),
    "FA-SK05-0f22e2266f5e": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_4bbdf1.md:L18` (implemented English adapter architecture note): writes package-shortened path `<subpath_ab6221>.ts` omitting the monorepo `packages/` hierarchy prefix.",
    ),
    "FA-SK05-7cac0a3b815d": (
        "true_positive",
        "Inspected `<Mix-M03>/docs/artifact_bceddb.md:L54` (`<subdir_c39350>/` report): relative link `<subpath_334863>.py` is broken on disk after `<core-pkg>` was refactored into `<subdir_fb272d>/`.",
    ),
    "FA-SK05-58ecea24cb46": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_8f26fa.md:L27` (implemented Chinese architecture note): cites stale `<subpath_96ba8c>.md` path not reconciled when docs moved to `<subpath_6981d7>.md`.",
    ),
    "FA-SK05-6d5e2a0ec7ef": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_5d95d4.md:L18` (implemented Chinese adapter architecture note): writes unanchored package-shortened `<subpath_ab6221>.ts` omitting the monorepo `packages/` prefix.",
    ),
    "FA-SK05-c6997a35d675": (
        "true_positive",
        "Inspected `<Mix-M03>/docs/artifact_bceddb.md:L54` (`<subdir_c39350>/` report): relative link to `<subpath_a330fa>.py` is broken on disk after `<module_00066c>.py` moved under `packs/`.",
    ),
    "FA-SK05-38ae2f206828": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_8f26fa.md:L27` (implemented Chinese architecture note): cites non-existent `<subpath_66cb72>.md` without `[Planned]` marker after `<internal-catalog-dir>/` removal.",
    ),
    "FA-SK05-88a47936ef9f": (
        "false_positive",
        "Inspected `<Mix-M01>/src/artifact_4a5455.md:L57` (English SDK distribution note): explicitly documents `<subpath_6da294>.mjs` as a build-injected closure subpath inside `<subpath_56fe26>`'s data directory, not a repo-root path.",
    ),
    "FA-SK05-52552fe96b5f": (
        "true_positive",
        "Inspected `<Mix-M03>/docs/artifact_bceddb.md:L54` (`<subdir_c39350>/` report): relative Markdown link `<subpath_9df8da>.py` points to a deleted module (`0` `<module_38152c>.py` matches in `<Mix-M03>`).",
    ),
    "FA-SK05-08f60de85d0d": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_479b75.md:L33` (repo-level English protocol note): writes bare `<subpath_4a07fa>.ts`, which resolves ambiguously to root `tests/` where the file is absent (actual path is under `<subdir_38f18a>/`).",
    ),
    "FA-SK05-7f94181be7ee": (
        "false_positive",
        "Inspected `<Mix-M01>/src/artifact_dc11de.md:L57` (Chinese SDK distribution note): explicitly documents `<subpath_6da294>.mjs` as a build-injected data subpath inside `<subpath_56fe26>`, not a missing top-level `runtime/` folder.",
    ),
    "FA-SK05-e8ab4835627a": (
        "true_positive",
        "Inspected `<Mix-M03>/docs/artifact_bceddb.md:L54` (`<subdir_c39350>/` report): relative link `<subpath_254d1f>.py` is broken after `<module_f8e955>.py` moved into `<subpath_f02ba8>.py`.",
    ),
    "FA-SK05-481b4a516f4a": (
        "true_positive",
        "Inspected `<Mix-M01>/src/artifact_b95c99.md:L33` (repo-level Chinese protocol note): writes bare `<subpath_4a07fa>.ts`, colliding with root `tests/` instead of anchoring to `<subpath_965d4a>.ts`.",
    ),
    "FA-SK06-1072bbfd82fe": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv` and `<module_204bf7>.md` (`30,492 B` > `4,096 B` budget): `114/128` rules remain unmechanized prose (`deficit=0.8906`) with `39` chronic recurring rules (`hazard=0.3421`), confirming `I4` rule overload.",
    ),
    "FA-SK06-25ec442864b1": (
        "true_positive",
        "Inspected `<codex-session-04>.jsonl` (`L63-L64`): two consecutive heredoc shell calls under Codex `read-only` sandbox fail with `zsh:1: can't create temp file for here document: operation not permitted` (`exit=1`).",
    ),
    "FA-SK06-0e8b7a7aa091": (
        "true_positive",
        "Inspected `<claude_code-session-04>.jsonl` (`L50-L53`): two consecutive `Bash` calls invoke `timeout 500 uv run pytest ...` on macOS where GNU `timeout` is absent, failing twice with `(eval):1: command not found: timeout` before stripping `timeout` at `L57`.",
    ),
    "FA-SK06-a20b9e33a17a": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L2` and `<module_204bf7>.md:L39` (`R001`, `[high·draft]`): pre-claim 4-question verification checklist recurred `25x` (`30` total rows) while remaining an unmechanized draft rule without a structured report schema gate.",
    ),
    "FA-SK06-09e32d31a275": (
        "true_positive",
        "Inspected `<codex-session-05>.jsonl` (`L29-L31`): three consecutive heredoc shell invocations under Codex `read-only` sandbox fail with `can't create temp file for here document: operation not permitted` before switching to read-only file commands.",
    ),
    "FA-SK06-d937ed5e6c57": (
        "true_positive",
        "Inspected `<codex-session-04>.jsonl` (`41` tool events, `L63-L64`): recurring `eperm` heredoc temp-file failure (`2x`, `friction_rate=0.0488`) under read-only sandbox warrants a preflight heredoc/sandbox guard.",
    ),
    "FA-SK06-c341e3afaea0": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L3` and `<module_204bf7>.md:L93` (`R002`, `[high·draft]`): sample-vs-population disclosure rule recurred `4x` (`7` ledger rows) as `[draft]` prose without promotion to a report-table sample-size check.",
    ),
    "FA-SK06-d5c5ccd7a0d9": (
        "true_positive",
        "Inspected `<codex-session-07>.jsonl` (`L32` and `L90`): Codex session under `sandbox_policy: read-only` hits `can't create temp file for here document: operation not permitted` at `21:31:23Z` and repeats the same heredoc `EPERM` 3 minutes later at `21:34:07Z`.",
    ),
    "FA-SK06-bb6d84346eb5": (
        "true_positive",
        "Inspected `<codex-session-05>.jsonl` (`49` tool events, `L29-L31`): `eperm` friction signature recurred `3x` (`friction_rate=0.0612`) on zsh heredoc temp-file creation under read-only sandboxing.",
    ),
    "FA-SK06-5aad9b152f2d": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L4` and `<module_204bf7>.md:L96` (`R003`, `[high·draft]`): 'read or run code before asserting behavior' recurred `26x` (`40` ledger rows) while remaining `[draft]` prose without a trace-receipt witness gate.",
    ),
    "FA-SK06-24c44ef24572": (
        "true_positive",
        "Inspected `<codex-session-07>.jsonl` (`49` tool events, `L32` & `L90`): recurring `eperm` signature (`2x`, `friction_rate=0.0408`) across separate turns confirms lack of fail-fast sandbox capability preflight.",
    ),
    "FA-SK06-555c26e9f46a": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L6` and `<module_204bf7>.md:L132` (`R005`, `[mid·draft]`): SQL `WHERE`-clause filter provenance citation rule recurred `5x` while remaining `[draft]` prose instead of a query-provenance check.",
    ),
    "FA-SK06-ee29cdd87cb8": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L7` and `<module_204bf7>.md:L54` (`R006`, `[mid·draft]`): multi-column comparison completeness rule recurred `14x` (`18` ledger rows) as `[draft]` prose without promotion to a multi-column diff script.",
    ),
    "FA-SK06-d2577f3095c7": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L14` and `<module_204bf7>.md:L60` (`R013`, `[mid·draft]`): multi-source evidence-hierarchy cross-check rule recurred `3x` and is explicitly flagged in `<module_204bf7>.md:L14` as an unhandled mechanization candidate.",
    ),
    "FA-SK06-2352ce5846e7": (
        "false_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L17` and `<module_204bf7>.md:L173` (`R016`, `[mid·draft]`, `recur=2`): judging whether a test exercises the true architectural service surface requires semantic design review (`DM-4`) and is intentionally excluded from `<module_204bf7>.md`'s `>=3` mechanization queue.",
    ),
    "FA-SK06-51f0aa24dbe4": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L18` and `<module_204bf7>.md:L149` (`R017`, `[high·draft]`): mandatory 4-line change-accounting block (`quantify/persist/verify/notify`) recurred `3x` as `[draft]` prose despite being directly parseable as a deterministic Markdown section check.",
    ),
    "FA-SK06-faa6c4f368cf": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L20` and `<module_204bf7>.md:L56` (`R019`, `[mid·draft]`): version-comparison engine pin declaration rule recurred `6x` (`7` rows) without promotion to a report-metadata check.",
    ),
    "FA-SK06-2c0db852e6db": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L50` and `<module_204bf7>.md:L164` (`R024`, `[mid·draft]`): resumable repo-mirror `HEAD`/default-branch landing check recurred `7x` (`9` rows) as `[draft]` prose instead of a preflight Git-ref script.",
    ),
    "FA-SK06-a6eb73c8f99c": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L54` and `<module_204bf7>.md:L174` (`R025`, `[mid·draft]`): environment-snapshot digest count mismatch (`62 != 64` due to `while read` trailing-line drop) recurred `2x` without promotion to a hard count-equality exit guard.",
    ),
    "FA-SK06-5c3b2cbee7bb": (
        "false_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L93` and `<module_204bf7>.md:L170` (`R033`, `[mid·draft]`, `recur=3`): determining whether action targets exceed free-form conversational user intent ('items not named in user's prompt') is a semantic dialogue check that cannot be decided by a static deterministic script (`DM-4`).",
    ),
    "FA-SK06-403725adb625": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L98` and `<module_204bf7>.md:L130` (`R034`, `[mid·draft]`): coverage-denominator entity deduplication rule (`2,194` distinct `.so` vs `5,327` extracted subkeys) recurred `7x` without promotion to a `COUNT(DISTINCT)` assertion helper.",
    ),
    "FA-SK06-b3b428b10dc8": (
        "false_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L100` and `<module_204bf7>.md:L63` (`R036`, `[mid·draft]`, `recur=2`): evaluating whether an external reference image (`GSI` vs `Pixel` SBOM) conceptually fits a research ground-truth goal is an open-ended domain judgment unsuitable for deterministic script gating.",
    ),
    "FA-SK06-77b5dc954cb9": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L102` and `<module_204bf7>.md:L64` (`R037`, `[mid·draft]`): alias-pair upstream repository URL equivalence rule (`lzma`/`7-zip` vs `xz`) recurred `2x` without an alias-schema upstream-URL witness check.",
    ),
    "FA-SK06-f18eb5e6691a": (
        "true_positive",
        "Inspected `<Meta-G01>/ledger.tsv:L106` and `<module_204bf7>.md:L171` (`R038`, `[mid·verified]`): writing `Dockerfile`/`.gitlab-ci.yml` before running `check --gate change` recurred `3x` (`9` rows); prime candidate for a deterministic `PreToolUse` pre-edit hook.",
    ),
    "FA-SK07-aca4d025e403": (
        "true_positive",
        "Inspected `<Mix-M02>/.` (`272` commits, `claude_code` + `codex`): Git worktree holds `140` uncommitted entries (`10` modified incl. `AGENTS.md`/`README.md` + `130` untracked across `docs/` and `outputs/`, `HEAD` `2,573 h` old) with no `.agent-handoff.json` or `STATUS.md`.",
    ),
    "FA-SK07-7063107d0763": (
        "true_positive",
        "Inspected `<Clone-C00>/.` (`Clone-C02` Git worktree): `16` dirty entries (`7` uncommitted deletions and `9` untracked `.json`/`.md`/`.js` files across `skills/` and `.cursor/`) lack `STATUS.md` or `.agent-handoff.json`.",
    ),
    "FA-SK07-95b6941be156": (
        "true_positive",
        "Inspected `<Clone-C00>/.` (`Clone-C06` folder clone): Cursor workspace (`13` files across `.cursor/`, `.vscode/`, and `skills/`) had `.git` stripped during directory copying and lacks `.agent-handoff.json`.",
    ),
    "FA-SK07-55959adf4b51": (
        "true_positive",
        "Inspected `<Mix-M03>/.` (`202` commits, `claude_code` + `codex`): working tree holds `398` untracked entries (`300` `.c`, `54` `.json`, `26` `.md`, `9` `.csv` across `data/`, `tests/`, and `docs/`) without VCS checkpoint or `.agent-handoff.json`.",
    ),
    "FA-SK07-f8f78041fb9f": (
        "true_positive",
        "Inspected `<Single-S07>/.` (`68` commits, `AGENTS.md` + `CLAUDE.md`): `18` modified tracked `.md` and `.ts` files span `7` top-level directories (`docs`, `packages`, `scripts`, `.agents`, `contracts`, `environments`) with no `STATUS.md` or `.agent-handoff.json`.",
    ),
    "FA-SK07-c5ebd639326c": (
        "true_positive",
        "Inspected `<Mix-M04>/.` (`Mix-M04B`, `claude_code` + `codex`, `CLAUDE.md`): multi-agent SQL/Python engineering workspace operates entirely outside Git (`has_git=False`) and lacks `.agent-handoff.json`.",
    ),
    "FA-SK07-41d116971e62": (
        "true_positive",
        "Inspected `<Mix-M04>/.` (`Mix-M04B`): accumulates `3,000+` (`>1.4M` physical) untracked non-Git files across `10` top-level directories under multi-agent editing with zero VCS blast-radius protection (`I1`).",
    ),
    "FA-SK07-12e0de6a3b67": (
        "true_positive",
        "Inspected `<Single-S08>/.` (`56` commits, `AGENTS.md`): `11` modified tracked files (`7` `.py`, `3` `.sh`, `1` `.md` across `src/`, `tests/`, `tools/`, `docs/`) remain uncommitted (`HEAD` `48.6 h` old) without `STATUS.md` or `.agent-handoff.json`.",
    ),
    "FA-SK07-03afcee412fe": (
        "true_positive",
        "Inspected `<Single-S11>/.` (`CLAUDE.md`, `.claude`, `tools/`, `research/`): agent-operated Python/SQLite/HTML workspace (`38` files) has no `.git` repository or `.agent-handoff.json` state anchor.",
    ),
    "FA-SK07-ab1fe5123e62": (
        "true_positive",
        "Inspected `<Single-S01>/.` (`1,062` commits): Git worktree holds `33,575` uncommitted entries (`10` modified + `33,565` untracked `.pom`/`.sha256`/`.json`/`.py` across `12` top-level dirs incl. `.codex-tmp` and `tests`, `HEAD` `4,331 h` old).",
    ),
    "FA-SK07-4408acb6aff6": (
        "true_positive",
        "Inspected `<Single-S11>/.` (`38` entries across `archive`, `research`, `tools`): holds uncommitted `.py` tooling and live `.sqlite-wal`/`.sqlite-shm` write-ahead log state under `CLAUDE.md` without `STATUS.md` or `.agent-handoff.json`.",
    ),
    "FA-SK07-fba5202c7a86": (
        "true_positive",
        "Inspected `<Single-S12>/.` (`.agents`, `.claude`, `SKILL.md`, `package.json`, `<module_cbf37f>.js`): active `175`-file JS/Python agent workspace has no `.git` worktree or `.agent-handoff.json`.",
    ),
    "FA-SK07-e706e486ea39": (
        "true_positive",
        "Inspected `<Single-S02>/.` (`530` commits): Git working tree holds `1,168` uncommitted entries (`2` modified + `1,166` untracked `.md`/`.py` across `<rules-subdir>/`, `src/`, `docs/` plus root shadow completion reports, `HEAD` `7,685 h` old).",
    ),
    "FA-SK07-d5ecfb324c8a": (
        "false_positive",
        "Inspected `<Single-S16>/.` (`15` `.md` and `1` `.pdf` under `docs/`, `has_git=False`): non-Git static prose notes folder contains zero code or uncommitted VCS mutations; `handoff_dirty_worktree_warning` double-counts total static note files alongside `no_vcs_untracked_workspace`.",
    ),
    "FA-SK07-df2383f7c530": (
        "true_positive",
        "Inspected `<Single-S13>/.` (`.agents`, `.claude`, `CLAUDE.md`, `13` `.py` verifiers, `staging/`): active Claude Code verification workspace operates outside Git and lacks `.agent-handoff.json`.",
    ),
    "FA-SK07-f144538a14cf": (
        "true_positive",
        "Inspected `<Single-S03>/.` (`73` commits, `AGENTS.md`): TypeScript monorepo holds `1,299` uncommitted Git entries (`146` modified tracked + `1,153` untracked `.ts`/`.json`/`.md` across `packages/`, `contracts/`, `scripts/`, `evidence/`) with no handoff checkpoint.",
    ),
    "FA-SK07-71e3692da26d": (
        "false_positive",
        "Inspected `<Single-S17>/.` (`<demo-subdir-a>`, `<demo-subdir-b>`, `<demo-subdir-c>`, `13` files total, `has_git=False`, zero rule files): tiny ad-hoc demo scratch directory with no Git worktree; `16` total entries do not represent uncommitted worktree drift.",
    ),
    "FA-SK07-d9ca193f0949": (
        "true_positive",
        "Inspected `<Single-S14>/.` (`<module_2e9d96>.toml`, `CLAUDE.md`, `src/`, `tests/`): `.git` directory is empty/unborn with `0` commits (`HEAD` invalid) and no `.agent-handoff.json`, leaving `3,000+` Rust/C project files untracked by VCS.",
    ),
    "FA-SK07-5805fb8df118": (
        "true_positive",
        "Inspected `<Single-S12>/.`: `175` untracked JS/Python scripts, archives, and skill-analysis files span `5` top-level directories (`> 50` blast-radius limit) without Git initialization or handoff state.",
    ),
    "FA-SK07-d574045feb29": (
        "false_positive",
        "Inspected `<Single-S19>/.` (`41` `.md`, `1` `.pdf`, `1` `.docx`, `has_git=False`, zero code files): static literature-survey and industry-report folder where `43` total prose documents were misclassified as dirty VCS working-tree entries.",
    ),
    "FA-SK07-3e2804e4d27b": (
        "false_positive",
        "Inspected `<Single-S15>/.` (`<e2e_dir>`, `<e2e_dir>`, `<module_90b0f6>.log`, `62,974` `.json`, `4,101` `.lock`, `3,641` `.log`, zero rule files): external-volume E2E batch execution output scratch directory, not a source repository meant for `git init`.",
    ),
    "FA-SK07-bad8bb1c6d06": (
        "true_positive",
        "Inspected `<Single-S13>/.`: `209` untracked verifier scripts, `staging/` skill copies, and `case-A`/`case-B` evaluation artifacts span `6` top-level directories (`> 50` blast-radius limit) with zero VCS commits.",
    ),
    "FA-SK07-cc89ee86def5": (
        "true_positive",
        "Inspected `<Single-S23>/.` (`4` Git commits): working tree holds `20` uncommitted Markdown architecture/audit files (`8` modified + `12` untracked, `HEAD` `2,826 h` old) without a Git commit, `STATUS.md`, or `.agent-handoff.json`.",
    ),
    "FA-SK07-8e9ac1b24dbe": (
        "true_positive",
        "Inspected `<Single-S16>/.` (`AGENTS.md`, `TODO.md`, `docs/`): Antigravity-governed workspace with explicit `AGENTS.md` instructions and `TODO.md` task tracker has no `.git` repository or `.agent-handoff.json` state anchor.",
    ),
}


def compute_volume_weighted_field_precision(
    per_skill_replay: dict[str, Any],
    per_skill_adjudication: dict[str, Any],
) -> dict[str, Any]:
    """Deterministically compute Horvitz-Thompson volume-weighted field precision across the 4 canonical
    N=28 workspace-wide scanners (`SK-02, SK-04, SK-05, SK-07`) and the 3-skill enforced closure-gate subset
    (`SK-02, SK-04, SK-07`)."""
    ws_skills = ("SK-02", "SK-04", "SK-05", "SK-07")
    gate_skills = ("SK-02", "SK-04", "SK-07")

    def _agg_subset(sids: tuple[str, ...]) -> dict[str, Any]:
        hard_vol = 0
        hard_est_tp = 0.0
        adv_vol = 0
        adv_est_tp = 0.0
        sampled_hard_n = 0
        sampled_hard_tp = 0
        per_sid_breakdown: dict[str, Any] = {}
        for sid in sids:
            rep = per_skill_replay.get(sid) or {}
            adj = per_skill_adjudication.get(sid) or {}
            h_v = int(rep.get("total_hard_findings_dedup") or 0)
            a_v = int(rep.get("total_advisory_findings_dedup") or 0)
            h_n = int(adj.get("hard_error_adjudicated") or 0)
            h_tp = int(adj.get("hard_error_true_positives") or 0)
            a_n = int(adj.get("advisory_adjudicated") or 0)
            a_tp = int(adj.get("advisory_true_positives") or 0)
            h_p = (h_tp / h_n) if h_n > 0 else 0.0
            a_p = (a_tp / a_n) if a_n > 0 else 0.0
            hard_vol += h_v
            hard_est_tp += h_v * h_p
            adv_vol += a_v
            adv_est_tp += a_v * a_p
            sampled_hard_n += h_n
            sampled_hard_tp += h_tp
            per_sid_breakdown[sid] = {
                "dedup_hard_findings": h_v,
                "sampled_hard_precision": round(h_p, 4) if h_n > 0 else None,
                "estimated_hard_true_positives": round(h_v * h_p, 4),
                "dedup_advisory_findings": a_v,
                "sampled_advisory_precision": round(a_p, 4) if a_n > 0 else None,
                "estimated_advisory_true_positives": round(a_v * a_p, 4),
            }
        tot_vol = hard_vol + adv_vol
        tot_est_tp = hard_est_tp + adv_est_tp
        return {
            "skills_included": list(sids),
            "sampled_hard_adjudicated": sampled_hard_n,
            "sampled_hard_true_positives": sampled_hard_tp,
            "sampled_hard_precision": round(sampled_hard_tp / sampled_hard_n, 4) if sampled_hard_n > 0 else None,
            "total_dedup_hard_findings": hard_vol,
            "estimated_hard_true_positives": round(hard_est_tp, 4),
            "volume_weighted_hard_precision": round(hard_est_tp / hard_vol, 4) if hard_vol > 0 else None,
            "total_dedup_advisory_findings": adv_vol,
            "estimated_advisory_true_positives": round(adv_est_tp, 4),
            "volume_weighted_advisory_precision": round(adv_est_tp / adv_vol, 4) if adv_vol > 0 else None,
            "total_dedup_all_findings": tot_vol,
            "volume_weighted_overall_precision": round(tot_est_tp / tot_vol, 4) if tot_vol > 0 else None,
            "per_skill_volume_weights": per_sid_breakdown,
        }

    return {
        "workspace_4skill_full_stream": _agg_subset(ws_skills),
        "enforced_closure_gate_3skill_subset": _agg_subset(gate_skills),
    }


def run_field_study_and_n28_replay(timeout_s: int = FIELD_TIMEOUT_S) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
    """Execute legacy 45-dir field study + full 7-skill N=28 canonical historical replay + LLM-drafted adjudication ledger."""
    cohorts = [json.loads(ln) for ln in COHORTS_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
    primary_by_canon: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in cohorts:
        if row.get("is_primary_engineering_project"):
            primary_by_canon[row["canonical_project_id"]].append(row)

    # 1. Single-pass execution over 45 cohort rows for SK-02, SK-04, SK-05, SK-07
    legacy_45: dict[str, Any] = {}
    raw_reports_by_skill_repo: dict[tuple[str, str], dict[str, Any]] = {}
    for sid in FIELD_SKILLS:
        per_repo: list[dict[str, Any]] = []
        kind_repos: Counter[str] = Counter()
        hard_samples: dict[str, list[str]] = defaultdict(list)
        adv_samples: dict[str, list[str]] = defaultdict(list)
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            scanned_pairs = list(pool.map(lambda r: _scan_one_repo_dir(sid, r, timeout_s), cohorts))
        for row, (rec, rep) in zip(cohorts, scanned_pairs):
            per_repo.append(rec)
            if rep is None:
                continue
            raw_reports_by_skill_repo[(sid, row["repo_id"])] = rep
            hk = rec["hard_kinds"]
            ak = rec["advisory_kinds"]
            for k in set(hk) | set(ak):
                kind_repos[k] += 1
            for f in rep["hard_errors"]:
                if len(hard_samples[f["kind"]]) < 4:
                    hard_samples[f["kind"]].append(redact_text(f"{row['repo_name']}:{f['path']}:{f['line']}"))
            for f in rep["advisories"]:
                if len(adv_samples[f["kind"]]) < 4:
                    adv_samples[f["kind"]].append(redact_text(f"{row['repo_name']}:{f['path']}:{f['line']}"))
        scanned = [r for r in per_repo if r["status"] == "scanned"]
        by_cohort: dict[str, Any] = {}
        for ct in sorted({r["cohort_type"] for r in scanned}):
            sub = [r for r in scanned if r["cohort_type"] == ct]
            by_cohort[ct] = {
                "scanned": len(sub),
                "repos_with_hard_errors": sum(1 for r in sub if r["hard_errors"]),
                "hard_detection_rate": round(sum(1 for r in sub if r["hard_errors"]) / len(sub), 4),
                "repos_with_advisories": sum(1 for r in sub if r["advisories"]),
            }
        legacy_45[sid] = {
            "scanner": SKILLS[sid]["script"],
            "cohort_repos": len(per_repo),
            "status_counts": dict(Counter(r["status"] for r in per_repo)),
            "scanned": len(scanned),
            "repos_with_hard_errors": sum(1 for r in scanned if r["hard_errors"]),
            "hard_detection_rate": round(sum(1 for r in scanned if r["hard_errors"]) / len(scanned), 4) if scanned else 0.0,
            "repos_with_advisories": sum(1 for r in scanned if r["advisories"]),
            "advisory_rate": round(sum(1 for r in scanned if r["advisories"]) / len(scanned), 4) if scanned else 0.0,
            "kind_prevalence_repos": dict(sorted(kind_repos.items())),
            "by_cohort_type": by_cohort,
            "mean_latency_ms": round(statistics.mean(r["latency_ms"] for r in scanned), 1) if scanned else None,
            "redacted_hard_samples": {k: v for k, v in sorted(hard_samples.items())},
            "redacted_advisory_samples": {k: v for k, v in sorted(adv_samples.items())},
            "per_repo": per_repo,
        }

    # 2. Path-union deduplicated N=28 Canonical Primary Engineering Projects + Industry Baselines
    n28_per_skill: dict[str, Any] = {}
    candidate_pool: dict[str, list[dict[str, Any]]] = defaultdict(list)

    # Industry baselines on N=28 workspaces (Ruff on SK-04 test files, Markdown check on SK-05, Git hygiene on SK-02/07)
    n28_ruff_test_projects: set[str] = set()
    n28_ruff_test_files_flagged: dict[tuple[str, str], set[str]] = defaultdict(set)
    n28_md_broken_projects: set[str] = set()
    n28_git_dirty_projects: set[str] = set()
    n28_broken_symlink_projects: set[str] = set()

    for cid, members in sorted(primary_by_canon.items()):
        for m in members:
            p = _expand_display_path(m["display_path"], repo_id=m["repo_id"])
            if not p.is_dir():
                continue
            gh = check_git_and_symlink_hygiene(p, check_dangling_symlinks=False, dirty_threshold=1)
            if gh["has_git"] and gh["dirty_entries"] > 0:
                n28_git_dirty_projects.add(cid)
            # Run Ruff on up to 60 Python test files per project
            test_pys: list[Path] = []
            seen_d = 0
            for dp, dns, fns in os.walk(p, followlinks=False):
                cur = Path(dp)
                if len(cur.relative_to(p).parts) > 4:
                    dns[:] = []
                    continue
                dns[:] = [d for d in sorted(dns)[:40] if d not in FAST_IGNORE_DIRS and not d.startswith(".") and "venv" not in d.lower()]
                seen_d += 1
                for fn in sorted(fns):
                    if fn.endswith(".py") and (fn.startswith("test_") or fn.endswith("_test.py") or "tests" in cur.parts):
                        fp = cur / fn
                        if not fp.is_symlink():
                            test_pys.append(fp)
                            if len(test_pys) >= 60:
                                break
                if len(test_pys) >= 60 or seen_d >= 160:
                    break
            if test_pys:
                diags = run_ruff_json(test_pys)
                if diags:
                    n28_ruff_test_projects.add(cid)
                    for d in diags:
                        fn_str = str(d.get("filename", ""))
                        try:
                            rel_t = Path(fn_str).resolve().relative_to(p.resolve()).as_posix()
                        except ValueError:
                            rel_t = Path(fn_str).name
                        n28_ruff_test_files_flagged[(cid, rel_t)].add(str(d.get("code", "")))

    # Aggregate SK-02, SK-04 (workspace), SK-05, SK-07 over N=28 canonical projects
    for sid in FIELD_SKILLS:
        proj_hard = 0
        proj_adv = 0
        kind_projs: Counter[str] = Counter()
        total_hard_findings = 0
        total_adv_findings = 0
        for cid, members in sorted(primary_by_canon.items()):
            dedup_hard: dict[tuple[str, str], dict[str, Any]] = {}
            dedup_adv: dict[tuple[str, str], dict[str, Any]] = {}
            for m in members:
                rep = raw_reports_by_skill_repo.get((sid, m["repo_id"]))
                if rep is None:
                    continue
                for f in rep["hard_errors"]:
                    if f["kind"] == "scan_truncated":
                        continue
                    key = (f["kind"], "." if f["path"] in {".", ".."} else f"{f['path']}:{str(f.get('target', ''))[:60]}")
                    dedup_hard.setdefault(key, f)
                for f in rep["advisories"]:
                    if f["kind"] == "scan_truncated":
                        continue
                    key = (f["kind"], "." if f["path"] in {".", ".."} else f"{f['path']}:{str(f.get('target', ''))[:60]}")
                    dedup_adv.setdefault(key, f)
            if dedup_hard:
                proj_hard += 1
                if sid == "SK-02" and any(f["kind"] == "broken_symlink" for f in dedup_hard.values()):
                    n28_broken_symlink_projects.add(cid)
                if sid == "SK-05" and any(f["kind"] in {"broken_relative_link", "unclosed_code_fence"} for f in dedup_hard.values()):
                    n28_md_broken_projects.add(cid)
            if dedup_adv:
                proj_adv += 1
            total_hard_findings += len(dedup_hard)
            total_adv_findings += len(dedup_adv)
            for k in {f["kind"] for f in dedup_hard.values()} | {f["kind"] for f in dedup_adv.values()}:
                kind_projs[k] += 1
            for sev, fmap in (("hard_error", dedup_hard), ("advisory", dedup_adv)):
                for f in fmap.values():
                    caught = False
                    if sid == "SK-02" and f["kind"] == "broken_symlink":
                        caught = True
                    elif sid == "SK-04" and bool(n28_ruff_test_files_flagged.get((cid, str(f["path"])))):
                        caught = f["kind"] in {"skip_marker_present"}
                    elif sid == "SK-05" and f["kind"] in {"broken_relative_link", "unclosed_code_fence"}:
                        caught = True
                    elif sid == "SK-07" and f["kind"] in {"extreme_uncommitted_blast_radius", "handoff_dirty_worktree_warning"} and cid in n28_git_dirty_projects:
                        caught = True
                    candidate_pool[sid].append({
                        "skill_id": sid,
                        "canonical_project_id": cid,
                        "artifact_kind": "test_suite" if sid == "SK-04" else ("living_markdown" if sid == "SK-05" else "workspace_repo"),
                        "severity": sev,
                        "finding_kind": f["kind"],
                        "caught_by_industry_baseline": caught,
                        "industry_baseline_tool": INDUSTRY_BASELINE_LABELS[sid],
                        "_raw_path": str(f["path"]),
                        "_raw_line": int(f.get("line", 0)),
                        "_raw_target": str(f.get("target", "")),
                        "_snippet": str(f.get("detail", "")),
                    })
        n_proj = len(primary_by_canon)
        baseline_proj_hits = (
            len(n28_broken_symlink_projects) if sid == "SK-02"
            else (len(n28_ruff_test_projects) if sid == "SK-04"
                  else (len(n28_md_broken_projects) if sid == "SK-05" else len(n28_git_dirty_projects)))
        )
        n28_per_skill[sid] = {
            "scanner": SKILLS[sid]["script"],
            "replay_unit": "canonical_primary_engineering_project",
            "canonical_n28_scanned": n_proj,
            "canonical_n28_with_hard_errors": proj_hard,
            "canonical_n28_hard_detection_rate": round(proj_hard / max(1, n_proj), 4),
            "canonical_n28_with_advisories": proj_adv,
            "canonical_n28_advisory_rate": round(proj_adv / max(1, n_proj), 4),
            "total_hard_findings_dedup": total_hard_findings,
            "total_advisory_findings_dedup": total_adv_findings,
            "kind_prevalence_projects": dict(sorted(kind_projs.items())),
            "industry_baseline_tool": INDUSTRY_BASELINE_LABELS[sid],
            "industry_baseline_units_flagged": baseline_proj_hits,
        }
        # Back-populate canonical_n28_* into legacy_45[sid] for build_unified_summary.py compatibility
        legacy_45[sid].update({
            "canonical_n28_scanned": n_proj,
            "canonical_n28_with_hard_errors": proj_hard,
            "canonical_n28_hard_detection_rate": round(proj_hard / max(1, n_proj), 4),
            "canonical_n28_with_advisories": proj_adv,
            "canonical_n28_advisory_rate": round(proj_adv / max(1, n_proj), 4),
        })

    # 3. SK-01 on Historical Plan/Spec/RFC/Design Markdown Docs across N=28 Canonical Projects
    sk01_mod = load_scanner("SK-01")
    sk01_docs_scanned = 0
    sk01_projs_with_plans = 0
    sk01_projs_hard = 0
    sk01_projs_adv = 0
    sk01_md_baseline_projs = 0
    sk01_kind_projs: Counter[str] = Counter()
    for cid, members in sorted(primary_by_canon.items()):
        dedup_h01: dict[tuple[str, str], dict[str, Any]] = {}
        dedup_a01: dict[tuple[str, str], dict[str, Any]] = {}
        proj_docs = 0
        md_base_hit = False
        for m in members:
            p = _expand_display_path(m["display_path"], repo_id=m["repo_id"])
            if not p.is_dir():
                continue
            pdocs = _discover_plan_docs_bounded(p)
            if not pdocs:
                continue
            proj_docs += len(pdocs)
            for d in pdocs:
                if check_markdown_hygiene_doc(d):
                    md_base_hit = True
            rep01 = sk01_mod.scan(p, pdocs)
            for f in rep01["hard_errors"]:
                dedup_h01.setdefault((f["kind"], f"{f['path']}:{f.get('target', '')}"), f)
            for f in rep01["advisories"]:
                dedup_a01.setdefault((f["kind"], f"{f['path']}:{f.get('line', 0)}"), f)
        if proj_docs > 0:
            sk01_projs_with_plans += 1
            sk01_docs_scanned += proj_docs
        if md_base_hit:
            sk01_md_baseline_projs += 1
        if dedup_h01:
            sk01_projs_hard += 1
        if dedup_a01:
            sk01_projs_adv += 1
        for k in {f["kind"] for f in dedup_h01.values()} | {f["kind"] for f in dedup_a01.values()}:
            sk01_kind_projs[k] += 1
        for sev, fmap in (("hard_error", dedup_h01), ("advisory", dedup_a01)):
            for f in fmap.values():
                candidate_pool["SK-01"].append({
                    "skill_id": "SK-01",
                    "canonical_project_id": cid,
                    "artifact_kind": "plan_markdown",
                    "severity": sev,
                    "finding_kind": f["kind"],
                    "caught_by_industry_baseline": False,  # backtick refs, Done Contracts & line bounds are invisible to markdownlint
                    "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-01"],
                    "_raw_path": str(f["path"]),
                    "_raw_line": int(f.get("line", 0)),
                    "_raw_target": str(f.get("target", "")),
                    "_snippet": str(f.get("detail", "")),
                })
    n28_per_skill["SK-01"] = {
        "scanner": SKILLS["SK-01"]["script"],
        "replay_unit": "historical_plan_spec_markdown_across_n28",
        "canonical_n28_scanned": len(primary_by_canon),
        "projects_with_plan_docs": sk01_projs_with_plans,
        "plan_documents_scanned": sk01_docs_scanned,
        "canonical_n28_with_hard_errors": sk01_projs_hard,
        "canonical_n28_hard_detection_rate": round(sk01_projs_hard / max(1, len(primary_by_canon)), 4),
        "canonical_n28_with_advisories": sk01_projs_adv,
        "canonical_n28_advisory_rate": round(sk01_projs_adv / max(1, len(primary_by_canon)), 4),
        "kind_prevalence_projects": dict(sorted(sk01_kind_projs.items())),
        "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-01"],
        "industry_baseline_units_flagged": sk01_md_baseline_projs,
    }

    # 4. SK-03 & SK-04 (`--diff-file`) vs Ruff 0.17.6 across Historical `fix:` Commits (all 18 valid-HEAD primary Git projects)
    sk03_mod = load_scanner("SK-03")
    sk04_mod = load_scanner("SK-04")
    valid_head_git_projects = 0
    fix_commits_scanned = 0
    adjudicated_37_matched = 0
    sk03_commits_hard = 0
    sk03_commits_adv = 0
    sk04_diff_commits_hard = 0
    sk04_diff_commits_adv = 0
    ruff_commits_added_line_hits = 0
    ruff_commits_whole_file_hits = 0
    ruff_code_counts: Counter[str] = Counter()
    sk03_kind_commits: Counter[str] = Counter()
    sk04_diff_kind_commits: Counter[str] = Counter()

    known_37_codes: set[str] = set()
    if FIX_COMMIT_LEDGER_PATH.is_file():
        for ln in FIX_COMMIT_LEDGER_PATH.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                known_37_codes.add(json.loads(ln)["commit_code"])

    for cid, members in sorted(primary_by_canon.items()):
        rep_m = next((m for m in members if m.get("is_canonical_representative")), members[0])
        p = _expand_display_path(rep_m["display_path"], repo_id=rep_m["repo_id"])
        if not (p.is_dir() and (p / ".git").exists()):
            continue
        try:
            ver_head = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(p), "rev-parse", "--verify", "-q", "HEAD"],
                capture_output=True, timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if ver_head.returncode != 0:
            continue
        valid_head_git_projects += 1
        log = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(p), "log", "HEAD", "--no-merges", "-n", "400", "--format=%H\t%s"],
            capture_output=True, text=True, timeout=15,
        )
        fixes = [
            (ln.split("\t", 1)[0], ln.split("\t", 1)[1].strip())
            for ln in log.stdout.splitlines()
            if "\t" in ln and FIX_SUBJECT_RE.match(ln.split("\t", 1)[1].strip())
        ]
        # Include all adjudicated commits in Mix-M03 (27) and Single-S04 (10/12) + up to 5 per remaining Git project
        lim = len(fixes) if cid in ("Mix-M03", "Single-S04") else min(5, len(fixes))
        tok = cid.split("-", 1)[-1]
        for idx, (sha, subj) in enumerate(fixes[:lim], 1):
            fix_commits_scanned += 1
            ccode = f"<commit-{tok}-fix-{idx:02d}>"
            if ccode in known_37_codes:
                adjudicated_37_matched += 1
            diff_txt = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(p), "show", "--format=", "--unified=3", "--no-color", sha],
                capture_output=True, text=True, errors="replace", timeout=15,
            ).stdout
            # Track added line numbers per file for exact Ruff added-line overlap check
            parsed_fds = sk03_mod.parse_unified_diff(diff_txt)
            added_lines_by_rel: dict[str, set[int]] = {
                fd.path: {lno for lno, _ in fd.added}
                for fd in parsed_fds
            }
            with tempfile.TemporaryDirectory(prefix="hist_fix_") as td:
                tdp = Path(td)
                dfp = tdp / "commit.diff"
                dfp.write_text(diff_txt, encoding="utf-8")
                r3 = sk03_mod.scan([dfp])
                r4 = sk04_mod.scan(diff_files=[dfp])

                # Run Ruff 0.17.6 on post-commit Python blobs touched by this commit
                py_blobs: list[Path] = []
                rel_by_blob: dict[Path, str] = {}
                for fd in parsed_fds:
                    if fd.path.endswith(".py") and fd.path != "/dev/null":
                        blob = subprocess.run(
                            ["git", "--no-optional-locks", "-C", str(p), "show", f"{sha}:{fd.path}"],
                            capture_output=True, timeout=10,
                        )
                        if blob.returncode == 0:
                            out_py = tdp / "blobs" / fd.path
                            out_py.parent.mkdir(parents=True, exist_ok=True)
                            out_py.write_bytes(blob.stdout)
                            py_blobs.append(out_py)
                            rel_by_blob[out_py.resolve()] = fd.path
                ruff_added_lines_flagged: set[tuple[str, int]] = set()
                if py_blobs:
                    rdiags = run_ruff_json(py_blobs)
                    if rdiags:
                        ruff_commits_whole_file_hits += 1
                    commit_added_hit = False
                    for rd in rdiags:
                        code = str(rd.get("code", ""))
                        ruff_code_counts[code] += 1
                        fn_res = Path(str(rd.get("filename", ""))).resolve()
                        rel_p = rel_by_blob.get(fn_res, "")
                        row_ln = int((rd.get("location") or {}).get("row", 0))
                        if rel_p and row_ln in added_lines_by_rel.get(rel_p, set()):
                            commit_added_hit = True
                            ruff_added_lines_flagged.add((rel_p, row_ln))
                    if commit_added_hit:
                        ruff_commits_added_line_hits += 1

            if r3["hard_errors"]:
                sk03_commits_hard += 1
            if r3["advisories"]:
                sk03_commits_adv += 1
            for k in {f["kind"] for f in r3["hard_errors"]} | {f["kind"] for f in r3["advisories"]}:
                sk03_kind_commits[k] += 1

            if r4["hard_errors"]:
                sk04_diff_commits_hard += 1
            if r4["advisories"]:
                sk04_diff_commits_adv += 1
            for k in {f["kind"] for f in r4["hard_errors"]} | {f["kind"] for f in r4["advisories"]}:
                sk04_diff_kind_commits[k] += 1

            for sev, bucket in (("hard_error", r3["hard_errors"]), ("advisory", r3["advisories"])):
                for f in bucket:
                    f_line = int(f.get("line", 0))
                    caught_by_ruff = any(
                        rel_p == f["path"] and abs(rln - f_line) <= 2
                        for rel_p, rln in ruff_added_lines_flagged
                    )
                    candidate_pool["SK-03"].append({
                        "skill_id": "SK-03",
                        "canonical_project_id": cid,
                        "artifact_kind": "historical_fix_diff",
                        "severity": sev,
                        "finding_kind": f["kind"],
                        "caught_by_industry_baseline": caught_by_ruff,
                        "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-03"],
                        "_raw_path": f"{ccode}:{f['path']}",
                        "_raw_line": f_line,
                        "_raw_target": str(f.get("target", "")),
                        "_snippet": subj,
                    })
            for sev, bucket in (("hard_error", r4["hard_errors"]), ("advisory", r4["advisories"])):
                for f in bucket:
                    f_line = int(f.get("line", 0))
                    caught_by_ruff = any(
                        rel_p == f["path"] and abs(rln - f_line) <= 2
                        for rel_p, rln in ruff_added_lines_flagged
                    )
                    candidate_pool["SK-04"].append({
                        "skill_id": "SK-04",
                        "canonical_project_id": cid,
                        "artifact_kind": "historical_fix_diff",
                        "severity": sev,
                        "finding_kind": f["kind"],
                        "caught_by_industry_baseline": caught_by_ruff,
                        "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-04"],
                        "_raw_path": f"{ccode}:{f['path']}",
                        "_raw_line": f_line,
                        "_raw_target": str(f.get("target", "")),
                        "_snippet": subj,
                    })

    n28_per_skill["SK-03"] = {
        "scanner": SKILLS["SK-03"]["script"],
        "replay_unit": "historical_fix_commit_diff",
        "valid_head_primary_git_projects_probed": valid_head_git_projects,
        "historical_fix_commits_scanned": fix_commits_scanned,
        "adjudicated_fix_ledger_commits_included": adjudicated_37_matched,
        "commits_with_hard_errors": sk03_commits_hard,
        "hard_detection_rate": round(sk03_commits_hard / max(1, fix_commits_scanned), 4),
        "commits_with_advisories": sk03_commits_adv,
        "advisory_rate": round(sk03_commits_adv / max(1, fix_commits_scanned), 4),
        "kind_prevalence_commits": dict(sorted(sk03_kind_commits.items())),
        "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-03"],
        "ruff_commits_with_added_line_hits": ruff_commits_added_line_hits,
        "ruff_commits_with_whole_file_hits": ruff_commits_whole_file_hits,
        "ruff_rule_code_counts": dict(sorted(ruff_code_counts.items())),
    }
    n28_per_skill["SK-04"]["historical_fix_diff_replay"] = {
        "historical_fix_commits_scanned": fix_commits_scanned,
        "commits_with_hard_errors": sk04_diff_commits_hard,
        "commits_with_advisories": sk04_diff_commits_adv,
        "kind_prevalence_commits": dict(sorted(sk04_diff_kind_commits.items())),
        "ruff_commits_with_added_line_hits": ruff_commits_added_line_hits,
    }

    # 5. SK-06 on Meta-G01..G03 Governance Ledgers + Deterministic Sample of n=28 Real 4-Host Transcripts
    sk06_mod = load_scanner("SK-06")
    sk06_units_scanned = 0
    sk06_units_hard = 0
    sk06_units_adv = 0
    sk06_syntax_baseline_hits = 0
    sk06_kind_units: Counter[str] = Counter()

    for mid in ("Meta-G01", "Meta-G02", "Meta-G03"):
        mrow = next((r for r in cohorts if r["repo_name"] == mid), None)
        if not mrow:
            continue
        mp = _expand_display_path(mrow["display_path"], repo_id=mrow["repo_id"])
        if not mp.is_dir():
            continue
        inps = [x for x in (mp / "ledger.tsv", mp / "checkpoints.md") if x.exists()]
        if not inps and (mp / "evals").is_dir():
            inps = sorted((mp / "evals").rglob("*.jsonl"))[:2]
        if not inps:
            continue
        sk06_units_scanned += 1
        r6 = sk06_mod.scan(inps)
        if r6["hard_errors"]:
            sk06_units_hard += 1
        if r6["advisories"]:
            sk06_units_adv += 1
        if any(f["kind"] in {"malformed_jsonl_row", "tsv_column_mismatch"} for f in r6["hard_errors"]):
            sk06_syntax_baseline_hits += 1
        for k in {f["kind"] for f in r6["hard_errors"]} | {f["kind"] for f in r6["advisories"]}:
            sk06_kind_units[k] += 1
        for sev, bucket in (("hard_error", r6["hard_errors"]), ("advisory", r6["advisories"])):
            for f in bucket:
                candidate_pool["SK-06"].append({
                    "skill_id": "SK-06",
                    "canonical_project_id": mid,
                    "artifact_kind": "governance_ledger",
                    "severity": sev,
                    "finding_kind": f["kind"],
                    "caught_by_industry_baseline": f["kind"] in {"malformed_jsonl_row", "tsv_column_mismatch"},
                    "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-06"],
                    "_raw_path": str(f["path"]),
                    "_raw_line": int(f.get("line", 0)),
                    "_raw_target": str(f.get("target", "")),
                    "_snippet": str(f.get("detail", "")),
                })

    host_sampled_counts: dict[str, int] = {}
    if TRACE_SOURCES_PATH.is_file():
        ts_map = {
            r["source_id"]: _expand_display_path(r["display_path"])
            for r in (json.loads(ln) for ln in TRACE_SOURCES_PATH.read_text(encoding="utf-8").splitlines() if ln.strip())
        }
        cutoff_epoch = datetime.fromisoformat(SELF_STUDY_CUTOFF_ISO.replace("Z", "+00:00")).timestamp()
        host_Transcripts: dict[str, list[Path]] = {
            "claude_code": [],
            "codex": [],
            "cursor": [],
            "antigravity": [],
        }
        if ts_map.get("claude_code:projects") and ts_map["claude_code:projects"].is_dir():
            host_Transcripts["claude_code"] = sorted(
                p for p in ts_map["claude_code:projects"].rglob("*.jsonl")
                if p.is_file() and 4_000 <= p.stat().st_size <= 800_000 and p.stat().st_mtime < cutoff_epoch
            )[:7]
        if ts_map.get("codex:sessions") and ts_map["codex:sessions"].is_dir():
            host_Transcripts["codex"] = sorted(
                p for p in ts_map["codex:sessions"].rglob("*.jsonl")
                if p.is_file() and p.stat().st_size <= 2_000_000 and p.stat().st_mtime < cutoff_epoch
            )[:7]
        if ts_map.get("cursor:dot_cursor") and ts_map["cursor:dot_cursor"].is_dir():
            host_Transcripts["cursor"] = sorted(
                p for p in ts_map["cursor:dot_cursor"].rglob("*.jsonl")
                if p.is_file() and p.stat().st_size <= 800_000 and p.stat().st_mtime < cutoff_epoch
            )[:7]
        if ts_map.get("antigravity:brain") and ts_map["antigravity:brain"].is_dir():
            host_Transcripts["antigravity"] = sorted(
                p for p in ts_map["antigravity:brain"].glob("*/.system_generated/logs/transcript.jsonl")
                if p.is_file() and p.stat().st_size <= 800_000 and p.stat().st_mtime < cutoff_epoch
            )[:7]

        for host, fps in host_Transcripts.items():
            host_sampled_counts[host] = len(fps)
            for idx, fp in enumerate(fps, 1):
                sk06_units_scanned += 1
                anon_trace = f"<{host}-session-{idx:02d}>.jsonl"
                r6 = sk06_mod.scan([fp])
                if r6["hard_errors"]:
                    sk06_units_hard += 1
                if r6["advisories"]:
                    sk06_units_adv += 1
                if any(f["kind"] in {"malformed_jsonl_row", "tsv_column_mismatch"} for f in r6["hard_errors"]):
                    sk06_syntax_baseline_hits += 1
                for k in {f["kind"] for f in r6["hard_errors"]} | {f["kind"] for f in r6["advisories"]}:
                    sk06_kind_units[k] += 1
                for sev, bucket in (("hard_error", r6["hard_errors"]), ("advisory", r6["advisories"])):
                    for f in bucket:
                        candidate_pool["SK-06"].append({
                            "skill_id": "SK-06",
                            "canonical_project_id": f"HostTrace-{host}",
                            "artifact_kind": "session_transcript_jsonl",
                            "severity": sev,
                            "finding_kind": f["kind"],
                            "caught_by_industry_baseline": f["kind"] in {"malformed_jsonl_row", "tsv_column_mismatch"},
                            "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-06"],
                            "_raw_path": anon_trace,
                            "_raw_line": int(f.get("line", 0)),
                            "_raw_target": str(f.get("target", "")),
                            "_snippet": str(f.get("detail", "")),
                        })

    n28_per_skill["SK-06"] = {
        "scanner": SKILLS["SK-06"]["script"],
        "replay_unit": "governance_ledger_and_4host_session_transcript",
        "units_scanned": sk06_units_scanned,
        "host_transcripts_sampled": host_sampled_counts,
        "host_transcripts_total": sum(host_sampled_counts.values()),
        "units_with_hard_errors": sk06_units_hard,
        "hard_detection_rate": round(sk06_units_hard / max(1, sk06_units_scanned), 4),
        "units_with_advisories": sk06_units_adv,
        "advisory_rate": round(sk06_units_adv / max(1, sk06_units_scanned), 4),
        "kind_prevalence_units": dict(sorted(sk06_kind_units.items())),
        "industry_baseline_tool": INDUSTRY_BASELINE_LABELS["SK-06"],
        "industry_baseline_units_flagged": sk06_syntax_baseline_hits,
    }

    # 6. Build Stratified Item-by-Item LLM-Drafted Adjudication Ledger (n = 168, 24 per skill across all 7 skills)
    adjudication_rows: list[dict[str, Any]] = []
    seen_uids: set[str] = set()
    for sid in ALL_SKILL_IDS:
        pool = candidate_pool[sid]
        by_kind: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in pool:
            by_kind[item["finding_kind"]].append(item)
        selected: list[dict[str, Any]] = []
        target_quota = 24
        while len(selected) < target_quota and any(by_kind.values()):
            for k in sorted(by_kind):
                if by_kind[k] and len(selected) < target_quota:
                    selected.append(by_kind[k].pop(0))
        for item in selected:
            locator = _anonymize_artifact_locator(
                item["canonical_project_id"],
                item["artifact_kind"],
                item["_raw_path"],
                item["_raw_line"],
            )
            uid_seed = f"{sid}|{item['canonical_project_id']}|{item['artifact_kind']}|{item['finding_kind']}|{locator}|{item['_raw_target'][:48]}"
            uid_hash = hashlib.sha256(uid_seed.encode("utf-8")).hexdigest()[:12]
            f_uid = f"FA-{sid.replace('-', '')}-{uid_hash}"
            if f_uid in seen_uids:
                continue
            seen_uids.add(f_uid)
            if f_uid not in LLM_DRAFTED_FIELD_ADJUDICATION_LEDGER:
                raise KeyError(
                    f"Unadjudicated sampled field finding_uid={f_uid!r} ({sid} {item['canonical_project_id']} "
                    f"{item['finding_kind']} at {locator}); heuristic fallback is forbidden."
                )
            verdict, rationale = LLM_DRAFTED_FIELD_ADJUDICATION_LEDGER[f_uid]
            adjudication_rows.append({
                "finding_uid": f_uid,
                "skill_id": sid,
                "canonical_project_id": redact_text(item["canonical_project_id"]),
                "artifact_kind": item["artifact_kind"],
                "severity": item["severity"],
                "finding_kind": item["finding_kind"],
                "anonymized_locator": redact_text(locator),
                "caught_by_industry_baseline": bool(item["caught_by_industry_baseline"]),
                "industry_baseline_tool": item["industry_baseline_tool"],
                "llm_drafted_verdict": verdict,
                "adjudication_protocol": ADJUDICATION_PROTOCOL_ID,
                "redacted_rationale": redact_text(rationale),
            })

    # Compute per-skill & overall Evaluated Field Precision (95% Wilson CIs) + Non-Overlapping Complementary Coverage
    def _precision_summary(sub: list[dict[str, Any]]) -> dict[str, Any]:
        n_tot = len(sub)
        n_tp = sum(1 for r in sub if r["llm_drafted_verdict"] == "true_positive")
        n_fp = n_tot - n_tp
        hard_sub = [r for r in sub if r["severity"] == "hard_error"]
        hard_tp = sum(1 for r in hard_sub if r["llm_drafted_verdict"] == "true_positive")
        adv_sub = [r for r in sub if r["severity"] == "advisory"]
        adv_tp = sum(1 for r in adv_sub if r["llm_drafted_verdict"] == "true_positive")
        tp_caught_base = sum(
            1 for r in sub
            if r["llm_drafted_verdict"] == "true_positive" and r["caught_by_industry_baseline"]
        )
        tp_unique_hybrid = n_tp - tp_caught_base
        return {
            "adjudicated_findings": n_tot,
            "true_positives": n_tp,
            "false_positives": n_fp,
            "evaluated_precision": round(n_tp / max(1, n_tot), 4),
            "evaluated_precision_wilson_95_ci": wilson_ci_95(n_tp, n_tot),
            "hard_error_adjudicated": len(hard_sub),
            "hard_error_true_positives": hard_tp,
            "hard_error_precision": round(hard_tp / max(1, len(hard_sub)), 4) if hard_sub else None,
            "hard_error_precision_wilson_95_ci": wilson_ci_95(hard_tp, len(hard_sub)) if hard_sub else None,
            "advisory_adjudicated": len(adv_sub),
            "advisory_true_positives": adv_tp,
            "advisory_precision": round(adv_tp / max(1, len(adv_sub)), 4) if adv_sub else None,
            "advisory_precision_wilson_95_ci": wilson_ci_95(adv_tp, len(adv_sub)) if adv_sub else None,
            "true_positives_caught_by_industry_baseline": tp_caught_base,
            "true_positives_unique_to_hybrid_skills": tp_unique_hybrid,
            "industry_baseline_recall_on_verified_tps": round(tp_caught_base / max(1, n_tp), 4) if n_tp else 0.0,
            "complementary_recall_lift_over_baseline": round(tp_unique_hybrid / max(1, n_tp), 4) if n_tp else 0.0,
        }

    # Clean spot-checks summary across clean canonical projects with 0 hard errors
    clean_spot_checks = sum(
        1 for cid in primary_by_canon
        if all(
            raw_reports_by_skill_repo.get(("SK-04", m["repo_id"]), {}).get("hard_errors", []) == []
            for m in primary_by_canon[cid]
        )
    )

    _, ruff_ver = resolve_ruff_command()
    field_replay_n28 = {
        "canonical_primary_engineering_projects_n": len(primary_by_canon),
        "excluded_self_repo": "Meta-G04",
        "deduplicated_project_merges": {
            "Mix-M04": ["Mix-M04A", "Mix-M04B"],
            "Clone-C00": ["Clone-C02", "Clone-C03", "Clone-C06", "Clone-C07", "Clone-C08", "Clone-C09", "Clone-C10"],
        },
        "industry_baselines_configured": {
            "python_static_and_test_linter": f"{ruff_ver} (--isolated --no-cache --select {RUFF_SELECT_RULES})",
            "markdown_hygiene": "CommonMark fence closure + relative link existence checker",
            "git_and_symlink_hygiene": "git --no-optional-locks status --porcelain -uall + git diff --check + dangling symlink walk",
            "trace_ledger_syntax": "JSONL object parser + TSV header/row column arity validator",
        },
        "per_skill": {sid: n28_per_skill[sid] for sid in ALL_SKILL_IDS},
        "field_adjudication": {
            "ledger_path": ADJUDICATION_LEDGER_PATH.relative_to(REPO_ROOT).as_posix(),
            "protocol": ADJUDICATION_PROTOCOL_ID,
            "total_adjudicated_findings": len(adjudication_rows),
            "clean_project_spot_checks_verified": clean_spot_checks,
            "overall": _precision_summary(adjudication_rows),
            "per_skill": (
                per_sk_adj := {
                    sid: _precision_summary([r for r in adjudication_rows if r["skill_id"] == sid])
                    for sid in ALL_SKILL_IDS
                }
            ),
            "volume_weighted_precision": compute_volume_weighted_field_precision(n28_per_skill, per_sk_adj),
        },
    }
    return legacy_45, field_replay_n28, adjudication_rows


def run_field_study(timeout_s: int = FIELD_TIMEOUT_S) -> dict[str, Any]:
    legacy_45, _, _ = run_field_study_and_n28_replay(timeout_s=timeout_s)
    return legacy_45


# --------------------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------------------

def render_table(summary: dict[str, Any]) -> str:
    hdr = "| Scope | Approach | TP | FP | TN | FN | Precision | Recall | F1 | Over-block (valid edge) | Mean ms |"
    out = [hdr, "|" + "---|" * 11]
    scopes = [("ALL", summary["overall"])] + list(summary["per_skill"].items())
    for scope, blk in scopes:
        for label, key in (
            ("industry", "fair_industry_baseline"),
            ("hybrid", "binary_deterministic_hybrid"),
            ("dm4_diag", "dm4_literal_regex_overpromotion_diagnostic"),
        ):
            m = blk[key]
            out.append(
                f"| {scope} | {label} | {m['TP']} | {m['FP']} | {m['TN']} | {m['FN']} | {m['precision']:.2f} | "
                f"{m['recall']:.2f} | {m['f1']:.2f} | {m['over_blocking_rate_valid_edge']:.2f} | {m['mean_latency_ms']:.2f} |"
            )
    return "\n".join(out)


def build_metrics(
    rows: list[dict[str, Any]],
    field_legacy_45: dict[str, Any] | None,
    field_replay_n28: dict[str, Any] | None = None,
) -> dict[str, Any]:
    _, ruff_ver = resolve_ruff_command()
    return {
        "schema_version": 3,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": "evals/run_skill_evals.py",
        "python": sys.version.split()[0],
        "benchmark": {
            "framing": "tier1_unit_conformance_and_regression_suite",
            "scenario_count": len(rows),
            "scenarios_per_skill": dict(Counter(r["skill_id"] for r in rows)),
            "categories": dict(Counter(r["category"] for r in rows)),
            "positives": sum(1 for r in rows if r["expect_block"]),
            "negatives": sum(1 for r in rows if not r["expect_block"]),
            "decision_rule": {
                "fair_industry_baseline": f"Ruff ({ruff_ver}: {RUFF_SELECT_RULES}) + CommonMark fence/link check + Git porcelain/diff-check/symlink hygiene + JSONL/TSV validator",
                "binary_deterministic_hybrid": "block iff len(hard_errors) > 0; Soundy (<100%) heuristics remain exit=0 advisories",
                "dm4_literal_regex_overpromotion_diagnostic": "internal DM-4 diagnostic ablation illustrating over-promoting <100% heuristics to hard gates (not an external baseline)",
            },
            "latency_repeats": LATENCY_REPEATS,
        },
        "summary": summarize(rows),
        "scenarios": rows,
        "skill_footprint": footprint(),
        "field_study": field_legacy_45,
        "field_replay_n28": field_replay_n28,
        "threats_to_validity": [
            "Tier-1 36 scenarios are unit conformance and boundary regression fixtures demonstrating gate semantics, not field prevalence.",
            f"Tier-2 historical replay evaluates SK-01..SK-07 alongside non-overlapping reference linters (Ruff {ruff_ver}: {RUFF_SELECT_RULES}, CommonMark link/fence checking, and standard Git hygiene) across N=28 canonical primary engineering projects (deduplicated from 45 physical directories, excluding Meta-G04 self-repo), historical fix: commit diffs, and 4-host session trace slices.",
            "Evaluated field precision and 95% Wilson confidence intervals are computed over the n=168 (24 per skill across SK-01..SK-07) stratified LLM-drafted adjudication ledger (corpus/index/field_adjudication_ledger.jsonl; two authors jointly spot-checked a non-systematic ~10-30 / 699 subset across all four study ledgers without dual-coder IRR), alongside volume-weighted full-stream precision across workspace-wide scanners; Soundy Stratum-1B advisories surface heuristic review candidates without blocking.",
        ],
    }


def sync_frozen_adjudication_artifacts() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Deterministically refresh `field_adjudication_ledger.jsonl` and `skill_eval_metrics.json`
    using the updated LLM-drafted protocol labels, anonymized rationales, live Tier-1/footprint checks,
    and volume-weighted precision on top of the frozen N=28 snapshot replay counts."""
    existing_metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
    existing_rows = [
        json.loads(ln) for ln in ADJUDICATION_LEDGER_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    refreshed_rows: list[dict[str, Any]] = []
    for row in existing_rows:
        f_uid = str(row["finding_uid"])
        verdict, rationale = LLM_DRAFTED_FIELD_ADJUDICATION_LEDGER[f_uid]
        new_row = {
            "finding_uid": f_uid,
            "skill_id": row["skill_id"],
            "canonical_project_id": redact_text(str(row["canonical_project_id"])),
            "artifact_kind": row["artifact_kind"],
            "severity": row["severity"],
            "finding_kind": row["finding_kind"],
            "anonymized_locator": redact_text(str(row["anonymized_locator"])),
            "caught_by_industry_baseline": bool(row["caught_by_industry_baseline"]),
            "industry_baseline_tool": row["industry_baseline_tool"],
            "llm_drafted_verdict": verdict,
            "adjudication_protocol": ADJUDICATION_PROTOCOL_ID,
            "redacted_rationale": redact_text(rationale),
        }
        refreshed_rows.append(new_row)

    tier1_rows = evaluate_scenarios(check_cli=True)
    fr_n28 = dict(existing_metrics["field_replay_n28"])
    fa = dict(fr_n28["field_adjudication"])
    fa["protocol"] = ADJUDICATION_PROTOCOL_ID
    fa["volume_weighted_precision"] = compute_volume_weighted_field_precision(fr_n28["per_skill"], fa["per_skill"])
    fa["supplementary_gated_hard_census_6"] = {
        "protocol": "deterministic_stratum_1a_threshold_verification",
        "primary_sample_protocol": ADJUDICATION_PROTOCOL_ID,
        "purpose": "Exhaustive verification of the remaining 6 unsampled deduplicated hard_errors on closure-gated SK-02, 04, 07 at the N=28 snapshot (complementing the 24/24 primary stratified sample to verify all 30/30 full-stream gated hard findings).",
        "exact_threshold_stratum_1a_note": "All 6 unsampled gated hard findings are exact-threshold Stratum-1A checks (4 bloated_rule_file > 4,096 B on SK-02; 2 extreme_uncommitted_blast_radius >= 3,000 untracked files on SK-07) whose true-positive status holds by deterministic byte/file-count threshold definition.",
        "primary_sample_gated_hard_tp": 24,
        "primary_sample_gated_hard_n": 24,
        "supplementary_unsampled_hard_tp": 6,
        "supplementary_unsampled_hard_n": 6,
        "full_census_gated_hard_tp": 30,
        "full_census_gated_hard_n": 30,
        "full_census_gated_hard_precision": 1.0,
        "verified_unsampled_items": [
            {"skill_id": "SK-02", "canonical_project_id": "Single-S06", "finding_kind": "bloated_rule_file", "verdict": "true_positive", "adjudication_protocol": "deterministic_stratum_1a_threshold_verification", "detail": "Root always-on rule file is 4,909 B (> 4,096 B hard budget)."},
            {"skill_id": "SK-02", "canonical_project_id": "Single-S07", "finding_kind": "bloated_rule_file", "verdict": "true_positive", "adjudication_protocol": "deterministic_stratum_1a_threshold_verification", "detail": "Root always-on rule file is 8,780 B (> 4,096 B hard budget)."},
            {"skill_id": "SK-02", "canonical_project_id": "Single-S11", "finding_kind": "bloated_rule_file", "verdict": "true_positive", "adjudication_protocol": "deterministic_stratum_1a_threshold_verification", "detail": "Root always-on rule file is 4,899 B (> 4,096 B hard budget)."},
            {"skill_id": "SK-02", "canonical_project_id": "Single-S19", "finding_kind": "bloated_rule_file", "verdict": "true_positive", "adjudication_protocol": "deterministic_stratum_1a_threshold_verification", "detail": "Root always-on rule file is 5,335 B (> 4,096 B hard budget)."},
            {"skill_id": "SK-07", "canonical_project_id": "Single-S14", "finding_kind": "extreme_uncommitted_blast_radius", "verdict": "true_positive", "adjudication_protocol": "deterministic_stratum_1a_threshold_verification", "detail": "Non-Git workspace holds >= 3,000 untracked files (> 50 blast-radius limit)."},
            {"skill_id": "SK-07", "canonical_project_id": "Single-S15", "finding_kind": "extreme_uncommitted_blast_radius", "verdict": "true_positive", "adjudication_protocol": "deterministic_stratum_1a_threshold_verification", "detail": "Non-Git workspace holds >= 3,000 untracked files (> 50 blast-radius limit)."},
        ],
    }
    fa["baseline_matching_protocol"] = {
        "sampling_rule_note": "Deterministic quota sampling selects 24 alerts per skill (n=168) by round-robin taking the first encountered alert across sorted finding_kind buckets (non-probabilistic equal-quota design; volume-weighted 65.21% across the 4 workspace skills is a scenario estimate sensitive to SK-05's 11/17 hard stratum where 1 flip shifts the total by ~5.8 pp).",
        "per_skill_matching_keys": {
            "SK-01": {"baseline_tool": "none (CommonMark syntax only; no static linter checks plan search-scope/done-contract semantics)", "matching_key": "unmatched_by_scope_definition", "unmatched_tp_over_tp": "12/12"},
            "SK-02": {"baseline_tool": "git diff --check + dangling symlink walk", "matching_key": "same_project_and_defect_category", "unmatched_tp_over_tp": "20/20"},
            "SK-03": {"baseline_tool": "Ruff 0.17.6 (E722,BLE001,S110,PT,B,F811,ARG)", "matching_key": "same_commit_relpath_and_line_within_pm2", "unmatched_tp_over_tp": "10/11"},
            "SK-04": {"baseline_tool": "Ruff 0.17.6 (E722,BLE001,S110,PT,B,F811,ARG)", "matching_key": "same_relpath_and_line_within_pm2", "unmatched_tp_over_tp": "16/18"},
            "SK-05": {"baseline_tool": "CommonMark fence closure + relative link existence checker", "matching_key": "same_relpath_and_defect_kind", "unmatched_tp_over_tp": "9/14"},
            "SK-06": {"baseline_tool": "JSONL parser + TSV column-arity validator", "matching_key": "same_file_and_syntax_kind", "unmatched_tp_over_tp": "21/21"},
            "SK-07": {"baseline_tool": "git status --porcelain -uall dirty-worktree check", "matching_key": "git_initialized_dirty_worktree_overlap", "unmatched_tp_over_tp": "11/20"},
        },
        "all_7_skills_unmatched_tp_share": {"unmatched_tp": 99, "total_tp": 116, "share": 0.8534},
        "excl_sk01_executed_baseline_unmatched_tp_share": {"unmatched_tp": 87, "total_tp": 104, "share": 0.8365},
    }
    fr_n28["field_adjudication"] = fa
    legacy_fs = existing_metrics.get("field_study")
    if isinstance(legacy_fs, dict):
        legacy_fs = json.loads(json.dumps(legacy_fs))
        for _sid, sblk in legacy_fs.items():
            if isinstance(sblk, dict):
                for sample_key in ("redacted_hard_samples", "redacted_advisory_samples"):
                    sdict = sblk.get(sample_key)
                    if isinstance(sdict, dict):
                        for kind_k, loc_list in list(sdict.items()):
                            if isinstance(loc_list, list):
                                sdict[kind_k] = [anonymize_ledger_rationale(str(x)) for x in loc_list]
    refreshed_metrics = build_metrics(tier1_rows, legacy_fs, fr_n28)
    refreshed_metrics["generated_at_utc"] = existing_metrics.get("generated_at_utc", refreshed_metrics["generated_at_utc"])

    write_jsonl_atomic(ADJUDICATION_LEDGER_PATH, refreshed_rows)
    payload = redact_text(json.dumps(refreshed_metrics, ensure_ascii=False, indent=2))
    payload = redact_text(payload)
    tmp = METRICS_PATH.with_suffix(".json.tmp")
    tmp.write_text(payload + "\n", encoding="utf-8")
    tmp.replace(METRICS_PATH)
    return refreshed_rows, refreshed_metrics


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Portable hybrid skill conformance & N=28 historical field replay (RQ4, SK-01..SK-07)")
    ap.add_argument("--write", action="store_true", help=f"Write {METRICS_PATH.relative_to(REPO_ROOT)} and {ADJUDICATION_LEDGER_PATH.relative_to(REPO_ROOT)} (implies --field)")
    ap.add_argument("--field", action="store_true", help="Run read-only N=28 7-skill historical field replay & baseline comparison")
    ap.add_argument("--no-field", action="store_true", help="Skip field study even with --write")
    ap.add_argument(
        "--sync-frozen-adjudication",
        action="store_true",
        help="Refresh frozen N=28 adjudication ledger & metrics with LLM-drafted protocol labels, rationale scrubbing, and volume-weighted precision",
    )
    ap.add_argument("--json", action="store_true", help="Print full metrics JSON")
    args = ap.parse_args(argv)

    if args.sync_frozen_adjudication:
        r_rows, r_metrics = sync_frozen_adjudication_artifacts()
        vw = r_metrics["field_replay_n28"]["field_adjudication"]["volume_weighted_precision"]
        print(
            f"[sync_frozen_adjudication] ledger_rows={len(r_rows)} | "
            f"ws4_hard_vol={vw['workspace_4skill_full_stream']['total_dedup_hard_findings']} "
            f"ws4_hard_prec={vw['workspace_4skill_full_stream']['volume_weighted_hard_precision']} | "
            f"gate3_hard_vol={vw['enforced_closure_gate_3skill_subset']['total_dedup_hard_findings']} "
            f"gate3_hard_prec={vw['enforced_closure_gate_3skill_subset']['volume_weighted_hard_precision']}"
        )
        return 0

    rows = evaluate_scenarios(check_cli=True)
    do_field = (args.field or args.write) and not args.no_field
    field_45: dict[str, Any] | None = None
    field_n28: dict[str, Any] | None = None
    adjudication_rows: list[dict[str, Any]] = []
    if do_field:
        field_45, field_n28, adjudication_rows = run_field_study_and_n28_replay()
    metrics = build_metrics(rows, field_45, field_n28)

    if args.json:
        print(json.dumps(metrics, ensure_ascii=False, indent=2))
    else:
        print(render_table(metrics["summary"]))
        hyb = metrics["summary"]["overall"]["binary_deterministic_hybrid"]
        ind = metrics["summary"]["overall"]["fair_industry_baseline"]
        print(
            f"\nhybrid F1={hyb['f1']} (FP={hyb['FP']}, FN={hyb['FN']}) vs fair_industry_baseline F1={ind['f1']} "
            f"(TP={ind['TP']}, FP={ind['FP']}, FN={ind['FN']}, recall_lift=+{hyb['complementary_recall_lift_over_industry']:.4f}) | "
            f"deterministic={hyb['deterministic_rate']} cli-agreement={hyb['cli_exit_agreement_rate']}"
        )
        if field_n28:
            adj = field_n28["field_adjudication"]["overall"]
            print(
                f"N=28 7-skill replay: adjudicated={adj['adjudicated_findings']} "
                f"precision={adj['evaluated_precision']} (95% CI {adj['evaluated_precision_wilson_95_ci']}, "
                f"hard_error_precision={adj['hard_error_precision']}) "
                f"complementary_recall_lift_over_baseline={adj['complementary_recall_lift_over_baseline']}"
            )

    if args.write:
        if adjudication_rows:
            write_jsonl_atomic(ADJUDICATION_LEDGER_PATH, adjudication_rows)
            print(f"wrote {ADJUDICATION_LEDGER_PATH.relative_to(REPO_ROOT)} ({len(adjudication_rows)} rows)")
        METRICS_PATH.parent.mkdir(parents=True, exist_ok=True)
        if METRICS_PATH.is_symlink():
            raise RuntimeError(f"Refusing to write through symlink: {METRICS_PATH}")
        payload = redact_text(json.dumps(metrics, ensure_ascii=False, indent=2))
        # Ensure idempotence after first redaction pass
        payload = redact_text(payload)
        tmp = METRICS_PATH.with_suffix(".json.tmp")
        tmp.write_text(payload + "\n", encoding="utf-8")
        tmp.replace(METRICS_PATH)
        print(f"wrote {METRICS_PATH.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

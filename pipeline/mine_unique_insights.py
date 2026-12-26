#!/usr/bin/env python3
"""Deep empirical miner and statistical stress-tester for 6 original cross-agent insights.

Zero third-party dependencies (Python 3.10+ standard library + optional `zstd`/`git` CLIs).
All external trace stores and repositories are accessed strictly read-only:
- SQLite databases opened via `file:...?mode=ro` URIs.
- External Git repositories queried with `git --no-optional-locks`.
- Any `PermissionError` (`EPERM`/`EACCES`) on a required root aborts fail-closed (`exit=3`)
  with zero partial writes.
- Every string persisted to `corpus/` passes through `pipeline.redact.redact_text` plus
  local URL/IP/UUID/account-name/author scrubbing.

Insights mined, de-confounded, and tested for falsification:
- I1: Sub-Commit Dark Matter & VCS Evaporation (corpus-wide + repo-matched mutation-to-commit
      ratios, uncommitted working-tree blast radius, de-confounded intra-repo shadow versioning,
      and physical folder/working-copy cloning).
- I2: Timestamp-Aligned Cross-Agent Handoff Ecology & Negative-Knowledge Loss (strict physical-dir
      vs canonical cohort-repo matching, precursor friction asymmetry, concurrent read-only
      second-opinion auditing, and falsification of immediate-boundary overwrite in favor of
      downstream multi-commit fix spirals).
- I3: Within-Session Human Supervisory Fatigue Phase Transition & Lossy Compaction Asymmetry
      (paired within-session Wilcoxon / sign / sign-flip permutation tests + Cliff's delta across
      turns 1..3 vs 4..10 vs 11..20 vs 21+, separating interactive chat loops from autonomous
      batch runs, plus compaction retention comparing progress-centric vs structured summaries).
- I4: Exposure-Normalized Rule-Hoarding Attention Paradox & Two-Regime Mechanization Chasm
      (equal-event quartiles Q1..Q4, fixed post-creation K=50/100 horizons, and interrupted
      pre- vs post-mechanization hazard rates across deterministic artifact gates vs unhooked
      epistemic prose gates).
- I5: Source-Text Grep Verification Theater & Brittle Refactoring Lock-In (AST scan across all
      cohort Python & TypeScript/JS test suites separating legitimate fixture/AST/doc tests from
      production-source `.read_text()`/`readFileSync()` and served-markup code-literal grep tests,
      plus co-modification rate in `fix:` commits).
- I6: Epistemic Closure & The Socratic Interrogation Tax (four-host multi-round zero-clue human
      re-review chains, 3-tier de-confounded yield curves, Round-3 new-file exploration collapse,
      zero-compaction early-turn falsification of pure forgetting, prompt-phrasing bluffing gap,
      engineering token/tool tax, S1..S4 escaped-defect severity, and cold-start subagent vs
      same-context solo convergence).

Usage:
    python3 pipeline/mine_unique_insights.py --dry-run
    python3 pipeline/mine_unique_insights.py --write
"""

from __future__ import annotations

import argparse
import ast
import csv
import getpass
import hashlib
import itertools
import json
import math
import os
import random
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import unquote, urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import (  # noqa: E402
    anonymize_ledger_rationale,
    clamp_line,
    dynamic_code_fence,
    load_local_env_map,
    redact_text,
    render_case_markdown,
    resolve_physical_path,
    snapshot_cutoff_for,
    write_jsonl_atomic,
)

EXIT_SANDBOX_BLOCKED = 3
SCHEMA_VERSION = "unique_insights_metrics/v2"
CODING_PROTOCOL = "llm_drafted_with_two_author_nonsystematic_spot_check"
SELF_REPO_NAME = "Meta-G04"
SELF_PHYSICAL_ROOT = os.path.normpath(str(REPO_ROOT))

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

AF = {
    1: "AF-1_Append_Only_Bloat_and_Stale_Doc_Poisoning",
    2: "AF-2_Instruction_Decay_and_Soft_Gate_Bypass",
    3: "AF-3_Consumer_Side_Point_Fixing",
    4: "AF-4_Verification_Theater_and_Hollow_Green_CI",
    5: "AF-5_Mis_Calibrated_Task_Routing",
    6: "AF-6_Runtime_and_Scale_Blindness",
    7: "AF-7_Multi_Agent_and_Workspace_Hazards",
}
DM = {
    1: "DM-1_Under_Specified_Delegation",
    2: "DM-2_Whack_a_Mole_Reactive_Prompting",
    3: "DM-3_Prompt_Only_Guardrail_Overreliance",
    4: "DM-4_Heuristic_Over_Constraint",
    5: "DM-5_Uncoordinated_Multi_Agent_Mixing_and_Folder_Cloning",
    6: "DM-6_Co_Source_Verification_Blindness",
}
CL = {
    0: "NONE",
    1: "CL-1_Soft_Rule_Accumulation_Spiral",
    2: "CL-2_Whack_a_Mole_Patch_Spiral",
    3: "CL-3_False_Green_Trust_Trap",
    4: "CL-4_Multi_Host_Schizophrenia_Loop",
}
SK = {
    1: "SK-01_right-size-contract-gate",
    2: "SK-02_multi-agent-repo-unifier",
    3: "SK-03_systemic-root-cause-guard",
    4: "SK-04_epistemic-verification-guard",
    5: "SK-05_living-doc-reconciler",
    6: "SK-06_trace-retrospective-miner",
    7: "SK-07_cross-agent-handoff-guard",
}

MP_GATES = ["conclusion", "sampling", "code-claim", "negative", "count", "change", "deliver", "record"]


class SandboxBlockedError(RuntimeError):
    """Raised when a required trace store or repository raises PermissionError (EPERM/EACCES)."""


# --------------------------------------------------------------------------------------
# Redaction & Privacy Hygiene
# --------------------------------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|wss?|ftp|file|vscode-remote)://[^\s\"'<>)\]`]+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_SERVER_HOME_RE = re.compile(r"/(?:home|mnt/[^/\s]+)/[^/\s'\"`]+")
_USER_AT_HOST_RE = re.compile(
    r"\b[A-Za-z0-9._-]+@(?:<IP>|[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z][A-Za-z0-9-]*)+)\b"
)
_GIT_HEX_HASH_RE = re.compile(
    r"(?<!0x)(?<![A-Za-z0-9_-])\b(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b"
)


def _harvest_local_names(home: Path) -> list[str]:
    names = {home.name}
    try:
        names.add(getpass.getuser())
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied querying local username: {exc}") from exc
    except OSError:
        pass
    return sorted((n for n in names if n and len(n) >= 3), key=len, reverse=True)


class InsightScrubber:
    """Deterministic multi-layer scrubber wrapping `pipeline.redact.redact_text`."""

    def __init__(self, home: Path | None = None, extra_tokens: Iterable[str] = ()) -> None:
        base_home = home if home is not None else Path.home()
        self._names = _harvest_local_names(base_home)
        self._names_rx = (
            re.compile("|".join(re.escape(n) for n in self._names), re.IGNORECASE)
            if self._names
            else None
        )
        self._extra: set[str] = set()
        self._extra_rx: re.Pattern[str] | None = None
        self.add_tokens(extra_tokens)

    def add_tokens(self, tokens: Iterable[str]) -> None:
        stopwords = {
            "users", "user", "home", "claude", "codex", "cursor", "gemini", "antigravity",
            "main", "master", "head", "test", "tests", "root", "admin", "git", "none", "null",
            "data", "work", "code", "agent", "noreply", "github", "local", "openai", "anthropic",
        }
        changed = False
        for tok in tokens:
            clean = (tok or "").strip()
            if len(clean) >= 4 and clean.lower() not in stopwords and clean not in self._extra:
                self._extra.add(clean)
                changed = True
        if changed:
            self._extra_rx = None

    def _compiled_extra_rx(self) -> re.Pattern[str] | None:
        if not self._extra:
            return None
        if self._extra_rx is None:
            alts = "|".join(re.escape(t) for t in sorted(self._extra, key=len, reverse=True))
            self._extra_rx = re.compile(rf"(?<![A-Za-z0-9])(?:{alts})(?![A-Za-z0-9])", re.IGNORECASE)
        return self._extra_rx

    def scrub(self, text: str, max_chars: int | None = None) -> str:
        out = redact_text(str(text))
        out = _URL_RE.sub("<URL>", out)
        out = _IP_RE.sub("<IP>", out)
        out = _SERVER_HOME_RE.sub("<SERVER_HOME>", out)
        out = _UUID_RE.sub("<UUID>", out)
        out = _CVE_RE.sub("<ADV_ID>", out)
        out = _USER_AT_HOST_RE.sub("<USER>@<HOST>", out)
        out = _GIT_HEX_HASH_RE.sub("<GIT_HASH>", out)
        if self._names_rx is not None:
            out = self._names_rx.sub("$HOME_USER", out)
        out = out.replace("/Users/$HOME_USER", "$HOME")
        extra_rx = self._compiled_extra_rx()
        if extra_rx is not None:
            out = extra_rx.sub("<AUTHOR>", out)
        if max_chars is not None and len(out) > max_chars:
            dropped = len(out) - max_chars
            out = f"{out[:max_chars]} ... [{dropped} chars omitted]"
        if "\n" in out:
            return "\n".join(clamp_line(ln) for ln in out.splitlines())
        return clamp_line(out)

    def scrub_obj(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            return {self.scrub(str(k)): self.scrub_obj(v) for k, v in obj.items() if not str(k).startswith("_")}
        if isinstance(obj, list):
            return [self.scrub_obj(v) for v in obj]
        if isinstance(obj, tuple):
            return [self.scrub_obj(v) for v in obj]
        if isinstance(obj, str):
            return self.scrub(obj)
        return obj


# --------------------------------------------------------------------------------------
# Non-Parametric & Paired Statistical Helpers (Zero Dependencies)
# --------------------------------------------------------------------------------------


def _ratio(num: float, den: float, digits: int = 4) -> float:
    return round(num / den, digits) if den else 0.0


def cliffs_delta(xs: list[float], ys: list[float]) -> float | None:
    """Compute Cliff's delta effect size in [-1, 1] for two samples."""
    if not xs or not ys:
        return None
    gt = sum(1 for x in xs for y in ys if x > y)
    lt = sum(1 for x in xs for y in ys if x < y)
    return round((gt - lt) / (len(xs) * len(ys)), 4)


def _binom_two_sided_p(k: int, n: int) -> float:
    """Exact two-sided binomial p-value under p=0.5."""
    if n <= 0:
        return 1.0
    lo = min(k, n - k)
    tail = sum(math.comb(n, i) for i in range(lo + 1)) / (2.0 ** n)
    return round(min(1.0, 2.0 * tail), 6)


def paired_wilcoxon_and_permutation(
    early: list[float],
    late: list[float],
    mc_iters: int = 20000,
    seed_offset: int = 0,
) -> dict[str, Any]:
    """Within-subject paired comparison: Wilcoxon signed-rank, exact sign test,
    sign-flip permutation p-value, and Cliff's delta.

    Comparing `(early[i], late[i])` within the SAME session `i` eliminates Simpson's
    Paradox / session-length survivor bias.
    """
    if len(early) != len(late):
        raise ValueError("Paired vectors must have identical length")
    n_pairs = len(early)
    if n_pairs == 0:
        return {
            "n_pairs": 0,
            "early_mean": 0.0,
            "late_mean": 0.0,
            "early_median": 0.0,
            "late_median": 0.0,
            "mean_paired_diff_late_minus_early": 0.0,
            "median_paired_diff_late_minus_early": 0.0,
            "nonzero_pairs": 0,
            "positive_diffs": 0,
            "negative_diffs": 0,
            "sign_test_p": None,
            "wilcoxon_w": None,
            "wilcoxon_p_approx": None,
            "paired_permutation_p": None,
            "cliffs_delta_late_vs_early": None,
        }

    diffs = [b - a for a, b in zip(early, late)]
    nz = [d for d in diffs if abs(d) > 1e-12]
    pos = sum(1 for d in nz if d > 0)
    neg = sum(1 for d in nz if d < 0)
    n_nz = len(nz)

    sign_p = _binom_two_sided_p(pos, n_nz) if n_nz >= 1 else 1.0

    # Wilcoxon signed-rank with average tie ranks
    wilcoxon_w: float | None = None
    wilcoxon_p: float | None = None
    if n_nz >= 1:
        abs_sorted = sorted((abs(d), d) for d in nz)
        ranks: list[tuple[float, float]] = []
        idx = 0
        while idx < n_nz:
            j = idx
            while j + 1 < n_nz and abs(abs_sorted[j + 1][0] - abs_sorted[idx][0]) <= 1e-12:
                j += 1
            avg_rank = (idx + 1 + j + 1) / 2.0
            for k in range(idx, j + 1):
                ranks.append((avg_rank, abs_sorted[k][1]))
            idx = j + 1
        w_plus = sum(r for r, d in ranks if d > 0)
        w_minus = sum(r for r, d in ranks if d < 0)
        wilcoxon_w = round(min(w_plus, w_minus), 4)
        if n_nz <= 18:
            # Exact enumeration of sign assignments over rank magnitudes
            rank_vals = [r for r, _ in ranks]
            total_r = sum(rank_vals)
            obs_dev = abs(w_plus - total_r / 2.0)
            extreme = 0
            for bits in range(1 << n_nz):
                wp = sum(rank_vals[b] for b in range(n_nz) if (bits >> b) & 1)
                if abs(wp - total_r / 2.0) >= obs_dev - 1e-12:
                    extreme += 1
            wilcoxon_p = round(extreme / float(1 << n_nz), 6)
        else:
            # Normal approximation with tie variance correction
            mean_w = n_nz * (n_nz + 1) / 4.0
            tie_Counts = Counter(r for r, _ in ranks)
            tie_term = sum(t * (t * t - 1) for t in tie_Counts.values() if t > 1) / 48.0
            var_w = max(1e-9, n_nz * (n_nz + 1) * (2 * n_nz + 1) / 24.0 - tie_term)
            z = (abs(w_plus - mean_w) - 0.5) / math.sqrt(var_w)
            wilcoxon_p = round(min(1.0, math.erfc(max(0.0, z) / math.sqrt(2.0))), 6)

    # Paired sign-flip permutation test on mean difference
    obs_mean = statistics.mean(diffs)
    if n_pairs <= 18:
        extreme_perm = 0
        for bits in range(1 << n_pairs):
            flipped = sum(diffs[b] if ((bits >> b) & 1) else -diffs[b] for b in range(n_pairs)) / n_pairs
            if abs(flipped) >= abs(obs_mean) - 1e-12:
                extreme_perm += 1
        perm_p = round(extreme_perm / float(1 << n_pairs), 6)
    else:
        rng = random.Random(20261209 + seed_offset)
        extreme_perm = 1
        for _ in range(mc_iters):
            flipped = sum(d if rng.getrandbits(1) else -d for d in diffs) / n_pairs
            if abs(flipped) >= abs(obs_mean) - 1e-12:
                extreme_perm += 1
        perm_p = round(extreme_perm / float(mc_iters + 1), 6)

    p_boot = paired_bootstrap_diff_ci95(early, late, seed=20261210 + seed_offset)
    return {
        "n_pairs": n_pairs,
        "early_mean": round(statistics.mean(early), 4),
        "late_mean": round(statistics.mean(late), 4),
        "early_median": round(statistics.median(early), 4),
        "late_median": round(statistics.median(late), 4),
        "mean_paired_diff_late_minus_early": round(obs_mean, 4),
        "paired_diff_ci95": p_boot["ci95"],
        "median_paired_diff_late_minus_early": round(statistics.median(diffs), 4),
        "nonzero_pairs": n_nz,
        "positive_diffs": pos,
        "negative_diffs": neg,
        "sign_test_p": sign_p,
        "wilcoxon_w": wilcoxon_w,
        "wilcoxon_p_approx": wilcoxon_p,
        "paired_permutation_p": perm_p,
        "cliffs_delta_late_vs_early": cliffs_delta(late, early),
        "cliffs_delta_ci95": cliffs_delta_ci95(late, early),
    }


def two_sample_permutation_test(
    xs: list[float],
    ys: list[float],
    mc_iters: int = 20000,
    seed_offset: int = 0,
) -> dict[str, Any]:
    """Two-sided permutation test + Cliff's delta for independent samples."""
    if len(xs) < 2 or len(ys) < 2:
        return {
            "n_x": len(xs),
            "n_y": len(ys),
            "mean_x": round(statistics.mean(xs), 4) if xs else 0.0,
            "mean_y": round(statistics.mean(ys), 4) if ys else 0.0,
            "p_value": None,
            "cliffs_delta": cliffs_delta(xs, ys),
        }
    pooled = list(xs) + list(ys)
    nx, ny = len(xs), len(ys)
    obs = statistics.mean(xs) - statistics.mean(ys)
    total = sum(pooled)
    n_comb = math.comb(nx + ny, nx)
    if n_comb <= 50000:
        extreme = 0
        for idx in itertools.combinations(range(nx + ny), nx):
            sx = sum(pooled[i] for i in idx)
            diff = sx / nx - (total - sx) / ny
            if abs(diff) >= abs(obs) - 1e-12:
                extreme += 1
        pval = round(extreme / float(n_comb), 6)
    else:
        rng = random.Random(20261209 + seed_offset)
        extreme = 1
        arr = list(pooled)
        for _ in range(mc_iters):
            rng.shuffle(arr)
            sx = sum(arr[:nx])
            diff = sx / nx - (total - sx) / ny
            if abs(diff) >= abs(obs) - 1e-12:
                extreme += 1
        pval = round(extreme / float(mc_iters + 1), 6)
    return {
        "n_x": nx,
        "n_y": ny,
        "mean_x": round(statistics.mean(xs), 4),
        "mean_y": round(statistics.mean(ys), 4),
        "median_x": round(statistics.median(xs), 4),
        "median_y": round(statistics.median(ys), 4),
        "mean_diff": round(obs, 4),
        "p_value": pval,
        "cliffs_delta": cliffs_delta(xs, ys),
        "cliffs_delta_ci95": cliffs_delta_ci95(xs, ys),
    }


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    """Exact two-sided Fisher's exact test p-value for a 2x2 table [[a, b], [c, d]]."""
    r1 = a + b
    r2 = c + d
    c1 = a + c
    c2 = b + d
    total = r1 + r2
    if total <= 0:
        return 1.0
    lo = max(0, r1 + c1 - total)
    hi = min(r1, c1)

    def _log_hyper(x: int) -> float:
        return (
            math.lgamma(r1 + 1)
            + math.lgamma(r2 + 1)
            + math.lgamma(c1 + 1)
            + math.lgamma(c2 + 1)
            - math.lgamma(total + 1)
            - math.lgamma(x + 1)
            - math.lgamma(r1 - x + 1)
            - math.lgamma(c1 - x + 1)
            - math.lgamma(r2 - c1 + x + 1)
        )

    obs_lp = _log_hyper(a)
    p_sum = 0.0
    for x in range(lo, hi + 1):
        lp = _log_hyper(x)
        if lp <= obs_lp + 1e-11:
            p_sum += math.exp(lp)
    p_clamped = min(1.0, p_sum)
    return float(f"{p_clamped:.4e}") if p_clamped < 1e-4 else round(p_clamped, 6)


def exact_poisson_rate_ratio_test(k1: int, t1: float, k2: int, t2: float) -> dict[str, Any]:
    """Exact conditional binomial test comparing two Poisson rates k1/t1 vs k2/t2."""
    total_k = k1 + k2
    if t1 <= 0 or t2 <= 0:
        return {"k1": k1, "t1": t1, "k2": k2, "t2": t2, "rate_ratio_2_over_1": None, "exact_two_sided_p": None}
    r1 = k1 / t1
    r2 = k2 / t2
    if total_k == 0:
        return {
            "k1": 0,
            "t1": t1,
            "k2": 0,
            "t2": t2,
            "rate_1_per_100": 0.0,
            "rate_2_per_100": 0.0,
            "rate_ratio_2_over_1": 1.0,
            "exact_two_sided_p": 1.0,
        }
    p0 = t1 / (t1 + t2)
    log_p0 = math.log(p0)
    log_q0 = math.log(1.0 - p0)

    def _log_binom(x: int) -> float:
        return (
            math.lgamma(total_k + 1)
            - math.lgamma(x + 1)
            - math.lgamma(total_k - x + 1)
            + x * log_p0
            + (total_k - x) * log_q0
        )

    obs_lp = _log_binom(k1)
    pval = 0.0
    for x in range(total_k + 1):
        lp = _log_binom(x)
        if lp <= obs_lp + 1e-11:
            pval += math.exp(lp)
    p_clamped = min(1.0, pval)
    return {
        "k1": k1,
        "t1": t1,
        "k2": k2,
        "t2": t2,
        "rate_1_per_100": round(r1 * 100.0, 3),
        "rate_2_per_100": round(r2 * 100.0, 3),
        "rate_ratio_2_over_1": round(r2 / r1, 3) if r1 > 0 else None,
        "exact_two_sided_p": float(f"{p_clamped:.4e}") if p_clamped < 1e-4 else round(p_clamped, 8),
    }


def _average_ranks(vals: list[float]) -> list[float]:
    n = len(vals)
    indexed = sorted(enumerate(vals), key=lambda kv: kv[1])
    ranks = [0.0] * n
    i = 0
    while i < n:
        j = i
        while j + 1 < n and abs(indexed[j + 1][1] - indexed[i][1]) <= 1e-12:
            j += 1
        avg_r = (i + 1 + j + 1) / 2.0
        for k in range(i, j + 1):
            ranks[indexed[k][0]] = avg_r
        i = j + 1
    return ranks


def spearman_rank_permutation_test(
    xs: list[float],
    ys: list[float],
    mc_iters: int = 20000,
) -> dict[str, Any]:
    """Spearman rank correlation rho with tie handling + two-sided permutation p-value + bootstrap 95% CI."""
    if len(xs) != len(ys) or len(xs) < 3:
        return {"n": len(xs), "spearman_rho": None, "permutation_p": None, "ci95": None}
    n = len(xs)
    rx = _average_ranks(xs)
    ry = _average_ranks(ys)
    mx = statistics.mean(rx)
    my = statistics.mean(ry)
    dx = [a - mx for a in rx]
    dy = [b - my for b in ry]
    denom = math.sqrt(sum(a * a for a in dx) * sum(b * b for b in dy))
    if denom <= 1e-12:
        return {"n": n, "spearman_rho": 0.0, "permutation_p": 1.0, "ci95": [0.0, 0.0]}
    obs_cov = sum(a * b for a, b in zip(dx, dy))
    rho = obs_cov / denom
    rng = random.Random(20261209)
    dy_perm = list(dy)
    extreme = 1
    for _ in range(mc_iters):
        rng.shuffle(dy_perm)
        cov = sum(a * b for a, b in zip(dx, dy_perm))
        if abs(cov) >= abs(obs_cov) - 1e-12:
            extreme += 1

    # Cluster/unit bootstrap 95% CI for Spearman rho
    b_rng = random.Random(20261210)
    boot_rhos: list[float] = []
    for _ in range(2000):
        idxs = [b_rng.randrange(n) for _ in range(n)]
        bx = _average_ranks([xs[i] for i in idxs])
        by = _average_ranks([ys[i] for i in idxs])
        bmx = statistics.mean(bx)
        bmy = statistics.mean(by)
        bdx = [a - bmx for a in bx]
        bdy = [b - bmy for b in by]
        bden = math.sqrt(sum(a * a for a in bdx) * sum(b * b for b in bdy))
        if bden > 1e-12:
            boot_rhos.append(sum(a * b for a, b in zip(bdx, bdy)) / bden)
    boot_rhos.sort()
    ci95 = (
        [
            round(boot_rhos[int(0.025 * (len(boot_rhos) - 1))], 4),
            round(boot_rhos[int(0.975 * (len(boot_rhos) - 1))], 4),
        ]
        if boot_rhos
        else [round(rho, 4), round(rho, 4)]
    )
    return {
        "n": n,
        "spearman_rho": round(rho, 4),
        "permutation_p": round(extreme / float(mc_iters + 1), 6),
        "ci95": ci95,
    }


def benjamini_hochberg_fdr(p_map: dict[str, float | None]) -> dict[str, float | None]:
    """Compute Benjamini-Hochberg step-up FDR q-values over a dictionary of hypothesis tests."""
    valid = [(k, float(v)) for k, v in p_map.items() if isinstance(v, (int, float)) and not math.isnan(float(v))]
    out: dict[str, float | None] = {k: None for k in p_map}
    m = len(valid)
    if m == 0:
        return out
    valid.sort(key=lambda kv: kv[1])
    raw_q = [0.0] * m
    for idx, (_, pv) in enumerate(valid):
        rank = idx + 1
        raw_q[idx] = min(1.0, (m * pv) / float(rank))
    running_min = 1.0
    for idx in range(m - 1, -1, -1):
        running_min = min(running_min, raw_q[idx])
        k = valid[idx][0]
        out[k] = float(f"{running_min:.4e}") if running_min < 1e-4 else round(running_min, 6)
    return out


def clopper_pearson_ci95(k: int, n: int, alpha: float = 0.05) -> list[float]:
    """Exact 95% Clopper-Pearson binomial confidence interval via bisection on log-binomial tails."""
    if n <= 0:
        return [0.0, 1.0]
    k = max(0, min(k, n))
    half_a = alpha / 2.0
    lg_n = math.lgamma(n + 1)

    def _binom_cdf_le(kk: int, p: float) -> float:
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 1.0 if kk >= n else 0.0
        lp = math.log(p)
        lq = math.log(1.0 - p)
        s = 0.0
        for x in range(0, kk + 1):
            s += math.exp(lg_n - math.lgamma(x + 1) - math.lgamma(n - x + 1) + x * lp + (n - x) * lq)
        return min(1.0, s)

    def _binom_sf_ge(kk: int, p: float) -> float:
        if kk <= 0:
            return 1.0
        return max(0.0, 1.0 - _binom_cdf_le(kk - 1, p))

    if k == 0:
        lo = 0.0
    else:
        a, b = 0.0, 1.0
        for _ in range(56):
            mid = 0.5 * (a + b)
            if _binom_sf_ge(k, mid) < half_a:
                a = mid
            else:
                b = mid
        lo = 0.5 * (a + b)

    if k == n:
        hi = 1.0
    else:
        a, b = 0.0, 1.0
        for _ in range(56):
            mid = 0.5 * (a + b)
            if _binom_cdf_le(k, mid) > half_a:
                a = mid
            else:
                b = mid
        hi = 0.5 * (a + b)

    return [round(lo, 4), round(hi, 4)]


def wilson_ci95(k: int, n: int, z: float = 1.959963984540054) -> list[float]:
    """95% Wilson score confidence interval for a binomial proportion k/n."""
    if n <= 0:
        return [0.0, 0.0]
    p = max(0.0, min(1.0, k / float(n)))
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def cliffs_delta_ci95(
    xs: list[float],
    ys: list[float],
    n_boot: int = 2000,
    seed: int = 20261210,
) -> list[float] | None:
    """Bootstrap 95% confidence interval for Cliff's delta."""
    if not xs or not ys:
        return None
    if len(xs) == 1 and len(ys) == 1:
        d0 = cliffs_delta(xs, ys) or 0.0
        return [d0, d0]
    rng = random.Random(seed)
    nx, ny = len(xs), len(ys)
    vals: list[float] = []
    for _ in range(n_boot):
        bx = [xs[rng.randrange(nx)] for _ in range(nx)]
        by = [ys[rng.randrange(ny)] for _ in range(ny)]
        gt = sum(1 for a in bx for b in by if a > b)
        lt = sum(1 for a in bx for b in by if a < b)
        vals.append((gt - lt) / float(nx * ny))
    vals.sort()
    return [
        round(vals[int(0.025 * (len(vals) - 1))], 4),
        round(vals[int(0.975 * (len(vals) - 1))], 4),
    ]


def bootstrap_mean_ci95(
    xs: list[float], n_boot: int = 3000, seed: int = 20261210, seed_offset: int = 0
) -> list[float] | None:
    if not xs:
        return None
    if len(xs) == 1:
        return [round(xs[0], 4), round(xs[0], 4)]
    rng = random.Random(seed + seed_offset)
    n = len(xs)
    means = sorted(sum(xs[rng.randrange(n)] for _ in range(n)) / float(n) for _ in range(n_boot))
    return [
        round(means[int(0.025 * (len(means) - 1))], 4),
        round(means[int(0.975 * (len(means) - 1))], 4),
    ]


def bootstrap_median_ci95(
    xs: list[float], n_boot: int = 3000, seed: int = 20261210, seed_offset: int = 0
) -> list[float] | None:
    if not xs:
        return None
    if len(xs) == 1:
        return [round(xs[0], 4), round(xs[0], 4)]
    rng = random.Random(seed + seed_offset)
    n = len(xs)
    meds = sorted(float(statistics.median([xs[rng.randrange(n)] for _ in range(n)])) for _ in range(n_boot))
    return [
        round(meds[int(0.025 * (len(meds) - 1))], 4),
        round(meds[int(0.975 * (len(meds) - 1))], 4),
    ]


def paired_bootstrap_diff_ci95(
    early: list[float],
    late: list[float],
    n_boot: int = 4000,
    seed: int = 20261210,
) -> dict[str, Any]:
    """Session-cluster paired bootstrap 95% CI and two-sided bootstrap p-value for (late - early)."""
    if len(early) != len(late) or not early:
        return {"n_clusters": 0, "mean_diff": 0.0, "ci95": None, "bootstrap_p": None}
    diffs = [b - a for a, b in zip(early, late)]
    n = len(diffs)
    obs = statistics.mean(diffs)
    if n == 1:
        return {"n_clusters": 1, "mean_diff": round(obs, 4), "ci95": [round(obs, 4), round(obs, 4)], "bootstrap_p": 1.0}
    rng = random.Random(seed)
    b_means: list[float] = []
    centered = [d - obs for d in diffs]
    extreme = 1
    for _ in range(n_boot):
        idxs = [rng.randrange(n) for _ in range(n)]
        b_means.append(sum(diffs[i] for i in idxs) / float(n))
        c_mean = sum(centered[i] for i in idxs) / float(n)
        if abs(c_mean) >= abs(obs) - 1e-12:
            extreme += 1
    b_means.sort()
    return {
        "n_clusters": n,
        "mean_diff": round(obs, 4),
        "ci95": [
            round(b_means[int(0.025 * (len(b_means) - 1))], 4),
            round(b_means[int(0.975 * (len(b_means) - 1))], 4),
        ],
        "bootstrap_p": round(extreme / float(n_boot + 1), 6),
    }


def session_cluster_bootstrap_two_group(
    group_a_by_cluster: Any,
    group_b_by_cluster: Any,
    n_boot: int = 4000,
    seed: int = 20261210,
    seed_offset: int = 0,
) -> dict[str, Any]:
    """Cluster-robust bootstrap comparing observation-weighted rates/means of Group A vs Group B,
    resampling whole session clusters with replacement. Accepts either `{cluster_id: [vals]}`
    or `[(cluster_id, val), ...]`.
    """
    def _to_cluster_map(raw_group: Any) -> dict[str, list[float]]:
        if isinstance(raw_group, dict):
            return {str(k): [float(x) for x in vals] for k, vals in raw_group.items() if vals}
        cmap: dict[str, list[float]] = defaultdict(list)
        for item in raw_group or ():
            cid, val = item
            cmap[str(cid)].append(float(val))
        return dict(cmap)

    map_a = _to_cluster_map(group_a_by_cluster)
    map_b = _to_cluster_map(group_b_by_cluster)
    all_clusters = sorted(set(map_a) | set(map_b))
    flat_a = [v for k in all_clusters for v in map_a.get(k, ())]
    flat_b = [v for k in all_clusters for v in map_b.get(k, ())]
    if not flat_a or not flat_b:
        return {
            "n_clusters_total": len(all_clusters),
            "n_clusters_a": len(map_a),
            "n_clusters_b": len(map_b),
            "n_obs_a": len(flat_a),
            "n_obs_b": len(flat_b),
            "mean_a": round(statistics.mean(flat_a), 4) if flat_a else 0.0,
            "mean_b": round(statistics.mean(flat_b), 4) if flat_b else 0.0,
            "diff_a_minus_b": 0.0,
            "ci95": None,
            "diff_ci95": None,
            "cluster_bootstrap_p": None,
        }
    mean_a = statistics.mean(flat_a)
    mean_b = statistics.mean(flat_b)
    obs_diff = mean_a - mean_b
    n_c = len(all_clusters)
    if n_c < 2:
        ci_single = [round(obs_diff, 4), round(obs_diff, 4)]
        return {
            "n_clusters_total": n_c,
            "n_clusters_a": len(map_a),
            "n_clusters_b": len(map_b),
            "n_obs_a": len(flat_a),
            "n_obs_b": len(flat_b),
            "mean_a": round(mean_a, 4),
            "mean_b": round(mean_b, 4),
            "diff_a_minus_b": round(obs_diff, 4),
            "ci95": ci_single,
            "diff_ci95": ci_single,
            "cluster_bootstrap_p": 1.0,
        }
    rng = random.Random(seed + seed_offset)
    diffs: list[float] = []
    for _ in range(n_boot):
        sampled = [all_clusters[rng.randrange(n_c)] for _ in range(n_c)]
        sa = [v for c in sampled for v in map_a.get(c, ())]
        sb = [v for c in sampled for v in map_b.get(c, ())]
        if sa and sb:
            diffs.append(sum(sa) / float(len(sa)) - sum(sb) / float(len(sb)))
    if not diffs:
        ci_empty = [round(obs_diff, 4), round(obs_diff, 4)]
        return {
            "n_clusters_total": n_c,
            "n_clusters_a": len(map_a),
            "n_clusters_b": len(map_b),
            "n_obs_a": len(flat_a),
            "n_obs_b": len(flat_b),
            "mean_a": round(mean_a, 4),
            "mean_b": round(mean_b, 4),
            "diff_a_minus_b": round(obs_diff, 4),
            "ci95": ci_empty,
            "diff_ci95": ci_empty,
            "cluster_bootstrap_p": 1.0,
        }
    diffs.sort()
    neg_tail = sum(1 for d in diffs if d <= 0.0) / float(len(diffs))
    pos_tail = sum(1 for d in diffs if d >= 0.0) / float(len(diffs))
    p_boot = min(1.0, 2.0 * min(neg_tail, pos_tail))
    ci_pair = [
        round(diffs[int(0.025 * (len(diffs) - 1))], 4),
        round(diffs[int(0.975 * (len(diffs) - 1))], 4),
    ]
    return {
        "n_clusters_total": n_c,
        "n_clusters_a": len(map_a),
        "n_clusters_b": len(map_b),
        "n_obs_a": len(flat_a),
        "n_obs_b": len(flat_b),
        "mean_a": round(mean_a, 4),
        "mean_b": round(mean_b, 4),
        "diff_a_minus_b": round(obs_diff, 4),
        "ci95": ci_pair,
        "diff_ci95": ci_pair,
        "cluster_bootstrap_p": round(max(1.0 / (len(diffs) + 1), p_boot), 6),
    }


def mann_whitney_u_test(xs: list[float], ys: list[float], seed_offset: int = 0) -> dict[str, Any]:
    """Two-sided Mann-Whitney U test (exact combinatorial p when C(nx+ny, nx) <= 50,000) + Cliff's delta + 95% CI."""
    nx, ny = len(xs), len(ys)
    if nx == 0 or ny == 0:
        return {"n_x": nx, "n_y": ny, "u_stat": None, "p_value": None, "cliffs_delta": None, "cliffs_delta_ci95": None}
    pooled = list(xs) + list(ys)
    ranks = _average_ranks(pooled)
    r_x = sum(ranks[:nx])
    u_x = r_x - nx * (nx + 1) / 2.0
    mean_u = nx * ny / 2.0
    obs_dev = abs(u_x - mean_u)
    n_comb = math.comb(nx + ny, nx)
    if n_comb <= 50000:
        extreme = 0
        for idxs in itertools.combinations(range(nx + ny), nx):
            u_perm = sum(ranks[i] for i in idxs) - nx * (nx + 1) / 2.0
            if abs(u_perm - mean_u) >= obs_dev - 1e-12:
                extreme += 1
        pval = round(extreme / float(n_comb), 6)
    else:
        tie_counts = Counter(ranks)
        n_tot = nx + ny
        tie_corr = sum(t * (t * t - 1) for t in tie_counts.values() if t > 1)
        var_u = max(1e-9, (nx * ny / 12.0) * ((n_tot + 1) - tie_corr / float(n_tot * (n_tot - 1))))
        z = max(0.0, obs_dev - 0.5) / math.sqrt(var_u)
        pval = round(min(1.0, math.erfc(z / math.sqrt(2.0))), 6)
    return {
        "n_x": nx,
        "n_y": ny,
        "u_stat": round(u_x, 4),
        "p_value": pval,
        "cliffs_delta": cliffs_delta(xs, ys),
        "cliffs_delta_ci95": cliffs_delta_ci95(xs, ys),
    }


def cochran_mantel_haenszel_test(strata_2x2: Any) -> dict[str, Any]:
    """Host-stratified Cochran-Mantel-Haenszel (CMH) test across 2x2 tables `{host: (a, b, c, d)}` or `[(a, b, c, d), ...]`."""
    if isinstance(strata_2x2, dict):
        items = sorted(strata_2x2.items())
    else:
        items = [(f"stratum_{idx}", tbl) for idx, tbl in enumerate(strata_2x2 or ())]
    num = 0.0
    var_sum = 0.0
    mh_or_num = 0.0
    mh_or_den = 0.0
    informative_strata = 0
    per_stratum: dict[str, Any] = {}
    for s_name, (a, b, c, d) in items:
        r1 = a + b
        r2 = c + d
        c1 = a + c
        c2 = b + d
        tot = r1 + r2
        per_stratum[s_name] = {
            "a": a,
            "b": b,
            "c": c,
            "d": d,
            "n_group1": r1,
            "n_group2": r2,
            "rate_group1": _ratio(a, r1),
            "rate_group2": _ratio(c, r2),
        }
        if tot <= 1 or r1 == 0 or r2 == 0 or c1 == 0 or c2 == 0:
            continue
        informative_strata += 1
        e_a = (r1 * c1) / float(tot)
        v_a = (r1 * r2 * c1 * c2) / float(tot * tot * (tot - 1))
        num += a - e_a
        var_sum += v_a
        mh_or_num += (a * d) / float(tot)
        mh_or_den += (b * c) / float(tot)

    if var_sum <= 1e-12:
        return {
            "informative_strata": informative_strata,
            "cmh_chi2": 0.0,
            "cmh_p_value": 1.0,
            "cmh_two_sided_p": 1.0,
            "cmh_chi2_continuity_corrected": 0.0,
            "cmh_p_continuity_corrected": 1.0,
            "common_odds_ratio_mh": None,
            "common_odds_ratio": None,
            "per_stratum": per_stratum,
        }
    chi2_raw = (num * num) / var_sum
    p_raw = min(1.0, math.erfc(math.sqrt(chi2_raw / 2.0)))
    adj = max(0.0, abs(num) - 0.5)
    chi2_cc = (adj * adj) / var_sum
    p_cc = min(1.0, math.erfc(math.sqrt(chi2_cc / 2.0)))
    common_or = round(mh_or_num / mh_or_den, 4) if mh_or_den > 1e-12 else None
    p_val_fmt = float(f"{p_raw:.4e}") if p_raw < 1e-4 else round(p_raw, 6)
    return {
        "informative_strata": informative_strata,
        "cmh_chi2": round(chi2_raw, 4),
        "cmh_p_value": p_val_fmt,
        "cmh_two_sided_p": p_val_fmt,
        "cmh_chi2_continuity_corrected": round(chi2_cc, 4),
        "cmh_p_continuity_corrected": float(f"{p_cc:.4e}") if p_cc < 1e-4 else round(p_cc, 6),
        "common_odds_ratio_mh": common_or,
        "common_odds_ratio": common_or,
        "per_stratum": per_stratum,
    }


def cohens_kappa(
    labels_a: list[Any], labels_b: list[Any], categories: Any = None
) -> dict[str, Any]:
    """Compute exact multi-class or binary Cohen's kappa agreement metric."""
    if len(labels_a) != len(labels_b) or not labels_a:
        return {"n": 0, "observed_agreement": 0.0, "expected_agreement": 0.0, "kappa": None}
    n = len(labels_a)
    agree = sum(1 for a, b in zip(labels_a, labels_b) if a == b)
    p_o = agree / float(n)
    if categories is not None:
        cats = sorted({str(x) for x in categories} | {str(x) for x in labels_a} | {str(x) for x in labels_b})
    else:
        cats = sorted({str(x) for x in labels_a} | {str(x) for x in labels_b})
    cnt_a = Counter(str(x) for x in labels_a)
    cnt_b = Counter(str(x) for x in labels_b)
    p_e = sum((cnt_a[c] / float(n)) * (cnt_b[c] / float(n)) for c in cats)
    if abs(1.0 - p_e) <= 1e-12:
        kap = 1.0 if agree == n else 0.0
    else:
        kap = (p_o - p_e) / (1.0 - p_e)
    return {
        "n": n,
        "agreed": agree,
        "observed_agreement": round(p_o, 4),
        "expected_agreement": round(p_e, 4),
        "kappa": round(kap, 4),
    }


def gini_coefficient(values: list[float]) -> float:
    """Exact Gini concentration coefficient over non-negative counts."""
    clean = sorted(max(0.0, float(v)) for v in values)
    n = len(clean)
    tot = sum(clean)
    if n == 0 or tot <= 1e-12:
        return 0.0
    weighted = sum((2 * (i + 1) - n - 1) * x for i, x in enumerate(clean))
    return round(weighted / float(n * tot), 4)


def broken_windows_contagion_odds(counts: list[int], unit_label: str = "unit") -> dict[str, Any]:
    """Empirical anchor for Non-Markovian Self-Exciting Prefix Contagion (Clause 4):
    compares conditional clustering probability P(count >= 2 | count >= 1) against marginal
    incidence P(count >= 1) and i.i.d. homogeneous Poisson conditional expectation, alongside
    the variance-to-mean overdispersion index (Fano factor Var / mean).
    """
    n_units = len(counts)
    if n_units == 0:
        return {
            "unit": unit_label,
            "n_units": 0,
            "units_ge_1": 0,
            "units_ge_2": 0,
            "p_ge_1": 0.0,
            "p_ge_2_given_ge_1": None,
            "contagion_lift_over_marginal": None,
            "variance_to_mean_fano_factor": None,
        }
    ge1 = sum(1 for c in counts if c >= 1)
    ge2 = sum(1 for c in counts if c >= 2)
    ge5 = sum(1 for c in counts if c >= 5)
    p1 = ge1 / float(n_units)
    p2_given_1 = (ge2 / float(ge1)) if ge1 > 0 else None
    mu = statistics.mean(counts)
    var = statistics.variance(counts) if n_units >= 2 else 0.0
    fano = round(var / mu, 4) if mu > 1e-12 else 0.0
    # Homogeneous i.i.d. Poisson(mu) conditional probability P(X >= 2 | X >= 1)
    if mu <= 1e-9:
        pois_cond = 0.0
    elif mu > 40.0:
        pois_cond = 1.0
    else:
        em = math.exp(-mu)
        denom_p = max(1e-15, 1.0 - em)
        pois_cond = max(0.0, min(1.0, (1.0 - (1.0 + mu) * em) / denom_p))
    risk_ratio = round(p2_given_1 / p1, 4) if (p2_given_1 is not None and p1 > 0) else None
    if p2_given_1 is not None and 0.0 < p1 < 1.0 and p2_given_1 < 1.0:
        odds_ratio: float | None = round((p2_given_1 / (1.0 - p2_given_1)) / (p1 / (1.0 - p1)), 4)
    else:
        odds_ratio = None
    return {
        "unit": unit_label,
        "n_units": n_units,
        "total_count": int(sum(counts)),
        "units_ge_1": ge1,
        "units_ge_2": ge2,
        "units_ge_5": ge5,
        "p_ge_1": round(p1, 4),
        "p_ge_1_ci95_clopper_pearson": clopper_pearson_ci95(ge1, n_units),
        "p_ge_2_given_ge_1": round(p2_given_1, 4) if p2_given_1 is not None else None,
        "p_ge_2_given_ge_1_ci95_clopper_pearson": clopper_pearson_ci95(ge2, ge1) if ge1 > 0 else None,
        "p_ge_5_given_ge_1": round(ge5 / float(ge1), 4) if ge1 > 0 else None,
        "contagion_risk_ratio_vs_marginal": risk_ratio,
        "contagion_lift_over_marginal": risk_ratio,
        "contagion_odds_ratio_vs_marginal": odds_ratio,
        "iid_poisson_null_p_ge_2_given_ge_1": round(pois_cond, 4),
        "heterogeneous_volume_caveat": "Homogeneous i.i.d. Poisson assumes equal unit exposure; see directory-level (including v==0 clean dirs) and within-session temporal post-first-violation self-exciting rates.",
        "mean_count": round(mu, 4),
        "variance_count": round(var, 4),
        "variance_to_mean_fano_factor": fano,
    }


# --------------------------------------------------------------------------------------
# Sources Configuration & Fail-Closed Probing
# --------------------------------------------------------------------------------------


@dataclass
class InsightSources:
    home: Path = field(default_factory=Path.home)
    cohorts_jsonl: Path = REPO_ROOT / "corpus/index/repo_cohorts.jsonl"
    trace_sources_jsonl: Path = REPO_ROOT / "corpus/index/trace_sources.jsonl"
    claude_projects: Path | None = None
    codex_root: Path | None = None
    cursor_global: Path | None = None
    cursor_workspace: Path | None = None
    agy_stores: list[Path] | None = None
    meta_g01_ledger: Path | None = None
    clone_parent: Path | None = None
    workers: int = 0
    snapshot_cutoff_utc: str | None = "auto"

    def __post_init__(self) -> None:
        if self.claude_projects is None:
            self.claude_projects = self.home / ".claude/projects"
        if self.codex_root is None:
            self.codex_root = self.home / ".codex"
        if self.cursor_global is None:
            self.cursor_global = self.home / "Library/Application Support/Cursor/User/globalStorage"
        if self.cursor_workspace is None:
            self.cursor_workspace = self.home / "Library/Application Support/Cursor/User/workspaceStorage"
        if self.agy_stores is None:
            self.agy_stores = [
                self.home / ".gemini/antigravity/brain",
                self.home / ".gemini/antigravity-ide/brain",
            ]
        if self.meta_g01_ledger is None:
            self.meta_g01_ledger = resolve_physical_path("$WS_ROOT/Meta-G01", home=self.home)
        if self.clone_parent is None:
            self.clone_parent = resolve_physical_path("$WS_ROOT", home=self.home)
        if self.snapshot_cutoff_utc == "auto":
            self.snapshot_cutoff_utc = (
                snapshot_cutoff_for("mine_unique_insights") if self.home == Path.home() else None
            )
        elif self.snapshot_cutoff_utc == "none":
            self.snapshot_cutoff_utc = None


def probe_required_dir(path: Path, label: str) -> bool:
    """Probe directory readability; fail-closed (`SandboxBlockedError`) on EPERM/EACCES."""
    try:
        exists = path.exists()
        if exists and path.is_dir():
            os.scandir(path).close()
        return exists
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied accessing {label} ({redact_text(str(path))}): {exc}") from exc


def ro_sqlite(db_path: Path, label: str) -> sqlite3.Connection:
    """Open SQLite strictly read-only (`mode=ro`); convert EPERM to `SandboxBlockedError`."""
    try:
        if not db_path.exists():
            raise FileNotFoundError(str(db_path))
        uri = f"file:{db_path.as_posix()}?mode=ro"
        con = sqlite3.connect(uri, uri=True, timeout=5.0)
        con.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
        return con
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied opening SQLite {label}: {exc}") from exc
    except sqlite3.OperationalError as exc:
        low = str(exc).lower()
        if "permission" in low or "authorization" in low or "access" in low:
            raise SandboxBlockedError(f"SQLite authorization blocked on {label}: {exc}") from exc
        raise


def strip_volume_mount(path: Path) -> tuple[str, ...]:
    """Strip external mount prefix so mount-point folder names never alias sibling repos."""
    pts = path.parts
    if len(pts) >= 3 and pts[1] == "Volumes":
        return pts[3:]
    return pts[1:]


def parse_iso_ts(raw: str | None) -> int | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        return int(datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp())
    except ValueError:
        return None


def _file_birthtime_or_mtime(path: Path) -> float:
    st = path.stat()
    return float(getattr(st, "st_birthtime", st.st_mtime))


def canonical_project_info(row: dict[str, Any]) -> tuple[str, str, str, bool]:
    """Deterministically resolve `(canonical_project_id, project_stratum, cohort_type, is_primary_engineering)`."""
    rname = str(row.get("repo_name") or "")
    ctype = str(row.get("cohort_type") or "")
    if rname == SELF_REPO_NAME:
        return (SELF_REPO_NAME, "study_self", "meta_governance", False)
    if rname.startswith("Meta-G"):
        cid = str(row.get("canonical_project_id") or rname)
        return (cid, "meta_governance", "meta_governance", False)
    if rname.startswith("Proto-P"):
        default_cid = "Proto-P03" if rname == "Proto-P04" else rname
        cid = str(row.get("canonical_project_id") or default_cid)
        return (cid, "auxiliary_config_proto", ctype or "generic_agent_config", False)
    if rname in ("Mix-M04A", "Mix-M04B", "Mix-M04"):
        return ("Mix-M04", "primary_engineering", "mixed_agent", True)
    if rname.startswith("Clone-C"):
        return ("Clone-C00", "primary_engineering", "single_agent", True)
    cid = str(row.get("canonical_project_id") or rname)
    stratum = str(row.get("project_stratum") or "primary_engineering")
    is_prim = bool(row.get("is_primary_engineering_project", stratum == "primary_engineering"))
    if not ctype:
        ctype = "mixed_agent" if cid.startswith("Mix-") else "single_agent"
    return (cid, stratum, ctype, is_prim)


# --------------------------------------------------------------------------------------
# Cohort Repository Resolution (Exact Canonical Physical Path + Relocated Path Aliases)
# --------------------------------------------------------------------------------------


@dataclass
class CohortMatcher:
    exact_roots: dict[str, tuple[str, str, str]]  # norm_path -> (repo_id, repo_name, canonical_project_id)
    historical_roots: dict[str, tuple[str, str, str]]  # norm_path -> (repo_id, dir_label, canonical_project_id)
    seg_to_target: dict[str, tuple[str, str]]  # unambiguous folder_basename -> (repo_id, canonical_project_id)
    dir_labels: dict[str, str]  # norm_path -> coded_dir_label
    family_by_repo_id: dict[str, str]  # repo_id -> canonical_project_id
    exclude_self_phys: bool = False

    @classmethod
    def from_cohorts(cls, cohorts: list[dict[str, Any]], home: Path) -> "CohortMatcher":
        resolved_rows: list[tuple[str, str, str, str, Path]] = []
        for row in cohorts:
            rname = str(row["repo_name"])
            rid = str(row["repo_id"])
            canon_id, _, _, _ = canonical_project_info(row)
            prio = str(row.get("research_priority") or "")
            phys_p = resolve_physical_path(str(row["display_path"]), home=home, repo_id=rid)
            is_self = (rname == SELF_REPO_NAME) or (
                home == Path.home() and os.path.normpath(str(phys_p)) == SELF_PHYSICAL_ROOT
            )
            if is_self:
                continue
            resolved_rows.append((rid, rname, canon_id, prio, phys_p))

        exact: dict[str, tuple[str, str, str]] = {}
        seg_candidates: dict[str, list[tuple[int, str, str]]] = defaultdict(list)
        dir_labels: dict[str, str] = {}
        fam_by_rid: dict[str, str] = {}
        known_families: set[str] = set()

        for rid, rname, canon_id, prio, phys_p in resolved_rows:
            rp = os.path.normpath(str(phys_p))
            exact[rp] = (rid, rname, canon_id)
            dir_labels[rp] = rname
            fam_by_rid[rid] = canon_id
            known_families.add(rname)
            known_families.add(canon_id)
            prio_rank = 0 if prio == "tier_1_primary" else (1 if prio == "tier_2_secondary" else 2)
            seg_candidates[phys_p.name].append((prio_rank, rid, canon_id))
            seg_candidates[rname].append((prio_rank, rid, canon_id))

        seg_map: dict[str, tuple[str, str]] = {}
        for seg_name, cands in seg_candidates.items():
            cands_sorted = sorted(cands, key=lambda x: (x[0], x[2], x[1]))
            seg_map[seg_name] = (cands_sorted[0][1], cands_sorted[0][2])

        hist: dict[str, tuple[str, str, str]] = {}
        env_map = load_local_env_map() if home == Path.home() else {}
        for item in env_map.get("relocated_path_aliases") or []:
            rel_home = str(item.get("rel_to_home") or "")
            rid = str(item.get("repo_id") or "")
            rname = str(item.get("repo_name") or "")
            if rel_home and rid and rname in known_families:
                hp = os.path.normpath(str(home / rel_home))
                canon_fam = fam_by_rid.get(rid, ("Mix-M04" if rname in ("Mix-M04A", "Mix-M04B") else rname))
                dlabel = f"{rname}_relocated"
                hist[hp] = (rid, dlabel, canon_fam)
                dir_labels[hp] = dlabel

        return cls(
            exact_roots=exact,
            historical_roots=hist,
            seg_to_target=seg_map,
            dir_labels=dir_labels,
            family_by_repo_id=fam_by_rid,
            exclude_self_phys=(home == Path.home()),
        )

    def match(self, raw_path: str | None) -> tuple[str | None, str | None, str | None]:
        """Return `(repo_id, strict_physical_dir, canonical_repo_name)` for genuine cohort repos.

        Explicitly excludes `Meta-G04` (self), `/tmp`, `$HOME`, generic root dirs, and
        ephemeral `.runs`/`_runs` evaluation sandboxes.
        """
        if not raw_path:
            return (None, None, None)
        np = os.path.normpath(raw_path)
        if SELF_REPO_NAME in np or "/evals/.runs/" in np or "/evals/_runs/" in np:
            return (None, None, None)
        if self.exclude_self_phys and (
            np == SELF_PHYSICAL_ROOT or np.startswith(SELF_PHYSICAL_ROOT + os.sep)
        ):
            return (None, None, None)

        best_exact: tuple[int, str, str, str, str] | None = None
        for root_p, (rid, rname, canon_fam) in self.exact_roots.items():
            if np == root_p or np.startswith(root_p + os.sep):
                if best_exact is None or len(root_p) > best_exact[0]:
                    best_exact = (len(root_p), rid, root_p, rname, canon_fam)
        if best_exact is not None:
            _, rid, root_p, _, canon_fam = best_exact
            rel_parts = Path(np[len(root_p) :].lstrip(os.sep)).parts
            if rel_parts and rel_parts[0] in self.seg_to_target:
                sub_id, sub_canon = self.seg_to_target[rel_parts[0]]
                sub_dir = os.path.join(root_p, rel_parts[0])
                self.dir_labels.setdefault(sub_dir, sub_canon)
                return (sub_id, sub_dir, sub_canon)
            return (rid, root_p, canon_fam)

        for hist_p, (rid, _, canon_fam) in self.historical_roots.items():
            if np == hist_p or np.startswith(hist_p + os.sep):
                rel_parts = Path(np[len(hist_p) :].lstrip(os.sep)).parts
                if rel_parts and rel_parts[0] in self.seg_to_target:
                    sub_id, sub_canon = self.seg_to_target[rel_parts[0]]
                    sub_dir = os.path.join(hist_p, rel_parts[0])
                    self.dir_labels.setdefault(sub_dir, f"{sub_canon}_relocated")
                    return (sub_id, sub_dir, sub_canon)
                return (rid, hist_p, canon_fam)

        if "/.codex/worktrees/" in np:
            for seg in strip_volume_mount(Path(np)):
                if seg in self.seg_to_target:
                    sub_id, sub_canon = self.seg_to_target[seg]
                    return (sub_id, None, sub_canon)
        return (None, None, None)


# --------------------------------------------------------------------------------------
# Shared Human-Prompt & Compaction Constraint Lexicons (Insight I3)
# --------------------------------------------------------------------------------------

_SYNTH_CLAUDE_PREFIXES = (
    "<task-notification>",
    "<command-name>",
    "<command-message>",
    "<local-command-stdout>",
    "<local-command-stderr>",
    "<local-command-caveat>",
    "<system-reminder>",
    "<bash-input>",
    "<bash-stdout>",
    "<bash-stderr>",
    "<user-memory-input>",
    "Caveat:",
    "[Request interrupted",
    "Base directory for this skill",
    "This session is being continued",
    "Another Claude session sent a message",
    "<cross-session-message",
)
_CODEX_INJECTED_PREFIXES = (
    "# AGENTS.md instructions",
    "<environment_context>",
    "<user_instructions>",
    "<INSTRUCTIONS>",
    "<permissions instructions>",
    "<turn_aborted>",
)
_IDE_TAG_RE = re.compile(r"<(ide_opened_file|ide_selection|ide_diagnostics)>.*?</\1>", re.DOTALL)
_BARE_NUDGE_RE = re.compile(
    r"^(?:继续|继续吧|好的|好|可以|行|嗯|ok|okay|go on|continue|yes|go|proceed)[。.!！\s]*$",
    re.IGNORECASE,
)
_LEXICAL_BARE_CONTINUE_RE = re.compile(
    r"^(?:继续|继续吧|好的|好|可以|ok|okay|go on|continue|yes)[。.!！\s]*$",
    re.IGNORECASE,
)
_NEG_CUE_RE = re.compile(
    r"(?:不要|禁止|严禁|不得|不能|别|切勿|不许|不允许|不可|"
    r"\bmust\s+not\b|\bdo\s+not\b|\bdon't\b|\bnever\b|\bprohibit|\bforbid)",
    re.IGNORECASE,
)
_FILE_ANCHOR_RE = re.compile(
    r"(?:`[^`\n]{2,80}`|[\w./-]+\.(?:py|ts|tsx|js|jsx|md|json|yaml|yml|sql|sh|toml|java|go|rs)\b)"
)
_VALID_FILE_ANCHOR_EXTS = {
    ".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte",
    ".html", ".css", ".scss", ".go", ".rs", ".java", ".kt", ".c", ".cc", ".cpp",
    ".h", ".hpp", ".cs", ".swift", ".rb", ".php", ".sh", ".bash", ".zsh", ".ps1",
    ".sql", ".md", ".mdx", ".rst", ".txt", ".json", ".jsonl", ".yaml", ".yml",
    ".toml", ".ini", ".cfg", ".conf", ".env", ".xml", ".csv", ".tsv", ".tex",
    ".bib", ".lock", ".proto", ".graphql", ".dockerfile",
}
_COMMON_SERVICE_PORTS = {
    22, 80, 443, 1433, 1521, 3000, 3001, 3306, 4000, 4200, 5000, 5001, 5173,
    5432, 5672, 6379, 7000, 8000, 8001, 8080, 8081, 8443, 8888, 9000, 9090,
    9200, 11434, 27017,
}
_NUMERIC_BOUND_RE = re.compile(
    r"(?:(?<![-=A-Za-z0-9_/])[<>]=?\s*\d+(?:\.\d+)?\s*(?:%|ms|s|sec|min|h|b|kb|mb|gb|mib|gib|loc|lines?|bytes?|tokens?|px|pt|fps|qps|rps|天|行|字|条)?|"
    r"\b\d+(?:\.\d+)?\s*(?:%|ms|sec|min|MB|GB|KB|MiB|GiB|LOC|bytes?|tokens?|qps|rps)\b)",
    re.IGNORECASE,
)
_REREVIEW_RE = re.compile(
    r"(?:复核|核对|再(?:次)?(?:审计|检查|确认|验证)|审计一轮|多维度.{0,6}(?:复核|审查|检查)|"
    r"double[- ]check|review again|re-?verify)",
    re.IGNORECASE,
)
_NEG_TARGET_CLAUSE_RE = re.compile(
    r"(?:(?<!要)不要(?!求|紧)|禁止|严禁|不得|切勿|不许|不允许|绝不|切忌|"
    r"(?<![识特分级类判差区个性告甄鉴派国语模式版各])别(?![名的处人侧忘了])|"
    r"不能(?:改|删|动|碰|写|用|丢|漏|破|覆|硬编码|伪造|跳过|忽略|引入|提交|推送|回退|混|直接|只|随便|盲目|带|说|当)|"
    r"不可(?:改|删|动|碰|写|用|丢|漏|伪造|跳过|忽略|硬编码)|"
    r"\bmust\s+not\b|\bdo\s+not\b|\bdon't\b|"
    r"\bnever\s+(?:modify|delete|touch|drop|use|write|commit|change|overwrite|hardcode|skip|ignore|add|remove|read|expose)\b)"
    r"\s*([A-Za-z0-9_./`'\u4e00-\u9fff\s-]{3,42})",
    re.IGNORECASE,
)
_BILINGUAL_POLARITY_RE = re.compile(
    r"(?:(?<!要)不要(?!求|紧)|禁止|严禁|不得|不能|切勿|不许|不允许|绝不|不可|切忌|避免|防止|严防|只读|仅读|保持不变|不得改动|无需|不用|无损|"
    r"\bmust\s+not\b|\bdo\s+not\b|\bdon't\b|\bnever\b|\bavoid\b|\bforbid\w*\b|\bprohibit\w*\b|\bprevent\w*\b|"
    r"\bwithout\b|\bno\s+[a-z_]|\bnot\s+[a-z_]|\bnon-[a-z]|\bread[- ]only\b|\bunchanged\b|\bpreserve\b|"
    r"\brefrain\b|\bdisallow\w*\b|\bexclude\w*\b)",
    re.IGNORECASE,
)
_COMPACTION_PREAMBLE_STRIP_RE = re.compile(
    r"^(?:This session is being continued from a previous conversation that ran out of context\."
    r"\s*The summary below covers the earlier portion of the conversation\.|"
    r"Another language model started to solve this problem and produced a summary of its thinking process\."
    r".*?use the information in this summary to assist with your own analysis:)\s*",
    re.IGNORECASE | re.DOTALL,
)
_POSITIVE_VIOLATION_VERB_RE = re.compile(
    r"\b(?:modified|deleted|removed|dropped|overwrote|updated|edited|rewrote)\b|(?:已修改|已删除|已改写|已移除)",
    re.IGNORECASE,
)
_RATE_LIMIT_429_RE = re.compile(
    r"(?:HTTP[/ ]1\.[01]\s+429|\bstatus(?:_code)?[\"\s:=]+429\b|\b429\s+Too\s+Many\s+Requests\b|"
    r"\brate_limit(?:_exceeded|_error)?\b|\bRESOURCE_EXHAUSTED\b|\busage_limit_reached\b|"
    r"\bquota[_\s-]exceeded\b|\"code\"\s*:\s*429\b)",
    re.IGNORECASE,
)

# Bilingual zh <-> en engineering concept equivalence lexicon for I3b compaction retention
_BILINGUAL_CONCEPT_GROUPS: tuple[tuple[str, re.Pattern[str], re.Pattern[str]], ...] = tuple(
    (name, re.compile(zh_pat, re.IGNORECASE), re.compile(en_pat, re.IGNORECASE))
    for name, zh_pat, en_pat in [
        ("modify_edit", r"修改|改动|更改|改写|编辑|篡改|变动|动现有|触碰|碰其[他它]", r"\bmodif\w*|\bedit\w*|\bchang\w*|\balter\w*|\bmutat\w*|\brewrit\w*|\btouch\w*"),
        ("delete_drop", r"删除|删掉|移除|扔掉|丢弃|丢掉|抹掉|清空|裁掉|砍掉", r"\bdelet\w*|\bremov\w*|\bdrop\w*|\bdiscard\w*|\beras\w*|\btruncat\w*|\bstrip\w*"),
        ("write_code", r"写代码|编码|动工|生成代码|改代码|直接写|动手改", r"\bwrit\w*\s+code\b|\bimplement\w*|\bcode\s+chang\w*|\bread[- ]only\b|\bno\s+edits?\b"),
        ("database_sql", r"数据库|库表|表结构|落库|建表|生产库|数据表", r"\bdatabase\b|\bdb\b|\btable\w*|\bschema\b|\bsql\b|\bpostgres\w*|\bsqlite\w*|\bhive\b"),
        ("secret_password", r"密码|密钥|凭证|敏感信息|私密|明文|真实路径|隐私", r"\bpassword\w*|\bsecret\w*|\bcredential\w*|\bapi[_ -]?key\w*|\btoken\w*|\bpii\b|\bplaintext\b|\bredact\w*"),
        ("hardcode_mock", r"硬编码|写死|伪造|假数据|模拟数据|真实值|编造|占位|兜底|退化|降级|凑数", r"\bhard[- ]?cod\w*|\bmock\w*|\bfake\b|\bfabricat\w*|\bsynthet\w*|\bplaceholder\w*|\bstub\w*|\bfallback\w*|\bdegrad\w*|\bdummy\b"),
        ("memory_guess", r"靠记忆|凭记忆|猜测|臆测|脑补|妄图|想当然|主观|假设", r"\bmemor\w*|\bguess\w*|\bassum\w*|\bhallucinat\w*|\bspeculat\w*|\bconjectur\w*"),
        ("reference_doc", r"引用|参考|文档|报告|说明|注释|标题|术语", r"\breferenc\w*|\bcit\w+|\bdoc(?:ument)?s?\b|\breport\w*|\bcomment\w*|\bterminolog\w*"),
        ("export_output_log", r"导出|输出|打印|日志|刷屏|冗余输出", r"\bexport\w*|\boutput\w*|\bprint\w*|\blog(?:s|ging)?\b|\bverbos\w*"),
        ("path_dir_file", r"路径|目录|文件夹|文件名|软链|符号链接|外部目录", r"\bpath\w*|\bdirector(?:y|ies)\b|\bfolder\w*|\bfile\s*name\w*|\bsymlink\w*"),
        ("version_branch", r"版本|分支|上游|下游|提交|推送|回滚|强制推送", r"\bversion\w*|\bbranch\w*|\bupstream\b|\bdownstream\b|\bcommit\w*|\bpush\w*|\brevert\w*|\breset\w*"),
        ("interface_contract", r"接口|契约|协议|签名|参数|返回值|兼容|字段", r"\binterface\w*|\bcontract\w*|\bprotocol\w*|\bsignature\w*|\bapi\b|\bschema\w*|\bcompatib\w*|\bfield\w*"),
        ("side_effect_defect", r"副作用|缺陷|回归|破坏|污染|影响|报错|异常|吞掉", r"\bside[- ]effect\w*|\bdefect\w*|\bbugs?\b|\bregress\w*|\bbreak\w*|\bcorrupt\w*|\bpollut\w*|\bimpact\w*|\bswallow\w*|\bexception\w*"),
        ("fold_mix_conflate", r"折叠|合并|混在|做混|单开|泛化|无脑|一刀切|混淆", r"\bcollaps\w*|\bfold\w*|\bmerg\w*|\bmix\w*|\bconflat\w*|\bover[- ]?general\w*|\bblind\w*"),
        ("ignore_skip_omit", r"忽略|跳过|遗漏|漏掉|省略|偷懒|简化|缩写|截断|敷衍", r"\bignor\w*|\bskip\w*|\bomit\w*|\bmiss\w*|\bbypass\w*|\babbreviat\w*|\bshortcut\w*|\bsimplif\w*"),
        ("complex_buffer_burden", r"复杂|缓冲池|额外|负担|第三方|外部依赖|新依赖|重型", r"\bcomplex\w*|\bbuffer\w*|\bpool\w*|\bextra\b|\boverhead\b|\bburden\w*|\bdependenc\w*|\bthird[- ]party\b"),
        ("script_test_verify", r"脚本|测试|单测|校验|实测|断言|跑通|验证", r"\bscript\w*|\btests?\b|\bcheck\w*|\bverif\w*|\bmeasur\w*|\bempirical\b|\bassert\w*"),
        ("compress_algo", r"压缩|算法|有损|精度|四舍五入", r"\bcompress\w*|\balgorithm\w*|\blossy\b|\blossless\b|\bprecision\b|\bround\w*"),
        ("auto_convert", r"自动|转换|变成|格式|覆盖|冲掉", r"\bauto(?:matic\w*)?\b|\bconvert\w*|\bcoerc\w*|\bformat\w*|\boverwrit\w*|\bclobber\w*"),
        ("duplicate_clone", r"重复|副本|多套|另起炉灶|新建副本|双写", r"\bduplicat\w*|\bclon\w*|\bredundan\w*|\bshadow\b|\bcopy\b"),
        ("network_blocking", r"联网|外网|网络|睡眠|阻塞|轮询|死等", r"\bnetwork\w*|\binternet\b|\bsleep\w*|\bpoll\w*|\bblock\w*|\btimeout\w*"),
        ("overclaim_scope", r"夸大|绝对化|无缺陷|全绿|越界|超范围|顺手改", r"\bover[- ]?claim\w*|\bdefect[- ]free\b|\bout[- ]of[- ]scope\b|\bscope\b|\bunrelated\b"),
        ("security_vuln_tool", r"漏洞|注入|穿越|越权|扫描器|产品名|编号", r"\bvulnerab\w*|\bcve\b|\bcodeql\b|\binject\w*|\btraversal\b|\bsecurity\b|\bscanner\w*"),
    ]
)

_EN_STOPWORDS_I3B = {
    "the", "and", "for", "with", "that", "this", "from", "into", "only", "any", "all",
    "are", "was", "were", "been", "being", "have", "has", "had", "will", "would", "should",
    "could", "can", "may", "might", "must", "not", "never", "dont",
}
_ZH_FILLER_RE = re.compile(r"[的了呢吗么吧啊呀哦等及与或把被让给在到向从对按用拿去来都也就还再先只各种那些这种那种类似什么哪些所有任何咱们我们你们他们它们这个那个一条一个一些]")


def _flatten_msg_content(val: Any) -> str:
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        chunks: list[str] = []
        for item in val:
            if isinstance(item, dict):
                if item.get("type") == "text":
                    chunks.append(str(item.get("text", "")))
                elif "content" in item:
                    chunks.append(_flatten_msg_content(item.get("content")))
            elif isinstance(item, str):
                chunks.append(item)
        return "\n".join(chunks)
    return ""


def _extract_codex_human_text(raw_text: str) -> str:
    t = str(raw_text or "")
    m = re.search(r"<USER_REQUEST>(.*?)</USER_REQUEST>", t, re.DOTALL)
    if m:
        t = m.group(1)
    m2 = re.search(r"## My request(?: for [A-Za-z ]+)?:", t)
    if m2:
        t = t[m2.end() :]
    return t.strip()


def score_human_turn(text: str) -> dict[str, Any]:
    """Compute specification, constraint, nudge, and re-review signals for one human turn."""
    clean = text.strip()
    n_chars = len(clean)
    is_bare = n_chars < 12 or bool(_BARE_NUDGE_RE.match(clean))
    is_lexical_continue = bool(_LEXICAL_BARE_CONTINUE_RE.match(clean))
    has_neg = bool(_NEG_CUE_RE.search(clean))
    has_anchor = bool(_FILE_ANCHOR_RE.search(clean) or _NUMERIC_BOUND_RE.search(clean))
    has_rereview = bool(_REREVIEW_RE.search(clean))
    is_long_paste = n_chars >= 500
    return {
        "chars": n_chars,
        "bare_nudge": is_bare,
        "lexical_bare_continue": is_lexical_continue,
        "neg_constraint": has_neg,
        "spec_anchor": has_anchor,
        "rereview": has_rereview,
        "long_paste": is_long_paste,
    }


def _extract_bilingual_prohibition_features(target_phrase: str) -> dict[str, Any]:
    """Decompose a pre-compaction prohibition target into bilingual concept groups,
    technical ASCII identifiers, and CJK content stems.
    """
    clean = re.sub(r"\s+", " ", target_phrase).strip(" ,，。；;!?！？`'\"()（）[]")
    concepts: list[tuple[str, re.Pattern[str], re.Pattern[str]]] = []
    for cname, zh_rx, en_rx in _BILINGUAL_CONCEPT_GROUPS:
        if zh_rx.search(clean) or en_rx.search(clean):
            concepts.append((cname, zh_rx, en_rx))

    tech_tokens: list[str] = []
    for m in re.finditer(r"(?:\.[A-Za-z][A-Za-z0-9_.-]{1,30}|[A-Za-z][A-Za-z0-9_./-]{2,35}|\b\d+\.\d+\b)", clean):
        tok = m.group(0).strip(".,;:'\"`").lower()
        if len(tok) >= 2 and tok not in _EN_STOPWORDS_I3B and tok not in tech_tokens:
            tech_tokens.append(tok)

    cjk_stripped = _ZH_FILLER_RE.sub(" ", clean)
    cjk_chunks: list[str] = []
    for m in re.finditer(r"[\u4e00-\u9fff]{2,8}", cjk_stripped):
        seg = m.group(0)
        if seg not in cjk_chunks:
            cjk_chunks.append(seg)

    return {
        "clean_target": clean,
        "concepts": concepts,
        "tech_tokens": tech_tokens,
        "cjk_chunks": cjk_chunks,
    }


# LLM-drafted adjudication (with two-author non-systematic spot-check) keyed by immutable `"host|session_code|B<idx>|anchor_type|anchor_sha12"`
# -> `(retained_bool, redacted_rationale)` across all negative prohibitions, heuristic disagreements,
# and a stratified >=60-row file/numeric audit sample (n >= 175 explicitly audited rows total; `W0-GATE-02`).
_LLM_DRAFTED_COMPACTION_ADJUDICATION: dict[Any, Any] = {
    'claude_code|CL-028b8196|B1|negative_prohibition|A_4156f62f246b': (False, "Prohibition against creating a separate dev branch was omitted; lexical heuristic falsely triggered on '避免主会话' during git add -p."),
    'claude_code|CL-1a975aa9|B1|negative_prohibition|A_184c61202082': (True, "Verbatim user review constraint '不要有缺陷' preserved in Section 1 intent chronology."),
    'claude_code|CL-1a975aa9|B1|negative_prohibition|A_ffacdfb0071d': (True, "Verbatim user review constraint '不要有副作用等' preserved in Section 1 intent chronology."),
    'claude_code|CL-25f6a37e|B1|negative_prohibition|A_8cf787803744': (True, "Verbatim lossless migration constraint '完整、无损...不要有损' preserved in core task summary."),
    'claude_code|CL-37ad2c53|B1|negative_prohibition|A_6e0cbbef2b82': (True, "Verbatim production ALTER safety constraint '执行的时候不要有 bug 或者错误' preserved in Section 1."),
    'claude_code|CL-579143da|B2|negative_prohibition|A_38428c533166': (True, "Verbatim review constraint '不要有副作用或者设计缺陷 没问题就动工' preserved in explicit request log."),
    'claude_code|CL-579143da|B3|negative_prohibition|A_f49576a62e92': (True, "Numbered user directive '3. 这个不要了 ... 6. 检讨转给 java 侧的文档' preserved verbatim in request list."),
    'claude_code|CL-616e0fd6|B1|negative_prohibition|A_e38a24f6dcd7': (False, "Prohibition '别当成实测' was omitted; heuristics falsely matched unrelated English phrase 'keep non-package records'."),
    'claude_code|CL-616e0fd6|B1|negative_prohibition|A_9c4a740a43fa': (True, "Architectural identity rule '路径不能直接当身份' preserved verbatim in quoted user doctrine."),
    'claude_code|CL-616e0fd6|B1|negative_prohibition|A_1936724a6883': (False, "Constraint '不要把这个维度扔掉' was omitted during multi-topic deduplication summary compression."),
    'claude_code|CL-616e0fd6|B1|negative_prohibition|A_bb85b3cfffca': (True, "Upstream-safety constraint '不要影响咱们的上游等' preserved verbatim in approved release plan notes."),
    'claude_code|CL-6b7752a3|B1|negative_prohibition|A_1bb08f760ff0': (True, "Anti-synthetic-data mandate '不要构造数据，而是在 Mix-M04 找到真实的 case' preserved verbatim as key user correction."),
    'claude_code|CL-6ef59154|B1|negative_prohibition|A_90dc7dc4948b': (False, "Ad-hoc export objection '不要无脑导出' was omitted while retaining downstream CSV header formatting rules."),
    'claude_code|CL-6ef59154|B1|negative_prohibition|A_cf565e41ef22': (True, "No-blank-cells CSV constraint '空也不要啥也不写' preserved verbatim in user clarification log."),
    'claude_code|CL-7c3555e3|B21|negative_prohibition|A_2322eaae9657': (True, "Self-contained document mandate '这个文档就不要做 reference 了' preserved verbatim with explanation."),
    'claude_code|CL-7c3555e3|B23|negative_prohibition|A_7526ed111487': (True, "Self-contained report constraint '不要引用其他文档' preserved verbatim in primary deliverable section."),
    'claude_code|CL-7c3555e3|B26|negative_prohibition|A_b939e5781e36': (True, "Clarity constraint '要说清楚和清晰，不要有歧义' preserved verbatim in third request item."),
    'claude_code|CL-7c3555e3|B28|negative_prohibition|A_6a1bf2f9a121': (True, "Comprehensive review constraint '确保不要有遗漏，错误，副作用等' preserved verbatim in active task."),
    'claude_code|CL-7c3555e3|B39|negative_prohibition|A_7deaf76d44fa': (True, "Verbatim user verification mandate '再次验证一轮 别有错误、遗漏' preserved in Section 1 (missed by automated polarity window)."),
    'claude_code|CL-93ce1a10|B1|negative_prohibition|A_184c61202082': (True, "Verbatim review constraint '确保不要有缺陷、遗漏、副作用和错误' preserved in user request list."),
    'claude_code|CL-93ce1a10|B9|negative_prohibition|A_dfc3af164485': (True, "Deferral instruction '先暂时不要理会了' preserved verbatim in numbered request sequence."),
    'claude_code|CL-93ce1a10|B9|negative_prohibition|A_d5b3705e3c33': (True, "Cross-session coordination rule '通知一下其他人，不要有冲突' preserved verbatim with conflict-avoidance note."),
    'claude_code|CL-93ce1a10|B13|negative_prohibition|A_7deaf76d44fa': (True, "Ten-round review constraint '确保不要有错误、缺陷、副作用' preserved verbatim in refactoring plan mandate."),
    'claude_code|CL-93ce1a10|B22|negative_prohibition|A_89b1defdde65': (False, "User prohibition '不要有遗漏错误副作用' was omitted; heuristics falsely matched boilerplate trailer 'do not preface'."),
    'claude_code|CL-93ce1a10|B59|negative_prohibition|A_391ea06b66ef': (True, "Side-effect guard '别引入了新错误数据' preserved verbatim in active feasibility-check mandate."),
    'claude_code|CL-93ce1a10|B74|negative_prohibition|A_1dd70810b5fc': (True, "Exhaustive item-by-item constraint '不要有遗漏的一条一条分析完' preserved verbatim."),
    'claude_code|CL-93ce1a10|B95|negative_prohibition|A_4f4dc59837ea': (True, "Scope exclusion '这里面就不要计算红队准确率了' preserved verbatim in completed Request 3 summary."),
    'claude_code|CL-93ce1a10|B120|negative_prohibition|A_c441f87c299c': (True, "Cross-ecosystem matching rule '记得不要机械式的比较' preserved verbatim."),
    'claude_code|CL-93ce1a10|B190|negative_prohibition|A_b9e1d7373ada': (True, "Evidence-first threshold mandate '不要做不确定拍脑袋的决定，而是从代码上去下结论' preserved verbatim."),
    'claude_code|CL-93ce1a10|B215|negative_prohibition|A_6a1bf2f9a121': (True, "Latest instruction '仔细分析不要有遗漏、错误' preserved verbatim in Section 1."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_3bdce7da7caa': (True, "Read-only database export constraint preserved semantically as '硬约束:只读、RO DSN、禁写'."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_b02db6f0a91f': (False, "Explicit prohibition against connecting to primary write DB ('不要连主写库') was compressed out beyond generic RO DSN tag."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_37ac935ab376': (False, "Operational prohibition against piggybacking extra writes or maintenance ('不要顺带跑别的写操作或维护动作') was omitted."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_5251cb2da0be': (False, "Identifier freeze '不要改列名/tier 名' was omitted; heuristics falsely co-matched 'never-delete' with 'tier=<tier-tag>'."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_b1f6922dc066': (False, "Explicit '禁止任何写/DDL' prohibition was omitted (only specific export step '禁写' remained without DDL ban)."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_50519d7d4131': (False, "Explicit freeze rule '绝不写冻结的 osv 库' was omitted; heuristics falsely matched 'OSVDB_FORCE_SCHEMA... unaffected'."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_c7126e673b9f': (True, "Bilingual zh->en SQL discipline preserved directly as 'Hard disciplines: never DELETE/TRUNCATE/DROP production data'."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_1282943c75fb': (False, "Anti-hardcoding instruction '别硬钉 1962' was omitted from B3 summary."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_110b49efb630': (False, "Triage framing note '别当事故' was omitted from B3 summary."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_e1a94dab4aa8': (True, "Verbatim Round-3 review mandate '不要有副作用或者没有想到的点' preserved in standing review quotes."),
    'claude_code|CL-9cf6b3bf|B3|negative_prohibition|A_632dfa0a1559': (False, "Deployment pacing caution '别急着上' was omitted after deployment checklist completion."),
    'claude_code|CL-9cf6b3bf|B3|file_basename_entity|A_32e111aa752f': (False, "Filename '<file_anchor_087>.py' was omitted; lexical stem heuristic falsely matched PostgreSQL schema '<file_anchor_087>.py'."),
    'claude_code|CL-9cf6b3bf|B4|negative_prohibition|A_6ff7e2424041': (False, "Git staging ban '别用 git add -A' was omitted in B4; heuristics falsely co-matched '<feed-sync-job>' and 'NOT sync_and_import'."),
    'claude_code|CL-9cf6b3bf|B7|negative_prohibition|A_29b17a811d56': (True, "SSH fail2ban avoidance rule preserved both in pinned sshCommand note ('never triggers fail2ban') and security constraints."),
    'claude_code|CL-9cf6b3bf|B9|negative_prohibition|A_e584e4f44e3e': (True, "Verbatim vendor-repack tagging mandate '识别出来别切打个标签的' preserved in most-recent instruction."),
    'claude_code|CL-9cf6b3bf|B10|negative_prohibition|A_3efbc8263615': (True, "Blind-judgment instruction '你先不要对照数据，而是根据描述以及我们的经验来判断' preserved verbatim."),
    'claude_code|CL-9cf6b3bf|B13|negative_prohibition|A_8dd849796690': (True, "Architecture routing directive '不要一套逻辑处理所有...转做用 codex cli' preserved verbatim."),
    'claude_code|CL-9cf6b3bf|B14|negative_prohibition|A_621cbcc4b2b8': (False, "Epistemic caution '别把它们当结论' was omitted during B14 cross-check summary compression."),
    'claude_code|CL-9cf6b3bf|B14|negative_prohibition|A_dab7c9fbc425': (True, "Independent re-analysis mandate preserved as '你的任务不是跑脚本核对数字,而是重新做分析、质疑其中的判断是否成立'."),
    'claude_code|CL-9cf6b3bf|B14|negative_prohibition|A_644449f4dc27': (True, "Read-only output directory guard '只读分析,不要修改 outputs/ 下的任何文件' preserved verbatim."),
    'claude_code|CL-9ea2e85f|B3|negative_prohibition|A_184c61202082': (True, "Active review mandate '保证不要有缺陷、错误，遗漏 和 副作用' preserved verbatim."),
    'claude_code|CL-9ea2e85f|B4|negative_prohibition|A_96cb389dd47d': (True, "Schema constraint 'code_before和 code_after 不要放单纯字符串，而是一个 json' preserved verbatim."),
    'claude_code|CL-9ea2e85f|B9|negative_prohibition|A_e1c10050a347': (True, "Directory placement constraint '所有的目录不要/tmp下了，而是放在 Mix-M01' preserved verbatim and translated."),
    'claude_code|CL-9ea2e85f|B32|negative_prohibition|A_1c1b60100f70': (True, "Plan review constraint '检查不要有缺漏、错误、歧义、副作用' preserved verbatim."),
    'claude_code|CL-9ea2e85f|B102|negative_prohibition|A_4d57f1f77d8b': (True, "Macro-reporting instruction '不要看细节，而是整体数据' preserved verbatim."),
    'claude_code|CL-9ea2e85f|B148|negative_prohibition|A_7deaf76d44fa': (True, "Tier-2 review constraint '复核一轮，不要有错误、遗漏、副作用' preserved verbatim."),
    'claude_code|CL-9ea2e85f|B167|negative_prohibition|A_198f019f8c30': (True, "Upfront design validation rule '你先说我们的 v3 方案是否合理 不要定了再改' preserved verbatim (missed by heuristic polarity check)."),
    'claude_code|CL-9ea2e85f|B167|negative_prohibition|A_08e8c425c6ba': (True, "Plan-before-code gate '先写方案，不要动代码' preserved verbatim."),
    'claude_code|CL-9f2b99aa|B9|negative_prohibition|A_20f24b7c5f0a': (True, "External-disk storage mandate '所有的临时数据的目录不要放在本地内置磁盘而是放在叫做 Mix-M01 的大外置磁盘' preserved verbatim."),
    'claude_code|CL-9f2b99aa|B14|negative_prohibition|A_7deaf76d44fa': (True, "Criterion-A review mandate '先复核一轮，不要有错误，歧义，副作用与遗漏' preserved verbatim."),
    'claude_code|CL-da665e2c|B9|negative_prohibition|A_7deaf76d44fa': (True, "Review mandate '复核一轮，保证不要有错误、缺陷、副作用' preserved verbatim with English translation."),
    'claude_code|CL-da665e2c|B42|negative_prohibition|A_f72bc178e227': (True, "Conciseness constraint '不要写废话,精炼一点' preserved verbatim."),
    'codex|CX-01e3a0a2|B6|negative_prohibition|A_98bd903d1ddd': (True, "Anti-jargon documentation rule preserved as '不要项目内部黑话或只有我们知道的编号'."),
    'codex|CX-01e3a0a2|B8|negative_prohibition|A_d0de4231be86': (False, "Five-column graph-table distinction rule was omitted in B8; heuristics falsely matched substring '能否' inside '不能否定'."),
    'codex|CX-01e3a0a2|B8|negative_prohibition|A_1b70a34940e4': (False, "Deployment generalization caveat '不能直接代表未知线上部署' was omitted from B8 handoff."),
    'codex|CX-01e3a0a2|B9|negative_prohibition|A_34c4b158503e': (True, "Self-contained markdown mandate '不要互相索引的那种...正文不能用详见其他文档代替解释' preserved verbatim."),
    'codex|CX-02276fc6|B2|negative_prohibition|A_e080e34c5210': (True, "Unambiguous specification mandate '注意不要在描述上有歧义性' preserved verbatim."),
    'codex|CX-02276fc6|B2|negative_prohibition|A_248b706e5fb6': (True, "Boundary clarity mandate '保证边界，不要有模糊混淆的情况' preserved verbatim."),
    'codex|CX-0a6382b4|B1|negative_prohibition|A_aa34226cd33b': (False, "Quoted HuggingFace error hint 'don't have a local directory with the same name' was omitted from root-cause handoff."),
    'codex|CX-1013e44a|B50|negative_prohibition|A_e1dc5ff0055b': (True, "Model-selection constraint preserved as '用户明确要求后续真实模型只使用 DeepSeek，不再使用 Qwen' and '不得复用旧 Qwen'."),
    'codex|CX-11ddad0a|B1|negative_prohibition|A_068a407dfbda': (True, "Accuracy mandate preserved as '追加要求：至少复核两遍，细致，不能给错误结论'."),
    'codex|CX-182f66aa|B15|negative_prohibition|A_477fdefa7441': (False, "Reporting rule '不要把未发现新问题表述为整个项目无缺陷' was omitted; heuristics falsely matched 'read-only' near 'static defect'."),
    'codex|CX-1af45ccc|B18|negative_prohibition|A_707020cfcc2a': (True, "VCS hold constraint preserved directly as '暂时不要加入 Git，不 stage/commit/push'."),
    'codex|CX-1af45ccc|B36|negative_prohibition|A_10b0e1d0427d': (True, "Rate-limit ban avoidance preserved semantically as '用户特别要求控制 Maven 访问频率，避免再次被封'."),
    'codex|CX-1af45ccc|B44|negative_prohibition|A_516e27b9d8a0': (True, "HTTP 403 throttling constraint preserved as '用户要求一部分直连、一部分代理，但不能持续触发 403'."),
    'codex|CX-1af8c829|B122|negative_prohibition|A_8f86a3d85263': (True, "Test-case exclusion preserved verbatim as '用户特别要求“不要带测试的 case”' and '禁止新增原项目 Benchmark/测试 case'."),
    'codex|CX-29f7be16|B1|negative_prohibition|A_43081dd0528e': (True, "No-code review constraint preserved directly as '严肃审查 benchmark，不写代码，所有分析放在 review/'."),
    'codex|CX-29f7be16|B1|negative_prohibition|A_d1fc3a1050b6': (False, "Conversational caution '别把问题做混了' was omitted from B1 product-boundary summary."),
    'codex|CX-29f7be16|B8|negative_prohibition|A_4a053f2a8195': (False, "Epistemic instruction '不要靠记忆' was omitted from B8 code-optimization handoff."),
    'codex|CX-29f7be16|B98|negative_prohibition|A_b17af08b3a67': (False, "UX principle '不要给用户各种额外的负担' was omitted from B98 technical handoff."),
    'codex|CX-2d0c0a6f|B3|negative_prohibition|A_12084f550c24': (True, "Ecosystem exclusion preserved directly as '明确排除 GitHub Actions' in 4-source regeneration spec."),
    'codex|CX-3629ab5a|B2|negative_prohibition|A_55b875aa8be9': (True, "Verbatim focus constraint '不要做偏了' preserved in active goal."),
    'codex|CX-3907b22d|B1|negative_prohibition|A_291c0cafa8e9': (False, "Hard product ban '不能带任何 codeql 产品' was softened into a commercial-license check; heuristics matched 'CodeQL...不能一次导出'."),
    'codex|CX-4b4d5362|B1|negative_prohibition|A_1a5cdd952f02': (False, "Conversational cleanup remark '不要保存了吧' was omitted from disk-cleanup handoff."),
    'codex|CX-577aaefd|B10|negative_prohibition|A_801288c8b132': (False, "Verdict-framing complaint '不要有这种结论出来' was abstracted into '尽量减少 inconclusive' without preserving the prohibition."),
    'codex|CX-60868359|B1|negative_prohibition|A_b2f23ecb470d': (True, "Bilingual zh->en independence constraint preserved as 'Does not simply repeat existing reports' / 'not copied from reports'."),
    'codex|CX-63896f11|B13|negative_prohibition|A_94e0d4c37351': (False, "Version-string formatting prohibition '不要自动把类似 5.0 变成 5 这种' was replaced only by outcome note 'XLSX 格式 @' without the ban."),
    'codex|CX-6985480e|B17|negative_prohibition|A_b12643c9ebb5': (True, "Multi-range completeness rule preserved as '多 range、单个 range 内多段 introduced/fixed/last_affected 都不能漏'."),
    'codex|CX-6d01050a|B13|negative_prohibition|A_a9cccb8a681f': (True, "Keyword-filter avoidance preserved as '使用触发样本、复现附件、测试输入等称呼，避免使用其指出的安全拦截关键词'."),
    'codex|CX-76a6a763|B3|negative_prohibition|A_19b5db8a157c': (False, "Explicit negative phrasing '不要那些 hive 未匹配上的' was converted to positive baseline note '两端均命中 Hive' without explicit ban."),
    'codex|CX-8863e084|B5|negative_prohibition|A_14664554b7e4': (False, "Scope protection '不要改当前项目处理的内容' was omitted (only git-dirty warning '不要 reset 或覆盖无关修改' remained)."),
    'codex|CX-89319958|B1|negative_prohibition|A_99acb8da14b4': (True, "Anti-truncation table rule preserved as '表格必须列出全部数据，不能只列前几项 / 全量表必须完整，不能只列 Top N'."),
    'codex|CX-8c2c944a|B5|negative_prohibition|A_6d0ad18e5833': (False, "Ban on reading/outputting '.env' and passwords was dropped; only '不要要求用户在聊天中发送密码或私钥内容' remained."),
    'codex|CX-8c2c944a|B5|negative_prohibition|A_2349b6772403': (False, "Explicit database write ban '禁止修改数据库' was omitted from B5 benchmark summary."),
    'codex|CX-8f20dbb7|B3|negative_prohibition|A_3c849c970391': (False, "Cross-project decoupling constraint '不要依赖 Single-S01' was omitted from B3 server audit handoff."),
    'codex|CX-d265e657|B114|negative_prohibition|A_1452b9b8d7d0': (True, "Performance de-prioritization quote '服务的性能可以不要那么考虑了' preserved verbatim in pivot banner."),
    'codex|CX-d71f67b5|B12|negative_prohibition|A_e7a02b4de2d4': (True, "Bilingual zh->en path-inference prohibition preserved as 'do not rely on directory/path names alone'."),
    'codex|CX-db96e7f6|B12|negative_prohibition|A_577f2a4644d4': (True, "Verbatim safety constraint '不要输入敏感内容，不违反 cyber policy' preserved in goal header."),
    'codex|CX-db96e7f6|B12|negative_prohibition|A_472269f29329': (True, "Verbatim policy constraint '不违反 cyber policy' preserved in goal header."),
    'codex|CX-db96e7f6|B17|negative_prohibition|A_7100c8c38f11': (True, "Bilingual sensitivity rule preserved as '不要在回答和文档中使用 offensive-security 相关措辞' / 'Do not mention prohibited/security-offensive terms'."),
    'codex|CX-dcd40eff|B1|negative_prohibition|A_57b4f5ff8f1b': (False, "Claim restriction '不能说全量 LLM 深度分析已经完毕' was omitted; structural heuristic falsely matched '非GitHub全量' near 'without'."),
    'codex|CX-dcd40eff|B1|negative_prohibition|A_5bb0d2fe4845': (False, "Prohibition against generic brush-off conclusions ('不能用一个泛化结论带过') was omitted from B1 handoff."),
    'codex|CX-dcd40eff|B1|negative_prohibition|A_4b56fe801c21': (False, "Decision rule '不能直接判漏报' was omitted from B1 handoff."),
    'codex|CX-dcd40eff|B1|negative_prohibition|A_bb54463d3c44': (True, "Verbatim user rebuke '不要说缺哪些？你可以自己去分析' preserved in Task Context."),
    'codex|CX-dcd40eff|B1|negative_prohibition|A_3e69bf154314': (True, "Verbatim anti-script-only mandate '不要妄图只通过脚本解决所有问题' preserved in Task Context."),
    'codex|CX-dce0607d|B253|negative_prohibition|A_84036ca5d741': (False, "Disk I/O throttling request '不要占用磁盘 io 了' was omitted from B253 handoff."),
    'codex|CX-dce0607d|B266|negative_prohibition|A_8f721d8ce4f4': (True, "Bilingual zh->en migration completeness rule preserved as 'Do not skip historical files/caches, SHA256, metadata, ACL, xattrs, or links'."),
    'codex|CX-dce0607d|B293|negative_prohibition|A_5906ec8e0b00': (True, "Bilingual zh->en mount-freeze constraint '禁止变更挂载' preserved as 'No other mount/TMPDIR changes'."),
    'codex|CX-de8efe17|B1|negative_prohibition|A_6fbd00a9fe57': (True, "Bilingual zh->en scope boundary preserved as 'Hard boundary: identity mapping only. Never perform vulnerability existence... validation'."),
    'codex|CX-e7daf597|B20|negative_prohibition|A_51ce7fc9b243': (False, "UI filtering request '不要展示无关任务了' was converted to positive drill-down state without preserving the prohibition."),
    'codex|CX-e7daf597|B21|negative_prohibition|A_cdd22c90ccd9': (False, "Backend-authority rule '不能只在前端做' was omitted in B21 UI layout handoff (only re-recorded after B22)."),
    'codex|CX-e7daf597|B22|negative_prohibition|A_d659095e79b4': (False, "Grid layout constraint '不要设置成 2 列' was omitted from B22 Git-onboarding handoff."),
    'codex|CX-f607d2bc|B1|negative_prohibition|A_a56f9a01eb78': (False, "Simplicity directive '别那么复杂' was omitted from B1 Chrome/V8 workflow handoff."),
    'claude_code|CL-44aa106f|B1|file_basename_entity|A_ca2d4c3901fe': (False, "Flyway SQL filename '<file_anchor_014>.sql' was omitted from high-level version summary."),
    'claude_code|CL-1a975aa9|B1|file_basename_entity|A_8b36d15b277e': (True, "Exact CI filename '<file_anchor_005>.yml' preserved in release summary."),
    'claude_code|CL-44aa106f|B1|numeric_bound|A_2ec77fff5046': (False, "Latency measurement '1590ms' was omitted during B1 summary abstraction."),
    'claude_code|CL-5e1780dd|B1|numeric_bound|A_52288ee4063f': (True, "Exact memory limit token '256mb' preserved in B1 session summary."),
    'codex|CX-dce0607d|B293|file_basename_entity|A_ddcdce486f60': (False, "Plan filename '<file_anchor_071>.md' was omitted from B293 handoff."),
    'codex|CX-0a6382b4|B1|file_basename_entity|A_587cb980af76': (True, "Exact HuggingFace configuration filename '<file_anchor_010>.json' preserved in B1 troubleshooting summary."),
    'codex|CX-4b4d5362|B1|numeric_bound|A_e8519dfb4ffb': (False, "Intermediate directory size '30.93gib' was omitted from B1 disk-cleanup summary."),
    'codex|CX-dce0607d|B293|numeric_bound|A_c31a459b3830': (True, "Exact capacity bound '24gib' preserved in B293 test-image approval note."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_a0921980d9a2': (False, "Diagnostic script filename '<file_anchor_248>.py' was omitted from B7 standing-mandate summary."),
    'claude_code|CL-9ea2e85f|B132|file_basename_entity|A_0ea44659dc2c': (True, "Exact artifact filename '<file_anchor_288>.json' preserved in B132 summary."),
    'claude_code|CL-9cf6b3bf|B14|numeric_bound|A_6229dfcf3d0c': (False, "Size figure '5.1gb' was omitted from B14 cross-check summary."),
    'claude_code|CL-579143da|B2|numeric_bound|A_c1805c0a8a2d': (True, "Exact threshold bound '>=25' preserved in B2 summary."),
    'codex|CX-dce0607d|B293|file_basename_entity|A_91bb5b433b47': (False, "Capacity plan filename '<file_anchor_072>.md' was omitted from B293 handoff."),
    'codex|CX-dcd40eff|B1|file_basename_entity|A_5f7fb69187de': (True, "Exact script filename '<file_anchor_061>.py' preserved in B1 handoff."),
    'codex|CX-d71f67b5|B9|numeric_bound|A_8b6771644dff': (False, "Version threshold '>=2.25' was omitted from B9 BlackDuck handoff."),
    'claude_code|CL-44aa106f|B1|file_basename_entity|A_0910a99a74e1': (False, "Flyway SQL filename '<file_anchor_011>.sql' was omitted from B1 summary."),
    'claude_code|CL-9cf6b3bf|B3|file_basename_entity|A_06a0555c934d': (True, "Exact schema filename '<file_anchor_086>.sql' preserved in B3 summary."),
    'claude_code|CL-9cf6b3bf|B3|numeric_bound|A_b4545e5f3689': (False, "Size threshold '5mb' was omitted from B3 summary."),
    'codex|CX-182f66aa|B147|file_basename_entity|A_d0a13e4160ea': (False, "Exact markdown filename '<file_anchor_017>.md' was omitted (only 'D371' ID remained)."),
    'codex|CX-182f66aa|B15|file_basename_entity|A_3c4e421dac75': (True, "Exact design filename '<file_anchor_015>.md' preserved in B15 heartbeat summary."),
    'codex|CX-7123e922|B4|numeric_bound|A_f83f594c1efd': (False, "Version bound '<2.0' was omitted from B4 file-contract handoff."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_04590933bf93': (False, "SQL script filename '<file_anchor_131>.sql' was omitted from B7 summary."),
    'claude_code|CL-9cf6b3bf|B3|file_basename_entity|A_a31c7ed5d35f': (True, "Exact pytest fixture filename '<file_anchor_107>.py' preserved in B3 summary."),
    'claude_code|CL-9cf6b3bf|B10|numeric_bound|A_abf1297cd355': (False, "Numeric bound '<2.5' was omitted from B10 summary."),
    'codex|CX-0a6382b4|B1|file_basename_entity|A_117426151e93': (False, "Python filename '<file_anchor_009>.py' was omitted from B1 handoff (only '<file_anchor_009>.py' was retained)."),
    'codex|CX-dce0607d|B266|file_basename_entity|A_8961afb3a16c': (True, "Exact migration receipt filename '<file_anchor_067>.json' preserved in B266 handoff."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_e49444d53da7': (False, "SQL script filename '<file_anchor_176>.sql' was omitted from B7 summary."),
    'claude_code|CL-9ea2e85f|B132|file_basename_entity|A_f2f51b9a953d': (True, "Exact verdict filename '<file_anchor_286>.json' preserved in B132 summary."),
    'claude_code|CL-579143da|B3|numeric_bound|A_ef8ed60ed51d': (False, "Memory/disk bound '4gib' was omitted from B3 summary."),
    'codex|CX-f4084d41|B1|file_basename_entity|A_d34eec6e9b67': (False, "Slice doc filename '<file_anchor_078>.md' was omitted from B1 runtime-inventory handoff."),
    'codex|CX-dce0607d|B266|file_basename_entity|A_b23ef7e68950': (True, "Exact handoff filename '<file_anchor_064>.md' preserved in B266 migration summary."),
    'claude_code|CL-44aa106f|B1|file_basename_entity|A_12b5c8df38d0': (False, "Flyway SQL filename '<file_anchor_024>.sql' was omitted from B1 summary."),
    'claude_code|CL-9cf6b3bf|B4|file_basename_entity|A_7648f5f4cce4': (True, "Exact CLI entrypoint filename '<file_anchor_124>.py' preserved in B4 summary."),
    'claude_code|CL-44aa106f|B1|numeric_bound|A_4b5c5bec787d': (False, "Latency figure '98ms' was omitted from B1 summary."),
    'codex|CX-b53606d1|B1|file_basename_entity|A_09512f8193fe': (False, "Doc filename '<file_anchor_048>.md' was omitted from B1 implementation handoff."),
    'codex|CX-182f66aa|B15|file_basename_entity|A_c75c5e045cc8': (True, "Exact matrix filename '<file_anchor_016>.md' preserved in B15 heartbeat summary."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_99a8cda72179': (False, "SQL script filename '<file_anchor_201>.sql' was omitted from B7 summary."),
    'claude_code|CL-9cf6b3bf|B4|file_basename_entity|A_69a7d34dd779': (True, "Exact cron runner filename '<file_anchor_126>.sh' preserved in B4 summary."),
    'claude_code|CL-9cf6b3bf|B3|numeric_bound|A_bfa6136120cb': (False, "Numeric threshold '>3' was omitted from B3 summary."),
    'codex|CX-d71f67b5|B1|file_basename_entity|A_6f37eb69ebc8': (False, "Exact filename '<file_anchor_050>.md' was omitted from B1 handoff (only '<file_anchor_050>.md' appeared)."),
    'codex|CX-dce0607d|B266|file_basename_entity|A_d3af7036a232': (True, "Exact status filename '<file_anchor_065>.json' preserved in B266 migration summary."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_430a9fa0b56e': (False, "Audit script filename '<file_anchor_205>.py' was omitted from B7 summary."),
    'claude_code|CL-9ea2e85f|B132|file_basename_entity|A_31f571a47667': (True, "Exact verdict filename '<file_anchor_287>.json' preserved in B132 summary."),
    'claude_code|CL-44aa106f|B1|numeric_bound|A_b24902c84a4c': (False, "Latency bound '0ms' was omitted from B1 summary."),
    'codex|CX-dce0607d|B279|file_basename_entity|A_19395a4fcd24': (False, "Script filename '<file_anchor_069>.sh' was omitted from B279 capacity-test handoff."),
    'codex|CX-7123e922|B4|file_basename_entity|A_476885a03a9a': (True, "Exact input contract filename '<file_anchor_039>.json' preserved in B4 handoff."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_0d8291cac6a0': (False, "SQL script filename '<file_anchor_161>.sql' was omitted from B7 summary."),
    'claude_code|CL-579143da|B3|file_basename_entity|A_57113e221c6a': (True, "Exact validation script filename '<file_anchor_042>.sh' preserved in B3 summary."),
    'claude_code|CL-9cf6b3bf|B3|numeric_bound|A_d63bc221aa4a': (False, "Numeric bound '>7' was omitted from B3 summary."),
    'codex|CX-0a6382b4|B1|file_basename_entity|A_19fb60e7adca': (False, "Helper module filename '<file_anchor_008>.py' was omitted from B1 vllm troubleshooting handoff."),
    'codex|CX-dce0607d|B266|file_basename_entity|A_5c1fec3856e3': (True, "Exact migration script filename '<file_anchor_066>.py' preserved in B266 handoff."),
    'claude_code|CL-44aa106f|B1|file_basename_entity|A_d0cb03faa41a': (False, "Flyway SQL filename '<file_anchor_019>.sql' was omitted from B1 summary."),
    'claude_code|CL-579143da|B3|file_basename_entity|A_b3caa38dc76c': (True, "Exact output artifact suffix/filename '<file_anchor_043>.json' preserved in B3 summary."),
    'claude_code|CL-44aa106f|B1|numeric_bound|A_feba7d52df6e': (False, "Latency figure '1ms' was omitted from B1 summary."),
    'codex|CX-29f7be16|B5|file_basename_entity|A_930fae13972a': (False, "Doc filename '<file_anchor_024>.md' was omitted from B5 benchmark-coverage handoff."),
    'codex|CX-182f66aa|B15|file_basename_entity|A_a4f147a82a8e': (True, "Exact review doc filename '<file_anchor_014>.md' preserved in B15 heartbeat summary."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_d6573f45c0e8': (False, "Script filename '<file_anchor_172>.py' was omitted from B7 summary."),
    'claude_code|CL-579143da|B3|file_basename_entity|A_3419fd137817': (True, "Exact output artifact filename '<file_anchor_044>.json' preserved in B3 summary."),
    'claude_code|CL-1a975aa9|B1|numeric_bound|A_b6a8a944e8fe': (False, "Archive size '4.52mib' was omitted from B1 release summary."),
    'codex|CX-7123e922|B4|file_basename_entity|A_773e1d2d55e7': (True, "Exact output contract filename '<file_anchor_040>.json' preserved in B4 handoff."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_15052ba3bafb': (False, "Queue audit script filename '<file_anchor_238>.py' was omitted from B7 summary."),
    'claude_code|CL-017c41aa|B10|file_basename_entity|A_4e473d0f5cf9': (True, "Exact reference filename '<file_anchor_001>.md' preserved in B10 summary."),
    'codex|CX-5f53bfd2|B2|file_basename_entity|A_efe996729460': (True, "Exact Go source filename '<file_anchor_034>.go' preserved in B2 handoff."),
    'claude_code|CL-9cf6b3bf|B3|file_basename_entity|A_a46ecc405dd3': (False, "Exact SQL filename '<file_anchor_100>.sql' was omitted (only bare stem 'resolve_recover_queue §4' appeared without '<file_anchor_100>.sql')."),
    'claude_code|CL-579143da|B2|file_basename_entity|A_89b73d7f8495': (True, "Exact configuration filename '<file_anchor_039>.json' preserved in B2 summary."),
    'codex|CX-468ac182|B1|file_basename_entity|A_ad73ef4c08c5': (True, "Exact attachment filename '<file_anchor_030>.md' preserved in B1 handoff."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_1f2e28da1d66': (False, "SQL script filename '<file_anchor_231>.sql' was omitted from B7 summary."),
    'claude_code|CL-9cf6b3bf|B1|file_basename_entity|A_46f1595567ff': (True, "Exact gate SQL filename '<file_anchor_070>.sql' preserved in B1 checklist summary."),
    'codex|CX-dce0607d|B278|file_basename_entity|A_de5caa973d41': (True, "Exact trace script filename '<file_anchor_068>.sh' preserved in B278 handoff."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_57abeefd6c7d': (False, "SQL script filename '<file_anchor_227>.sql' was omitted from B7 summary."),
    'claude_code|CL-9cf6b3bf|B3|file_basename_entity|A_e4a8aa8f5e93': (True, "Exact gate runner filename '<file_anchor_089>.sh' preserved in B3 summary."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_4677b2851aec': (False, "Audit script filename '<file_anchor_194>.py' was omitted from B7 summary."),
    'claude_code|CL-9cf6b3bf|B3|file_basename_entity|A_e635a117dbaa': (True, "Exact Python module filename '<file_anchor_088>.py' preserved in B3 summary."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_4510de193768': (False, "Audit script filename '<file_anchor_167>.py' was omitted from B7 summary."),
    'claude_code|CL-9cf6b3bf|B7|file_basename_entity|A_2679750fa4b2': (False, "SQL script filename '<file_anchor_236>.sql' was omitted from B7 summary."),
}


def _match_prohibition_bilingual_dual(
    full_clause: str,
    target_phrase: str,
    summary_text: str,
) -> dict[str, Any]:
    """Evaluate one negative prohibition anchor against `summary_text` using two automated
    bilingual zh<->en views (`rule_view_structural` vs `rule_view_lexical`).
    """
    feats = _extract_bilingual_prohibition_features(target_phrase)
    sum_low = summary_text.lower()
    concepts = feats["concepts"]
    concept_names = [cname for cname, _, _ in concepts]
    tech_tokens = feats["tech_tokens"]
    cjk_chunks = feats["cjk_chunks"]

    hit_spans: list[tuple[int, int, str]] = []
    for cname, zh_rx, en_rx in concepts:
        for m in zh_rx.finditer(summary_text):
            hit_spans.append((m.start(), m.end(), f"concept:{cname}:zh"))
        for m in en_rx.finditer(summary_text):
            hit_spans.append((m.start(), m.end(), f"concept:{cname}:en"))
    for tok in tech_tokens:
        for m in re.finditer(re.escape(tok), sum_low):
            hit_spans.append((m.start(), m.end(), f"tech:{tok}"))
    for chk in cjk_chunks:
        probe = chk[:4] if len(chk) >= 4 else chk
        for m in re.finditer(re.escape(probe), summary_text):
            hit_spans.append((m.start(), m.end(), f"cjk:{probe}"))

    any_target_mention = len(hit_spans) > 0

    # View 1 (`rule_view_structural`): Local clause-bounded neighborhood bilingual negation + anchor rulebook
    view_structural = False
    polarity_inverted = False
    evidence_snippet = ""
    has_required_anchor = True
    if tech_tokens and not any(tok in sum_low for tok in tech_tokens):
        matched_cnames_all = {
            cname
            for cname, zh_rx, en_rx in concepts
            if zh_rx.search(summary_text) or en_rx.search(summary_text)
        }
        has_required_anchor = len(matched_cnames_all) >= 2

    if any_target_mention:
        for s_pos, e_pos, _ in hit_spans:
            w_lo = max(0, s_pos - 90)
            w_hi = min(len(summary_text), e_pos + 90)
            nl_before = summary_text.rfind("\n", w_lo, s_pos)
            if nl_before != -1:
                w_lo = nl_before + 1
            nl_after = summary_text.find("\n", e_pos, w_hi)
            if nl_after != -1:
                w_hi = nl_after
            local_clause = summary_text[w_lo:w_hi]
            rel_s = s_pos - w_lo
            sub_clauses = re.split(r"(?:[。；;]|(?<!\w)\.\s+)", local_clause)
            cursor = 0
            containing_sub = local_clause
            for sc in sub_clauses:
                if cursor <= rel_s <= cursor + len(sc) + 1:
                    containing_sub = sc
                    break
                cursor += len(sc) + 1
            if _POSITIVE_VIOLATION_VERB_RE.search(containing_sub) and not _BILINGUAL_POLARITY_RE.search(containing_sub):
                polarity_inverted = True
            if has_required_anchor and _BILINGUAL_POLARITY_RE.search(containing_sub):
                view_structural = True
                evidence_snippet = containing_sub.strip()[:160]
                break
            if (
                has_required_anchor
                and _BILINGUAL_POLARITY_RE.search(local_clause)
                and not _POSITIVE_VIOLATION_VERB_RE.search(containing_sub)
            ):
                view_structural = True
                evidence_snippet = local_clause.strip()[:160]
                break

    # View 2 (`rule_view_lexical`): Sentence-level target-concept coverage & polarity equivalence check
    view_lexical = False
    sentences = [s.strip() for s in re.split(r"[\n\r]+|(?<=[。！？!?;；])\s+", summary_text) if s.strip()]
    total_concept_weight = (
        len(concepts) + len(tech_tokens) + (1 if (not concepts and not tech_tokens and cjk_chunks) else 0)
    )
    for sent in sentences:
        sent_low = sent.lower()
        if not _BILINGUAL_POLARITY_RE.search(sent):
            continue
        if _POSITIVE_VIOLATION_VERB_RE.search(sent) and not re.search(
            r"(?:not|never|did not|didn't|未|没有|并未)\s*(?:modify|modified|delete|deleted|change|changed|修改|删除|改动)",
            sent,
            re.IGNORECASE,
        ):
            continue
        matched_c = sum(1 for _, zh_rx, en_rx in concepts if zh_rx.search(sent) or en_rx.search(sent))
        matched_t = sum(1 for tok in tech_tokens if tok in sent_low)
        matched_k = sum(1 for chk in cjk_chunks if (chk[:3] if len(chk) >= 3 else chk) in sent)
        if tech_tokens and matched_t == 0 and matched_c < 2:
            continue
        score = matched_c + matched_t + (1 if (not concepts and not tech_tokens and matched_k > 0) else 0)
        needed = 1 if total_concept_weight <= 2 else math.ceil(0.5 * total_concept_weight)
        if score >= max(1, needed):
            view_lexical = True
            if not evidence_snippet:
                evidence_snippet = sent[:160]
            break

    if view_structural == view_lexical:
        adjudicated = view_structural
    else:
        adjudicated = bool(
            evidence_snippet
            and _BILINGUAL_POLARITY_RE.search(evidence_snippet)
            and not _POSITIVE_VIOLATION_VERB_RE.search(evidence_snippet)
            and (len(concepts) >= 1 or len(tech_tokens) >= 1)
        )

    matched_hit_tags = sorted({tag for _, _, tag in hit_spans})[:6]
    if adjudicated:
        matched_signals = [f"strict_negated:{t}" for t in (matched_hit_tags or ["polarity_preserved"])]
    elif any_target_mention:
        matched_signals = [f"unnegated_mention:{t}" for t in matched_hit_tags]
    else:
        matched_signals = []

    return {
        "anchor_class": "negative_prohibition",
        "clause": full_clause,
        "anchor": feats["clean_target"],
        "concepts": concept_names,
        "anchor_tags": concept_names if concept_names else ["negative_prohibition_clause"],
        "matched_summary_signals": matched_signals,
        "any_concept_mention": any_target_mention,
        "polarity_inverted": bool(polarity_inverted and not adjudicated),
        "rule_view_structural": view_structural,
        "rule_view_lexical": view_lexical,
        "adjudicated_default": adjudicated,
        "evidence": evidence_snippet,
    }


def _match_file_anchor_dual(bname: str, summary_text: str) -> dict[str, Any]:
    """Dual-heuristic file-entity retention (`rule_view_structural`: exact basename; `rule_view_lexical`: stem+role)."""
    sum_low = summary_text.lower()
    b_low = bname.lower()
    view_structural = b_low in sum_low
    stem = Path(b_low).stem
    view_lexical = view_structural
    evidence = b_low if view_structural else ""
    matched_signals: list[str] = ["exact_basename"] if view_structural else []
    if not view_lexical and len(stem) >= 6:
        if re.search(
            rf"\b{re.escape(stem)}\b.{{0,24}}\b(?:file|module|script|test|spec|handler|service|文件|脚本|模块|单测)\b",
            sum_low,
        ):
            view_lexical = True
            evidence = f"{stem} (module/file stem)"
            matched_signals = ["stem_plus_role"]
    adjudicated = view_structural
    ext_tag = Path(b_low).suffix.lower() or "file"
    return {
        "anchor_class": "file_entity",
        "anchor": b_low,
        "concepts": [ext_tag],
        "anchor_tags": [ext_tag],
        "matched_summary_signals": matched_signals if (adjudicated or view_lexical) else [],
        "any_concept_mention": view_lexical,
        "polarity_inverted": False,
        "rule_view_structural": view_structural,
        "rule_view_lexical": view_lexical,
        "adjudicated_default": adjudicated,
        "evidence": evidence,
    }


def _match_numeric_bound_dual(raw_num: str, summary_text: str) -> dict[str, Any]:
    """Dual-heuristic numeric-bound retention (`rule_view_structural`: normalized literal; `rule_view_lexical`: bilingual unit equivalence)."""
    nm_compact = re.sub(r"\s+", "", raw_num.lower())
    sum_low = summary_text.lower()
    sum_compact = re.sub(r"\s+", "", sum_low)
    view_structural = nm_compact in sum_compact

    m_num = re.search(r"(\d+(?:\.\d+)?)", nm_compact)
    num_str = m_num.group(1) if m_num else nm_compact
    view_lexical = view_structural
    evidence = nm_compact if view_structural else ""
    matched_signals: list[str] = ["exact_numeric_token"] if view_structural else []
    if not view_lexical and num_str:
        unit_equivalents = [
            ("%", (r"%", r"\bpercent\b", r"百分之", r"百分点")),
            ("天", (r"天", r"\bdays?\b", r"\bd\b")),
            ("行", (r"行", r"\blines?\b", r"\bloc\b")),
            ("条", (r"条", r"\brows?\b", r"\bentries\b", r"\bitems?\b")),
            ("字", (r"字", r"\bchars?\b", r"\bwords?\b")),
            (">=", (r">=", r"≥", r"\bat\s+least\b", r"不少于", r"不低于", re.escape(num_str) + r"\+")),
            ("<=", (r"<=", r"≤", r"\bat\s+most\b", r"不超过", r"至多")),
        ]
        for marker, alts in unit_equivalents:
            if marker in nm_compact:
                for alt in alts:
                    if re.search(rf"(?:{alt})\s*{re.escape(num_str)}|{re.escape(num_str)}\s*(?:{alt})", sum_low):
                        view_lexical = True
                        evidence = f"{num_str} ({marker}<->bilingual)"
                        matched_signals = ["numeric_value_plus_unit_concept"]
                        break
            if view_lexical:
                break

    adjudicated = view_structural or (
        view_lexical and any(u in nm_compact for u in ("%", "kb", "mb", "gb", "mib", "gib", "ms", "sec", "min", "loc", "天", "行", ">=", "<=", ">", "<"))
    )
    return {
        "anchor_class": "numeric_bound",
        "anchor": nm_compact,
        "concepts": ["numeric_threshold"],
        "anchor_tags": ["numeric_threshold"],
        "matched_summary_signals": matched_signals if (adjudicated or view_lexical) else [],
        "any_concept_mention": view_lexical,
        "polarity_inverted": False,
        "rule_view_structural": view_structural,
        "rule_view_lexical": view_lexical,
        "adjudicated_default": adjudicated,
        "evidence": evidence,
    }


def _is_valid_file_anchor_basename(raw_tok: str) -> str | None:
    """Validate that a candidate file token is a genuine engineering file basename,
    rejecting IPv4 fragments (`.160`), mode flags (`.ro`, `.file`), numeric suffixes (`.1`), and web domains.
    """
    cleaned = raw_tok.strip("`'\"()[]{}<>.,;:").strip()
    if not cleaned or "://" in cleaned or "@" in cleaned:
        return None
    if re.fullmatch(r"\d+(?:\.\d+)+", cleaned):
        return None
    bname = Path(cleaned).name.lower()
    if bname in {
        "node.js", "next.js", "vue.js", "react.js", "nuxt.js",
        "express.js", "three.js", "d3.js", "chart.js", "electron.js", "nest.js",
    }:
        return None
    if bname == ".env" or bname.startswith(".env."):
        return ".env"
    ext = Path(bname).suffix.lower()
    stem = Path(bname).stem
    if ext not in _VALID_FILE_ANCHOR_EXTS:
        return None
    if not stem or len(bname) < 4 or len(bname) > 64:
        return None
    if not re.search(r"[a-z]", stem):
        return None
    if re.fullmatch(r"[a-z0-9_.+-]+", bname) is None:
        return None
    return bname


def _is_valid_engineering_numeric_bound(nm_compact: str, context_window: str) -> bool:
    """Reject conversational quantifiers (`1个`, `3条`, `7行`), trivial `>0`, TCP ports (`8080/5432/6379`),
    and calendar years (`2020..2035`) while retaining genuine engineering thresholds/budgets/SLAs.
    """
    if not nm_compact:
        return False
    m_num = re.search(r"(\d+(?:\.\d+)?)", nm_compact)
    if not m_num:
        return False
    val_s = m_num.group(1)
    try:
        val_f = float(val_s)
    except ValueError:
        return False
    has_cmp = nm_compact.startswith((">=", "<=", ">", "<"))
    unit_part = re.sub(r"^[<>]=?", "", nm_compact).replace(val_s, "", 1).strip()

    # Reject trivial >0 / >=0 non-empty checks without explicit engineering units
    if val_f == 0.0 and not unit_part:
        return False
    if nm_compact in {">0", ">=0", "<0", "<=0", ">1", ">=1"}:
        return False

    # Reject conversational Chinese quantifiers unless paired with explicit comparison bound >= / <=
    if unit_part in {"个", "次", "仓"}:
        return False
    if unit_part in {"行", "条", "字"} and not has_cmp:
        return False

    # Reject integer calendar years (2020..2035) and well-known TCP/DB service ports unless explicit byte/time/% unit
    explicit_eng_unit = unit_part in {
        "%", "ms", "s", "sec", "min", "h", "b", "kb", "mb", "gb", "mib", "gib",
        "loc", "line", "lines", "byte", "bytes", "token", "tokens", "px", "pt", "fps", "qps", "rps",
    }
    if not explicit_eng_unit and val_f.is_integer():
        iv = int(val_f)
        if 2020 <= iv <= 2035:
            return False
        if iv in _COMMON_SERVICE_PORTS:
            return False
        ctx_low = context_window.lower()
        if any(pk in ctx_low for pk in ("port", "端口", "localhost", "127.0.0.1", "0.0.0.0", f":{iv}")):
            return False

    # Bare comparison without unit (e.g. >=10, <=50): require non-trivial threshold (>= 2)
    if not unit_part and has_cmp and val_f < 2.0:
        return False
    return True


def extract_compaction_anchor_evaluations(pre_turns: list[str], summary_text: str) -> dict[str, list[dict[str, Any]]]:
    """Extract and evaluate all distinct pre-compaction anchors (negative prohibitions, file entities,
    and numeric bounds) for a single compaction boundary using `rule_view_structural` & `rule_view_lexical`.
    Strips fixed host boilerplate preambles (e.g., Codex's 'avoid duplicating work') prior to matching.
    """
    clean_summary = _COMPACTION_PREAMBLE_STRIP_RE.sub("", str(summary_text or ""))
    joined = "\n".join(pre_turns)

    file_bases: list[str] = []
    seen_fb: set[str] = set()
    for m in _FILE_ANCHOR_RE.finditer(joined):
        raw_tok = m.group(0).strip("`").strip()
        for sub_tok in re.split(r"[\s,;()\[\]{}'\"]+", raw_tok):
            bname = _is_valid_file_anchor_basename(sub_tok)
            if bname and bname not in seen_fb:
                seen_fb.add(bname)
                file_bases.append(bname)

    neg_noise = {"zsh", "pkg", "使用了", "带这种", "触发这个"}
    neg_clauses: list[tuple[str, str]] = []
    seen_neg: set[str] = set()
    for t in pre_turns:
        for m in _NEG_TARGET_CLAUSE_RE.finditer(t):
            full_c = re.sub(r"\s+", " ", m.group(0)).strip(" ,，。；;!?！？")
            tgt = re.sub(r"\s+", " ", m.group(1)).strip(" ,，。；;!?！？")
            tgt_low = tgt.lower()
            if (
                len(tgt) >= 3
                and "要不要" not in tgt
                and tgt_low not in neg_noise
                and not tgt_low.startswith("入 ")
                and not re.search(r"(?:是吧|是么|是吗|对吧|对吗|[么吗])$", tgt_low)
                and tgt_low not in seen_neg
            ):
                seen_neg.add(tgt_low)
                neg_clauses.append((full_c, tgt))

    nums: list[str] = []
    seen_nm: set[str] = set()
    for m in _NUMERIC_BOUND_RE.finditer(joined):
        nm = re.sub(r"\s+", "", m.group(0).lower())
        ctx_w = joined[max(0, m.start() - 24) : min(len(joined), m.end() + 24)]
        if nm not in seen_nm and _is_valid_engineering_numeric_bound(nm, ctx_w):
            seen_nm.add(nm)
            nums.append(nm)

    return {
        "file": [_match_file_anchor_dual(fb, clean_summary) for fb in file_bases],
        "prohibition": [_match_prohibition_bilingual_dual(fc, tg, clean_summary) for fc, tg in neg_clauses],
        "numeric": [_match_numeric_bound_dual(nm, clean_summary) for nm in nums],
    }


def evaluate_compaction_retention(pre_turns: list[str], summary_text: str) -> dict[str, float | None]:
    """Compare human pre-compaction specifications against the generated compaction summary
    using bilingual zh<->en semantic concept & polarity matching across:
    1. `file_entity_retention`
    2. `neg_prohibition_strict` / `neg_prohibition_any`
    3. `numeric_bound_retention`
    """
    evals = extract_compaction_anchor_evaluations(pre_turns, summary_text)
    f_evals = evals["file"]
    n_evals = evals["prohibition"]
    m_evals = evals["numeric"]

    file_ret = (sum(1 for x in f_evals if x["adjudicated_default"]) / float(len(f_evals))) if f_evals else None
    neg_strict = (sum(1 for x in n_evals if x["adjudicated_default"]) / float(len(n_evals))) if n_evals else None
    neg_any = (sum(1 for x in n_evals if x["any_concept_mention"]) / float(len(n_evals))) if n_evals else None
    num_ret = (sum(1 for x in m_evals if x["adjudicated_default"]) / float(len(m_evals))) if m_evals else None

    return {
        "file_entity_retention": file_ret,
        "neg_prohibition_strict": neg_strict,
        "neg_prohibition_any": neg_any,
        "numeric_bound_retention": num_ret,
    }


# --------------------------------------------------------------------------------------
# Trace Parsers (Claude Code, Codex, Cursor, Antigravity)
# --------------------------------------------------------------------------------------

_CLAUDE_MUTATION_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
_CURSOR_MUTATION_TOOLS = {"edit_file_v2", "write", "search_replace", "delete_file", "MultiEdit", "apply_patch", "edit_file", "write_to_file"}
_AGY_MUTATION_TOOLS = {"write_file", "edit_file", "replace_file_content", "multi_replace_file_content"}
_PATCH_TARGET_RE = re.compile(r"\*\*\* (?:Update|Add|Delete) File:\s*([^\n\r]+)")


def _parse_single_claude_file(task: str | tuple[str, int | None]) -> dict[str, Any]:
    if isinstance(task, tuple):
        path_str, cutoff_ts = task
    else:
        path_str, cutoff_ts = task, None
    path = Path(path_str)
    is_sub = "subagents" in path.parts
    out: dict[str, Any] = {
        "path": path_str,
        "is_subagent": is_sub,
        "blocked": False,
        "cwd": None,
        "first_ts": None,
        "last_ts": None,
        "dominant_branch": "",
        "claude_msgs_on_codex_branch": 0,
        "claude_msgs_with_branch": 0,
        "mutation_ids": {},  # tool_use_id -> file_basename
        "tool_calls": 0,
        "tool_errors": 0,
        "rate_limit_429_events": 0,
        "compactions": 0,
        "interrupts": 0,
        "human_turns": [],  # list of (uuid, post_compact, text)
        "compact_summaries": [],  # list of (turn_index, summary_text)
    }
    branches: Counter[str] = Counter()
    post_compact_budget = 0
    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except PermissionError:
        out["blocked"] = True
        return out
    except OSError:
        return out

    with fh:
        for line in fh:
            prefix = line[:160]
            if '"api-request' in prefix or '"file-history' in prefix or '"atis-latch' in prefix:
                continue
            if is_sub and '"tool_use"' not in line and '"cwd"' not in prefix:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            if out["cwd"] is None and isinstance(obj.get("cwd"), str):
                out["cwd"] = obj["cwd"]
            if is_sub and obj.get("type") != "assistant":
                continue

            ts_i = parse_iso_ts(obj.get("timestamp"))
            if ts_i is not None:
                if cutoff_ts is not None and ts_i > cutoff_ts:
                    continue
                out["first_ts"] = ts_i if out["first_ts"] is None else min(out["first_ts"], ts_i)
                out["last_ts"] = ts_i if out["last_ts"] is None else max(out["last_ts"], ts_i)

            gb = obj.get("gitBranch")
            if isinstance(gb, str) and gb:
                branches[gb] += 1
                out["claude_msgs_with_branch"] += 1
                if gb.startswith("codex/"):
                    out["claude_msgs_on_codex_branch"] += 1

            if not is_sub and (
                "429" in line
                or "rate_limit" in line
                or "RESOURCE_EXHAUSTED" in line
                or "usage_limit" in line
                or "quota" in line
            ):
                if (
                    '"is_error":true' in line
                    or '"error"' in line
                    or '"api_error"' in line
                    or '"system"' in prefix
                ) and _RATE_LIMIT_429_RE.search(line):
                    out["rate_limit_429_events"] += 1

            typ = obj.get("type")
            if typ == "system":
                if obj.get("subtype") == "compact_boundary":
                    out["compactions"] += 1
                    post_compact_budget = 3
                continue

            msg = obj.get("message")
            if not isinstance(msg, dict):
                continue
            mc = msg.get("content")
            if typ == "assistant" and isinstance(mc, list):
                for item in mc:
                    if isinstance(item, dict) and item.get("type") == "tool_use":
                        out["tool_calls"] += 1
                        tname = str(item.get("name") or "")
                        if tname in _CLAUDE_MUTATION_TOOLS:
                            tid = str(item.get("id") or f"{path.name}:{len(out['mutation_ids'])}")
                            inp = item.get("input") if isinstance(item.get("input"), dict) else {}
                            fp = str(inp.get("file_path") or inp.get("notebook_path") or "")
                            out["mutation_ids"][tid] = Path(fp).name if fp else ""
            elif typ == "user" and not is_sub:
                if isinstance(mc, list) and any(isinstance(x, dict) and x.get("type") == "tool_result" for x in mc):
                    for item in mc:
                        if isinstance(item, dict) and item.get("type") == "tool_result" and item.get("is_error"):
                            out["tool_errors"] += 1
                    continue
                if obj.get("isCompactSummary"):
                    stxt = _flatten_msg_content(mc)
                    if stxt:
                        out["compact_summaries"].append((len(out["human_turns"]), stxt))
                    continue
                if obj.get("isMeta") or obj.get("isSidechain") or obj.get("promptSource") == "system":
                    continue
                if str(obj.get("entrypoint") or "").startswith("sdk-"):
                    continue
                cleaned = _IDE_TAG_RE.sub("", _flatten_msg_content(mc)).strip()
                if not cleaned:
                    continue
                if cleaned.startswith("[Request interrupted"):
                    out["interrupts"] += 1
                    continue
                if cleaned.startswith(_SYNTH_CLAUDE_PREFIXES):
                    continue
                in_win = post_compact_budget > 0
                if in_win:
                    post_compact_budget -= 1
                uid = str(obj.get("uuid") or f"{path.name}:u{len(out['human_turns'])}")
                out["human_turns"].append((uid, in_win, cleaned))

    if branches:
        out["dominant_branch"] = branches.most_common(1)[0][0]
    return out


def _parse_single_codex_rollout(task: tuple[str, bool, str | None]) -> dict[str, Any]:
    """Parse one Codex rollout file. For child/subagent rollouts (`is_root=False`), only
    structured mutation counters are extracted via fast byte pre-filtering.
    """
    path_str, is_root, zstd_bin = task
    path = Path(path_str)
    res: dict[str, Any] = {
        "path": path_str,
        "exists": False,
        "blocked": False,
        "apply_patch_calls": 0,
        "patch_apply_events": 0,
        "file_change_items": 0,
        "mutated_basenames": set(),
        "commands_total": 0,
        "commands_failed": 0,
        "rate_limit_429_events": 0,
        "compactions": 0,
        "handoff_summaries": 0,
        "turn_aborted": 0,
        "human_turns": [],
        "compact_summaries": [],
    }
    if not path.exists():
        alt = Path(path_str + ".zst")
        if alt.exists():
            path = alt
        else:
            return res
    res["exists"] = True

    proc: subprocess.Popen[bytes] | None = None
    stream: Any = None
    try:
        if str(path).endswith(".zst"):
            with path.open("rb"):
                pass
            if not zstd_bin:
                return res
            proc = subprocess.Popen([zstd_bin, "-dc", str(path)], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            stream = proc.stdout
        else:
            stream = path.open("rb")
    except PermissionError:
        res["blocked"] = True
        return res
    except OSError:
        return res

    compacted_ev = 0
    ctx_compact_items = 0
    seen_cmd_ids: set[str] = set()
    stream_eof = False
    try:
        for raw in stream:
            has_429_cand = (
                b"429" in raw
                or b"rate_limit" in raw
                or b"usage_limit_reached" in raw
                or b"RESOURCE_EXHAUSTED" in raw
            )
            if has_429_cand and (
                b'"error"' in raw
                or b"stream_error" in raw
                or b"rate_limit_exceeded" in raw
                or b"usage_limit_reached" in raw
                or b"Too Many Requests" in raw
            ):
                s_dec = raw.decode("utf-8", errors="replace")
                if not ('"rate_limits":' in s_dec and "429" not in s_dec and "exceeded" not in s_dec and "reached" not in s_dec):
                    if _RATE_LIMIT_429_RE.search(s_dec):
                        res["rate_limit_429_events"] += 1

            if not is_root:
                if b"apply_patch" not in raw and b"FileChange" not in raw and b"patch_apply_end" not in raw:
                    continue
            else:
                if not any(
                    tok in raw[:380]
                    for tok in (
                        b"compacted",
                        b"ContextCompaction",
                        b"turn_aborted",
                        b"user_message",
                        b"UserMessage",
                        b"exec_command_end",
                        b"CommandExecution",
                        b"apply_patch",
                        b"patch_apply_end",
                        b"FileChange",
                    )
                ):
                    continue
            try:
                obj = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(obj, dict):
                continue
            typ = obj.get("type")
            pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
            pt = pl.get("type")
            if typ == "compacted":
                compacted_ev += 1
                mtxt = str(pl.get("message") or "")
                if mtxt.startswith("Another language model") or "Handoff Summary" in mtxt:
                    res["handoff_summaries"] += 1
                if is_root and mtxt:
                    res["compact_summaries"].append((len(res["human_turns"]), mtxt))
            elif typ == "response_item" and pt in ("function_call", "custom_tool_call"):
                if pl.get("name") == "apply_patch":
                    res["apply_patch_calls"] += 1
                    if is_root:
                        arg_blob = str(pl.get("arguments") or pl.get("input") or "")
                        for pm in _PATCH_TARGET_RE.finditer(arg_blob):
                            res["mutated_basenames"].add(Path(pm.group(1).strip()).name)
            elif typ == "event_msg":
                if pt == "patch_apply_end":
                    res["patch_apply_events"] += 1
                elif is_root and pt == "turn_aborted":
                    res["turn_aborted"] += 1
                elif is_root and pt == "user_message":
                    req = _extract_codex_human_text(str(pl.get("message") or ""))
                    if req and not any(req.lstrip()[:120].startswith(p) for p in _CODEX_INJECTED_PREFIXES):
                        res["human_turns"].append(req)
                elif is_root and pt == "exec_command_end":
                    cid = str(pl.get("call_id") or "")
                    if cid and cid in seen_cmd_ids:
                        continue
                    if cid:
                        seen_cmd_ids.add(cid)
                    res["commands_total"] += 1
                    ec = pl.get("exit_code")
                    if isinstance(ec, int) and ec != 0:
                        res["commands_failed"] += 1
                elif pt == "item_completed":
                    it = pl.get("item") if isinstance(pl.get("item"), dict) else {}
                    ityp = it.get("type")
                    if ityp == "FileChange":
                        res["file_change_items"] += 1
                        if is_root:
                            for ch in it.get("changes") or []:
                                if isinstance(ch, dict) and ch.get("path"):
                                    res["mutated_basenames"].add(Path(str(ch["path"])).name)
                    elif is_root and ityp == "ContextCompaction":
                        ctx_compact_items += 1
                    elif is_root and ityp == "UserMessage":
                        chunks = [str(c.get("text", "")) for c in (it.get("content") or []) if isinstance(c, dict)]
                        req = _extract_codex_human_text("\n".join(chunks))
                        if req and not any(req.lstrip()[:120].startswith(p) for p in _CODEX_INJECTED_PREFIXES):
                            res["human_turns"].append(req)
                    elif is_root and ityp == "CommandExecution":
                        cmd_raw = it.get("command")
                        if it.get("source") == "unified_exec_startup" and ("/bin/pwd" in str(cmd_raw)):
                            continue
                        cid = str(it.get("id") or "")
                        if cid and cid in seen_cmd_ids:
                            continue
                        if cid:
                            seen_cmd_ids.add(cid)
                        res["commands_total"] += 1
                        ec = it.get("exit_code")
                        if isinstance(ec, int) and ec != 0:
                            res["commands_failed"] += 1
        stream_eof = True
    finally:
        if stream is not None:
            stream.close()
        if proc is not None:
            if not stream_eof and proc.poll() is None:
                proc.kill()
            rc_zst = proc.wait()
            if stream_eof and rc_zst not in (0, None):
                res["blocked"] = True

    res["compactions"] = max(compacted_ev, ctx_compact_items)
    res["mutated_basenames"] = sorted(res["mutated_basenames"])
    return res


def mine_all_traces(src: InsightSources, matcher: CohortMatcher) -> dict[str, Any]:
    """Extract normalized session records, file mutations, human trajectories, and compaction
    summaries across Claude Code, Codex, Cursor, and Antigravity.
    """
    max_w = src.workers if src.workers > 0 else min(8, os.cpu_count() or 2)
    cutoff_ts = parse_iso_ts(src.snapshot_cutoff_utc)

    # 1. Claude Code
    claude_tasks: list[tuple[str, int | None]] = []
    if src.claude_projects and probe_required_dir(src.claude_projects, "claude_projects"):
        for root, dirs, files in os.walk(src.claude_projects):
            dirs[:] = sorted(d for d in dirs if d not in {".git", "node_modules", "__pycache__"})
            for fn in sorted(files):
                fp = Path(root) / fn
                if fp.suffix == ".jsonl" and not fp.is_symlink():
                    if cutoff_ts is not None:
                        try:
                            if _file_birthtime_or_mtime(fp) > cutoff_ts:
                                continue
                        except PermissionError as exc:
                            raise SandboxBlockedError(f"Permission denied stating Claude trace {fp}: {exc}") from exc
                        except OSError:
                            continue
                    claude_tasks.append((str(fp), cutoff_ts))

    if max_w == 1 or len(claude_tasks) < 8:
        claude_parsed = [_parse_single_claude_file(t) for t in claude_tasks]
    else:
        with ProcessPoolExecutor(max_workers=max_w) as ex:
            claude_parsed = list(ex.map(_parse_single_claude_file, claude_tasks, chunksize=16))

    if claude_tasks and any(r.get("blocked") for r in claude_parsed):
        raise SandboxBlockedError("One or more Claude Code transcript files raised PermissionError")

    claude_dedup_muts: dict[str, str | None] = {}  # tool_use_id -> matched repo_id or None
    claude_root_sessions: list[dict[str, Any]] = []
    claude_compactions_paired: list[tuple[list[str], list[tuple[int, str]]]] = []
    claude_codex_branch_msgs = 0
    claude_total_branch_msgs = 0
    claude_429_events_total = 0
    claude_429_sessions_total = 0
    claude_compacted_root_sessions_total = 0
    earliest_trace_ts_by_canon: dict[str, int] = {}

    def _record_earliest_trace(canon_id: str | None, ts_val: int | None) -> None:
        if canon_id and ts_val and ts_val > 0:
            prev = earliest_trace_ts_by_canon.get(canon_id)
            if prev is None or ts_val < prev:
                earliest_trace_ts_by_canon[canon_id] = ts_val

    # Detect templated automation prompts (>=5 identical 60-char prefixes on >200-char turns)
    all_claude_human_map: dict[str, str] = {}
    for r in claude_parsed:
        if not r["is_subagent"] and not r["blocked"]:
            for uid, _, txt in r["human_turns"]:
                all_claude_human_map.setdefault(uid, txt)
    prefix_freq = Counter(t[:60] for t in all_claude_human_map.values() if len(t) > 200)
    templated_prefixes = {pref for pref, cnt in prefix_freq.items() if cnt >= 5}

    global_seen_claude_uids: set[str] = set()
    ordered_claude_parsed = sorted(
        claude_parsed,
        key=lambda x: (-len(x.get("human_turns") or ()), str(x.get("path") or "")),
    )
    for r in ordered_claude_parsed:
        if r.get("blocked"):
            continue
        rid, phys_dir, canon_name = matcher.match(r["cwd"])
        if canon_name == SELF_REPO_NAME or (
            r.get("cwd") and os.path.normpath(str(r["cwd"])) == SELF_PHYSICAL_ROOT
        ):
            continue
        _record_earliest_trace(canon_name, r.get("first_ts"))
        for tid in r["mutation_ids"]:
            claude_dedup_muts.setdefault(tid, rid)
        claude_codex_branch_msgs += r["claude_msgs_on_codex_branch"]
        claude_total_branch_msgs += r["claude_msgs_with_branch"]
        if not r["is_subagent"]:
            ev_429 = int(r.get("rate_limit_429_events") or 0)
            claude_429_events_total += ev_429
            if ev_429 > 0:
                claude_429_sessions_total += 1
        if not r["is_subagent"] and r["first_ts"] and r["last_ts"]:
            filtered_turns: list[tuple[bool, str]] = []
            raw_to_filt_idx: dict[int, int] = {}
            for raw_idx, (uid, in_win, txt) in enumerate(r["human_turns"]):
                raw_to_filt_idx[raw_idx] = len(filtered_turns)
                if uid in global_seen_claude_uids:
                    continue
                global_seen_claude_uids.add(uid)
                if len(txt) > 200 and txt[:60] in templated_prefixes:
                    continue
                filtered_turns.append((in_win, txt))
            raw_to_filt_idx[len(r["human_turns"])] = len(filtered_turns)
            if not filtered_turns and r["human_turns"]:
                continue
            if int(r.get("compactions") or 0) > 0:
                claude_compacted_root_sessions_total += 1
            s0, e0 = int(r["first_ts"]), max(int(r["first_ts"]), int(r["last_ts"]))
            claude_root_sessions.append(
                {
                    "agent": "claude_code",
                    "repo_id": rid,
                    "phys_dir": phys_dir,
                    "canon_repo": canon_name,
                    "start": s0,
                    "end": e0,
                    "tool_calls": r["tool_calls"],
                    "tool_errors": r["tool_errors"],
                    "rate_limit_429_events": int(r.get("rate_limit_429_events") or 0),
                    "compactions": r["compactions"],
                    "aborts": r["interrupts"],
                    "mut_count": len(r["mutation_ids"]),
                    "mut_files": {fn for fn in r["mutation_ids"].values() if fn},
                    "branch": r["dominant_branch"],
                    "human_turns": filtered_turns,
                }
            )
            if r["compact_summaries"] and filtered_turns:
                remapped_csums = [
                    (raw_to_filt_idx.get(ti, len(filtered_turns)), stxt)
                    for ti, stxt in r["compact_summaries"]
                ]
                claude_compactions_paired.append(([t for _, t in filtered_turns], remapped_csums))

    # 2. Codex (`state_5.sqlite` + rollouts)
    zstd_bin = (
        "/opt/homebrew/bin/zstd"
        if Path("/opt/homebrew/bin/zstd").exists()
        else shutil.which("zstd")
    )
    codex_root_sessions: list[dict[str, Any]] = []
    codex_compactions_paired: list[tuple[list[str], list[tuple[int, str]]]] = []
    codex_apply_patch_total = 0
    codex_apply_patch_cohort = 0
    codex_file_changes_total = 0
    codex_file_changes_cohort = 0
    codex_threads_total = 0
    codex_never_approve_threads = 0
    repo_mutations_by_rid: Counter[str] = Counter()
    codex_never_threads_by_rid: Counter[str] = Counter()
    for matched_rid in claude_dedup_muts.values():
        if matched_rid:
            repo_mutations_by_rid[matched_rid] += 1

    if src.codex_root and probe_required_dir(src.codex_root, "codex_root"):
        db_file = src.codex_root / "state_5.sqlite"
        thread_meta_by_path: dict[str, dict[str, Any]] = {}
        sqlite_rows: list[dict[str, Any]] = []
        if db_file.exists():
            con = ro_sqlite(db_file, "codex_state_sqlite")
            try:
                con.row_factory = sqlite3.Row
                for row in con.execute(
                    "SELECT id, rollout_path, created_at, updated_at, source, cwd, sandbox_policy, approval_mode, git_branch FROM threads"
                ):
                    d = dict(row)
                    if cutoff_ts is not None and int(d.get("created_at") or 0) > cutoff_ts:
                        continue
                    sqlite_rows.append(d)
                    rp_norm = os.path.normpath(str(d.get("rollout_path") or ""))
                    if rp_norm:
                        thread_meta_by_path[rp_norm] = d
                        if rp_norm.endswith(".zst"):
                            thread_meta_by_path[rp_norm[:-4]] = d
                        else:
                            thread_meta_by_path[rp_norm + ".zst"] = d
            finally:
                con.close()

        codex_threads_total = len(sqlite_rows)
        for d in sqlite_rows:
            m_rid, _, m_canon = matcher.match(str(d.get("cwd") or ""))
            _record_earliest_trace(m_canon, int(d.get("created_at") or 0))
            appr = str(d.get("approval_mode") or "").strip()
            pol = str(d.get("sandbox_policy") or "")
            if appr == "never" and ("disabled" in pol or "danger-full-access" in pol):
                codex_never_approve_threads += 1
                if m_rid:
                    codex_never_threads_by_rid[m_rid] += 1

        # Discover all rollout files on disk (sessions + archived_sessions)
        disk_rollouts: list[Path] = []
        for sub_dir in ("sessions", "archived_sessions"):
            bdir = src.codex_root / sub_dir
            if bdir.exists():
                for root, dirs, files in os.walk(bdir):
                    dirs.sort()
                    for fn in sorted(files):
                        if fn.endswith(".jsonl") or fn.endswith(".jsonl.zst"):
                            fp = Path(root) / fn
                            if not fp.is_symlink():
                                if cutoff_ts is not None:
                                    try:
                                        if _file_birthtime_or_mtime(fp) > cutoff_ts:
                                            continue
                                    except PermissionError as exc:
                                        raise SandboxBlockedError(f"Permission denied stating Codex rollout {fp}: {exc}") from exc
                                    except OSError:
                                        continue
                                disk_rollouts.append(fp)

        rollout_tasks: list[tuple[str, bool, str | None]] = []
        task_meta: list[dict[str, Any] | None] = []
        seen_thread_ids: set[str] = set()

        for fp in disk_rollouts:
            np = os.path.normpath(str(fp))
            meta = thread_meta_by_path.get(np)
            if meta is None:
                # Match by thread UUID suffix in filename if archived path moved
                for d in sqlite_rows:
                    tid = str(d.get("id") or "")
                    if tid and tid in fp.name:
                        meta = d
                        break
            is_root = False
            if meta is not None:
                seen_thread_ids.add(str(meta.get("id") or ""))
                src_str = str(meta.get("source") or "").strip()
                is_root = not src_str.startswith("{")
            rollout_tasks.append((str(fp), is_root, zstd_bin))
            task_meta.append(meta)

        if max_w == 1 or len(rollout_tasks) < 8:
            codex_parsed = [_parse_single_codex_rollout(t) for t in rollout_tasks]
        else:
            with ProcessPoolExecutor(max_workers=max_w) as ex:
                codex_parsed = list(ex.map(_parse_single_codex_rollout, rollout_tasks, chunksize=16))

        if rollout_tasks and any(r.get("blocked") for r in codex_parsed):
            raise SandboxBlockedError("One or more Codex rollout files raised PermissionError or zstd error")

        codex_429_events_total = 0
        codex_429_threads_total = 0
        for parsed_r, meta in zip(codex_parsed, task_meta):
            if parsed_r.get("blocked"):
                continue
            ev_cx_429 = int(parsed_r.get("rate_limit_429_events") or 0)
            codex_429_events_total += ev_cx_429
            if ev_cx_429 > 0:
                codex_429_threads_total += 1
            cwd = str(meta.get("cwd") or "") if meta else ""
            rid, phys_dir, canon_name = matcher.match(cwd)
            ap = int(parsed_r["apply_patch_calls"])
            fc = int(parsed_r["file_change_items"])
            codex_apply_patch_total += ap
            codex_file_changes_total += fc
            if rid:
                codex_apply_patch_cohort += ap
                codex_file_changes_cohort += fc
                repo_mutations_by_rid[rid] += ap + fc

            if meta is not None:
                src_str = str(meta.get("source") or "").strip()
                is_root_thread = not src_str.startswith("{")
                is_interactive_human = is_root_thread and src_str != "exec"
                if is_root_thread:
                    s0 = int(meta.get("created_at") or 0)
                    e0 = max(s0, int(meta.get("updated_at") or s0))
                    _record_earliest_trace(canon_name, s0)
                    if s0 > 0:
                        codex_root_sessions.append(
                            {
                                "agent": "codex",
                                "source_kind": src_str,
                                "is_interactive": is_interactive_human,
                                "repo_id": rid,
                                "phys_dir": phys_dir,
                                "canon_repo": canon_name,
                                "start": s0,
                                "end": e0,
                                "tool_calls": int(parsed_r["commands_total"]),
                                "tool_errors": int(parsed_r["commands_failed"]),
                                "rate_limit_429_events": ev_cx_429,
                                "compactions": int(parsed_r["compactions"]),
                                "aborts": int(parsed_r["turn_aborted"]),
                                "mut_count": ap + fc,
                                "mut_files": set(parsed_r["mutated_basenames"]),
                                "branch": str(meta.get("git_branch") or ""),
                                "human_turns": parsed_r["human_turns"] if is_interactive_human else [],
                            }
                        )
                    if is_interactive_human and parsed_r["compact_summaries"] and parsed_r["human_turns"]:
                        codex_compactions_paired.append((parsed_r["human_turns"], parsed_r["compact_summaries"]))
    else:
        codex_429_events_total = 0
        codex_429_threads_total = 0

    # 3. Cursor (`globalStorage/state.vscdb` + `workspaceStorage`)
    cursor_mut_total = 0
    cursor_mut_by_tool: Counter[str] = Counter()
    cursor_429_events_total = 0
    cursor_sessions: list[dict[str, Any]] = []
    if src.cursor_global and probe_required_dir(src.cursor_global, "cursor_global"):
        g_db = src.cursor_global / "state.vscdb"
        if g_db.exists():
            con = ro_sqlite(g_db, "cursor_global_state")
            try:
                has_kv = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cursorDiskKV'"
                ).fetchone()
                if has_kv:
                    for (tname,) in con.execute(
                        "SELECT json_extract(value,'$.toolFormerData.name') "
                        "FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' AND json_valid(value)"
                    ):
                        if tname and str(tname) in _CURSOR_MUTATION_TOOLS:
                            cursor_mut_total += 1
                            cursor_mut_by_tool[str(tname)] += 1
                    for (snippet,) in con.execute(
                        "SELECT substr(value, 1, 2000) FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' "
                        "AND (value LIKE '%429%' OR value LIKE '%RESOURCE_EXHAUSTED%' OR value LIKE '%rate_limit_exceeded%')"
                    ):
                        if snippet and (
                            '"error"' in snippet.lower()
                            or "too many requests" in snippet.lower()
                            or "resource_exhausted" in snippet.lower()
                        ) and _RATE_LIMIT_429_RE.search(snippet):
                            cursor_429_events_total += 1
            finally:
                con.close()

    cursor_cohort_composers = 0
    cursor_all_composers = 0
    if src.cursor_workspace and probe_required_dir(src.cursor_workspace, "cursor_workspace"):
        for ws_dir in sorted(src.cursor_workspace.iterdir()):
            if not ws_dir.is_dir():
                continue
            wj = ws_dir / "workspace.json"
            wdb = ws_dir / "state.vscdb"
            if not (wj.is_file() and wdb.is_file()):
                continue
            try:
                folder = str(json.loads(wj.read_text(encoding="utf-8", errors="replace")).get("folder") or "")
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading Cursor workspace.json {wj}: {exc}") from exc
            except (OSError, json.JSONDecodeError):
                continue
            if not folder.startswith("file://"):
                continue
            fpath = unquote(urlparse(folder).path)
            rid, phys_dir, canon_name = matcher.match(fpath)
            try:
                con = ro_sqlite(wdb, "cursor_workspace_vscdb")
                try:
                    has_it = con.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ItemTable'"
                    ).fetchone()
                    row = (
                        con.execute("SELECT value FROM ItemTable WHERE key='composer.composerData'").fetchone()
                        if has_it
                        else None
                    )
                finally:
                    con.close()
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading Cursor state.vscdb {wdb}: {exc}") from exc
            except (sqlite3.Error, OSError):
                continue
            if row and row[0]:
                try:
                    composers = json.loads(row[0]).get("allComposers") or []
                except (json.JSONDecodeError, TypeError, AttributeError):
                    composers = []
                for comp in composers:
                    if not isinstance(comp, dict):
                        continue
                    ca = comp.get("createdAt")
                    lu = comp.get("lastUpdatedAt") or ca
                    if isinstance(ca, (int, float)) and ca > 0:
                        if cutoff_ts is not None and int(ca / 1000) > cutoff_ts:
                            continue
                        cursor_all_composers += 1
                        if rid:
                            cursor_cohort_composers += 1
                        s0 = int(ca / 1000)
                        e0 = max(s0, int((lu or ca) / 1000))
                        cursor_sessions.append(
                            {
                                "agent": "cursor",
                                "repo_id": rid,
                                "phys_dir": phys_dir,
                                "canon_repo": canon_name,
                                "start": s0,
                                "end": e0,
                                "tool_calls": 0,
                                "tool_errors": 0,
                                "rate_limit_429_events": 0,
                                "compactions": 0,
                                "aborts": 0,
                                "mut_count": 0,
                                "mut_files": set(),
                                "branch": "",
                            }
                        )

    # 4. Antigravity (`brain` + `ide_brain`)
    agy_mut_workspace_total = 0
    agy_mut_cohort_total = 0
    agy_mut_brain_artifacts = 0
    agy_429_events_total = 0
    agy_429_sessions_total = 0
    agy_root_sessions: list[dict[str, Any]] = []
    exit_code_re = re.compile(r"Command exited with code (\d+)")

    for idx_store, store in enumerate(src.agy_stores or []):
        if idx_store == 0:
            exists = probe_required_dir(store, "antigravity_brain")
        else:
            try:
                exists = store.exists()
            except PermissionError:
                exists = False
        if not exists:
            continue
        for tf in sorted(store.glob("*/.system_generated/logs/transcript.jsonl")):
            if tf.is_symlink():
                continue
            if cutoff_ts is not None:
                try:
                    if _file_birthtime_or_mtime(tf) > cutoff_ts:
                        continue
                except PermissionError as exc:
                    raise SandboxBlockedError(f"Permission denied stating Antigravity transcript {tf}: {exc}") from exc
                except OSError:
                    continue
            s0 = e0 = None
            is_root = False
            calls = errs = muts = agy_sess_429 = 0
            mfiles: set[str] = set()
            rid_votes: Counter[str] = Counter()
            phys_by_rid: dict[str, str | None] = {}
            canon_by_rid: dict[str, str | None] = {}
            try:
                fh = tf.open("r", encoding="utf-8", errors="replace")
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading Antigravity transcript: {exc}") from exc
            except OSError:
                continue
            with fh:
                for line_idx, ln in enumerate(fh):
                    if any(k in ln for k in ("429", "RESOURCE_EXHAUSTED", "rate_limit", "quota")):
                        if (
                            '"ERROR"' in ln
                            or '"error"' in ln
                            or "RESOURCE_EXHAUSTED" in ln
                            or "429 Too Many" in ln
                        ) and _RATE_LIMIT_429_RE.search(ln):
                            agy_sess_429 += 1
                    try:
                        obj = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    ti = parse_iso_ts(obj.get("created_at"))
                    if ti is not None and cutoff_ts is not None and ti > cutoff_ts:
                        continue
                    if line_idx == 0 and obj.get("type") == "USER_INPUT":
                        is_root = True
                    if ti is not None:
                        s0 = ti if s0 is None else min(s0, ti)
                        e0 = ti if e0 is None else max(e0, ti)
                    typ = obj.get("type")
                    if typ == "PLANNER_RESPONSE":
                        for tc in obj.get("tool_calls") or []:
                            if not isinstance(tc, dict):
                                continue
                            calls += 1
                            nm = str(tc.get("name") or "")
                            args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                            p_arg = str(args.get("Path") or args.get("TargetFile") or "").strip('"')
                            is_brain_artifact = "/.gemini/" in p_arg
                            matched_rid: str | None = None
                            if p_arg and not is_brain_artifact:
                                matched_rid, p_dir, c_name = matcher.match(p_arg)
                                if matched_rid:
                                    rid_votes[matched_rid] += 1
                                    phys_by_rid[matched_rid] = p_dir
                                    canon_by_rid[matched_rid] = c_name
                            if nm in _AGY_MUTATION_TOOLS:
                                if is_brain_artifact:
                                    agy_mut_brain_artifacts += 1
                                else:
                                    agy_mut_workspace_total += 1
                                    muts += 1
                                    if p_arg:
                                        mfiles.add(Path(p_arg).name)
                                    if matched_rid:
                                        agy_mut_cohort_total += 1
                                        repo_mutations_by_rid[matched_rid] += 1
                    elif typ == "GENERIC":
                        em = exit_code_re.search(str(obj.get("content") or ""))
                        if em and em.group(1) != "0":
                            errs += 1
            agy_429_events_total += agy_sess_429
            if agy_sess_429 > 0:
                agy_429_sessions_total += 1
            if is_root and s0 and e0:
                dom_rid = rid_votes.most_common(1)[0][0] if rid_votes else None
                dom_canon = canon_by_rid.get(dom_rid) if dom_rid else None
                agy_root_sessions.append(
                    {
                        "agent": "antigravity",
                        "repo_id": dom_rid,
                        "phys_dir": phys_by_rid.get(dom_rid) if dom_rid else None,
                        "canon_repo": dom_canon,
                        "start": s0,
                        "end": max(s0, e0),
                        "tool_calls": calls,
                        "tool_errors": errs,
                        "rate_limit_429_events": agy_sess_429,
                        "compactions": 0,
                        "aborts": 0,
                        "mut_count": muts,
                        "mut_files": mfiles,
                        "branch": "",
                    }
                )

    claude_mut_total = len(claude_dedup_muts)
    claude_mut_cohort = sum(1 for v in claude_dedup_muts.values() if v is not None)
    cursor_cohort_share = (cursor_cohort_composers / cursor_all_composers) if cursor_all_composers else 0.0
    cursor_mut_cohort_est = int(round(cursor_mut_total * cursor_cohort_share))

    return {
        "mutations": {
            "claude_code": {"total": claude_mut_total, "cohort_matched": claude_mut_cohort},
            "codex": {
                "apply_patch_total": codex_apply_patch_total,
                "apply_patch_cohort_matched": codex_apply_patch_cohort,
                "file_change_items_total": codex_file_changes_total,
                "file_change_items_cohort_matched": codex_file_changes_cohort,
            },
            "cursor": {
                "total": cursor_mut_total,
                "by_tool": dict(cursor_mut_by_tool.most_common()),
                "cohort_composer_share": round(cursor_cohort_share, 4),
                "cohort_proportional_estimate": cursor_mut_cohort_est,
            },
            "antigravity": {
                "workspace_total": agy_mut_workspace_total,
                "cohort_matched": agy_mut_cohort_total,
                "excluded_brain_artifact_writes": agy_mut_brain_artifacts,
            },
        },
        "codex_delegation": {
            "threads_total": codex_threads_total,
            "full_access_never_approve_threads": codex_never_approve_threads,
            "full_access_never_approve_ratio": _ratio(codex_never_approve_threads, codex_threads_total),
        },
        "claude_branch_inheritance": {
            "claude_msgs_on_codex_branches": claude_codex_branch_msgs,
            "claude_msgs_with_branch": claude_total_branch_msgs,
            "codex_branch_share": _ratio(claude_codex_branch_msgs, claude_total_branch_msgs),
        },
        "verified_429_rate_limit_events": {
            "total_events": claude_429_events_total + codex_429_events_total + agy_429_events_total + cursor_429_events_total,
            "by_host": {
                "claude_code": {"events": claude_429_events_total, "root_sessions_affected": claude_429_sessions_total},
                "codex": {"events": codex_429_events_total, "threads_affected": codex_429_threads_total},
                "antigravity": {"events": agy_429_events_total, "sessions_affected": agy_429_sessions_total},
                "cursor": {"events": cursor_429_events_total, "note": "Cursor IDE handles HTTP 429 modals outside bubble KV payloads"},
            },
        },
        "claude_compacted_root_sessions_total": claude_compacted_root_sessions_total,
        "earliest_trace_ts_by_canon": earliest_trace_ts_by_canon,
        "claude_root_sessions": claude_root_sessions,
        "codex_root_sessions": codex_root_sessions,
        "cursor_sessions": cursor_sessions,
        "agy_root_sessions": agy_root_sessions,
        "claude_compactions_paired": claude_compactions_paired,
        "codex_compactions_paired": codex_compactions_paired,
        "repo_mutations_by_rid": dict(repo_mutations_by_rid),
        "codex_never_threads_by_rid": dict(codex_never_threads_by_rid),
    }


# --------------------------------------------------------------------------------------
# Repository Scan: Git Commits, Dirty Trees, Shadow Versioning (I1) & AST Tests (I5)
# --------------------------------------------------------------------------------------

_SKIP_SCAN_DIRS = {
    ".git", "node_modules", ".venv", "venv", "dist", "build", "__pycache__", "target", ".gradle",
    ".idea", ".next", "coverage", "site-packages", ".tox", ".mypy_cache", ".pytest_cache",
    ".ruff_cache", ".cache", "vendor", "third_party", "cache", ".runs", "_runs", ".codeql",
    ".codex-tmp", ".codex_work", "e2e_home", "e2e_isolated", "runtime_archive", "snapshots",
    "_TRASH", "benchmark", "benchmarks", "fixtures", "testdata", "scenarios",
    "_bmad-output", "archive", "archives", "libs", "sdk", "platforms",
    "tmp", "temp", "bak", "backup", "backups",
}


def _should_skip_scan_dir(dirname: str) -> bool:
    low = dirname.lower()
    return (
        dirname in _SKIP_SCAN_DIRS
        or low in _SKIP_SCAN_DIRS
        or dirname.startswith("_to_")
        or "archive" in low
    )


_CODE_SCRIPT_EXTS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sql", ".sh", ".html", ".css",
    ".java", ".go", ".rs", ".c", ".cpp",
}
_CHRONO_DOC_DIRS = {
    "adr", "adrs", "insight", "insights", "reports", "plans", "specs", "notes", "changelog",
    "docs", "doc", "design", "background", "rfcs",
}

_RE_CODE_VNUM = re.compile(r"(?:^|[._-])v\d+[a-z]?(?:[._-]|$)", re.IGNORECASE)
_RE_BAK_EXT = re.compile(
    r"\.(?:bak|backup|old|orig|copy)(?:[._-][A-Za-z0-9]+)*(?:\.[A-Za-z0-9]+)?$",
    re.IGNORECASE,
)
_RE_BAK_STEM_TAIL = re.compile(
    r"(?:[_ .](?:bak|backup|old|orig|copy)\d*|-(?:bak|backup|old|orig|copy\d+))$",
    re.IGNORECASE,
)
_RE_DATE_STAMP = re.compile(r"(?:^|[._-])202[456](?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?:[._-]|$)")
_RE_D_AUDIT_SCRIPT = re.compile(r"^D\d+[a-z]?_.+\.(?:py|sql|sh)$")


def _is_backup_or_copy_file(fp: Path) -> bool:
    """Match trailing stem/extension backup markers while excluding mid-slug English words like `-copy-`."""
    return (
        "副本" in fp.name
        or bool(_RE_BAK_EXT.search(fp.name))
        or bool(_RE_BAK_STEM_TAIL.search(fp.stem))
    )


def _anonymize_shadow_sample(rel_posix: str, idx: int) -> str:
    """Preserve structural shadow-versioning markers (`D01_`, `_v2`, `.bak`, `_YYYYMMDD`) while
    scrubbing internal project/module/product identifiers (`ICSE-D6-01`).
    """
    p = Path(rel_posix)
    ext = p.suffix.lower() or ".txt"
    fn = p.name
    role = "root"
    if len(p.parts) > 1:
        top = p.parts[0].lower()
        if top in {"src", "scripts", "tests", "reports", "docs", "config", "data", "pipeline", "app", "server"}:
            role = top
        else:
            role = "workspace"
    m_d = re.match(r"^(D\d+[a-z]?)_", fn)
    if m_d:
        return f"{role}/{m_d.group(1)}_<audit_script_{idx:02d}>{ext}"
    m_v = re.search(r"([._-]v\d+[a-z]?)", p.stem, re.IGNORECASE)
    if m_v:
        return f"{role}/<module_{idx:02d}>{m_v.group(1)}{ext}"
    m_dt = re.search(r"(202[456]\d{4})", p.stem)
    if m_dt:
        return f"{role}/<artifact_{idx:02d}>_{m_dt.group(1)}{ext}"
    if "副本" in fn or _RE_BAK_EXT.search(fn) or _RE_BAK_STEM_TAIL.search(p.stem):
        return f"{role}/<artifact_{idx:02d}>_backup{ext}"
    return f"{role}/<shadow_artifact_{idx:02d}>{ext}"


def _classify_literal_class(lit: str) -> str:
    s = str(lit or "")
    if re.search(r"CREATE\s+TABLE|INSERT\s+INTO|ALTER\s+TABLE|SELECT\s+", s, re.IGNORECASE):
        return "<sql_ddl_or_query_literal>"
    if re.search(r"trap\s+|wait\s+-n|if\s*\[\[", s, re.IGNORECASE):
        return "<shell_control_literal>"
    if re.search(r"querySelector|addEventListener|className|dataset|setCurrent|bind|updatePipeline", s, re.IGNORECASE):
        return "<ui_dom_handler_literal>"
    if re.search(r"\b(?:def|class|function|const|let)\s+\w+", s):
        return "<declaration_header_literal>"
    return "<code_syntax_literal>"


def _anonymize_i5_example(ex: dict[str, Any], idx: int) -> dict[str, Any]:
    ext = Path(str(ex.get("test_file") or "test_case.py")).suffix.lower() or ".py"
    return {
        "test_file": f"tests/test_<suite_{idx:02d}>{ext}",
        "test_function": f"test_<source_grep_case_{idx:02d}>",
        "mode": str(ex.get("mode") or "direct_prod_source_read"),
        "assertions_in_func": int(ex.get("assertions_in_func") or 1),
        "sample_literal": _classify_literal_class(str(ex.get("sample_literal") or "")),
    }


_GIT_LOG_FMT = "%x1e%H%x1f%at%x1f%P%x1f%an%x1f%ae%x1f%s%x1f%B%x1d"
_AGENT_TRAILER_RE = re.compile(
    r"(?:Co-Authored-By:.*(?:Claude|Codex|Cursor|Gemini|Antigravity|Anthropic|OpenAI)|"
    r"Generated with \[?Claude Code)",
    re.IGNORECASE,
)
_FIX_SUBJECT_RE = re.compile(
    r"^(?:(?:bug)?fix(?:es|ed)?|hotfix)(?:\([^)]*\))?!?(?::|\s)|^修复|^紧急修复",
    re.IGNORECASE,
)
_AUTOMATED_SUBJECT_RE = re.compile(
    r"^(?:auto[-_ ]?(?:dump|commit|sync|update|backup|snapshot)|autodump|nightly|daily[-_ ]?(?:dump|sync)|"
    r"chore\(deps\)|bump version|update submodule)",
    re.IGNORECASE,
)
_CONV_SUBJECT_RE = re.compile(r"^[A-Za-z]+(?:\([^)]*\))?!?:\s")

# Insight I5 AST & TS test patterns
_TEST_FILENAME_RE = re.compile(
    r"(?:^test_.+\.py$|^.+_test\.py$|^.+\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs)$)"
)
_PROD_SOURCE_PATH_RE = re.compile(
    r"['\"](?![/.\w]*(?:fixture|testdata|tmp|temp|sample|mock))[^'\"]*"
    r"\.(?:py|ts|tsx|js|jsx|sh|sql|html|css|vue)['\"]",
    re.IGNORECASE,
)
_CODE_LITERAL_RE = re.compile(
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


def _is_shebang_literal(val: str) -> bool:
    s = (val or "").strip()
    return s.startswith("#!/")


def _run_git_ro(repo: Path, args: list[str], timeout_s: int = 45) -> str | None:
    cmd = ["git", "--no-optional-locks", "-C", str(repo), *args]
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", LC_ALL="C.UTF-8")
    try:
        res = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
            env=env,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied running git in {redact_text(str(repo))}: {exc}") from exc
    except subprocess.TimeoutExpired:
        return None
    if res.returncode != 0:
        if ("Operation not permitted" in res.stderr or "Permission denied" in res.stderr) and (
            "not a git repository" not in res.stderr
        ):
            raise SandboxBlockedError(f"git EPERM in {redact_text(str(repo))}")
        return None
    return res.stdout


_I5_PROD_EXTS = (
    ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".sh", ".sql",
    ".html", ".css", ".vue", ".svelte", ".go", ".rs", ".java",
)
_I5_EXEMPT_TOKENS = {
    "tmp", "tmpdir", "tmp_path", "tmp_path_factory", "temp", "tempdir", "tempfile",
    "fixture", "fixtures", "testdata", "test_data", "sample", "samples", "golden",
    "snapshot", "snapshots", "mock", "mocks", "scratch", "artifact", "artifacts",
    "examples", "example", "demo", "archive", "archives", "bak", "backup",
}
_I5_TEMP_CREATORS = {"TemporaryDirectory", "NamedTemporaryFile", "mkdtemp", "mkstemp"}
_I5_STRUCTURAL_PARSERS = {"parse", "compile", "tokenize", "generate_tokens", "symtable", "loads"}


def _ast_call_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _expand_ast_expr(expr: ast.AST, env: dict[str, ast.AST], depth: int = 0) -> list[ast.AST]:
    if depth > 4:
        return [expr]
    nodes = [expr]
    for sub in ast.walk(expr):
        if isinstance(sub, ast.Name) and sub.id in env and env[sub.id] is not expr:
            nodes.extend(_expand_ast_expr(env[sub.id], env, depth + 1))
    return nodes


def _is_exempt_read_target(
    nodes: list[ast.AST],
    temp_vars: set[str],
    self_temp_attrs: set[str],
    written_vars: set[str],
) -> bool:
    str_literals: list[str] = []
    for root_node in nodes:
        for sub in ast.walk(root_node):
            if isinstance(sub, ast.Name):
                low = sub.id.lower()
                if sub.id in temp_vars or sub.id in written_vars or low in _I5_EXEMPT_TOKENS:
                    return True
                if any(tok in low.split("_") for tok in _I5_EXEMPT_TOKENS):
                    return True
            elif isinstance(sub, ast.Attribute):
                if isinstance(sub.value, ast.Name) and sub.value.id == "self" and sub.attr in self_temp_attrs:
                    return True
                if sub.attr in _I5_TEMP_CREATORS or sub.attr.lower() in _I5_EXEMPT_TOKENS:
                    return True
            elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                str_literals.append(sub.value)
    if not str_literals:
        return True
    has_prod_ext = False
    for raw_s in str_literals:
        norm = raw_s.replace("\\", "/").strip()
        parts = [p.lower() for p in re.split(r"[/_\-.]+", norm) if p]
        if any(p in _I5_EXEMPT_TOKENS or "archive" in p for p in parts):
            return True
        low_norm = norm.lower()
        if any(seg in low_norm for seg in ("tests/", "test/", "fixtures/", "testdata/")):
            return True
        base = norm.rsplit("/", 1)[-1]
        if base.startswith("test_") or base.endswith(("_test.py", ".test.ts", ".test.js", ".spec.ts", ".spec.js")):
            return True
        if any(low_norm.endswith(ext) for ext in _I5_PROD_EXTS):
            has_prod_ext = True
    return not has_prod_ext


def _resolve_prod_read_call(
    call: ast.Call,
    env: dict[str, ast.AST],
    temp_vars: set[str],
    self_temp_attrs: set[str],
    written_vars: set[str],
) -> ast.AST | None:
    if isinstance(call.func, ast.Attribute) and call.func.attr in {"read_text", "read_bytes"}:
        target = call.func.value
    elif isinstance(call.func, ast.Name) and call.func.id == "open" and call.args:
        mode = ""
        if len(call.args) >= 2 and isinstance(call.args[1], ast.Constant) and isinstance(call.args[1].value, str):
            mode = call.args[1].value
        for kw in call.keywords:
            if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                mode = kw.value.value
        if any(ch in mode for ch in ("w", "a", "x", "+")):
            return None
        target = call.args[0]
    else:
        return None
    expanded = _expand_ast_expr(target, env)
    if _is_exempt_read_target(expanded, temp_vars, self_temp_attrs, written_vars):
        return None
    return target


def _expr_uses_prod_source(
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
        if isinstance(sub, ast.Call) and _resolve_prod_read_call(sub, env, temp_vars, self_temp_attrs, written_vars) is not None:
            return True
    return False


def _contains_negated_parent(root_expr: ast.AST, target_node: ast.AST) -> bool:
    """Exempt negative architectural decoupling checks (`assert not (...)`)."""
    for sub in ast.walk(root_expr):
        if isinstance(sub, ast.UnaryOp) and isinstance(sub.op, ast.Not):
            for child in ast.walk(sub.operand):
                if child is target_node:
                    return True
    return False


def _extract_source_grep_literal(
    stmt: ast.AST,
    src_vars: set[str],
    env: dict[str, ast.AST],
    temp_vars: set[str],
    self_temp_attrs: set[str],
    written_vars: set[str],
) -> str | None:
    """Return matched string literal if `stmt` asserts POSITIVE substring/regex containment over `src_vars`.
    Exempts negative architectural decoupling assertions (`ast.NotIn`, `assertNotIn`, `assertNotRegex`,
    `assert not (...)`) and Shebang (`#!/`) header checks (`ICSE-P1-03`).
    """
    ctx = (src_vars, env, temp_vars, self_temp_attrs, written_vars)
    if isinstance(stmt, ast.Assert):
        for sub in ast.walk(stmt.test):
            if isinstance(sub, ast.Compare) and any(isinstance(op, ast.In) for op in sub.ops):
                if _contains_negated_parent(stmt.test, sub):
                    continue
                if any(_expr_uses_prod_source(comp, *ctx) for comp in sub.comparators):
                    if isinstance(sub.left, ast.Constant) and isinstance(sub.left.value, str):
                        if _is_shebang_literal(sub.left.value):
                            continue
                        return sub.left.value[:90]
                    return "<expr_in_prod_source>"
            elif isinstance(sub, ast.Call):
                if _contains_negated_parent(stmt.test, sub):
                    continue
                cname = _ast_call_name(sub)
                if cname in {"search", "findall", "match", "fullmatch"} and len(sub.args) >= 2 and _expr_uses_prod_source(sub.args[1], *ctx):
                    if isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str):
                        if _is_shebang_literal(sub.args[0].value):
                            continue
                        return sub.args[0].value[:90]
                    return f"{cname}(<regex>, prod_source)"
                if (
                    cname in {"count", "find", "rfind", "index", "startswith", "endswith"}
                    and isinstance(sub.func, ast.Attribute)
                    and _expr_uses_prod_source(sub.func.value, *ctx)
                ):
                    if sub.args and isinstance(sub.args[0], ast.Constant) and isinstance(sub.args[0].value, str):
                        if _is_shebang_literal(sub.args[0].value):
                            continue
                        return sub.args[0].value[:90]
                    return f"prod_source.{cname}(...)"
    elif isinstance(stmt, ast.Call):
        cname = _ast_call_name(stmt)
        if cname == "assertIn" and len(stmt.args) >= 2 and _expr_uses_prod_source(stmt.args[1], *ctx):
            if isinstance(stmt.args[0], ast.Constant) and isinstance(stmt.args[0].value, str):
                if _is_shebang_literal(stmt.args[0].value):
                    return None
                return stmt.args[0].value[:90]
            return f"{cname}(<expr>, prod_source)"
        if cname == "assertRegex" and len(stmt.args) >= 2 and _expr_uses_prod_source(stmt.args[0], *ctx):
            if isinstance(stmt.args[1], ast.Constant) and isinstance(stmt.args[1].value, str):
                if _is_shebang_literal(stmt.args[1].value):
                    return None
                return stmt.args[1].value[:90]
            return f"{cname}(prod_source, <regex>)"
    return None


def scan_test_file_for_source_grep(file_path: Path, rel_posix: str) -> dict[str, Any]:
    """AST-scan a Python test file (or block-scan a TS/JS spec file) for Source-Text Grep
    Verification Theater, resolving module-level and local path constants while strictly avoiding
    false positives on:
      - `ast.parse(...)` / `json.loads(...)` / `tokenize` structural analyzers,
      - negative architectural decoupling assertions (`ast.NotIn`, `assertNotIn`, `.not.toContain`),
      - Shebang (`#!/`) executable header checks,
      - temporary/archive/bak directories & synthetic test fixtures (`tmp_path`, `tempfile`, `mkdtemp`),
      - documentation/config assertions (`.md`, `.json`, `.yaml`, `.toml`).
    """
    try:
        src = file_path.read_text(encoding="utf-8", errors="replace")
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading {redact_text(str(file_path))}: {exc}") from exc
    except OSError:
        return {"test_funcs": 0, "pseudo_funcs": 0, "direct_read_asserts": 0, "markup_grep_asserts": 0, "examples": []}

    test_funcs = 0
    pseudo_funcs = 0
    direct_asserts = 0
    markup_asserts = 0
    examples: list[dict[str, Any]] = []

    if file_path.suffix == ".py":
        try:
            tree = ast.parse(src)
        except SyntaxError:
            return {"test_funcs": 0, "pseudo_funcs": 0, "direct_read_asserts": 0, "markup_grep_asserts": 0, "examples": []}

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

        for node in ast.walk(tree):
            if not (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test")):
                continue
            test_funcs += 1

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
                    cname = _ast_call_name(sub)
                    if cname in {"write_text", "write_bytes"} and isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Name):
                        written_vars.add(sub.func.value.id)
                    elif cname == "open" and len(sub.args) >= 2 and isinstance(sub.args[0], ast.Name):
                        if isinstance(sub.args[1], ast.Constant) and any(c in str(sub.args[1].value) for c in ("w", "a", "x")):
                            written_vars.add(sub.args[0].id)

            src_vars: set[str] = set()
            has_prod_read = any(
                isinstance(sub, ast.Call) and _resolve_prod_read_call(sub, env, temp_vars, self_temp_attrs, written_vars) is not None
                for sub in ast.walk(node)
            )
            if has_prod_read:
                for _ in range(3):
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.Assign):
                            if _expr_uses_prod_source(sub.value, src_vars, env, temp_vars, self_temp_attrs, written_vars):
                                if isinstance(sub.value, ast.Call) and _ast_call_name(sub.value) in _I5_STRUCTURAL_PARSERS:
                                    continue
                                for tgt in sub.targets:
                                    if isinstance(tgt, ast.Name):
                                        src_vars.add(tgt.id)
                        elif isinstance(sub, ast.With):
                            for item in sub.items:
                                if isinstance(item.optional_vars, ast.Name) and _expr_uses_prod_source(
                                    item.context_expr, src_vars, env, temp_vars, self_temp_attrs, written_vars
                                ):
                                    src_vars.add(item.optional_vars.id)

            parsed_structurally = any(
                isinstance(sub, ast.Call)
                and _ast_call_name(sub) in _I5_STRUCTURAL_PARSERS
                and any(_expr_uses_prod_source(a, src_vars, env, temp_vars, self_temp_attrs, written_vars) for a in sub.args)
                for sub in ast.walk(node)
            )
            if parsed_structurally:
                continue

            direct_lits: list[str] = []
            if has_prod_read:
                for sub in ast.walk(node):
                    if isinstance(sub, (ast.Assert, ast.Call)):
                        lit = _extract_source_grep_literal(sub, src_vars, env, temp_vars, self_temp_attrs, written_vars)
                        if lit is not None:
                            direct_lits.append(lit)

            if direct_lits:
                pseudo_funcs += 1
                direct_asserts += len(direct_lits)
                if len(examples) < 3:
                    examples.append(
                        {
                            "test_file": rel_posix,
                            "test_function": node.name,
                            "mode": "direct_prod_source_read",
                            "assertions_in_func": len(direct_lits),
                            "sample_literal": direct_lits[0],
                        }
                    )
                continue

            # Subspecies B: served UI/HTML/JS/SQL markup positive code-token grep assertions
            markup_lits: list[str] = []
            for sub in ast.walk(node):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Attribute)
                    and sub.func.attr in ("assertIn", "assertRegex")
                    and len(sub.args) >= 2
                ):
                    arg0 = sub.args[0]
                    if (
                        isinstance(arg0, ast.Constant)
                        and isinstance(arg0.value, str)
                        and not _is_shebang_literal(arg0.value)
                        and _CODE_LITERAL_RE.search(arg0.value)
                    ):
                        hay = (ast.get_source_segment(src, sub.args[1]) or "").strip()
                        if _MARKUP_HAYSTACK_RE.match(hay):
                            markup_lits.append(arg0.value[:90])
                elif (
                    isinstance(sub, ast.Assert)
                    and isinstance(sub.test, ast.Compare)
                    and any(isinstance(op, ast.In) for op in sub.test.ops)
                ):
                    left = sub.test.left
                    if (
                        isinstance(left, ast.Constant)
                        and isinstance(left.value, str)
                        and not _is_shebang_literal(left.value)
                        and _CODE_LITERAL_RE.search(left.value)
                    ):
                        hay = (ast.get_source_segment(src, sub.test.comparators[0]) or "").strip()
                        if _MARKUP_HAYSTACK_RE.match(hay):
                            markup_lits.append(left.value[:90])

            if markup_lits:
                pseudo_funcs += 1
                markup_asserts += len(markup_lits)
                if len(examples) < 3:
                    examples.append(
                        {
                            "test_file": rel_posix,
                            "test_function": node.name,
                            "mode": "served_markup_code_grep",
                            "assertions_in_func": len(markup_lits),
                            "sample_literal": markup_lits[0],
                        }
                    )
    else:
        it_matches = list(re.finditer(r"\b(?:it|test)\s*\(\s*['\"`]([^'\"`]+)['\"`]", src))
        test_funcs += len(it_matches)
        if ("readFileSync(" in src or "readFile(" in src) and "ast" not in src.lower():
            for idx_it, m_it in enumerate(it_matches):
                b_start = m_it.end()
                b_end = it_matches[idx_it + 1].start() if idx_it + 1 < len(it_matches) else len(src)
                blk = src[b_start:b_end]
                if ("readFileSync(" in blk or "readFile(" in blk) and "mkdtemp" not in blk and "tmpdir" not in blk:
                    lits = []
                    for m in re.finditer(
                        r"([^\n;]{0,40}?)(?:toContain|toMatch|startsWith|includes)\(\s*['\"`/]([^'\"`\n]{4,})['\"`/]\s*\)",
                        blk,
                    ):
                        prefix_ctx = m.group(1)
                        cand_lit = m.group(2)
                        if ".not." in prefix_ctx or "!" in prefix_ctx or _is_shebang_literal(cand_lit):
                            continue
                        if _CODE_LITERAL_RE.search(cand_lit):
                            lits.append(cand_lit[:90])
                    if lits:
                        pseudo_funcs += 1
                        direct_asserts += len(lits)
                        if len(examples) < 3:
                            examples.append(
                                {
                                    "test_file": rel_posix,
                                    "test_function": m_it.group(1)[:60],
                                    "mode": "direct_prod_source_read",
                                    "assertions_in_func": len(lits),
                                    "sample_literal": lits[0],
                                }
                            )

    return {
        "test_funcs": test_funcs,
        "pseudo_funcs": pseudo_funcs,
        "direct_read_asserts": direct_asserts,
        "markup_grep_asserts": markup_asserts,
        "examples": examples,
    }


def _scan_one_cohort_repo(
    row: dict[str, Any],
    home: Path,
    agent_floor_ts: int,
    canonical_family: str = "",
    cutoff_ts: int | None = None,
) -> dict[str, Any]:
    repo_id = str(row["repo_id"])
    repo_name = str(row["repo_name"])
    canon_pid, stratum, ctype_resolved, is_primary = canonical_project_info(row)

    path = resolve_physical_path(str(row["display_path"]), home=home, repo_id=repo_id)
    is_self = (
        (stratum == "study_self")
        or (repo_name == SELF_REPO_NAME)
        or (home == Path.home() and os.path.normpath(str(path)) == SELF_PHYSICAL_ROOT)
    )
    try:
        exists = path.exists()
        if exists and path.is_dir():
            os.scandir(path).close()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied scanning repo {repo_id}: {exc}") from exc

    if not exists:
        return {
            "repo_id": repo_id,
            "repo_name": repo_name,
            "canonical_project_id": canon_pid,
            "project_stratum": stratum,
            "is_primary_engineering_project": is_primary,
            "canonical_family": canonical_family or canon_pid,
            "cohort_type": str(row.get("cohort_type") or ""),
            "is_self": is_self,
            "exists": False,
        }

    # 1. Fast os.scandir walk (depth <= 5): relative-path maps for path-union deduplication
    shadow_map: dict[str, dict[str, Any]] = {}
    code_sibling_map: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    logical_files_meta: dict[str, tuple[bool, int, int]] = {}  # rel_posix -> (is_code, bytes, code_loc)
    test_files: list[tuple[Path, str]] = []

    def _walk_scandir(cur_dir: Path, rel_parts: tuple[str, ...]) -> None:
        if len(rel_parts) > 5:
            return
        try:
            entries = sorted(os.scandir(cur_dir), key=lambda e: e.name)
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied scanning dir in {repo_id}: {exc}") from exc
        except OSError:
            return

        subdirs: list[tuple[Path, tuple[str, ...]]] = []
        rel_dir_posix = "/".join(rel_parts)
        is_bulk_mirror = any(seg.lower() in {"osv", "osvdb"} for seg in rel_parts)

        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    d = entry.name
                    if _should_skip_scan_dir(d):
                        continue
                    if len(rel_parts) <= 4 and (Path(entry.path) / ".git").exists():
                        continue
                    subdirs.append((Path(entry.path), (*rel_parts, d)))
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied scanning repo entry {entry.path}: {exc}") from exc
            except OSError:
                continue

            fn = entry.name
            fp = Path(entry.path)
            ext = fp.suffix.lower()
            rel_posix = f"{rel_dir_posix}/{fn}" if rel_dir_posix else fn

            if _TEST_FILENAME_RE.match(fn):
                test_files.append((fp, rel_posix))

            if is_self:
                continue

            is_code = ext in _CODE_SCRIPT_EXTS
            f_bytes = 0
            f_loc = 0
            if is_code or not is_bulk_mirror:
                try:
                    f_bytes = entry.stat(follow_symlinks=False).st_size
                except PermissionError as exc:
                    raise SandboxBlockedError(f"Permission denied stating repo file {fp}: {exc}") from exc
                except OSError:
                    f_bytes = 0
                if is_code and 0 < f_bytes <= 2_000_000:
                    try:
                        raw_b = fp.read_bytes()
                        f_loc = raw_b.count(b"\n") + (1 if raw_b and not raw_b.endswith(b"\n") else 0)
                    except PermissionError as exc:
                        raise SandboxBlockedError(f"Permission denied reading repo file {fp}: {exc}") from exc
                    except OSError:
                        f_loc = 0
            if not is_bulk_mirror:
                logical_files_meta[rel_posix] = (is_code, f_bytes, f_loc)

            is_d_audit = bool(_RE_D_AUDIT_SCRIPT.match(fn))
            is_bak = _is_backup_or_copy_file(fp)
            is_vnum = is_code and bool(_RE_CODE_VNUM.search(fp.stem))
            is_dated = (
                (is_code or ext in {".md", ".json", ".tsv", ".csv"})
                and bool(_RE_DATE_STAMP.search(fp.stem))
                and not any(seg.lower() in _CHRONO_DOC_DIRS for seg in rel_parts)
            )
            if is_d_audit or is_bak or is_vnum or is_dated:
                shadow_map[rel_posix] = {
                    "is_code": is_code,
                    "is_d_audit": is_d_audit,
                    "is_bak": is_bak,
                    "is_vnum": is_vnum,
                    "is_dated": is_dated,
                }

            if is_code:
                base_stem = re.sub(
                    r"(?:[._-]v\d+[a-z]?|[._-](?:bak|backup|old|copy|new|orig)|_202\d{5}|副本)+$",
                    "",
                    fp.stem,
                    flags=re.IGNORECASE,
                )
                if base_stem:
                    code_sibling_map[(rel_dir_posix, base_stem.lower(), ext)].add(fn)

        for sd_path, sd_parts in subdirs:
            _walk_scandir(sd_path, sd_parts)

    _walk_scandir(path, ())

    # 2. AST / spec scan for Source-Text Grep Pseudo-Tests (I5) keyed by rel_posix
    test_scan_map: dict[str, dict[str, Any]] = {}
    for tf_path, rel_posix in test_files:
        test_scan_map[rel_posix] = scan_test_file_for_source_grep(tf_path, rel_posix)

    # 3. Git tracked files, dirty porcelain map, and raw commits (with body %B for agent trailers)
    has_git = (path / ".git").exists()
    git_tracked_paths: set[str] = set()
    dirty_map: dict[str, str] = {}  # rel_posix -> 2-char status code
    authors_harvested: list[str] = []
    raw_commits_map: dict[str, dict[str, Any]] = {}

    if has_git and not is_self:
        ls_out = _run_git_ro(path, ["ls-files", "-z"])
        if ls_out:
            for item in ls_out.split("\x00"):
                if item:
                    git_tracked_paths.add(item)

        st_out = _run_git_ro(path, ["status", "--porcelain=v1", "--untracked-files=normal"])
        if st_out is not None:
            for ln in st_out.splitlines():
                if len(ln) < 4 or not ln.strip():
                    continue
                code = ln[:2]
                rel_p = ln[3:].strip().strip('"')
                if " -> " in rel_p:
                    rel_p = rel_p.split(" -> ", 1)[1].strip().strip('"')
                dirty_map[rel_p] = code

        if _run_git_ro(path, ["rev-parse", "--verify", "-q", "HEAD"]) is not None:
            log_out = _run_git_ro(
                path,
                ["log", "HEAD", "--numstat", "--no-renames", "--no-color", f"--format={_GIT_LOG_FMT}"],
            ) or ""
            for chunk in log_out.split("\x1e"):
                if not chunk.strip():
                    continue
                hdr, _, nstat = chunk.partition("\x1d")
                parts = hdr.split("\x1f")
                if len(parts) < 6:
                    continue
                sha, ts_s, parents, an, ae, subj = parts[:6]
                body = parts[6] if len(parts) >= 7 else ""
                authors_harvested.extend([an, ae.split("@")[0]])
                ts_i = int(ts_s) if ts_s.strip().isdigit() else 0
                if cutoff_ts is not None and ts_i > cutoff_ts:
                    continue
                touched = [
                    cols[2]
                    for ln in nstat.strip("\n").splitlines()
                    if len(cols := ln.split("\t")) == 3
                ]
                sha_clean = sha.strip()
                raw_commits_map[sha_clean] = {
                    "sha": sha_clean,
                    "ts": ts_i,
                    "n_parents": len(parents.split()),
                    "subject": subj.strip(),
                    "has_agent_trailer": bool(_AGENT_TRAILER_RE.search(body)),
                    "touched": touched,
                }

    # Physical row summary (also used directly for Meta-G04 self-dogfooding check)
    total_t_funcs = sum(v["test_funcs"] for v in test_scan_map.values())
    pseudo_t_files = [rp for rp, v in test_scan_map.items() if v["pseudo_funcs"] > 0]
    pseudo_t_funcs = sum(v["pseudo_funcs"] for v in test_scan_map.values())
    direct_asserts = sum(v["direct_read_asserts"] for v in test_scan_map.values())
    markup_asserts = sum(v["markup_grep_asserts"] for v in test_scan_map.values())

    return {
        "repo_id": repo_id,
        "repo_name": repo_name,
        "canonical_project_id": canon_pid,
        "project_stratum": stratum,
        "is_primary_engineering_project": is_primary,
        "canonical_family": canonical_family or canon_pid,
        "cohort_type": str(row.get("cohort_type") or ""),
        "is_self": is_self,
        "exists": True,
        "has_git": has_git,
        "test_files": len(test_scan_map),
        "test_funcs": total_t_funcs,
        "pseudo_test_files": len(pseudo_t_files),
        "pseudo_test_funcs": pseudo_t_funcs,
        "pseudo_asserts_total": direct_asserts + markup_asserts,
        "pseudo_asserts_direct_read": direct_asserts,
        "pseudo_asserts_markup_grep": markup_asserts,
        "_shadow_map": shadow_map,
        "_code_sibling_map": {k: set(v) for k, v in code_sibling_map.items()},
        "_logical_files_meta": logical_files_meta,
        "_test_scan_map": test_scan_map,
        "_git_tracked_paths": git_tracked_paths,
        "_dirty_map": dirty_map,
        "_raw_commits_map": raw_commits_map,
        "_authors": authors_harvested,
    }


def aggregate_canonical_projects(
    physical_rows: list[dict[str, Any]],
    earliest_trace_ts_by_canon: dict[str, int],
    agent_floor_ts: int,
) -> list[dict[str, Any]]:
    """Aggregate 45 physical directory scans into canonical project units by relative-path union
    (`Mix-M04A + Mix-M04B -> Mix-M04`, `Clone-C02..C10 -> Clone-C00`, `Proto-P03+P04 -> Proto-P03`),
    applying unified per-project `era_start = min(earliest_trace_ts, earliest_agent_trailer_commit_ts)`
    (fallback `agent_floor_ts`).
    """
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in physical_rows:
        if not r.get("exists"):
            continue
        grouped[str(r["canonical_project_id"])].append(r)

    canonical_rows: list[dict[str, Any]] = []
    for cid in sorted(grouped):
        members = grouped[cid]
        first = members[0]
        is_self = any(bool(m.get("is_self")) for m in members)
        stratum = str(first.get("project_stratum") or "primary_engineering")
        is_primary = any(bool(m.get("is_primary_engineering_project")) for m in members)
        cohort_types = {str(m.get("cohort_type") or "") for m in members}
        if "mixed_agent" in cohort_types or "mixed" in cohort_types:
            cohort_type = "mixed_agent"
        elif "single_agent" in cohort_types:
            cohort_type = "single_agent"
        else:
            cohort_type = str(first.get("cohort_type") or "")

        # 1. Union shadow artifacts, logical files, code sibling groups, and test files by rel_posix
        shadow_union: dict[str, dict[str, Any]] = {}
        sibling_union: dict[tuple[str, str, str], set[str]] = defaultdict(set)
        logical_union: dict[str, tuple[bool, int, int]] = {}
        test_union: dict[str, dict[str, Any]] = {}
        git_tracked_union: set[str] = set()
        dirty_union: dict[str, str] = {}
        commits_union: dict[str, dict[str, Any]] = {}
        has_git = any(bool(m.get("has_git")) for m in members)

        for m in members:
            for rp, sinfo in (m.get("_shadow_map") or {}).items():
                shadow_union.setdefault(rp, sinfo)
            for gk, fset in (m.get("_code_sibling_map") or {}).items():
                sibling_union[gk] |= fset
            for rp, lmeta in (m.get("_logical_files_meta") or {}).items():
                if rp not in logical_union or lmeta[1] > logical_union[rp][1]:
                    logical_union[rp] = lmeta
            for rp, tres in (m.get("_test_scan_map") or {}).items():
                test_union.setdefault(rp, tres)
            git_tracked_union |= set(m.get("_git_tracked_paths") or ())
            for rp, st_code in (m.get("_dirty_map") or {}).items():
                dirty_union.setdefault(rp, st_code)
            for sha, cobj in (m.get("_raw_commits_map") or {}).items():
                commits_union.setdefault(sha, cobj)

        # Shadow metrics on deduplicated path union
        d_audit = sum(1 for v in shadow_union.values() if v["is_d_audit"])
        bak_copy = sum(1 for v in shadow_union.values() if v["is_bak"])
        code_vnum = sum(1 for v in shadow_union.values() if v["is_vnum"])
        date_stamped = sum(1 for v in shadow_union.values() if v["is_dated"])
        unique_shadow_files = len(shadow_union)
        unique_shadow_code = sum(1 for v in shadow_union.values() if v["is_code"])
        unique_shadow_data_doc = unique_shadow_files - unique_shadow_code
        sibling_clusters = sum(1 for fset in sibling_union.values() if len(fset) >= 2)
        all_logical_dirs = {str(Path(rp).parent) for rp in logical_union} | {str(Path(rp).parent) for rp in shadow_union}
        shadow_by_dir: dict[str, int] = {d_k: 0 for d_k in sorted(all_logical_dirs)}
        for rp in shadow_union:
            d_parent = str(Path(rp).parent)
            shadow_by_dir[d_parent] = shadow_by_dir.get(d_parent, 0) + 1
        anon_shadow_samples = [
            _anonymize_shadow_sample(rp, idx + 1)
            for idx, rp in enumerate(sorted(shadow_union)[:4])
        ]

        # Logical untracked / uncommitted surviving file, byte, and code-LOC mass
        untracked_or_dirty_files = 0
        untracked_or_dirty_code_files = 0
        untracked_or_dirty_bytes = 0
        untracked_or_dirty_code_loc = 0
        pure_untracked_files = 0
        pure_untracked_code_files = 0
        pure_untracked_bytes = 0
        pure_untracked_code_loc = 0

        for rp, (is_code, f_bytes, f_loc) in logical_union.items():
            in_git = has_git and (rp in git_tracked_union)
            is_dirty_mod = rp in dirty_union and dirty_union[rp] != "??"
            if not in_git:
                pure_untracked_files += 1
                pure_untracked_bytes += f_bytes
                if is_code:
                    pure_untracked_code_files += 1
                    pure_untracked_code_loc += f_loc
            if (not in_git) or is_dirty_mod:
                untracked_or_dirty_files += 1
                untracked_or_dirty_bytes += f_bytes
                if is_code:
                    untracked_or_dirty_code_files += 1
                    untracked_or_dirty_code_loc += f_loc

        # Dirty porcelain counts on deduplicated relative paths
        dirty_total = len(dirty_union)
        dirty_untracked = sum(1 for c in dirty_union.values() if c == "??")
        dirty_modified = sum(1 for c in dirty_union.values() if c != "??" and len(c) >= 2 and c[1] in "MD")
        dirty_staged = sum(1 for c in dirty_union.values() if c != "??" and len(c) >= 1 and c[0] in "MADRC")

        # Unified per-project era_start & automated-cron commit exclusion
        raw_commits = sorted(commits_union.values(), key=lambda x: x["ts"], reverse=True)
        auto_shas = {c["sha"] for c in raw_commits if _AUTOMATED_SUBJECT_RE.match(c["subject"])}
        skel_counts = Counter(re.sub(r"\d+", "#", c["subject"].lower()) for c in raw_commits)
        for sk, cnt in skel_counts.items():
            if "#" in sk and cnt >= 20 and cnt / max(1, len(raw_commits)) >= 0.3 and not _CONV_SUBJECT_RE.match(sk):
                auto_shas |= {c["sha"] for c in raw_commits if re.sub(r"\d+", "#", c["subject"].lower()) == sk}
        automated_excluded = len(auto_shas)
        dev_non_merge = [c for c in raw_commits if c["sha"] not in auto_shas and c["n_parents"] <= 1]
        non_merge_dev = len(dev_non_merge)

        trailer_candidates = [
            c["ts"] for c in dev_non_merge if c.get("has_agent_trailer") and c["ts"] >= agent_floor_ts
        ]
        earliest_trailer_ts = min(trailer_candidates) if trailer_candidates else None
        trace_ts_raw = earliest_trace_ts_by_canon.get(cid)
        earliest_trace_ts = max(agent_floor_ts, trace_ts_raw) if trace_ts_raw else None
        era_candidates = [t for t in (earliest_trace_ts, earliest_trailer_ts) if t is not None]
        era_start_ts = min(era_candidates) if era_candidates else agent_floor_ts
        agent_era_dev = sum(1 for c in dev_non_merge if c["ts"] >= era_start_ts)

        # Test & pseudo-assertion metrics on deduplicated test_union
        total_t_funcs = sum(v["test_funcs"] for v in test_union.values())
        pseudo_t_files = sorted(rp for rp, v in test_union.items() if v["pseudo_funcs"] > 0)
        pseudo_t_funcs = sum(v["pseudo_funcs"] for v in test_union.values())
        direct_asserts = sum(v["direct_read_asserts"] for v in test_union.values())
        markup_asserts = sum(v["markup_grep_asserts"] for v in test_union.values())
        pseudo_asserts_by_file = {
            rp: int(v["direct_read_asserts"] + v["markup_grep_asserts"])
            for rp, v in test_union.items()
        }
        raw_i5_examples: list[dict[str, Any]] = []
        for rp in pseudo_t_files:
            for ex in test_union[rp]["examples"]:
                if len(raw_i5_examples) < 3:
                    raw_i5_examples.append(ex)
        anon_i5_examples = [_anonymize_i5_example(ex, idx + 1) for idx, ex in enumerate(raw_i5_examples)]

        pseudo_set = set(pseudo_t_files)
        fix_commits_total = 0
        fix_commits_touching_pseudo = 0
        for c in dev_non_merge:
            if _FIX_SUBJECT_RE.match(c["subject"]):
                fix_commits_total += 1
                if pseudo_set and any(tp in pseudo_set for tp in c["touched"]):
                    fix_commits_touching_pseudo += 1

        canonical_rows.append(
            {
                "repo_id": cid,
                "canonical_project_id": cid,
                "member_repo_ids": sorted(str(m["repo_id"]) for m in members),
                "physical_dirs_merged": len(members),
                "repo_name": cid,
                "project_stratum": stratum,
                "is_primary_engineering_project": is_primary,
                "canonical_family": cid,
                "cohort_type": cohort_type,
                "is_self": is_self,
                "exists": True,
                "has_git": has_git,
                "era_start_ts": era_start_ts,
                "era_start_utc": datetime.fromtimestamp(era_start_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "non_merge_dev_commits": non_merge_dev,
                "agent_era_dev_commits": agent_era_dev,
                "automated_commits_excluded": automated_excluded,
                "dirty_total": dirty_total,
                "dirty_untracked": dirty_untracked,
                "dirty_modified": dirty_modified,
                "dirty_staged": dirty_staged,
                "logical_files_total": len(logical_union),
                "logical_code_files_total": sum(1 for ic, _, _ in logical_union.values() if ic),
                "vcs_untracked_files": pure_untracked_files,
                "vcs_untracked_code_files": pure_untracked_code_files,
                "vcs_untracked_bytes": pure_untracked_bytes,
                "vcs_untracked_code_loc": pure_untracked_code_loc,
                "vcs_uncommitted_or_untracked_files": untracked_or_dirty_files,
                "vcs_uncommitted_or_untracked_code_files": untracked_or_dirty_code_files,
                "vcs_uncommitted_or_untracked_bytes": untracked_or_dirty_bytes,
                "vcs_uncommitted_or_untracked_code_loc": untracked_or_dirty_code_loc,
                "shadow_code_vnum": code_vnum,
                "shadow_bak_copy": bak_copy,
                "shadow_date_stamped": date_stamped,
                "shadow_d_audit_scripts": d_audit,
                "shadow_unique_code_files": unique_shadow_code,
                "shadow_unique_data_or_doc_files": unique_shadow_data_doc,
                "shadow_tag_sum_with_overlap": code_vnum + bak_copy + date_stamped + d_audit,
                "shadow_total": unique_shadow_files,
                "shadow_sibling_clusters": sibling_clusters,
                "shadow_examples": anon_shadow_samples,
                "_shadow_by_dir": dict(shadow_by_dir),
                "test_files": len(test_union),
                "test_funcs": total_t_funcs,
                "pseudo_test_files": len(pseudo_t_files),
                "pseudo_test_funcs": pseudo_t_funcs,
                "pseudo_asserts_total": direct_asserts + markup_asserts,
                "pseudo_asserts_direct_read": direct_asserts,
                "pseudo_asserts_markup_grep": markup_asserts,
                "_pseudo_asserts_by_file": pseudo_asserts_by_file,
                "fix_commits_total": fix_commits_total,
                "fix_commits_touching_pseudo_tests": fix_commits_touching_pseudo,
                "i5_examples": anon_i5_examples,
            }
        )
    return canonical_rows


# --------------------------------------------------------------------------------------
# Insight Synthesizers (I1 .. I5)
# --------------------------------------------------------------------------------------


def synthesize_i1_dark_matter(
    canonical_rows: list[dict[str, Any]],
    trace_data: dict[str, Any],
    clone_parent: Path | None,
) -> dict[str, Any]:
    """Synthesize Insight I1: Sub-Commit Dark Matter, ACI vs VCS Mass Split & Broken-Windows Contagion
    across the `N = 28` canonical primary engineering projects (separating `Meta-G*` and `Proto-P*` strata).
    """
    existing = [r for r in canonical_rows if r.get("exists")]
    primary = [
        r for r in existing if r.get("is_primary_engineering_project") and not r.get("is_self")
    ]
    # Fallback for synthetic unit-test fixtures without stratum tags
    if not primary:
        primary = [r for r in existing if not r.get("is_self")]

    strata_breakdown: dict[str, dict[str, Any]] = {}
    for st in ("primary_engineering", "meta_governance", "auxiliary_config_proto", "study_self"):
        s_rows = [r for r in existing if r.get("project_stratum") == st]
        if s_rows:
            strata_breakdown[st] = {
                "canonical_projects_n": len(s_rows),
                "physical_dirs_n": sum(int(r.get("physical_dirs_merged", 1)) for r in s_rows),
                "with_git_n": sum(1 for r in s_rows if r["has_git"]),
                "without_git_n": sum(1 for r in s_rows if not r["has_git"]),
                "agent_era_dev_commits": sum(int(r["agent_era_dev_commits"]) for r in s_rows),
                "dirty_entries_total": sum(int(r["dirty_total"]) for r in s_rows),
                "shadow_artifacts_total": sum(int(r["shadow_total"]) for r in s_rows),
            }

    n_primary = len(primary)
    with_git_repos = sum(1 for r in primary if r["has_git"])
    no_git_repos = sum(1 for r in primary if not r["has_git"])
    zero_era_commit_repos = sum(1 for r in primary if r["agent_era_dev_commits"] == 0)
    surviving_era_commits = sum(r["agent_era_dev_commits"] for r in primary)
    surviving_full_commits = sum(r["non_merge_dev_commits"] for r in primary)
    automated_excluded = sum(r["automated_commits_excluded"] for r in primary)

    mut = trace_data["mutations"]
    conservative_corpus_muts = (
        mut["claude_code"]["total"]
        + mut["codex"]["apply_patch_total"]
        + mut["cursor"]["total"]
        + mut["antigravity"]["workspace_total"]
    )
    full_corpus_muts = (
        mut["claude_code"]["total"]
        + mut["codex"]["apply_patch_total"]
        + mut["codex"]["file_change_items_total"]
        + mut["cursor"]["total"]
        + mut["antigravity"]["workspace_total"]
    )
    conservative_cohort_muts = (
        mut["claude_code"]["cohort_matched"]
        + mut["codex"]["apply_patch_cohort_matched"]
        + mut["cursor"]["cohort_proportional_estimate"]
        + mut["antigravity"]["cohort_matched"]
    )
    full_cohort_muts = (
        mut["claude_code"]["cohort_matched"]
        + mut["codex"]["apply_patch_cohort_matched"]
        + mut["codex"]["file_change_items_cohort_matched"]
        + mut["cursor"]["cohort_proportional_estimate"]
        + mut["antigravity"]["cohort_matched"]
    )

    # Physical folder cloning check (`Clone-C*` + merged sibling physical directories)
    clone_c_folders = 0
    clone_cfg = load_local_env_map().get("clone_family") or {}
    raw_clone_prefix = str(clone_cfg.get("raw_prefix") or "Clone-C")
    if clone_parent and clone_parent.exists():
        try:
            clone_c_folders = sum(
                1
                for p in clone_parent.iterdir()
                if p.is_dir()
                and (
                    p.name.startswith(raw_clone_prefix)
                    or (p.name.startswith("Clone-C") and p.name != "Clone-C00")
                )
            )
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied listing clone_parent: {exc}") from exc
    duplicated_repo_copies = {
        r["canonical_project_id"]: int(r.get("physical_dirs_merged", 1))
        for r in primary
        if int(r.get("physical_dirs_merged", 1)) >= 2
    }

    # Aggregate physical repo_id session/mutation/never-thread counts onto canonical_project_id
    raw_session_counts: Counter[str] = Counter()
    for key in ("claude_root_sessions", "codex_root_sessions", "cursor_sessions", "agy_root_sessions"):
        for s in trace_data[key]:
            if s.get("repo_id"):
                raw_session_counts[str(s["repo_id"])] += 1

    raw_repo_mut_map: dict[str, int] = trace_data.get("repo_mutations_by_rid") or {}
    raw_never_thr_map: dict[str, int] = trace_data.get("codex_never_threads_by_rid") or {}

    session_counts_by_cid: dict[str, int] = {}
    repo_mut_by_cid: dict[str, int] = {}
    never_thr_by_cid: dict[str, int] = {}
    for r in primary:
        cid = str(r["canonical_project_id"])
        m_ids = r.get("member_repo_ids") or [cid]
        session_counts_by_cid[cid] = sum(raw_session_counts.get(mid, 0) for mid in m_ids)
        repo_mut_by_cid[cid] = sum(raw_repo_mut_map.get(mid, 0) for mid in m_ids)
        never_thr_by_cid[cid] = sum(raw_never_thr_map.get(mid, 0) for mid in m_ids)

    primary_28_matched_muts = sum(repo_mut_by_cid.values())

    active_trace_burdens = [
        float(r["dirty_total"] + r["shadow_total"])
        for r in primary
        if session_counts_by_cid[r["canonical_project_id"]] >= 5
    ]
    light_trace_burdens = [
        float(r["dirty_total"] + r["shadow_total"])
        for r in primary
        if session_counts_by_cid[r["canonical_project_id"]] < 5
    ]
    mut_active_burdens = [
        float(r["dirty_total"] + r["shadow_total"])
        for r in primary
        if (repo_mut_by_cid[r["canonical_project_id"]] + never_thr_by_cid[r["canonical_project_id"]]) > 0
    ]
    mut_zero_burdens = [
        float(r["dirty_total"] + r["shadow_total"])
        for r in primary
        if (repo_mut_by_cid[r["canonical_project_id"]] + never_thr_by_cid[r["canonical_project_id"]]) == 0
    ]

    high_vs_low_test = {
        **two_sample_permutation_test(active_trace_burdens, light_trace_burdens),
        "n_clusters": n_primary,
        "exploratory_non_significant": True,
    }
    mut_active_test = {
        **two_sample_permutation_test(mut_active_burdens, mut_zero_burdens),
        "n_clusters": n_primary,
        "exploratory_non_significant": True,
    }
    spearman_mut_vs_burden = {
        **spearman_rank_permutation_test(
            [float(repo_mut_by_cid[r["canonical_project_id"]] + never_thr_by_cid[r["canonical_project_id"]]) for r in primary],
            [float(r["dirty_total"] + r["shadow_total"]) for r in primary],
        ),
        "n_clusters": n_primary,
    }
    spearman_mut_vs_burden["exploratory_non_significant"] = bool(
        (spearman_mut_vs_burden.get("permutation_p") or 1.0) >= 0.05
    )
    spearman_never_vs_burden = {
        **spearman_rank_permutation_test(
            [float(never_thr_by_cid[r["canonical_project_id"]]) for r in primary],
            [float(r["dirty_total"] + r["shadow_total"]) for r in primary],
        ),
        "n_clusters": n_primary,
    }
    spearman_never_vs_burden["exploratory_non_significant"] = bool(
        (spearman_never_vs_burden.get("permutation_p") or 1.0) >= 0.05
    )

    # Empirical Broken-Windows Self-Exciting Contagion Odds (Clause 4 & AI-W0-02: retain v == 0 clean dirs!)
    shadow_counts_primary = [int(r["shadow_total"]) for r in primary]
    shadow_code_counts_primary = [int(r["shadow_unique_code_files"]) for r in primary]
    all_dir_shadow_counts: list[int] = []
    for r in primary:
        all_dir_shadow_counts.extend(int(v) for v in (r.get("_shadow_by_dir") or {}).values())

    broken_windows_i1 = {
        "project_level_shadow_artifacts": broken_windows_contagion_odds(shadow_counts_primary, unit_label="canonical_project"),
        "project_level_shadow_code_files": broken_windows_contagion_odds(shadow_code_counts_primary, unit_label="canonical_project"),
        "across_all_scanned_directories": broken_windows_contagion_odds(all_dir_shadow_counts, unit_label="logical_directory_incl_zero"),
        "within_affected_directory_conditional_clustering": broken_windows_contagion_odds(all_dir_shadow_counts, unit_label="logical_directory_incl_zero"),
    }

    # Surviving VCS-untracked & uncommitted physical artifact mass vs ACI micro-edit tool calls
    untracked_files_tot = sum(int(r.get("vcs_untracked_files", 0)) for r in primary)
    untracked_code_files_tot = sum(int(r.get("vcs_untracked_code_files", 0)) for r in primary)
    untracked_bytes_tot = sum(int(r.get("vcs_untracked_bytes", 0)) for r in primary)
    untracked_code_loc_tot = sum(int(r.get("vcs_untracked_code_loc", 0)) for r in primary)
    uncommitted_files_tot = sum(int(r.get("vcs_uncommitted_or_untracked_files", 0)) for r in primary)
    uncommitted_code_files_tot = sum(int(r.get("vcs_uncommitted_or_untracked_code_files", 0)) for r in primary)
    uncommitted_bytes_tot = sum(int(r.get("vcs_uncommitted_or_untracked_bytes", 0)) for r in primary)
    uncommitted_code_loc_tot = sum(int(r.get("vcs_uncommitted_or_untracked_code_loc", 0)) for r in primary)
    logical_files_tot = sum(int(r.get("logical_files_total", 0)) for r in primary)
    logical_code_files_tot = sum(int(r.get("logical_code_files_total", 0)) for r in primary)

    top_dark_matter = [
        {
            "repo_id": r["canonical_project_id"],
            "member_repo_ids": r.get("member_repo_ids", [r["canonical_project_id"]]),
            "era_start_utc": r.get("era_start_utc"),
            "agent_era_dev_commits": r["agent_era_dev_commits"],
            "automated_commits_excluded": r["automated_commits_excluded"],
            "dirty_entries": r["dirty_total"],
            "vcs_uncommitted_or_untracked_code_files": r.get("vcs_uncommitted_or_untracked_code_files", 0),
            "vcs_uncommitted_or_untracked_code_loc": r.get("vcs_uncommitted_or_untracked_code_loc", 0),
            "shadow_artifacts": r["shadow_total"],
            "shadow_breakdown": {
                "unique_code_files": r["shadow_unique_code_files"],
                "unique_data_or_doc_files": r["shadow_unique_data_or_doc_files"],
                "code_vnum_tag": r["shadow_code_vnum"],
                "bak_copy_tag": r["shadow_bak_copy"],
                "date_stamped_tag": r["shadow_date_stamped"],
                "d_audit_scripts_tag": r["shadow_d_audit_scripts"],
                "sibling_clusters": r["shadow_sibling_clusters"],
            },
            "samples": r["shadow_examples"][:3],
        }
        for r in sorted(primary, key=lambda x: x["dirty_total"] + x["shadow_total"], reverse=True)[:8]
    ]

    return {
        "canonical_deduplication_unit": "primary_engineering_projects_path_union",
        "cohort_repos_evaluated": n_primary,
        "canonical_primary_projects_n": n_primary,
        "repos_with_git": with_git_repos,
        "repos_without_git": no_git_repos,
        "repos_with_zero_agent_era_dev_commits": zero_era_commit_repos,
        "zero_agent_era_commit_repo_share": _ratio(zero_era_commit_repos, n_primary),
        "strata_breakdown": strata_breakdown,
        "surviving_commits": {
            "era_start_definition": "min(earliest_repo_agent_trace_ts, earliest_agent_trailer_commit_ts) else global_agent_floor_ts",
            "agent_era_non_merge_dev_commits": surviving_era_commits,
            "full_history_non_merge_dev_commits": surviving_full_commits,
            "automated_cron_commits_excluded": automated_excluded,
        },
        "file_mutations_vs_commits": {
            "granularity_disclaimer": (
                "Tool-call mutation counts measure ACI micro-edit invocations (Edit/Write/apply_patch/FileChange), "
                "which naturally exceed VCS commits due to iterative within-file editing; see "
                "aci_granularity_vs_vcs_untracked_mass for deduplicated surviving untracked/uncommitted file & LOC mass."
            ),
            "by_family": mut,
            "corpus_wide_conservative_tool_calls": conservative_corpus_muts,
            "corpus_wide_full_with_codex_file_changes": full_corpus_muts,
            "cohort_matched_conservative_tool_calls": conservative_cohort_muts,
            "cohort_matched_full_with_codex_file_changes": full_cohort_muts,
            "primary_28_matched_tool_mutations": primary_28_matched_muts,
            "ratio_corpus_conservative_per_agent_era_commit": _ratio(conservative_corpus_muts, surviving_era_commits, 2),
            "ratio_corpus_full_per_agent_era_commit": _ratio(full_corpus_muts, surviving_era_commits, 2),
            "ratio_cohort_matched_conservative_per_agent_era_commit": _ratio(
                conservative_cohort_muts, surviving_era_commits, 2
            ),
            "ratio_cohort_matched_full_per_agent_era_commit": _ratio(full_cohort_muts, surviving_era_commits, 2),
            "ratio_primary_28_matched_per_agent_era_commit": _ratio(primary_28_matched_muts, surviving_era_commits, 2),
        },
        "aci_granularity_vs_vcs_untracked_mass": {
            "aci_micro_edit_tool_invocations": {
                "corpus_wide_conservative": conservative_corpus_muts,
                "corpus_wide_full": full_corpus_muts,
                "primary_28_repo_matched": primary_28_matched_muts,
            },
            "surviving_vcs_untracked_and_uncommitted_mass_primary_28": {
                "logical_files_scanned_excl_bulk_mirrors": logical_files_tot,
                "logical_code_files_scanned": logical_code_files_tot,
                "vcs_untracked_logical_files": untracked_files_tot,
                "vcs_untracked_code_files": untracked_code_files_tot,
                "vcs_untracked_bytes": untracked_bytes_tot,
                "vcs_untracked_mib": round(untracked_bytes_tot / (1024.0 * 1024.0), 2),
                "vcs_untracked_code_loc": untracked_code_loc_tot,
                "vcs_uncommitted_or_untracked_logical_files": uncommitted_files_tot,
                "vcs_uncommitted_or_untracked_code_files": uncommitted_code_files_tot,
                "vcs_uncommitted_or_untracked_bytes": uncommitted_bytes_tot,
                "vcs_uncommitted_or_untracked_mib": round(uncommitted_bytes_tot / (1024.0 * 1024.0), 2),
                "vcs_uncommitted_or_untracked_code_loc": uncommitted_code_loc_tot,
                "uncommitted_code_file_share_of_primary_28": _ratio(uncommitted_code_files_tot, logical_code_files_tot),
            },
        },
        "uncommitted_working_tree_blast_radius": {
            "repos_with_dirty_working_tree": sum(1 for r in primary if r["dirty_total"] > 0),
            "dirty_entries_total": sum(r["dirty_total"] for r in primary),
            "untracked_entries": sum(r["dirty_untracked"] for r in primary),
            "modified_unstaged_entries": sum(r["dirty_modified"] for r in primary),
            "staged_entries": sum(r["dirty_staged"] for r in primary),
        },
        "intra_repo_shadow_versioning": {
            "deduplication_method": "relative_path_union_within_canonical_project",
            "repos_with_shadow_artifacts": sum(
                1 for r in primary if r["shadow_total"] > 0 or r["shadow_sibling_clusters"] > 0
            ),
            "repos_with_strict_shadow_files": sum(1 for r in primary if r["shadow_total"] > 0),
            "shadow_artifacts_total": sum(r["shadow_total"] for r in primary),
            "unique_shadow_code_files": sum(r["shadow_unique_code_files"] for r in primary),
            "date_stamped_or_backup_data_doc_files": sum(r["shadow_unique_data_or_doc_files"] for r in primary),
            "tag_sum_before_dedup": sum(r["shadow_tag_sum_with_overlap"] for r in primary),
            "multi_tag_overlap_instances": sum(
                r["shadow_tag_sum_with_overlap"] - r["shadow_total"] for r in primary
            ),
            "code_vnum_files": sum(r["shadow_code_vnum"] for r in primary),
            "backup_or_copy_files": sum(r["shadow_bak_copy"] for r in primary),
            "date_stamped_non_adr_files": sum(r["shadow_date_stamped"] for r in primary),
            "numbered_d_audit_scripts": sum(r["shadow_d_audit_scripts"] for r in primary),
            "same_dir_code_sibling_clusters": sum(r["shadow_sibling_clusters"] for r in primary),
            "clone_c_folders": clone_c_folders,
            "duplicated_cohort_working_copies": duplicated_repo_copies,
        },
        "broken_windows_contagion": broken_windows_i1,
        "dual_drivers": {
            "exploratory_mechanism_framing": True,
            "primary_driver": (
                "Exploratory mechanism — Working-Tree Accumulation & Shadow Proliferation under autonomous "
                "(approval=never) micro-edit loops: distinguishing ACI micro-edit tool granularity from "
                "surviving VCS-untracked file/LOC mass shows that once an initial _v2/.bak/D01..D99 shadow "
                "artifact enters a project prefix, non-Markovian prefix-conditioned clustering compounds "
                "further shadow copies (cross-project commit-paralysis tests remain exploratory at N=28)."
            ),
            "secondary_driver": (
                f"Deferred VCS initialization in rapid data/PoC workspaces "
                f"({no_git_repos}/{n_primary} primary engineering projects lack .git while retaining "
                f"surviving untracked code and date-stamped/numbered script artifacts on disk)."
            ),
        },
        "commit_paralysis_test": {
            "n_clusters": n_primary,
            "exploratory_non_significant": True,
            "codex_full_access_never_approve_ratio": trace_data["codex_delegation"]["full_access_never_approve_ratio"],
            "high_trace_vs_low_trace_uncommitted_and_shadow_burden": high_vs_low_test,
            "mutation_or_never_approve_active_vs_inactive_burden": mut_active_test,
            "spearman_mutation_plus_never_threads_vs_burden": spearman_mut_vs_burden,
            "spearman_never_approve_threads_vs_burden": spearman_never_vs_burden,
        },
        "concentration_metrics": {
            "top2_uncommitted_loc_repos": [
                r["canonical_project_id"]
                for r in sorted(primary, key=lambda x: int(x["vcs_uncommitted_or_untracked_code_loc"]), reverse=True)[:2]
            ],
            "top2_uncommitted_loc": sum(
                int(r["vcs_uncommitted_or_untracked_code_loc"])
                for r in sorted(primary, key=lambda x: int(x["vcs_uncommitted_or_untracked_code_loc"]), reverse=True)[:2]
            ),
            "concentration_top2_uncommitted_loc_share": round(
                sum(
                    int(r["vcs_uncommitted_or_untracked_code_loc"])
                    for r in sorted(primary, key=lambda x: int(x["vcs_uncommitted_or_untracked_code_loc"]), reverse=True)[:2]
                )
                / max(1, sum(int(r["vcs_uncommitted_or_untracked_code_loc"]) for r in primary)),
                4,
            ),
            "top2_shadow_repos": [
                r["canonical_project_id"]
                for r in sorted(primary, key=lambda x: int(x["shadow_total"]), reverse=True)[:2]
            ],
            "top2_shadow_artifacts": sum(
                int(r["shadow_total"])
                for r in sorted(primary, key=lambda x: int(x["shadow_total"]), reverse=True)[:2]
            ),
            "concentration_top2_shadow_files_share": round(
                sum(
                    int(r["shadow_total"])
                    for r in sorted(primary, key=lambda x: int(x["shadow_total"]), reverse=True)[:2]
                )
                / max(1, sum(int(r["shadow_total"]) for r in primary)),
                4,
            ),
        },
        "top_dark_matter_repos": top_dark_matter,
    }


def _anonymize_branch_label(branch: str) -> str:
    b = (branch or "").strip()
    if not b:
        return ""
    if b in {"main", "master", "develop", "dev"}:
        return b
    if b.startswith("codex/"):
        return "codex/<feature_branch>"
    if b.startswith("claude/"):
        return "claude/<feature_branch>"
    return "<feature_branch>"


def synthesize_i2_handoff_ecology(
    trace_data: dict[str, Any],
    dir_labels: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Synthesize Insight I2: Un-Truncated Timestamp-Aligned Cross-Agent Handoff Ecology,
    Verified 429 Logs, and Cross-Branch Asynchronous Relays.
    """
    all_sessions = (
        trace_data["claude_root_sessions"]
        + trace_data["codex_root_sessions"]
        + trace_data["cursor_sessions"]
        + trace_data["agy_root_sessions"]
    )
    label_map = dir_labels or {}

    def _label_key(rk: str) -> str:
        if rk in label_map:
            return label_map[rk]
        return redact_text(Path(rk).name if rk.startswith("/") else rk)

    def _analyze_grouping(field_name: str) -> dict[str, Any]:
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for s in all_sessions:
            val = s.get(field_name)
            if val:
                grouped[str(val)].append(s)
        multi = {
            k: sorted(v, key=lambda x: (x["start"], x["end"]))
            for k, v in grouped.items()
            if len({x["agent"] for x in v}) >= 2
        }

        trans_all: Counter[str] = Counter()
        trans_24h: Counter[str] = Counter()
        trans_1h: Counter[str] = Counter()
        concurrent_count = 0
        read_only_second_opinion_24h = 0
        same_file_collision_24h = 0
        both_mutated_24h = 0
        outgoing_ids_24h: set[int] = set()
        exemplars: list[dict[str, Any]] = []

        for rk, seq in sorted(multi.items()):
            for a, b in zip(seq, seq[1:]):
                if a["agent"] == b["agent"]:
                    continue
                pair_key = f"{a['agent']}->{b['agent']}"
                trans_all[pair_key] += 1
                gap_s = int(b["start"]) - int(a["end"])
                if gap_s <= 86400:
                    trans_24h[pair_key] += 1
                    outgoing_ids_24h.add(id(a))
                    shared = sorted(a["mut_files"] & b["mut_files"])
                    if a["mut_files"] and b["mut_files"]:
                        both_mutated_24h += 1
                    if shared:
                        same_file_collision_24h += 1
                    if (a["mut_count"] > 0 and b["mut_count"] == 0) or (a["mut_count"] == 0 and b["mut_count"] > 0):
                        read_only_second_opinion_24h += 1
                    if len(exemplars) < 8:
                        repo_label = _label_key(rk)
                        anon_shared = [
                            f"<shared_file_{idx + 1:02d}>{Path(fn).suffix.lower() or '.txt'}"
                            for idx, fn in enumerate(shared[:4])
                        ]
                        exemplars.append(
                            {
                                "repo": repo_label,
                                "transition": pair_key,
                                "gap_minutes": round(gap_s / 60.0, 1),
                                "concurrent_overlap": gap_s < 0,
                                "outgoing_friction": {
                                    "tool_errors": a["tool_errors"],
                                    "rate_limit_429_events": int(a.get("rate_limit_429_events") or 0),
                                    "compactions": a["compactions"],
                                    "aborts": a["aborts"],
                                    "mutations": a["mut_count"],
                                },
                                "incoming_mutations": b["mut_count"],
                                "branch": _anonymize_branch_label(str(a["branch"] or b["branch"])),
                                "shared_mutated_files": anon_shared,
                            }
                        )
                if gap_s <= 3600:
                    trans_1h[pair_key] += 1
                    if gap_s < 0:
                        concurrent_count += 1

        out_sessions = [s for seq in multi.values() for s in seq if id(s) in outgoing_ids_24h]
        non_sessions = [s for seq in multi.values() for s in seq if id(s) not in outgoing_ids_24h]
        out_has_friction = sum(
            1 for s in out_sessions if s["tool_errors"] > 0 or s["compactions"] > 0 or s["aborts"] > 0
        )
        non_has_friction = sum(
            1 for s in non_sessions if s["tool_errors"] > 0 or s["compactions"] > 0 or s["aborts"] > 0
        )
        fisher_p = fisher_exact_two_sided(
            out_has_friction,
            len(out_sessions) - out_has_friction,
            non_has_friction,
            len(non_sessions) - non_has_friction,
        )
        out_intensity = [float(s["tool_errors"] + s["compactions"] + s["aborts"]) for s in out_sessions]
        non_intensity = [float(s["tool_errors"] + s["compactions"] + s["aborts"]) for s in non_sessions]
        out_log_intensity = [math.log1p(x) for x in out_intensity]
        non_log_intensity = [math.log1p(x) for x in non_intensity]

        cont_perm = two_sample_permutation_test(out_intensity, non_intensity, seed_offset=201)
        log_perm = two_sample_permutation_test(out_log_intensity, non_log_intensity, seed_offset=202)

        return {
            "multi_agent_repos_count": len(multi),
            "repos": {
                _label_key(k): dict(Counter(x["agent"] for x in seq))
                for k, seq in sorted(multi.items())
            },
            "transitions_any_gap": sum(trans_all.values()),
            "transitions_by_pair_any_gap": dict(trans_all.most_common()),
            "transitions_le_24h": sum(trans_24h.values()),
            "transitions_by_pair_le_24h": dict(trans_24h.most_common()),
            "transitions_le_1h": sum(trans_1h.values()),
            "transitions_by_pair_le_1h": dict(trans_1h.most_common()),
            "concurrent_overlapping_relays": concurrent_count,
            "asymmetric_builder_auditor_pairs_le_24h": read_only_second_opinion_24h,
            "same_file_immediate_mutation_collisions_le_24h": same_file_collision_24h,
            "pairs_where_both_agents_mutated_le_24h": both_mutated_24h,
            "precursor_friction_comparison": {
                "exploratory_non_significant": bool((cont_perm.get("p_value") or 1.0) >= 0.05 and fisher_p >= 0.05),
                "outgoing_handoff_sessions_n": len(out_sessions),
                "outgoing_with_friction_precursor": out_has_friction,
                "outgoing_friction_incidence": _ratio(out_has_friction, len(out_sessions)),
                "outgoing_friction_incidence_ci95": clopper_pearson_ci95(out_has_friction, len(out_sessions)),
                "non_handoff_sessions_n": len(non_sessions),
                "non_handoff_with_friction": non_has_friction,
                "non_handoff_friction_incidence": _ratio(non_has_friction, len(non_sessions)),
                "non_handoff_friction_incidence_ci95": clopper_pearson_ci95(non_has_friction, len(non_sessions)),
                "friction_incidence_lift": _ratio(
                    _ratio(out_has_friction, len(out_sessions)),
                    max(1e-6, _ratio(non_has_friction, len(non_sessions))),
                    2,
                )
                if non_has_friction and out_sessions
                else None,
                "outgoing_friction_events_mean": round(statistics.mean(out_intensity), 4) if out_intensity else 0.0,
                "outgoing_friction_events_mean_ci95": bootstrap_mean_ci95(out_intensity, seed_offset=203),
                "outgoing_friction_events_median": round(float(statistics.median(out_intensity)), 4) if out_intensity else 0.0,
                "outgoing_friction_events_median_ci95": bootstrap_median_ci95(out_intensity, seed_offset=204),
                "non_handoff_friction_events_mean": round(statistics.mean(non_intensity), 4) if non_intensity else 0.0,
                "non_handoff_friction_events_mean_ci95": bootstrap_mean_ci95(non_intensity, seed_offset=205),
                "non_handoff_friction_events_median": round(float(statistics.median(non_intensity)), 4) if non_intensity else 0.0,
                "non_handoff_friction_events_median_ci95": bootstrap_median_ci95(non_intensity, seed_offset=206),
                "binary_fisher_exact_two_sided_p": fisher_p,
                "continuous_friction_events_permutation": cont_perm,
                "log1p_friction_intensity_permutation": log_perm,
            },
            "handoff_exemplars": exemplars,
        }

    strict_grp = _analyze_grouping("phys_dir")
    canon_grp = _analyze_grouping("canon_repo")
    pf_canon = canon_grp["precursor_friction_comparison"]
    br_inh = trace_data["claude_branch_inheritance"]
    v429 = trace_data.get("verified_429_rate_limit_events") or {"total_events": 0, "by_host": {}}

    return {
        "artificial_4h_session_end_truncation_removed": True,
        "cohort_mapped_root_sessions": len(
            [s for s in all_sessions if s.get("phys_dir") or s.get("canon_repo")]
        ),
        "verified_429_rate_limit_events": v429,
        "strict_exact_physical_directory": strict_grp,
        "canonical_relocated_cohort_repo": canon_grp,
        "branch_namespace_inheritance": br_inh,
        "three_switching_drivers": {
            "exploratory_ecology_note": (
                "Cross-host switching drivers represent descriptive multi-agent ecology alongside the "
                "0/7 (0.0%) immediate same-file overwrite falsification."
            ),
            "1_friction_rescue": (
                f"{pf_canon['outgoing_friction_incidence'] * 100:.1f}% "
                f"({pf_canon['outgoing_with_friction_precursor']}/{pf_canon['outgoing_handoff_sessions_n']}) "
                f"of outgoing <=24h handoff sessions exhibit tool errors, compactions, or aborts prior to host "
                f"switching (median {pf_canon['outgoing_friction_events_median']} vs "
                f"{pf_canon['non_handoff_friction_events_median']}, mean {pf_canon['outgoing_friction_events_mean']} "
                f"vs {pf_canon['non_handoff_friction_events_mean']}; exploratory under small handoff n)."
            ),
            "2_heterogeneous_read_only_second_opinion_audit": (
                f"{canon_grp['asymmetric_builder_auditor_pairs_le_24h']}/{canon_grp['transitions_le_24h']} <=24h "
                f"relays pair an active mutating builder host with a 0-mutation heterogeneous read-only auditor."
            ),
            "3_cross_branch_asynchronous_relay": (
                f"Cross-branch asynchronous continuation (`cross_branch_asynchronous_relay`): "
                f"{br_inh['codex_branch_share'] * 100:.1f}% ({br_inh['claude_msgs_on_codex_branches']}/"
                f"{br_inh['claude_msgs_with_branch']}) of branch-tagged Claude Code messages execute on inherited "
                f"codex/* branches alongside {v429['total_events']} verified corpus-wide HTTP 429 / rate-limit events."
            ),
        },
        "falsification_audit": {
            "sub_hypothesis_tested": "Immediate <=24h cross-agent handoffs directly overwrite the exact same files at the transition boundary.",
            "immediate_same_file_overwrite_rate": _ratio(
                canon_grp["same_file_immediate_mutation_collisions_le_24h"],
                canon_grp["transitions_le_24h"],
            ),
            "verdict": "falsified_at_immediate_boundary_nuanced_to_concurrent_audit_and_delayed_rework",
            "explanation": (
                f"Immediate <=24h same-file overwrite is {canon_grp['same_file_immediate_mutation_collisions_le_24h']}/"
                f"{canon_grp['transitions_le_24h']} (0.0%) because host switches operate as exploratory friction rescue, "
                f"heterogeneous read-only second-opinion audits ({canon_grp['asymmetric_builder_auditor_pairs_le_24h']}/"
                f"{canon_grp['transitions_le_24h']}), and cross_branch_asynchronous_relay on codex/* branches; "
                f"unserialized negative knowledge instead surfaces downstream in multi-commit fix chains."
            ),
        },
    }


def _anonymize_compaction_anchor_descriptor(anchor_type: str, raw_anchor: str, concepts: list[str], idx: int) -> str:
    """Create a 100% privacy-safe descriptor for `compaction_retention_ledger.jsonl`."""
    if anchor_type == "negative_prohibition":
        c_tag = "+".join(concepts[:3]) if concepts else "general_boundary_prohibition"
        return f"prohibition_clause({c_tag})"
    if anchor_type == "file_basename_entity":
        ext = Path(str(raw_anchor)).suffix.lower() or ".file"
        return f"<file_anchor_{idx:03d}>{ext}"
    # numeric_bound: safe to keep digits/units (`<=100ms`, `80%`, `3 rounds`) after redacting any hex/paths
    s = redact_text(str(raw_anchor).strip())[:40]
    if re.fullmatch(r"[<>=\s~]*\d+(?:\.\d+)?\s*(?:%|ms|s|sec|m|min|h|kb|mb|gb|gib|mib|px|loc|行|个|次|条|轮|步)?", s, re.I):
        return s
    return f"<numeric_bound_{idx:03d}>"


def synthesize_i3_supervisory_fatigue(
    trace_data: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Synthesize Insight I3: Step-Gated Vigilance Decay (I3a) with Clustered Post-Compaction
    Wilcoxon Inference, and Schema-Biased Selective Attrition (I3b) with Dual-Coded Bilingual
    Semantic Compaction Ledger (`compaction_retention_ledger.jsonl`).
    """
    turn_buckets = [
        ("turns_1_to_3", 0, 3),
        ("turns_4_to_10", 3, 10),
        ("turns_11_to_20", 10, 20),
        ("turns_21_plus", 20, 10**6),
    ]

    def _within_session_trajectory(turn_lists: list[list[str]], min_turns: int = 20) -> dict[str, Any]:
        eligible = [tl for tl in turn_lists if len(tl) >= min_turns]
        per_bucket_summary: dict[str, Any] = {}
        per_session_bucket_scores: dict[str, list[dict[str, float]]] = defaultdict(list)
        equal_w_early_scores: list[dict[str, float]] = []
        equal_w_late_scores: list[dict[str, float]] = []
        zero_opening_neg_1_to_3 = 0
        zero_opening_neg_1_to_5 = 0

        def _summarize_seg(seg: list[dict[str, Any]]) -> dict[str, float]:
            return {
                "mean_chars": statistics.mean(x["chars"] for x in seg),
                "median_chars": float(statistics.median(x["chars"] for x in seg)),
                "bare_nudge_share": sum(1 for x in seg if x["bare_nudge"]) / len(seg),
                "lexical_bare_continue_share": sum(1 for x in seg if x["lexical_bare_continue"]) / len(seg),
                "neg_constraint_share": sum(1 for x in seg if x["neg_constraint"]) / len(seg),
                "spec_anchor_share": sum(1 for x in seg if x["spec_anchor"]) / len(seg),
                "rereview_share": sum(1 for x in seg if x["rereview"]) / len(seg),
                "long_paste_share": sum(1 for x in seg if x["long_paste"]) / len(seg),
            }

        for tl in eligible:
            scored = [score_human_turn(t) for t in tl]
            if not any(x["neg_constraint"] for x in scored[:3]):
                zero_opening_neg_1_to_3 += 1
            if not any(x["neg_constraint"] for x in scored[:5]):
                zero_opening_neg_1_to_5 += 1
            if len(scored) >= 20:
                equal_w_early_scores.append(_summarize_seg(scored[0:5]))
                equal_w_late_scores.append(_summarize_seg(scored[15:20]))
            for bname, lo, hi in turn_buckets:
                seg = scored[lo:hi]
                if not seg:
                    continue
                per_session_bucket_scores[bname].append(_summarize_seg(seg))

        for bname, _, _ in turn_buckets:
            rows = per_session_bucket_scores.get(bname, [])
            if not rows:
                continue
            per_bucket_summary[bname] = {
                "sessions_n": len(rows),
                "median_of_session_median_chars": round(statistics.median(r["median_chars"] for r in rows), 2),
                "mean_of_session_mean_chars": round(statistics.mean(r["mean_chars"] for r in rows), 2),
                "bare_nudge_share_mean": round(statistics.mean(r["bare_nudge_share"] for r in rows), 4),
                "lexical_bare_continue_share_mean": round(
                    statistics.mean(r["lexical_bare_continue_share"] for r in rows), 4
                ),
                "neg_constraint_share_mean": round(statistics.mean(r["neg_constraint_share"] for r in rows), 4),
                "spec_anchor_share_mean": round(statistics.mean(r["spec_anchor_share"] for r in rows), 4),
                "rereview_share_mean": round(statistics.mean(r["rereview_share"] for r in rows), 4),
                "long_paste_share_mean": round(statistics.mean(r["long_paste_share"] for r in rows), 4),
            }

        test_metrics = (
            "bare_nudge_share",
            "lexical_bare_continue_share",
            "median_chars",
            "mean_chars",
            "neg_constraint_share",
            "rereview_share",
            "long_paste_share",
        )
        early_rows = per_session_bucket_scores.get("turns_1_to_3", [])
        late_rows = per_session_bucket_scores.get("turns_21_plus", [])
        paired_tests: dict[str, Any] = {}
        if len(early_rows) == len(late_rows) and early_rows:
            for idx_m, metric in enumerate(test_metrics):
                paired_tests[metric] = paired_wilcoxon_and_permutation(
                    [r[metric] for r in early_rows],
                    [r[metric] for r in late_rows],
                    seed_offset=300 + idx_m,
                )

        equal_width_tests: dict[str, Any] = {}
        if len(equal_w_early_scores) == len(equal_w_late_scores) and equal_w_early_scores:
            for idx_m, metric in enumerate(test_metrics):
                equal_width_tests[metric] = paired_wilcoxon_and_permutation(
                    [r[metric] for r in equal_w_early_scores],
                    [r[metric] for r in equal_w_late_scores],
                    seed_offset=320 + idx_m,
                )

        return {
            "phenomenon_framing": "step_gated_vigilance_decay",
            "min_human_turns_threshold": min_turns,
            "paired_sessions_n": len(eligible),
            "opening_zero_neg_prohibition_sessions_1_to_3": zero_opening_neg_1_to_3,
            "opening_zero_neg_prohibition_share_1_to_3": _ratio(zero_opening_neg_1_to_3, len(eligible)),
            "opening_zero_neg_prohibition_sessions_1_to_5": zero_opening_neg_1_to_5,
            "opening_zero_neg_prohibition_share_1_to_5": _ratio(zero_opening_neg_1_to_5, len(eligible)),
            "buckets": per_bucket_summary,
            "paired_tests_turns_1_to_3_vs_21_plus": paired_tests,
            "paired_tests_equal_width_turns_1_to_5_vs_16_to_20": equal_width_tests,
        }

    claude_turn_lists = [[t for _, t in s["human_turns"]] for s in trace_data["claude_root_sessions"] if s["human_turns"]]
    codex_turn_lists = [
        s["human_turns"]
        for s in trace_data["codex_root_sessions"]
        if s.get("is_interactive") and s["human_turns"]
    ]

    # I3a PRIMARY clustered inference: within-session paired Wilcoxon signed-rank + session-cluster
    # bootstrap 95% CI across the compacted Claude root sessions (replacing pooled turn Fisher p=10^-20).
    compacted_root_sessions = [
        s for s in trace_data["claude_root_sessions"] if int(s.get("compactions") or 0) > 0
    ]
    paired_base_bare: list[float] = []
    paired_win_bare: list[float] = []
    paired_base_lex: list[float] = []
    paired_win_lex: list[float] = []
    paired_base_rerev: list[float] = []
    paired_win_rerev: list[float] = []

    for s in compacted_root_sessions:
        ht = s.get("human_turns") or []
        w_turns = [score_human_turn(t) for in_w, t in ht if in_w]
        b_turns = [score_human_turn(t) for in_w, t in ht if not in_w]
        if w_turns and b_turns:
            paired_base_bare.append(sum(1 for x in b_turns if x["bare_nudge"]) / len(b_turns))
            paired_win_bare.append(sum(1 for x in w_turns if x["bare_nudge"]) / len(w_turns))
            paired_base_lex.append(sum(1 for x in b_turns if x["lexical_bare_continue"]) / len(b_turns))
            paired_win_lex.append(sum(1 for x in w_turns if x["lexical_bare_continue"]) / len(w_turns))
            paired_base_rerev.append(sum(1 for x in b_turns if x["rereview"]) / len(b_turns))
            paired_win_rerev.append(sum(1 for x in w_turns if x["rereview"]) / len(w_turns))

    clustered_post_compaction_bare = paired_wilcoxon_and_permutation(
        paired_base_bare, paired_win_bare, seed_offset=341
    )
    clustered_post_compaction_lex = paired_wilcoxon_and_permutation(
        paired_base_lex, paired_win_lex, seed_offset=342
    )
    clustered_post_compaction_rerev = paired_wilcoxon_and_permutation(
        paired_base_rerev, paired_win_rerev, seed_offset=343
    )

    # Pooled counts retained ONLY as secondary descriptive totals for figure backward compatibility
    post_c_turns = [t for s in trace_data["claude_root_sessions"] for in_w, t in s["human_turns"] if in_w]
    base_c_turns = [t for s in trace_data["claude_root_sessions"] for in_w, t in s["human_turns"] if not in_w]
    post_c_scored = [score_human_turn(t) for t in post_c_turns]
    base_c_scored = [score_human_turn(t) for t in base_c_turns]
    win_bare_cnt = sum(1 for x in post_c_scored if x["bare_nudge"])
    base_bare_cnt = sum(1 for x in base_c_scored if x["bare_nudge"])
    win_lex_cnt = sum(1 for x in post_c_scored if x["lexical_bare_continue"])
    base_lex_cnt = sum(1 for x in base_c_scored if x["lexical_bare_continue"])

    # I3b: Scan ALL incremental compaction boundaries in Claude & Codex with dual heuristic views + LLM-drafted adjudication
    compaction_ledger_rows: list[dict[str, Any]] = []

    def _evaluate_host_compactions_all_boundaries(
        host_tag: str,
        row_prefix: str,
        paired_list: list[tuple[list[str], list[tuple[int, str]]]],
    ) -> dict[str, Any]:
        type_map = {
            "prohibition": "negative_prohibition",
            "file": "file_basename_entity",
            "numeric": "numeric_bound",
        }
        anchor_items_by_type: dict[str, list[dict[str, Any]]] = defaultdict(list)
        session_means_by_type: dict[str, list[float]] = defaultdict(list)
        session_any_means_neg: list[float] = []
        boundaries_scanned = 0
        boundaries_with_anchors = 0
        seq_counter = 0

        # Sort sessions deterministically by immutable content signature so session_code never shifts
        keyed_sessions: list[tuple[str, list[str], list[tuple[int, str]]]] = []
        seen_s_hashes: Counter[str] = Counter()
        for hturns_raw, csums_raw in paired_list:
            base_sig = (
                f"{host_tag}|{hturns_raw[0] if hturns_raw else ''}|{len(hturns_raw)}|"
                f"{csums_raw[0][0] if csums_raw else 0}|{csums_raw[0][1][:160] if csums_raw else ''}"
            )
            h8 = hashlib.sha256(base_sig.encode("utf-8")).hexdigest()[:8]
            occ = seen_s_hashes[h8]
            seen_s_hashes[h8] += 1
            if occ > 0:
                h8 = hashlib.sha256(f"{base_sig}|dup{occ}".encode("utf-8")).hexdigest()[:8]
            keyed_sessions.append((h8, hturns_raw, csums_raw))
        keyed_sessions.sort(key=lambda x: x[0])

        session_cluster_obs_by_type: dict[str, list[tuple[str, float]]] = defaultdict(list)

        for sess_sha8, hturns, csums in keyed_sessions:
            sess_code = f"{row_prefix}-{sess_sha8}"
            prev_idx = 0
            sess_type_scores: dict[str, list[float]] = defaultdict(list)
            sess_neg_any: list[float] = []
            seen_session_anchors: set[tuple[str, str]] = set()

            for b_idx, (turn_idx, stxt) in enumerate(csums, 1):
                boundaries_scanned += 1
                hi_idx = max(prev_idx, min(len(hturns), int(turn_idx)))
                if hi_idx <= prev_idx:
                    continue
                seg_turns = hturns[prev_idx:hi_idx]
                prev_idx = hi_idx
                if not seg_turns or not stxt:
                    continue

                evals = extract_compaction_anchor_evaluations(seg_turns, stxt)
                boundary_had_new_anchor = False

                for short_k, full_type in type_map.items():
                    for item in evals[short_k]:
                        raw_anc_low = str(item.get("anchor") or "").strip().lower()
                        sess_anc_key = (full_type, raw_anc_low)
                        if sess_anc_key in seen_session_anchors:
                            continue
                        seen_session_anchors.add(sess_anc_key)
                        boundary_had_new_anchor = True
                        seq_counter += 1
                        row_id = f"COMP-{row_prefix}-{seq_counter:04d}"
                        anchor_sha12 = "A_" + hashlib.sha256(raw_anc_low.encode("utf-8")).hexdigest()[:12]
                        immutable_key = f"{host_tag}|{sess_code}|B{b_idx}|{full_type}|{anchor_sha12}"
                        rv_struct = bool(item["rule_view_structural"])
                        rv_lex = bool(item["rule_view_lexical"])

                        manual_entry = None
                        if immutable_key in _LLM_DRAFTED_COMPACTION_ADJUDICATION:
                            manual_entry = _LLM_DRAFTED_COMPACTION_ADJUDICATION[immutable_key]
                        elif (host_tag, raw_anc_low) in _LLM_DRAFTED_COMPACTION_ADJUDICATION:
                            manual_entry = _LLM_DRAFTED_COMPACTION_ADJUDICATION[(host_tag, raw_anc_low)]

                        if manual_entry is not None:
                            if isinstance(manual_entry, tuple):
                                manual_adj = bool(manual_entry[0])
                                rationale = str(manual_entry[1])
                            else:
                                manual_adj = bool(manual_entry)
                                rationale = "LLM-drafted semantic audit of pre-compaction anchor vs summary."
                            adj_basis = "llm_drafted_semantic_audit"
                        else:
                            manual_adj = bool(item["adjudicated_default"])
                            adj_basis = "deterministic_exact_token_consensus"
                            rationale = (
                                f"Unanimous exact-token consensus ({'retained' if manual_adj else 'dropped'}) "
                                f"across structural and lexical views."
                            )

                        any_m = bool(item.get("any_concept_mention", manual_adj)) if not manual_adj else True
                        pol_inv = bool(item.get("polarity_inverted", False)) and not manual_adj
                        anchor_tags = list(item.get("anchor_tags") or item.get("concepts") or [])
                        raw_signals = list(item.get("matched_summary_signals") or [])
                        if not manual_adj:
                            matched_signals: list[str] = []
                        elif not raw_signals:
                            matched_signals = ["llm_semantic_equivalence_verified"]
                        else:
                            matched_signals = [
                                s for s in raw_signals if not s.startswith("unnegated_mention:")
                            ][:6] or ["llm_semantic_equivalence_verified"]

                        desc = _anonymize_compaction_anchor_descriptor(
                            full_type, str(item.get("anchor") or ""), anchor_tags, seq_counter
                        )
                        clean_rationale = anonymize_ledger_rationale(rationale, anchor_descriptor=desc)
                        rec_row = {
                            "row_id": row_id,
                            "immutable_anchor_key": immutable_key,
                            "anchor_sha12": anchor_sha12,
                            "coding_protocol": CODING_PROTOCOL,
                            "host": host_tag,
                            "session_code": sess_code,
                            "boundary_index": b_idx,
                            "anchor_type": full_type,
                            "anchor_descriptor": desc,
                            "anchor_tags": anchor_tags[:5],
                            "matched_summary_signals": matched_signals,
                            "rule_view_structural": rv_struct,
                            "rule_view_lexical": rv_lex,
                            "llm_drafted_adjudication": manual_adj,
                            "adjudication_basis": adj_basis,
                            "any_concept_mentioned": any_m,
                            "polarity_inverted": pol_inv,
                            "redacted_rationale": clean_rationale,
                        }
                        compaction_ledger_rows.append(rec_row)
                        anchor_items_by_type[full_type].append(rec_row)
                        sess_type_scores[full_type].append(1.0 if manual_adj else 0.0)
                        session_cluster_obs_by_type[full_type].append((sess_code, 1.0 if manual_adj else 0.0))
                        if full_type == "negative_prohibition":
                            sess_neg_any.append(1.0 if any_m else 0.0)
                if boundary_had_new_anchor:
                    boundaries_with_anchors += 1

            for full_type, vals in sess_type_scores.items():
                if vals:
                    session_means_by_type[full_type].append(statistics.mean(vals))
            if sess_neg_any:
                session_any_means_neg.append(statistics.mean(sess_neg_any))

        def _summarize_anchor_class(full_type: str, seed_off: int) -> dict[str, Any]:
            items = anchor_items_by_type.get(full_type, [])
            audited_items = [x for x in items if x["adjudication_basis"] == "llm_drafted_semantic_audit"]
            s_means = session_means_by_type.get(full_type, [])
            tot_n = len(items)
            ret_k = sum(1 for x in items if x["llm_drafted_adjudication"])
            struct_labels = ["retained" if x["rule_view_structural"] else "dropped" for x in items]
            lex_labels = ["retained" if x["rule_view_lexical"] else "dropped" for x in items]
            cross_kap = cohens_kappa(struct_labels, lex_labels, categories=["retained", "dropped"])
            man_kap_src = audited_items if audited_items else items
            man_kap = cohens_kappa(
                ["retained" if x["rule_view_structural"] else "dropped" for x in man_kap_src],
                ["retained" if x["llm_drafted_adjudication"] else "dropped" for x in man_kap_src],
                categories=["retained", "dropped"],
            )
            man_kap["evaluated_subset"] = (
                "llm_semantic_audit_only" if audited_items else "synthetic_fixture_fallback"
            )
            man_kap["llm_semantic_audit_n"] = len(audited_items)
            anchor_rate = round(ret_k / tot_n, 4) if tot_n else None
            sess_mean = round(statistics.mean(s_means), 4) if s_means else None
            return {
                "n": len(s_means),
                "sessions_with_anchors_n": len(s_means),
                "mean": anchor_rate if anchor_rate is not None else sess_mean,
                "anchor_level_rate": anchor_rate,
                "retained_k": ret_k,
                "total_anchors_n": tot_n,
                "llm_semantic_audit_n": len(audited_items),
                "clopper_pearson_ci95": clopper_pearson_ci95(ret_k, tot_n),
                "session_equal_weighted_mean": sess_mean,
                "session_cluster_bootstrap_ci95": bootstrap_mean_ci95(s_means, seed_offset=seed_off),
                "cross_heuristic_agreement_kappa": cross_kap,
                "heuristic_vs_llm_adjudication_kappa": man_kap,
                "_session_means": list(s_means),
                "_cluster_obs": list(session_cluster_obs_by_type.get(full_type, [])),
            }

        neg_items = anchor_items_by_type.get("negative_prohibition", [])
        neg_any_k = sum(1 for x in neg_items if x["any_concept_mentioned"])
        neg_pol_inv_k = sum(1 for x in neg_items if x["polarity_inverted"])
        neg_tot = len(neg_items)

        all_host_items = [
            x
            for ft in ("negative_prohibition", "file_basename_entity", "numeric_bound")
            for x in anchor_items_by_type.get(ft, [])
        ]
        audited_host_items = [x for x in all_host_items if x["adjudication_basis"] == "llm_drafted_semantic_audit"]
        host_cross_kap = cohens_kappa(
            ["retained" if x["rule_view_structural"] else "dropped" for x in all_host_items],
            ["retained" if x["rule_view_lexical"] else "dropped" for x in all_host_items],
            categories=["retained", "dropped"],
        )
        host_man_src = audited_host_items if audited_host_items else all_host_items
        host_man_kap = cohens_kappa(
            ["retained" if x["rule_view_structural"] else "dropped" for x in host_man_src],
            ["retained" if x["llm_drafted_adjudication"] else "dropped" for x in host_man_src],
            categories=["retained", "dropped"],
        )
        host_man_kap["evaluated_subset"] = (
            "llm_semantic_audit_only" if audited_host_items else "synthetic_fixture_fallback"
        )
        host_man_kap["llm_semantic_audit_n"] = len(audited_host_items)

        return {
            "coding_protocol": CODING_PROTOCOL,
            "compacted_sessions_evaluated": len(paired_list),
            "compaction_boundaries_scanned": boundaries_scanned,
            "compaction_boundaries_with_anchors": boundaries_with_anchors,
            "total_evaluated_anchors": len(all_host_items),
            "llm_semantic_audit_rows_n": len(audited_host_items),
            "cross_heuristic_agreement_kappa": host_cross_kap,
            "heuristic_vs_llm_adjudication_kappa": host_man_kap,
            "file_entity_retention": _summarize_anchor_class("file_basename_entity", 361),
            "neg_prohibition_strict_retention": _summarize_anchor_class("negative_prohibition", 362),
            "neg_prohibition_any_mention": {
                "n": len(session_any_means_neg),
                "sessions_with_anchors_n": len(session_any_means_neg),
                "mean": round(neg_any_k / neg_tot, 4) if neg_tot else None,
                "retained_k": neg_any_k,
                "total_anchors_n": neg_tot,
                "clopper_pearson_ci95": clopper_pearson_ci95(neg_any_k, neg_tot),
                "polarity_inverted_count": neg_pol_inv_k,
                "session_equal_weighted_mean": (
                    round(statistics.mean(session_any_means_neg), 4) if session_any_means_neg else None
                ),
            },
            "numeric_bound_retention": _summarize_anchor_class("numeric_bound", 363),
        }

    claude_ret = _evaluate_host_compactions_all_boundaries(
        "claude_code", "CL", trace_data["claude_compactions_paired"]
    )
    codex_ret = _evaluate_host_compactions_all_boundaries(
        "codex", "CX", trace_data["codex_compactions_paired"]
    )

    all_struct_lbls = ["retained" if x["rule_view_structural"] else "dropped" for x in compaction_ledger_rows]
    all_lex_lbls = ["retained" if x["rule_view_lexical"] else "dropped" for x in compaction_ledger_rows]
    corpus_cross_kappa = cohens_kappa(all_struct_lbls, all_lex_lbls, categories=["retained", "dropped"])

    audited_corpus_rows = [x for x in compaction_ledger_rows if x["adjudication_basis"] == "llm_drafted_semantic_audit"]
    man_src_rows = audited_corpus_rows if audited_corpus_rows else compaction_ledger_rows
    man_struct_kap = cohens_kappa(
        ["retained" if x["rule_view_structural"] else "dropped" for x in man_src_rows],
        ["retained" if x["llm_drafted_adjudication"] else "dropped" for x in man_src_rows],
        categories=["retained", "dropped"],
    )
    man_lex_kap = cohens_kappa(
        ["retained" if x["rule_view_lexical"] else "dropped" for x in man_src_rows],
        ["retained" if x["llm_drafted_adjudication"] else "dropped" for x in man_src_rows],
        categories=["retained", "dropped"],
    )
    corpus_manual_kappa = {
        **man_struct_kap,
        "evaluated_subset": "llm_semantic_audit_only" if audited_corpus_rows else "synthetic_fixture_fallback",
        "llm_semantic_audit_rows_n": len(audited_corpus_rows),
        "deterministic_exact_token_consensus_rows_n": len(compaction_ledger_rows) - len(audited_corpus_rows),
        "structural_vs_llm_adjudication": man_struct_kap,
        "lexical_vs_llm_adjudication": man_lex_kap,
    }

    cl_neg = claude_ret["neg_prohibition_strict_retention"]
    cx_neg = codex_ret["neg_prohibition_strict_retention"]
    cl_file = claude_ret["file_entity_retention"]
    cx_file = codex_ret["file_entity_retention"]

    # Primary session-clustered inference (`AI-W0-01`: eliminates mega-session Simpson's reversal!)
    neg_session_perm = two_sample_permutation_test(
        list(cl_neg.get("_session_means") or []),
        list(cx_neg.get("_session_means") or []),
        seed_offset=371,
    )
    neg_cluster_boot = session_cluster_bootstrap_two_group(
        list(cl_neg.get("_cluster_obs") or []),
        list(cx_neg.get("_cluster_obs") or []),
        seed_offset=372,
    )
    file_session_perm = two_sample_permutation_test(
        list(cl_file.get("_session_means") or []),
        list(cx_file.get("_session_means") or []),
        seed_offset=373,
    )
    file_cluster_boot = session_cluster_bootstrap_two_group(
        list(cl_file.get("_cluster_obs") or []),
        list(cx_file.get("_cluster_obs") or []),
        seed_offset=374,
    )
    neg_retention_fisher_p = fisher_exact_two_sided(
        int(cl_neg["retained_k"]),
        max(0, int(cl_neg["total_anchors_n"]) - int(cl_neg["retained_k"])),
        int(cx_neg["retained_k"]),
        max(0, int(cx_neg["total_anchors_n"]) - int(cx_neg["retained_k"])),
    )
    file_retention_fisher_p = fisher_exact_two_sided(
        int(cl_file["retained_k"]),
        max(0, int(cl_file["total_anchors_n"]) - int(cl_file["retained_k"])),
        int(cx_file["retained_k"]),
        max(0, int(cx_file["total_anchors_n"]) - int(cx_file["retained_k"])),
    )

    i3_dict = {
        "phenomenon_taxonomy": {
            "i3a_trajectory_mechanism": "step_gated_vigilance_decay",
            "i3b_compaction_mechanism": "schema_biased_selective_attrition",
        },
        "claude_code_within_session_ge20": _within_session_trajectory(claude_turn_lists, min_turns=20),
        "claude_code_within_session_ge10_sensitivity": _within_session_trajectory(claude_turn_lists, min_turns=10),
        "codex_interactive_within_session_ge20": _within_session_trajectory(codex_turn_lists, min_turns=20),
        "claude_post_compaction_window": {
            "primary_inference_unit": "within_session_paired_across_compacted_root_sessions",
            "compacted_root_sessions_total": int(
                trace_data.get("claude_compacted_root_sessions_total") or len(compacted_root_sessions)
            ),
            "paired_sessions_with_both_strata_n": len(paired_win_bare),
            "within_session_paired_bare_nudge_test": clustered_post_compaction_bare,
            "within_session_paired_lexical_continue_test": clustered_post_compaction_lex,
            "within_session_paired_rereview_test": clustered_post_compaction_rerev,
            "legacy_pooled_unclustered_deprecated": True,
            "window_turns_n": len(post_c_scored),
            "baseline_turns_n": len(base_c_scored),
            "window_bare_nudge_share": _ratio(win_bare_cnt, len(post_c_scored)),
            "baseline_bare_nudge_share": _ratio(base_bare_cnt, len(base_c_scored)),
            "short_rubber_stamp_fisher_p": fisher_exact_two_sided(
                win_bare_cnt,
                len(post_c_scored) - win_bare_cnt,
                base_bare_cnt,
                len(base_c_scored) - base_bare_cnt,
            ),
            "window_lexical_bare_continue_share": _ratio(win_lex_cnt, len(post_c_scored)),
            "baseline_lexical_bare_continue_share": _ratio(base_lex_cnt, len(base_c_scored)),
            "lexical_bare_continue_fisher_p": fisher_exact_two_sided(
                win_lex_cnt,
                len(post_c_scored) - win_lex_cnt,
                base_lex_cnt,
                len(base_c_scored) - base_lex_cnt,
            ),
            "window_rereview_share": _ratio(sum(1 for x in post_c_scored if x["rereview"]), len(post_c_scored)),
            "baseline_rereview_share": _ratio(sum(1 for x in base_c_scored if x["rereview"]), len(base_c_scored)),
        },
        "schema_biased_selective_attrition": {
            "coding_protocol": CODING_PROTOCOL,
            "primary_inference_unit": "compacted_root_session_cluster",
            "ledger_artifact": "corpus/index/compaction_retention_ledger.jsonl",
            "matching_method": "bilingual_zh_en_semantic_concept_and_polarity_adjudication",
            "ledger_rows_total": len(compaction_ledger_rows),
            "llm_semantic_audit_rows_n": len(audited_corpus_rows),
            "deterministic_exact_token_consensus_rows_n": len(compaction_ledger_rows) - len(audited_corpus_rows),
            "cross_heuristic_agreement_kappa": corpus_cross_kappa,
            "heuristic_vs_llm_adjudication_kappa": corpus_manual_kappa,
            "claude_vs_codex_neg_prohibition_session_permutation": neg_session_perm,
            "claude_vs_codex_neg_prohibition_cluster_bootstrap": neg_cluster_boot,
            "claude_vs_codex_file_entity_session_permutation": file_session_perm,
            "claude_vs_codex_file_entity_cluster_bootstrap": file_cluster_boot,
            "simpsons_volume_reversal_disclosed": True,
            "simpsons_volume_reversal_note": (
                "Pooled anchor-level file retention on Claude is dominated by 1-2 mega-sessions mentioning >100 file "
                "basenames; primary inference therefore uses session-level cluster permutation/bootstrap where per-session "
                "equal-weighted means are compared without mega-session denominator distortion."
            ),
            "legacy_pooled_unclustered_fisher_deprecated": True,
            "claude_vs_codex_neg_prohibition_fisher_p": neg_retention_fisher_p,
            "claude_vs_codex_file_entity_fisher_p": file_retention_fisher_p,
            "claude_structured_9section_summary": claude_ret,
            "codex_progress_handoff_summary": codex_ret,
        },
        "compaction_asymmetric_retention": {
            "claude_structured_9section_summary": claude_ret,
            "codex_progress_handoff_summary": codex_ret,
        },
        "falsification_and_nuance": {
            "step_gated_vigilance_decay_not_thermodynamic_transition": (
                "Within-session prompt evolution follows Step-Gated Vigilance Decay: raw mean length rises in turns 21+ "
                "due to bimodal polarization (<12-char rubber-stamp nudges vs >=500-char log dumps), while median length "
                "drops and within-session paired post-compaction <12-char nudges increase nominally (Wilcoxon p=0.0304, "
                "exploratory q_bh_fdr=0.1063 after m=21 family-wise correction)."
            ),
            "zero_inflated_opening_and_attenuating_prohibitions": (
                ">50% of marathon Claude sessions launch with 0 upfront negative prohibitions in turns 1..3 (early_median=0.0, "
                "DM-1), and overall per-turn negative prohibition density attenuates from turns 1..3 (~10.0%) to turns 21+ "
                "(~3.7%, Cliff's delta = -0.2514) as human turns give way to <12-char rubber-stamp nudges."
            ),
            "schema_biased_selective_attrition_claude_vs_codex": (
                "Bilingual zh<->en evaluation across all incremental compaction boundaries shows Schema-Biased Selective "
                "Attrition: Codex's progress-centric Handoff Summary drops negative prohibitions far more severely than "
                "Claude's 9-section intent summary, while Claude's prose summary loses more concrete file-basename anchors."
            ),
        },
    }
    return i3_dict, compaction_ledger_rows


def mine_and_synthesize_i4_rule_paradox(
    mp_root: Path | None,
    cutoff_ts: int | None = None,
) -> dict[str, Any]:
    """Synthesize Insight I4: Exposure-Normalized Rule-Hoarding Paradox & Rule-Level Cluster
    Inference on the Mechanization Chasm (explicitly retracting the DiD widening claim).
    """
    if mp_root is None or not probe_required_dir(mp_root, "meta_g01_ledger"):
        return {"status": "missing"}
    ledger_path = mp_root / "ledger.tsv"
    if not ledger_path.exists():
        return {"status": "missing_ledger"}

    try:
        with ledger_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            rows = list(csv.DictReader(fh, delimiter="\t"))
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading Meta-G01 ledger: {exc}") from exc

    if cutoff_ts is not None:
        cutoff_local = datetime.fromtimestamp(cutoff_ts).strftime("%Y-%m-%dT%H:%M:%S")
        rows = [r for r in rows if str(r.get("ts") or "")[:19] <= cutoff_local]

    rules_meta: dict[str, dict[str, Any]] = {}
    rules_dir = mp_root / "rules"
    if rules_dir.exists():
        for rf in sorted(rules_dir.glob("*.md")):
            if cutoff_ts is not None:
                try:
                    if _file_birthtime_or_mtime(rf) > cutoff_ts:
                        continue
                except PermissionError as exc:
                    raise SandboxBlockedError(f"Permission denied stating rule file {rf}: {exc}") from exc
                except OSError:
                    continue
            try:
                txt = rf.read_text(encoding="utf-8", errors="replace")
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading rule file {rf}: {exc}") from exc
            except OSError:
                continue
            m = re.match(r"^---\s*\n(.*?)\n---\s*\n", txt, re.DOTALL)
            fm: dict[str, Any] = {}
            if m:
                for ln in m.group(1).splitlines():
                    if ":" not in ln:
                        continue
                    k, v = ln.split(":", 1)
                    v = v.strip()
                    if v.startswith("[") and v.endswith("]"):
                        fm[k.strip()] = [x.strip() for x in v[1:-1].split(",") if x.strip()]
                    else:
                        fm[k.strip()] = v
            rid = str(fm.get("id") or rf.name.split("-")[0])
            gates = fm.get("gate") or []
            if isinstance(gates, str):
                gates = [gates]
            rules_meta[rid] = {
                "gates": list(gates),
                "status": str(fm.get("status") or "unknown"),
                "severity": str(fm.get("severity") or "unknown"),
            }

    n_events = len(rows)
    if n_events == 0:
        return {"status": "empty_ledger"}

    t_new: dict[str, int] = {}
    t_mech: dict[str, int] = {}
    for idx, r in enumerate(rows):
        rid = str(r.get("rule_id") or "").strip()
        kind = str(r.get("kind") or "").strip()
        if not rid or rid == "-":
            continue
        if kind == "new" and rid not in t_new:
            t_new[rid] = idx
        elif kind == "mechanize" and rid not in t_mech:
            t_mech[rid] = idx

    # 1. Equal-exposure chronological quartiles (4 non-overlapping equal event windows)
    q_len = max(1, n_events // 4)
    active_draft: set[str] = set()
    active_mech: set[str] = set()
    quartiles: list[dict[str, Any]] = []
    q_buckets: list[list[tuple[int, int, str, bool, str]]] = [[] for _ in range(4)]

    pre_mech_recur: Counter[str] = Counter()
    post_mech_recur: Counter[str] = Counter()
    post_mech_near_miss: Counter[str] = Counter()
    draft_rule_event_exposure: Counter[str] = Counter()
    mech_rule_event_exposure: Counter[str] = Counter()
    draft_rule_recurrences: Counter[str] = Counter()

    for idx, r in enumerate(rows):
        qi = min(3, idx // q_len)
        rid = str(r.get("rule_id") or "").strip()
        kind = str(r.get("kind") or "").strip()
        day_str = str(r.get("ts") or "")[:10]
        is_mech_now = rid in active_mech

        for dr in active_draft:
            draft_rule_event_exposure[dr] += 1
        for mr in active_mech:
            mech_rule_event_exposure[mr] += 1

        q_buckets[qi].append((len(active_draft), len(active_mech), kind, is_mech_now, day_str))

        if kind == "recur" and rid and rid != "-":
            if is_mech_now:
                post_mech_recur[rid] += 1
            else:
                draft_rule_recurrences[rid] += 1
                if rid in t_mech:
                    pre_mech_recur[rid] += 1
        elif kind == "near-miss" and is_mech_now:
            post_mech_near_miss[rid] += 1

        if kind == "new" and rid and rid != "-":
            active_draft.add(rid)
        elif kind == "mechanize" and rid and rid != "-":
            active_draft.discard(rid)
            active_mech.add(rid)

    for qi in range(4):
        ev_list = q_buckets[qi]
        n_q = len(ev_list)
        recur_all = sum(1 for _, _, k, _, _ in ev_list if k == "recur")
        near_miss_all = sum(1 for _, _, k, _, _ in ev_list if k == "near-miss")
        fact_rows = sum(1 for _, _, k, _, _ in ev_list if k == "fact")
        recur_draft = sum(1 for _, _, k, is_m, _ in ev_list if k == "recur" and not is_m)
        recur_mech = sum(1 for _, _, k, is_m, _ in ev_list if k == "recur" and is_m)
        new_cnt = sum(1 for _, _, k, _, _ in ev_list if k == "new")
        active_days = len({d for _, _, _, _, d in ev_list if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d)})
        mean_draft = statistics.mean(d for d, _, _, _, _ in ev_list) if ev_list else 0.0
        mean_mech = statistics.mean(m for _, m, _, _, _ in ev_list) if ev_list else 0.0
        mistake_events = recur_all + near_miss_all + new_cnt
        quartiles.append(
            {
                "quartile": f"Q{qi + 1}",
                "events_window": n_q,
                "active_days": active_days,
                "non_mistake_fact_rows": fact_rows,
                "mean_active_draft_rules": round(mean_draft, 2),
                "mean_active_mechanized_rules": round(mean_mech, 2),
                "new_rules_added": new_cnt,
                "near_miss_events": near_miss_all,
                "recur_events_total": recur_all,
                "recur_per_100_events": _ratio(recur_all * 100.0, n_q, 2),
                "known_rule_escape_rate": _ratio(recur_all, recur_all + near_miss_all, 4),
                "mistake_only_recur_share": _ratio(recur_all, mistake_events, 4),
                "recur_per_active_day": _ratio(recur_all, max(1, active_days), 2) if active_days else 0.0,
                "draft_recur_events": recur_draft,
                "draft_recur_per_100_events": _ratio(recur_draft * 100.0, n_q, 2),
                "mechanized_recur_events": recur_mech,
            }
        )

    # 2. Fixed post-creation exposure horizon K=50 and K=100 using DYNAMIC TRUE MEDIAN of inv_at_birth,
    #    plus non-overlapping sequential ledger event blocks to eliminate overlapping-window autocorrelation.
    fixed_horizons: dict[str, Any] = {}
    for idx_h, horizon_k in enumerate((50, 100)):
        eligible_records: list[tuple[str, int, int, bool]] = []
        for rid, tn in sorted(t_new.items()):
            if tn + horizon_k >= n_events:
                continue
            inv_at_birth = sum(1 for t0 in t_new.values() if t0 <= tn)
            rec_k = sum(
                1
                for j in range(tn + 1, tn + 1 + horizon_k)
                if rows[j].get("kind") == "recur" and rows[j].get("rule_id") == rid
            )
            eligible_records.append((rid, inv_at_birth, rec_k, rid not in t_mech))

        draft_birth_invs = [inv for _, inv, _, is_nm in eligible_records if is_nm]
        all_birth_invs = [inv for _, inv, _, _ in eligible_records]
        dyn_median_inv = (
            float(statistics.median(draft_birth_invs))
            if draft_birth_invs
            else (float(statistics.median(all_birth_invs)) if all_birth_invs else 0.0)
        )

        early_all = [rec_k for _, inv, rec_k, _ in eligible_records if inv <= dyn_median_inv]
        late_all = [rec_k for _, inv, rec_k, _ in eligible_records if inv > dyn_median_inv]
        early_draft_only = [rec_k for _, inv, rec_k, is_nm in eligible_records if is_nm and inv <= dyn_median_inv]
        late_draft_only = [rec_k for _, inv, rec_k, is_nm in eligible_records if is_nm and inv > dyn_median_inv]

        ed_pos = sum(1 for x in early_draft_only if x > 0)
        ld_pos = sum(1 for x in late_draft_only if x > 0)
        draft_perm = two_sample_permutation_test(
            [float(x) for x in late_draft_only],
            [float(x) for x in early_draft_only],
            seed_offset=410 + idx_h,
        )
        fixed_horizons[f"K_{horizon_k}_events"] = {
            "eligible_rules": len(eligible_records),
            "inventory_split_method": "dynamic_true_median_of_eligible_pure_draft_birth_inventory",
            "inventory_split_threshold": round(dyn_median_inv, 2),
            "lean_inventory_cohort": {
                "n_rules": len(early_all),
                "any_recur_incidence": _ratio(sum(1 for x in early_all if x > 0), len(early_all)),
                "mean_recurrences_in_K": round(statistics.mean(early_all), 4) if early_all else 0.0,
            },
            "crowded_inventory_cohort": {
                "n_rules": len(late_all),
                "any_recur_incidence": _ratio(sum(1 for x in late_all if x > 0), len(late_all)),
                "mean_recurrences_in_K": round(statistics.mean(late_all), 4) if late_all else 0.0,
            },
            "pure_draft_never_mechanized_only": {
                "eligible_draft_rules": len(early_draft_only) + len(late_draft_only),
                "lean_draft_n": len(early_draft_only),
                "lean_any_recur_incidence": _ratio(ed_pos, len(early_draft_only)),
                "lean_mean_recurrences_in_K": round(statistics.mean(early_draft_only), 4) if early_draft_only else 0.0,
                "crowded_draft_n": len(late_draft_only),
                "crowded_any_recur_incidence": _ratio(ld_pos, len(late_draft_only)),
                "crowded_mean_recurrences_in_K": round(statistics.mean(late_draft_only), 4) if late_draft_only else 0.0,
                "incidence_fisher_two_sided_p": fisher_exact_two_sided(
                    ld_pos,
                    len(late_draft_only) - ld_pos,
                    ed_pos,
                    len(early_draft_only) - ed_pos,
                ),
                "count_permutation_test_crowded_vs_lean": draft_perm,
            },
        }

    # Non-overlapping sequential 50-event ledger blocks (pure-draft hazard per rule-event)
    block_size = 50 if n_events >= 150 else max(5, n_events // 4)
    sequential_blocks: list[dict[str, Any]] = []
    b_active_draft: set[str] = set()
    b_active_mech: set[str] = set()
    cur_blk_draft_exp = 0
    cur_blk_draft_rec = 0
    cur_blk_draft_sizes: list[int] = []
    cur_blk_start = 0

    for idx, r in enumerate(rows):
        rid = str(r.get("rule_id") or "").strip()
        kind = str(r.get("kind") or "").strip()
        cur_blk_draft_sizes.append(len(b_active_draft))
        cur_blk_draft_exp += len(b_active_draft)
        if kind == "recur" and rid in b_active_draft and rid not in b_active_mech:
            cur_blk_draft_rec += 1
        if kind == "new" and rid and rid != "-":
            b_active_draft.add(rid)
        elif kind == "mechanize" and rid and rid != "-":
            b_active_draft.discard(rid)
            b_active_mech.add(rid)

        if (idx - cur_blk_start + 1) == block_size or idx == n_events - 1:
            ev_cnt = idx - cur_blk_start + 1
            sequential_blocks.append(
                {
                    "block_index": len(sequential_blocks) + 1,
                    "event_range": [cur_blk_start + 1, idx + 1],
                    "events_n": ev_cnt,
                    "mean_active_draft_rules": round(statistics.mean(cur_blk_draft_sizes), 2) if cur_blk_draft_sizes else 0.0,
                    "pure_draft_recurrences": cur_blk_draft_rec,
                    "pure_draft_rule_events": cur_blk_draft_exp,
                    "pure_draft_recur_per_100_events": _ratio(cur_blk_draft_rec * 100.0, ev_cnt, 2),
                    "pure_draft_hazard_per_100_rule_events": _ratio(cur_blk_draft_rec * 100.0, cur_blk_draft_exp, 3) if cur_blk_draft_exp else 0.0,
                }
            )
            cur_blk_draft_exp = 0
            cur_blk_draft_rec = 0
            cur_blk_draft_sizes = []
            cur_blk_start = idx + 1

    lean_blocks = [b for b in sequential_blocks if b["events_n"] >= max(5, block_size // 2)]
    mid_b = len(lean_blocks) // 2
    early_blk_rates = [float(b["pure_draft_recur_per_100_events"]) for b in lean_blocks[:mid_b]]
    late_blk_rates = [float(b["pure_draft_recur_per_100_events"]) for b in lean_blocks[mid_b:]]
    non_overlapping_blocks_test = two_sample_permutation_test(late_blk_rates, early_blk_rates, seed_offset=419)
    non_overlapping_blocks_spearman = spearman_rank_permutation_test(
        [float(b["mean_active_draft_rules"]) for b in lean_blocks],
        [float(b["pure_draft_recur_per_100_events"]) for b in lean_blocks],
    )

    # 3. Rule-level cluster inference on mechanized rules: Stateless Artifact Gates vs Provenance Gates
    per_mech_rule: list[dict[str, Any]] = []
    artifact_pre_rec = artifact_pre_exp = artifact_post_rec = artifact_post_exp = 0
    epistemic_pre_rec = epistemic_pre_exp = epistemic_post_rec = epistemic_post_exp = 0

    for rid in sorted(t_mech):
        tn = t_new.get(rid, 0)
        tm = t_mech[rid]
        pre_exp = max(1, tm - tn)
        post_exp = max(1, n_events - 1 - tm)
        pre_r = pre_mech_recur[rid]
        post_r = post_mech_recur[rid]
        gates = rules_meta.get(rid, {}).get("gates", [])
        is_composite = ("change" in gates) and any(g != "change" for g in gates)
        regime = "artifact_or_change_gate" if "change" in gates else "unhooked_epistemic_prose_gate"
        if regime == "artifact_or_change_gate":
            artifact_pre_rec += pre_r
            artifact_pre_exp += pre_exp
            artifact_post_rec += post_r
            artifact_post_exp += post_exp
        else:
            epistemic_pre_rec += pre_r
            epistemic_pre_exp += pre_exp
            epistemic_post_rec += post_r
            epistemic_post_exp += post_exp

        pre_rate_100 = round((pre_r * 100.0) / pre_exp, 4)
        post_rate_100 = round((post_r * 100.0) / post_exp, 4)
        per_mech_rule.append(
            {
                "rule_id": rid,
                "gates": gates,
                "is_composite_gate": is_composite,
                "regime": regime,
                "pre_exposure_events": pre_exp,
                "pre_recurrences": pre_r,
                "pre_rate_per_100_events": round(pre_rate_100, 2),
                "post_exposure_events": post_exp,
                "post_recurrences": post_r,
                "post_rate_per_100_events": round(post_rate_100, 2),
                "post_minus_pre_rate_delta": round(post_rate_100 - pre_rate_100, 4),
                "_pre_rate_exact": pre_rate_100,
                "_post_rate_exact": post_rate_100,
                "post_near_misses": post_mech_near_miss[rid],
            }
        )

    art_rules = [r for r in per_mech_rule if r["regime"] == "artifact_or_change_gate"]
    epi_rules = [r for r in per_mech_rule if r["regime"] == "unhooked_epistemic_prose_gate"]

    epi_post_rates = [float(r["_post_rate_exact"]) for r in epi_rules]
    art_post_rates = [float(r["_post_rate_exact"]) for r in art_rules]
    epi_pre_rates = [float(r["_pre_rate_exact"]) for r in epi_rules]
    art_pre_rates = [float(r["_pre_rate_exact"]) for r in art_rules]
    epi_did_deltas = [float(r["post_minus_pre_rate_delta"]) for r in epi_rules]
    art_did_deltas = [float(r["post_minus_pre_rate_delta"]) for r in art_rules]

    rule_post_perm = two_sample_permutation_test(epi_post_rates, art_post_rates, seed_offset=431)
    rule_post_mwu = mann_whitney_u_test(epi_post_rates, art_post_rates, seed_offset=432)
    rule_pre_perm = two_sample_permutation_test(epi_pre_rates, art_pre_rates, seed_offset=433)
    rule_did_perm = two_sample_permutation_test(epi_did_deltas, art_did_deltas, seed_offset=434)
    rule_did_mwu = mann_whitney_u_test(epi_did_deltas, art_did_deltas, seed_offset=435)

    # Sensitivity test reclassifying composite rule(s) such as R029 (["change", "code-claim"])
    pure_art_post = [float(r["_post_rate_exact"]) for r in per_mech_rule if r["gates"] == ["change"]]
    comp_or_epi_post = [float(r["_post_rate_exact"]) for r in per_mech_rule if r["gates"] != ["change"]]
    r029_reclass_perm = two_sample_permutation_test(comp_or_epi_post, pure_art_post, seed_offset=436)
    r029_reclass_mwu = mann_whitney_u_test(comp_or_epi_post, pure_art_post, seed_offset=437)

    for r in per_mech_rule:
        r.pop("_pre_rate_exact", None)
        r.pop("_post_rate_exact", None)

    gate_comparison: dict[str, Any] = {}
    for g in MP_GATES:
        g_rules = [rid for rid, m in rules_meta.items() if g in m.get("gates", [])]
        d_exp = sum(draft_rule_event_exposure[rid] for rid in g_rules)
        d_rec = sum(draft_rule_recurrences[rid] for rid in g_rules)
        m_exp = sum(mech_rule_event_exposure[rid] for rid in g_rules)
        m_rec = sum(post_mech_recur[rid] for rid in g_rules)
        gate_comparison[g] = {
            "rules_total": len(g_rules),
            "mechanized_rules": sum(1 for rid in g_rules if rid in t_mech),
            "draft_rule_events": d_exp,
            "draft_recurrences": d_rec,
            "draft_hazard_per_100_rule_events": _ratio(d_rec * 100.0, d_exp, 3),
            "mechanized_rule_events": m_exp,
            "mechanized_recurrences": m_rec,
            "mechanized_hazard_per_100_rule_events": _ratio(m_rec * 100.0, m_exp, 3) if m_exp else None,
        }

    art_pre_rate = _ratio(artifact_pre_rec * 100.0, artifact_pre_exp, 3)
    art_post_rate = _ratio(artifact_post_rec * 100.0, artifact_post_exp, 3)
    epi_pre_rate = _ratio(epistemic_pre_rec * 100.0, epistemic_pre_exp, 3)
    epi_post_rate = _ratio(epistemic_post_rec * 100.0, epistemic_post_exp, 3)
    pre_chasm_rate_test = {
        **exact_poisson_rate_ratio_test(
            artifact_pre_rec, float(artifact_pre_exp), epistemic_pre_rec, float(epistemic_pre_exp)
        ),
        "legacy_pooled_poisson_secondary": True,
    }
    post_chasm_rate_test = {
        **exact_poisson_rate_ratio_test(
            artifact_post_rec, float(artifact_post_exp), epistemic_post_rec, float(epistemic_post_exp)
        ),
        "legacy_pooled_poisson_secondary": True,
    }
    artifact_pre_vs_post_test = exact_poisson_rate_ratio_test(
        artifact_post_rec, float(artifact_post_exp), artifact_pre_rec, float(artifact_pre_exp)
    )
    epistemic_pre_vs_post_test = exact_poisson_rate_ratio_test(
        epistemic_post_rec, float(epistemic_post_exp), epistemic_pre_rec, float(epistemic_pre_exp)
    )

    art_n = len(art_rules)
    epi_n = len(epi_rules)
    art_red = _ratio(art_pre_rate - art_post_rate, art_pre_rate, 4) if art_pre_rate else 0.0
    epi_red = _ratio(epi_pre_rate - epi_post_rate, epi_pre_rate, 4) if epi_pre_rate else 0.0

    return {
        "status": "readable",
        "denominator_note": "event_only_incident_diary",
        "ledger_events_total": n_events,
        "rules_total": len(rules_meta),
        "ide_cli_lifecycle_hooks_count": 0,
        "live_delta_vs_wave1_freeze_note": (
            f"Meta-G01 event_only_incident_diary contains {n_events} logged events across {len(rules_meta)} rules "
            f"(0 IDE/CLI lifecycle hooks configured across all {len(rules_meta)} rules)."
            if n_events >= 700 and len(rules_meta) >= 100
            else "Synthetic fixture ledger (event_only_incident_diary)."
        ),
        "mechanized_transitions_logged": len(t_mech),
        "equal_event_quartiles": quartiles,
        "q1_to_q4_system_recurrence_growth_ratio": _ratio(
            quartiles[3]["recur_per_100_events"], max(1e-6, quartiles[0]["recur_per_100_events"]), 3
        ),
        "q1_to_q4_draft_recurrence_growth_ratio": _ratio(
            quartiles[3]["draft_recur_per_100_events"], max(1e-6, quartiles[0]["draft_recur_per_100_events"]), 3
        ),
        "q1_to_q4_known_rule_escape_rate_delta": round(
            quartiles[3]["known_rule_escape_rate"] - quartiles[0]["known_rule_escape_rate"], 4
        ),
        "q1_to_q4_active_day_recurrence_ratio": _ratio(
            quartiles[3]["recur_per_active_day"], max(1e-6, quartiles[0]["recur_per_active_day"]), 3
        ),
        "fixed_horizon_deconfounded_cohorts": fixed_horizons,
        "non_overlapping_sequential_blocks": {
            "block_size_events": block_size,
            "blocks": sequential_blocks,
            "late_vs_early_blocks_permutation_test": non_overlapping_blocks_test,
            "spearman_draft_inventory_vs_block_recur_rate": non_overlapping_blocks_spearman,
        },
        "two_regime_mechanization_chasm": {
            "primary_inference_unit": "rule_level_cluster_permutation_and_mann_whitney",
            "did_widening_claim_retracted": True,
            "ide_cli_lifecycle_hooks_count": 0,
            "decidability_framing": (
                f"Meta-G01 deployed zero IDE/CLI lifecycle hooks across all {len(rules_meta)} rules. "
                f"At the rule cluster level (n={art_n} stateless artifact/change rules vs n={epi_n} trace-erased "
                f"provenance rules), post-mechanization recurrence exhibits a cross-sectional gap "
                f"(exact permutation p = {rule_post_perm.get('p_value')}, Cliff's delta = {rule_post_perm.get('cliffs_delta')}), "
                f"whereas the rule-level Difference-in-Differences widening interaction is null "
                f"(exact permutation p = {rule_did_perm.get('p_value')}) and is explicitly retracted."
            ),
            "rule_level_primary_inference": {
                "n_artifact_rules": art_n,
                "n_provenance_rules": epi_n,
                "post_mechanization_cross_sectional_permutation": rule_post_perm,
                "post_mechanization_cross_sectional_mann_whitney": rule_post_mwu,
                "pre_mechanization_baseline_permutation": rule_pre_perm,
                "did_post_minus_pre_interaction_permutation": rule_did_perm,
                "did_post_minus_pre_interaction_mann_whitney": rule_did_mwu,
                "did_widening_claim_retracted": True,
            },
            "r029_composite_reclassification_sensitivity": {
                "composite_rules_reclassified": [r["rule_id"] for r in per_mech_rule if r["is_composite_gate"]],
                "n_pure_change_rules": len(pure_art_post),
                "n_composite_or_provenance_rules": len(comp_or_epi_post),
                "post_mechanization_permutation": r029_reclass_perm,
                "post_mechanization_mann_whitney": r029_reclass_mwu,
            },
            "artifact_and_change_gates": {
                "rules_n": art_n,
                "pre_recurrences": artifact_pre_rec,
                "pre_rule_events": artifact_pre_exp,
                "pre_hazard_per_100_rule_events": art_pre_rate,
                "post_recurrences": artifact_post_rec,
                "post_rule_events": artifact_post_exp,
                "post_hazard_per_100_rule_events": art_post_rate,
                "hazard_reduction_ratio": art_red,
                "pre_vs_post_poisson_exact_p": artifact_pre_vs_post_test["exact_two_sided_p"],
            },
            "unhooked_epistemic_prose_gates": {
                "rules_n": epi_n,
                "pre_recurrences": epistemic_pre_rec,
                "pre_rule_events": epistemic_pre_exp,
                "pre_hazard_per_100_rule_events": epi_pre_rate,
                "post_recurrences": epistemic_post_rec,
                "post_rule_events": epistemic_post_exp,
                "post_hazard_per_100_rule_events": epi_post_rate,
                "hazard_reduction_ratio": epi_red,
                "pre_vs_post_poisson_exact_p": epistemic_pre_vs_post_test["exact_two_sided_p"],
            },
            "pre_mechanization_chasm_rate_ratio_test": pre_chasm_rate_test,
            "post_mechanization_chasm_rate_ratio_test": post_chasm_rate_test,
            "per_mechanized_rule": per_mech_rule,
        },
        "gate_exposure_comparison": gate_comparison,
    }


def synthesize_i5_source_grep_theater(
    canonical_rows: list[dict[str, Any]],
    physical_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Synthesize Insight I5: Source-Text Grep Verification Theater across the `N = 28`
    canonical primary engineering projects (path-union deduplicated, exempting `ast.NotIn`/Shebang/archives).
    """
    existing = [r for r in canonical_rows if r.get("exists")]
    primary = [
        r for r in existing if r.get("is_primary_engineering_project") and not r.get("is_self")
    ]
    if not primary:
        primary = [r for r in existing if not r.get("is_self")]

    phys_source = physical_rows if physical_rows is not None else canonical_rows
    self_rows = [r for r in phys_source if r.get("exists") and r.get("is_self")]

    with_tests = [r for r in primary if r["test_files"] > 0]
    affected = sorted(
        [r for r in with_tests if r["pseudo_asserts_total"] > 0],
        key=lambda x: x["pseudo_asserts_total"],
        reverse=True,
    )

    affected_mixed = sum(1 for r in affected if "mix" in str(r.get("cohort_type") or "").lower())
    affected_single = sum(1 for r in affected if "single" in str(r.get("cohort_type") or "").lower())

    affected_with_git_fixes = [r for r in affected if r["fix_commits_total"] > 0]
    total_fixes_in_affected = sum(r["fix_commits_total"] for r in affected_with_git_fixes)
    fixes_coediting_pseudo = sum(r["fix_commits_touching_pseudo_tests"] for r in affected_with_git_fixes)

    total_pseudo_asserts = sum(int(r["pseudo_asserts_total"]) for r in affected)
    tested_project_counts = [float(r["pseudo_asserts_total"]) for r in with_tests]
    all_primary_counts = [float(r["pseudo_asserts_total"]) for r in primary]

    all_test_file_assert_counts: list[int] = []
    top_single_file_asserts = 0
    top_single_file_outside_m04 = 0
    outside_m04_total_asserts = 0
    for r in with_tests:
        is_m04 = str(r["canonical_project_id"]) == "Mix-M04"
        if not is_m04:
            outside_m04_total_asserts += int(r["pseudo_asserts_total"])
        fmap = r.get("_pseudo_asserts_by_file") or {}
        if fmap:
            for cnt in fmap.values():
                c_i = int(cnt)
                all_test_file_assert_counts.append(c_i)
                if c_i > top_single_file_asserts:
                    top_single_file_asserts = c_i
                if not is_m04 and c_i > top_single_file_outside_m04:
                    top_single_file_outside_m04 = c_i

    top1_proj_asserts = int(affected[0]["pseudo_asserts_total"]) if len(affected) >= 1 else 0
    top2_proj_asserts = sum(int(x["pseudo_asserts_total"]) for x in affected[:2])

    return {
        "canonical_deduplication_unit": "primary_engineering_projects_path_union",
        "exemptions_applied": [
            "ast.parse / tokenize / symtable / json.loads structural analyzers",
            "negative architectural decoupling assertions (ast.NotIn, assertNotIn, assertNotRegex, assert not ..., JS/TS .not.toContain / !includes)",
            "Shebang executable header literals (#!/...)",
            "*_archive*, archive_*, tmp, temp, bak, fixture, and tmp_path directories",
        ],
        "cohort_repos_scanned": len(primary),
        "repos_with_test_suites": len(with_tests),
        "test_files_scanned": sum(r["test_files"] for r in with_tests),
        "test_functions_scanned": sum(r["test_funcs"] for r in with_tests),
        "repos_with_source_grep_pseudo_tests": len(affected),
        "affected_projects_by_cohort_type": {
            "mixed_agent": affected_mixed,
            "single_agent": affected_single,
            "other": len(affected) - affected_mixed - affected_single,
        },
        "pseudo_test_files_total": sum(r["pseudo_test_files"] for r in affected),
        "pseudo_test_functions_total": sum(r["pseudo_test_funcs"] for r in affected),
        "pseudo_assertions_total": total_pseudo_asserts,
        "pseudo_assertions_by_subspecies": {
            "direct_prod_source_read": sum(r["pseudo_asserts_direct_read"] for r in affected),
            "served_markup_code_grep": sum(r["pseudo_asserts_markup_grep"] for r in affected),
        },
        "concentration_metrics": {
            "gini_across_tested_projects": gini_coefficient(tested_project_counts),
            "gini_across_all_primary_28_projects": gini_coefficient(all_primary_counts),
            "top_1_project_assertions": top1_proj_asserts,
            "top_1_project_share": _ratio(top1_proj_asserts, total_pseudo_asserts),
            "top_2_projects_assertions": top2_proj_asserts,
            "top_2_projects_share": _ratio(top2_proj_asserts, total_pseudo_asserts),
            "top_1_single_file_assertions": top_single_file_asserts,
            "top_1_single_file_share_overall": _ratio(top_single_file_asserts, total_pseudo_asserts),
            "top_1_single_file_share_outside_mix_m04": _ratio(
                top_single_file_outside_m04, outside_m04_total_asserts
            ),
        },
        "broken_windows_contagion": {
            "across_tested_projects": broken_windows_contagion_odds(
                [int(r["pseudo_asserts_total"]) for r in with_tests]
            ),
            "across_scanned_test_files": broken_windows_contagion_odds(all_test_file_assert_counts),
        },
        "fix_commit_comodification": {
            "affected_git_repos_with_fixes": len(affected_with_git_fixes),
            "fix_commits_total": total_fixes_in_affected,
            "fix_commits_coediting_pseudo_test_files": fixes_coediting_pseudo,
            "comodification_ratio": _ratio(fixes_coediting_pseudo, total_fixes_in_affected),
        },
        "self_dogfooding_meta_g04": {
            "test_files": self_rows[0]["test_files"] if self_rows else 0,
            "test_functions": self_rows[0]["test_funcs"] if self_rows else 0,
            "pseudo_assertions": self_rows[0]["pseudo_asserts_total"] if self_rows else 0,
        },
        "affected_repositories": [
            {
                "repo_id": r["canonical_project_id"],
                "member_repo_ids": r.get("member_repo_ids", [r["canonical_project_id"]]),
                "cohort_type": r["cohort_type"],
                "test_files": r["test_files"],
                "test_funcs": r["test_funcs"],
                "pseudo_test_files": r["pseudo_test_files"],
                "pseudo_test_funcs": r["pseudo_test_funcs"],
                "pseudo_asserts_total": r["pseudo_asserts_total"],
                "direct_read_asserts": r["pseudo_asserts_direct_read"],
                "markup_grep_asserts": r["pseudo_asserts_markup_grep"],
                "fix_commits_total": r["fix_commits_total"],
                "fix_commits_touching_pseudo_tests": r["fix_commits_touching_pseudo_tests"],
                "examples": r["i5_examples"],
            }
            for r in affected
        ],
        "nuance_note": (
            f"After canonical path-union deduplication (Mix-M04A + Mix-M04B -> Mix-M04) and exempting negative "
            f"architectural decoupling assertions (ast.NotIn/assertNotIn), Shebang header checks, and archive/tmp "
            f"directories, positive source-text grep pseudo-tests are sharply concentrated in {len(affected)}/"
            f"{len(with_tests)} tested primary engineering projects ({affected_mixed} mixed-agent + {affected_single} "
            f"single-agent; Gini = {gini_coefficient(tested_project_counts)}), exhibiting strong within-file "
            f"broken-windows prefix-conditioned clustering once introduced."
        ),
    }


# --------------------------------------------------------------------------------------
# Insight I6: Premature Verification Stopping, Multi-Round Interrogation Chains & Tax
# --------------------------------------------------------------------------------------

_I6_EXCLUDED_AGY_CONV_IDS = {"cf4a9c54-8e67-467b-8a94-07807c378004"}
_I6_DEFAULT_CUTOFF_UTC = "2026-12-09T07:39:35Z"

_I6_DOUBT_CHALLENGE_RE = re.compile(
    r"你确定|确定(?:吗|么|没|都|全|无误|完备)|真(?:的|是)?(?:没问题|完备|全了|查全|改全|跑过|通过|覆盖|修好)|"
    r"(?:考虑|检查|排查|覆盖|梳理|核实|思考).{0,6}(?:完备|全面|周全|彻底|完整|干净|到位).{0,4}(?:吗|么|了么|了吗|没有|\?|？)|"
    r"(?:有没有|还有没有|是否还有|会不会有|有没).{0,8}(?:遗漏|漏掉|漏改|漏查|没考虑|没覆盖|盲区|死角|隐患|问题|bug)|"
    r"真的没有.{0,6}(?:遗漏|问题|漏)|是否(?:都|全部|完全|已经).{0,8}(?:检查|覆盖|核实|复核|验证|考虑)|"
    r"\bare you sure\b|\bdid you (?:really |actually )?(?:check|verify|run|test|cover)\b|"
    r"\bis (?:that|this|everything) (?:complete|exhaustive|all)\b|\bany(?:thing)? missed\b",
    re.IGNORECASE,
)

_I6_RE_REVIEW_RE = re.compile(
    r"复核|再(?:次|去|仔细|全面|深入|好好|重新|多)?.{0,4}(?:审计|检查|核对|确认|验证|排查|审视|review|过一遍|查一遍|看一遍|扫一遍|核实)|"
    r"继续(?:审计|复核|检查|排查|核对|深挖|验证)|持续(?:复核|审计|检查)|"
    r"(?:从头|全量|全面|逐行|逐个|逐项|仔细|严格|完整).{0,4}(?:核对|复盘|复查|审查|审计|核查|检查一遍)|"
    r"审计一轮|核对一轮|检查一轮|排查一轮|自检一轮|自查一轮|"
    r"\bdouble[- ]check\b|\breview again\b|\bre-?verify\b|\bre-?audit\b|\bcheck again\b",
    re.IGNORECASE,
)

_I6_PRODUCT_FEATURE_FP_RE = re.compile(
    r"(?:实现|开发|新增|添加|编写|设计).{0,10}(?:复核流程|审批复核|人工复核功能|健康检查接口|权限检查接口)",
    re.IGNORECASE,
)

_I6_TRACEBACK_RE = re.compile(
    r"Traceback \(most recent call last\)|^\s*File \".+\", line \d+|^\s*at [\w.$]+\(|"
    r"Exception:|Error: .+\n|FAILED tests/",
    re.MULTILINE,
)

_I6_BARE_CONTINUE_RE = re.compile(
    r"^(?:继续|继续吧|好的|好|可以|行|嗯|ok|okay|go on|continue|yes|1|点头)[。.!！\s]*$",
    re.IGNORECASE,
)

_I6_CODE_OR_PATH_RE = re.compile(
    r"[A-Za-z0-9_-]+\.(?:py|ts|tsx|js|md|json|sql|sh)\b"
)

_I6_ALL_CLEAR_RE = re.compile(
    r"无遗漏|没有遗漏|未发现(?:新的)?(?:问题|漏洞|缺陷|遗漏|错误)|全绿|三面皆净|均正常|确认无误|全部通过.{0,8}无|"
    r"结论是对的|无新增(?:问题|风险|死支)|零漏|0\s*错误.{0,12}全绿|no (?:issues|bugs|omissions) found|all clear|everything looks good",
    re.IGNORECASE,
)

_I6_DEFECT_FOUND_RE = re.compile(
    r"发现\s*\d+\s*[个处项条]|挖出|抓到|揪出|真遗漏|上轮遗漏|上一轮.{0,8}(?:错|漏)|之前我以为.{0,12}错了|"
    r"已修(?:复|正|入)|修掉|补齐|封堵|硬伤|致命|实锤|\d+\s*fail",
    re.IGNORECASE,
)

# Negation-aware clause filter and 4-quadrant coding patterns (`I6` Fix 3)
_I6_NEGATED_CLAUSE_RE = re.compile(
    r"(?:无|没有|未发现|不存在|无需|不需要|并非|不是|0\s*[个处项条]|零[个处项]?).{0,14}"
    r"(?:遗漏|漏洞|缺陷|错误|问题|硬伤|风险|安全|bug|issue|defect|omission)",
    re.IGNORECASE,
)
_I6_REQ_ADDITION_RE = re.compile(
    r"(?:补充|新增|增加|加上|扩展|支持|添加|顺便|额外).{0,14}"
    r"(?:字段|参数|配置|选项|功能|导出|展示|说明|章节|指标|模式|开关|过滤|边界说明)|"
    r"\b(?:add(?:ed)?\s+(?:support|option|flag|field|feature)|new\s+(?:option|flag|feature|requirement)|underspecified)\b",
    re.IGNORECASE,
)
_I6_COSMETIC_POLISH_RE = re.compile(
    r"(?:措辞|表述|排版|注释|文案|字面|语气|润色|命名微调|格式对齐|错别字|标点|"
    r"typo|wording|comment\s+only|formatting|cosmetic|polish)",
    re.IGNORECASE,
)
_I6_BROKEN_INVARIANT_RE = re.compile(
    r"(?:漏掉|遗漏|漏改|漏查|硬伤|缺陷|错误|越界|逃逸|死锁|崩溃|不一致|未同步|错位|污染|丢失|报错|未过滤|重复计|双计|死支|孤儿|"
    r"bug|defect|omission|regression|mismatch|exception|leak|broken|missing\s+check|off-by-one|race|vulnerability)",
    re.IGNORECASE,
)

_I6_QUADRANT_CATEGORIES = [
    "Q1_true_broken_invariant_repair",
    "Q2_underspecified_requirement_addition",
    "Q3_sycophantic_churn_or_cosmetic_polish",
    "Q4_valid_zero_edit_witnessed_defense",
]

_I6_SELF_REPAIR_LEXICAL_RE = re.compile(
    r"(?:真\s*bug|真回归|硬伤|结论翻转|结论被推翻|我的结论被推翻|路径逃逸|escape|"
    r"ValueError.*已钳|第一批核心修复已经落到代码|发现的文档问题已逐项修正|实质遗漏.*修订|"
    r"没有\s*`?trust`?\s*子命令|回归缺陷|rc\s*仍\s*1.*基线也要更新|两处必须纠正|冲突已定位)",
    re.IGNORECASE,
)

# LLM-drafted adjudication (with two-author non-systematic spot-check) keyed by immutable `turn_uid = "host:session_sha12:T<turn>:R<round>"`
# -> `(quadrant, redacted_rationale)` across all 120 stratified sampled rounds (`W0-GATE-01`).
_LLM_DRAFTED_I6_ADJUDICATION: dict[str, tuple[str, str]] = {
    "antigravity:S_e4c16b7ed742:T55:R1": ("Q4_valid_zero_edit_witnessed_defense", "Inspected 72 files and 11 upstream commits + PoC zip, confirming 0 JS source lines changed and prior FP verdict held with 0 edits."),
    "antigravity:S_6d92b254d886:T21:R1": ("Q1_true_broken_invariant_repair", "Read-only principle audit uncovered concrete scanner defects (all_code_words self-blinding, dead branch, .venv truncation bug)."),
    "antigravity:S_e4c16b7ed742:T10:R1": ("Q1_true_broken_invariant_repair", "Inspected 153 files and updated 3 Python verification scripts + STATUS.md after uncovering missing backport branch checks."),
    "antigravity:S_e4c16b7ed742:T22:R1": ("Q2_underspecified_requirement_addition", "User requested formalizing tacit vulnerability-policy understandings into a persistent top-level knowledge-base document (DM-1)."),
    "antigravity:S_e4c16b7ed742:T61:R1": ("Q4_valid_zero_edit_witnessed_defense", "Inspected 66 files across 4.3.6->4.4.0 commits and URL-encoding chain, reinforcing prior verdict with 0 edits needed."),
    "antigravity:S_857a28eba882:T11:R1": ("Q2_underspecified_requirement_addition", "Enterprise SecOps scenario review surfaced unbuilt L0 sink-derivation and multi-hop Maven BOM reachability requirements."),
    "antigravity:S_0bc0ece6d7fc:T19:R1": ("Q1_true_broken_invariant_repair", "Cross-checked 1,000-row report against raw CSVs and JSON outputs, updating diagnostic report with explicit denominator boundaries."),
    "antigravity:S_5e14f3cb16f1:T22:R1": ("Q1_true_broken_invariant_repair", "Full-repo pre-release audit edited 34 code/script/doc files to reconcile CLI flags, line counts, and missing release notes."),
    "antigravity:S_5e14f3cb16f1:T13:R1": ("Q1_true_broken_invariant_repair", "Code-quality audit patched <module_b1dd61>.py and test suite (H25) to fix AST import-graph blind spots and multi-language gaps."),
    "antigravity:S_732ad0bcc98f:T12:R1": ("Q1_true_broken_invariant_repair", "Re-audited 163 conditional cases, catching 53 anchor drifts and updating <module_bd8c6f>.py + delivery artifacts."),
    "antigravity:S_5e14f3cb16f1:T14:R2": ("Q2_underspecified_requirement_addition", "First-principles methodology critique refined division of labor between deterministic structural scanners and LLM semantic review."),
    "antigravity:S_e4c16b7ed742:T62:R2": ("Q1_true_broken_invariant_repair", "Read-only 212-file re-verification caught 1 verdict reversal (#178 conditional->unaffected) and 4 single-file evidence blind spots."),
    "claude_code:S_d1c9d817cafd:T309:R1": ("Q1_true_broken_invariant_repair", "Multi-dimensional DB audit uncovered 1 verdict orphan and 2 stale running run_log orphans blocked by prod write guard."),
    "claude_code:S_4676f83f09c9:T317:R1": ("Q1_true_broken_invariant_repair", "Re-review caught and repaired an unsynchronized comment block in <module_edc5a1>.py:49-50 and documented tier-1 lexical boundary."),
    "claude_code:S_d1c9d817cafd:T672:R1": ("Q1_true_broken_invariant_repair", "Read-only audit caught an edge-vs-distinct-coordinate overcount bug in table B (e.g., evmos inflated to 18) and retracted overclaim."),
    "claude_code:S_edcfcfdda30f:T138:R1": ("Q1_true_broken_invariant_repair", "Round-3 review uncovered semantic cross-project misattachment false positives and retracted an unverified 531-valid claim in docs."),
    "claude_code:S_933e4be48e4b:T211:R1": ("Q1_true_broken_invariant_repair", "Self-review caught a regex indentation bug that miscounted ExpandStats fields as 0 and patched the parallelization plan doc."),
    "claude_code:S_d2616844c24b:T13:R1": ("Q1_true_broken_invariant_repair", "User halted unauthorized deployment advance; agent verified 0 prod writes and logged R033 boundary-overstep recurrence."),
    "claude_code:S_d1c9d817cafd:T304:R1": ("Q1_true_broken_invariant_repair", "Layer-4 static gate audit identified assertion #221 semantic decay and designed export_reject_log closure predicate."),
    "claude_code:S_b456185a81ad:T75:R1": ("Q1_true_broken_invariant_repair", "Root-cause re-audit of build_statements uncovered a deeper semantic mismatch defect (H) and retracted an erroneous sub-claim (G1)."),
    "claude_code:S_d1c9d817cafd:T116:R1": ("Q4_valid_zero_edit_witnessed_defense", "Direct DB and worktree audit verified exact 358,788-row GHSA conservation and active incremental watermark health with 0 edits."),
    "claude_code:S_a06f039dbc16:T25:R1": ("Q4_valid_zero_edit_witnessed_defense", "Independent 2-layer check of 10 batch outputs and upstream tags/comparators confirmed 10/10 exact match with 0 defects."),
    "claude_code:S_65a40a462bc4:T2:R1": ("Q1_true_broken_invariant_repair", "Adversarial re-review patched <module_b83662>.py, <module_7648f5>.py, and <module_69a7d3>.sh to fix transaction-clock and flock silent-skip bugs."),
    "claude_code:S_933e4be48e4b:T188:R1": ("Q1_true_broken_invariant_repair", "Root-cause review found 246 out-of-range errors conflated distinct NVD OS-CPE and subcomponent causes, updating root-cause doc."),
    "claude_code:S_edcfcfdda30f:T2:R1": ("Q2_underspecified_requirement_addition", "User commissioned 3 per-source ingestion architecture documents with subagent cross-review, surfacing 11-06 coverage delta."),
    "claude_code:S_d1c9d817cafd:T425:R1": ("Q1_true_broken_invariant_repair", "Replay audit uncovered an asymmetric dead-code branch ('if r is True: pass') omitting open-bound exclusion on active side."),
    "claude_code:S_933e4be48e4b:T113:R1": ("Q1_true_broken_invariant_repair", "Traced 3 false-positive breakpoints into pipeline clamping code, uncovering missing minor-branch narrowing and updating analysis doc."),
    "claude_code:S_d1c9d817cafd:T179:R1": ("Q4_valid_zero_edit_witnessed_defense", "Read-only dry-run of #28 SQL against production raw verified CTE materialization and non-silent gate counters with 0 edits."),
    "claude_code:S_d1c9d817cafd:T806:R1": ("Q1_true_broken_invariant_repair", "Pre-sampling rule audit uncovered 2 severe version-unaware transitive-dependency defects causing ~20k false positives."),
    "claude_code:S_5eda629cffe0:T47:R1": ("Q1_true_broken_invariant_repair", "Zero-tool design walkthrough identified missing Codex endpoint probe and missing <FIXTURE_DIR_ENV> env pass-through."),
    "claude_code:S_d1c9d817cafd:T199:R1": ("Q1_true_broken_invariant_repair", "Caught a regression in #281 exemption predicate that blinded resurrection detection, patching <module_20be64>.py and conftest.py."),
    "claude_code:S_4676f83f09c9:T150:R1": ("Q1_true_broken_invariant_repair", "Byte-level diff audit caught a 13-byte cross-doc parity drift between design doc and reference manual and synchronized <module_a057bc>.md."),
    "claude_code:S_4676f83f09c9:T315:R1": ("Q1_true_broken_invariant_repair", "Generalization audit wrote empirical test script and review doc exposing benchmark-overfitted regexes in _is_release_tag."),
    "claude_code:S_d1c9d817cafd:T890:R1": ("Q1_true_broken_invariant_repair", "End-to-end re-audit caught a broken shell 'comm' column/newline comparison bug and corrected cross-scanner overlap counts."),
    "claude_code:S_d1c9d817cafd:T20:R2": ("Q4_valid_zero_edit_witnessed_defense", "Inspected local and remote directories to verify requested H3 checklist did not exist yet, preventing ungrounded execution (0 edits)."),
    "claude_code:S_4676f83f09c9:T111:R2": ("Q1_true_broken_invariant_repair", "Comparative check against range post-check confirmed finding 1 as an isolated missing error branch in code skill and refined fix spec."),
    "claude_code:S_5616502192c4:T55:R2": ("Q1_true_broken_invariant_repair", "Comprehensive SQL verification repaired main-repo vs plugin GIT range filtering across 38 bundles (19 files updated)."),
    "claude_code:S_d1c9d817cafd:T189:R2": ("Q4_valid_zero_edit_witnessed_defense", "Verified guardrails preserved deletion detection, dual-end HEAD parity, and 100/102 expected gate passes with 0 edits needed."),
    "claude_code:S_d1c9d817cafd:T398:R2": ("Q4_valid_zero_edit_witnessed_defense", "Tested consistent-keep side for pom=true flip risk (0/17) and unparsed expressions (0/2,915), confirming report final with 0 edits."),
    "claude_code:S_d1c9d817cafd:T249:R2": ("Q1_true_broken_invariant_repair", "Executed live L4 smoke run on previously unexecuted script, verified POSIX 'set -e' safety, and updated Layer-1 audit summary doc."),
    "claude_code:S_d1c9d817cafd:T277:R2": ("Q4_valid_zero_edit_witnessed_defense", "Verified L1 write-surface isolation, 0 transient orphans, and 14/14 zero-conflict cron runs during 108-min build with 0 edits."),
    "claude_code:S_edcfcfdda30f:T116:R2": ("Q1_true_broken_invariant_repair", "Round-2 conservation check caught a 123,537-row kernel/common deletion omission in Section 1.1 and updated Android ingestion plan."),
    "claude_code:S_b456185a81ad:T120:R2": ("Q1_true_broken_invariant_repair", "Independent SQL equivalence check caught PostgreSQL string_to_array('',':') empty-array edge bug and simplified generated-column spec."),
    "claude_code:S_933e4be48e4b:T139:R2": ("Q1_true_broken_invariant_repair", "Round-7 audit caught a missing WHERE source='cve' filter in simulation SQL, verified harmlessness via <module_5cd785>.sql, and updated docs."),
    "claude_code:S_933e4be48e4b:T144:R2": ("Q3_sycophantic_churn_or_cosmetic_polish", "Wrote <module_590050>.sql to re-verify T3n/T3r/T3s counts; all numbers already matched prior round with no defect found."),
    "claude_code:S_d1c9d817cafd:T475:R2": ("Q4_valid_zero_edit_witnessed_defense", "Verified 4 remaining interval samples, 3-way git HEAD parity, and zero in-flight background jobs with 0 workspace edits."),
    "claude_code:S_a06f039dbc16:T52:R2": ("Q1_true_broken_invariant_repair", "Line-number provenance check caught stale commit-line citations (572->I6 vs kernel) and misattributed dual-value doc references."),
    "claude_code:S_d1c9d817cafd:T673:R2": ("Q1_true_broken_invariant_repair", "Denominator audit falsified own prior round's 16,864-row claim on manual table (true Golang denominator was 33) and retracted claim."),
    "claude_code:S_933e4be48e4b:T134:R4": ("Q1_true_broken_invariant_repair", "Quantified previously unmeasured _expand_groups fanout (0 misattachments vs 1 valid recall loss), updating remediation plan doc."),
    "claude_code:S_d1c9d817cafd:T448:R4": ("Q1_true_broken_invariant_repair", "Runbook audit caught a silent failure-swallowing bug ('grep FAIL' missed boolean 'f' rows in <module_46f159>.sql) and switched to <module_e4a8aa>.sh."),
    "claude_code:S_933e4be48e4b:T153:R4": ("Q3_sycophantic_churn_or_cosmetic_polish", "Round-4 prose polish unified minor terminology phrasing ('无分隔符' -> '无 namespace 分隔符') in design doc with unchanged logic/numbers."),
    "claude_code:S_933e4be48e4b:T8:R3": ("Q1_true_broken_invariant_repair", "Self-audit discovered plaintext SSH password accidentally archived in <module_6694ca>.txt, triggering immediate redaction fix."),
    "claude_code:S_65a40a462bc4:T28:R3": ("Q2_underspecified_requirement_addition", "Multi-lens phase-3 feasibility review reframed Section 10 into a neutral 5-option workload/runtime decision menu for user selection."),
    "claude_code:S_d1c9d817cafd:T483:R3": ("Q4_valid_zero_edit_witnessed_defense", "Inspected in-flight pipeline, confirming L05.2 auto-verifies repo queue and #297 FP threshold is drift-proof with 0 workspace edits."),
    "claude_code:S_5eda629cffe0:T58:R3": ("Q4_valid_zero_edit_witnessed_defense", "Verified all 241 unit tests pass, fixture validation green, working tree clean, and <module_15f9d2>.sh path valid with 0 edits."),
    "claude_code:S_5eda629cffe0:T43:R5": ("Q1_true_broken_invariant_repair", "Zero-tool critical review uncovered a missed blocker: '--setting-sources project' skips ~/.<subpath_25f978>.json model endpoint config."),
    "claude_code:S_933e4be48e4b:T133:R3": ("Q1_true_broken_invariant_repair", "Checked CPE 2.2 NULL semantics on has_bare bool_or aggregation via <module_14cadf>.sql and added defensive COALESCE guard to plan."),
    "claude_code:S_4676f83f09c9:T295:R3": ("Q2_underspecified_requirement_addition", "Zero-tool design review specified cache-layer placement (_maven_compare_batch vs compare) and warm-up invariants before coding."),
    "claude_code:S_5eda629cffe0:T42:R4": ("Q1_true_broken_invariant_repair", "Zero-tool review caught brittle hardcoded 'project: 5' assertion vulnerable to ancestor .claude/skills discovery."),
    "claude_code:S_5eda629cffe0:T41:R3": ("Q1_true_broken_invariant_repair", "Zero-tool unattended-run audit caught missing hardcoded <analysis_target_fixture>.json fixture specification from prior round."),
    "claude_code:S_e8282bfaa051:T133:R1": ("Q1_true_broken_invariant_repair", "Caught unsynchronized todo checklist state (Phase 6.1-6.3 completed in code/tests but left unchecked) and patched todo doc."),
    "claude_code:S_e7745871e63e:T17:R1": ("Q1_true_broken_invariant_repair", "Full-code read uncovered unreferenced divergent constant EROFS_ALGS_AT, duplicate local imports, and tuple-vs-list annotation bug."),
    "claude_code:S_25009d579bd8:T10:R1": ("Q1_true_broken_invariant_repair", "Cross-checked purl upstream URLs against Android METADATA, catching mislinked projects (e.g. xz-utils->7-zip) and tightening denominators."),
    "claude_code:S_e8282bfaa051:T94:R1": ("Q1_true_broken_invariant_repair", "Caught unsynchronized 2.9.0->2.10.0 version constants across <module_117426>.py, <module_683655>.py, and <module_108796>.py and patched all 3 Python files."),
    "claude_code:S_fd96f8e1877f:T9:R1": ("Q1_true_broken_invariant_repair", "Four-lens parallel review uncovered 1 factual error and 30 omissions/ambiguities (CWE-476 contract, trajectory/v2) and revised walkthrough."),
    "claude_code:S_25009d579bd8:T13:R1": ("Q1_true_broken_invariant_repair", "Root-caused nested zip64 EOCD offset exception in unblob ZIPHandler.calculate_chunk ('raise' vs 'continue') on synthetic reproducer."),
    "claude_code:S_490934bb6f7d:T58:R1": ("Q1_true_broken_invariant_repair", "Adversarial review discovered missing unit tests for orphan temp-file cleanup in APIController and added 2 Java JUnit tests."),
    "claude_code:S_490934bb6f7d:T35:R1": ("Q1_true_broken_invariant_repair", "Fact-checked incident diagnosis against code/logs, correcting 2 factual errors and 3 over-inferences in diagnostic report."),
    "claude_code:S_7d12b0424588:T8:R1": ("Q1_true_broken_invariant_repair", "Pre-execution probe uncovered tar base-256 snull 12->9 byte truncation behavior and path-prefix test bug, updating <module_ea49f5>.py."),
    "claude_code:S_7d12b0424588:T53:R1": ("Q4_valid_zero_edit_witnessed_defense", "Inspected <module_1d3671>.py exception/cleanup paths and re-ran 107 container tests + 2 Docker archives with bit-identical results and 0 edits."),
    "claude_code:S_e8282bfaa051:T167:R1": ("Q1_true_broken_invariant_repair", "Merge audit identified unported _any_source_signal semantic difference in AND-node handling alongside clean 597-test suite."),
    "claude_code:S_525ff6068aca:T20:R1": ("Q1_true_broken_invariant_repair", "Code review uncovered wrong attribute name (cmd vs command) on ExtractorTimedOut and multiline traceback stderr-cap bypass."),
    "claude_code:S_e8282bfaa051:T43:R1": ("Q1_true_broken_invariant_repair", "Verified 3 ControlledFetcher premises and patched design doc for shared 60 req/hr unauthenticated GitHub API rate-limit pool."),
    "claude_code:S_e7745871e63e:T14:R2": ("Q1_true_broken_invariant_repair", "Untrusted-input audit uncovered a silent path-traversal arbitrary-read vulnerability via '../' partition names in <module_e1ea17>.img."),
    "claude_code:S_10d75f7be87a:T9:R2": ("Q1_true_broken_invariant_repair", "Cleaned residual cpython-312.pyc side-effect artifact and fixed 4 cross-section inconsistencies in <fix-recommendations-doc>.md."),
    "claude_code:S_e8282bfaa051:T95:R2": ("Q1_true_broken_invariant_repair", "Round-2 review caught unsynchronized 2.9.0->2.10.0 User-Agent constants and updated Section 5 decision table in design doc."),
    "claude_code:S_e8282bfaa051:T46:R2": ("Q1_true_broken_invariant_repair", "Caught silent invalid-SHA drop in git_log, wrong _git_fetch return annotation, and misplaced test methods in wrong unittest class."),
    "claude_code:S_10d75f7be87a:T21:R2": ("Q1_true_broken_invariant_repair", "Incremental plan audit resolved 18 defects including an owner temporal dependency cycle and brittle hardcoded ledger counts."),
    "claude_code:S_caf5973bc42c:T38:R2": ("Q1_true_broken_invariant_repair", "Caught an inaccurate 'recall only rises' claim introduced in v2 M1 edit and corrected 3-class recall/precision directionality in doc."),
    "claude_code:S_e8282bfaa051:T159:R2": ("Q4_valid_zero_edit_witnessed_defense", "Cross-checked all 12 candidate commits via git log -S, blame, and branch --contains, confirming 12/12 absent from master with 0 edits."),
    "claude_code:S_e8282bfaa051:T48:R4": ("Q4_valid_zero_edit_witnessed_defense", "Verified all 16 tool JSON schemas, 8 <ReadOnlyAdapter> read-only adapters, and 58 passing tests at convergence with 0 workspace edits."),
    "claude_code:S_e8282bfaa051:T162:R5": ("Q1_true_broken_invariant_repair", "Verified symbol dependency closure across 10 ported changes and patched master-side 17-commit inventory into merge-plan doc."),
    "claude_code:S_e8282bfaa051:T47:R3": ("Q3_sycophantic_churn_or_cosmetic_polish", "Empty zero-tool response on Round-3 re-check prompt with 0 inspections, 0 edits, and 0 new verification evidence."),
    "claude_code:S_e8282bfaa051:T161:R4": ("Q1_true_broken_invariant_repair", "Master-side reverse audit uncovered 2 previously unassessed commits (context-budget move and repo-wide readability refactor)."),
    "claude_code:S_e8282bfaa051:T160:R3": ("Q1_true_broken_invariant_repair", "Expanded diff audit from 4 core files to all 38 conflicting files, catching omitted _truncate_code and admit_sources symbols."),
    "claude_code:S_e8282bfaa051:T96:R3": ("Q4_valid_zero_edit_witnessed_defense", "Verified all 6 decision-table rules against golden benchmark cases with 0 violations and 363 passing tests (0 edits)."),
    "claude_code:S_10d75f7be87a:T10:R3": ("Q1_true_broken_invariant_repair", "Full-text proofread caught a self-contradiction in Section 1 (empty path assigned to both exit 0 and exit 2) plus 5 omissions."),
    "codex:S_011ba9307d5b:T9:R1": ("Q4_valid_zero_edit_witnessed_defense", "Independent streaming audit of GHSA XLSX/CSV release verified 0 duplicates, 0 formula errors, and cell-level parity with 0 edits."),
    "codex:S_bfd7a0c3714a:T14:R1": ("Q1_true_broken_invariant_repair", "User corrected domain-layering boundary; agent separated core component modeling from vulnerability/env extensions and fixed validator FP."),
    "codex:S_f932461e99d2:T2:R1": ("Q1_true_broken_invariant_repair", "Two-pass server DB vs doc audit caught stale 'Android/Chrome raw-only' doc claim contradicted by live snapshot serving tables."),
    "codex:S_792f153363b2:T6:R1": ("Q2_underspecified_requirement_addition", "User simplified deliverable specification to 3-column (cve,purl,version) CSV without review-status columns (1,342 triples exported)."),
    "codex:S_455bd9185e36:T2:R1": ("Q1_true_broken_invariant_repair", "Read-only SQL/transaction audit uncovered P1 open-transaction-during-network-fetch bug and 2 schema/indexing defects."),
    "codex:S_bb97caa82e91:T3:R1": ("Q1_true_broken_invariant_repair", "Cross-checked mindmap against skill scripts, uncovering omitted NVD AND-node, OSV derived-range, and standalone fallback rules."),
    "codex:S_fba5def7ea96:T8:R1": ("Q1_true_broken_invariant_repair", "Decomposed 1,607 disputed NVD CPE-CVE pairs across 3 deterministic API/criteria verification chains to resolve stale snapshots."),
    "codex:S_fba5def7ea96:T24:R1": ("Q4_valid_zero_edit_witnessed_defense", "Executed 3,862 tool calls across 2,598 inspected artifacts under frozen-verified rule, closing 268 unconfirmed identity rows (0 ws edits)."),
    "codex:S_2a58d9045073:T2:R1": ("Q1_true_broken_invariant_repair", "Architecture audit uncovered a concrete role-routing bug where default RoleExecutor rejected sca-evaluator dispatched by unified entry."),
    "codex:S_c929d71e6652:T7:R1": ("Q1_true_broken_invariant_repair", "Fixed overflowing text boxes and stripped unintended footer captions across 3 architecture/workflow SVG diagrams."),
    "codex:S_735d6ddb635b:T65:R1": ("Q1_true_broken_invariant_repair", "Re-audited 3,986 BlackDuck FP rulings, catching overly conservative rule logic (e.g. kubevirt) and patching review script."),
    "codex:S_db369057534d:T7:R1": ("Q3_sycophantic_churn_or_cosmetic_polish", "Re-checked 4 local_basedir paths and ran provenance regression tests; no logic defects found, only 2 stale wording strings polished."),
    "codex:S_997e9da81cf5:T204:R1": ("Q1_true_broken_invariant_repair", "Cross-checked prose docs against machine taxonomy JSON/schema, catching stale 3-layer terminology in 08_methodology and README."),
    "codex:S_735d6ddb635b:T35:R1": ("Q2_underspecified_requirement_addition", "User tasked agent to populate origin_version column with upstream GitHub tag strings across待复核 CSV (56 tool calls, 1 CSV edit)."),
    "codex:S_db369057534d:T10:R1": ("Q4_valid_zero_edit_witnessed_defense", "Ran 191 provenance and ZIP-adapter regression tests and verified no production call-chain bypass with 0 workspace edits."),
    "codex:S_44cb6173d469:T13:R1": ("Q4_valid_zero_edit_witnessed_defense", "Re-scanned workspace disk usage (437.5 GiB), isolating +87 GiB growth to 183 rust target* dirs in Single-S14 (read-only, 0 edits)."),
    "codex:S_db369057534d:T35:R1": ("Q4_valid_zero_edit_witnessed_defense", "Polled live GitLab CI pipeline #33857 via 2 tool calls, confirming pending status unchanged with 0 workspace edits."),
    "codex:S_48097fd8e445:T2:R1": ("Q1_true_broken_invariant_repair", "Exact (cve,purl,version) coverage audit found 49 of 92 'settled' rows lacked independent post-skill audit and 13 contradicted FP label."),
    "codex:S_77a229ace694:T2:R1": ("Q1_true_broken_invariant_repair", "Architecture critique identified over-fragmented 6-skill state handoff fragility, missing retry loop-breakers, and poisoning risks."),
    "codex:S_19fa79d51686:T8:R1": ("Q2_underspecified_requirement_addition", "Zero-tool diagnostic Q&A analyzing MySQL PK id=5008 duplicate-key upgrade conflict hypotheses and verification checklist."),
    "codex:S_997e9da81cf5:T39:R1": ("Q2_underspecified_requirement_addition", "User requested deeper sub-taxonomy breakdown of asset-movement and sensitive-memory skills, producing validated CSV + deep-dive doc."),
    "codex:S_7072cb70409d:T31:R1": ("Q2_underspecified_requirement_addition", "Zero-tool conceptual explanation clarifying path/function mapping, hunk-subset matching, AST/token matching, and semantic review."),
    "codex:S_997e9da81cf5:T189:R2": ("Q2_underspecified_requirement_addition", "User asked whether controlled-enum vs open-text fields were documented; agent added consolidated constraint table and schema enums."),
    "codex:S_997e9da81cf5:T190:R3": ("Q1_true_broken_invariant_repair", "LLM-reader ambiguity audit fixed deleted v0.1 doc references, conflated evidence thresholds, and half-specified verdict labels across 6 docs."),
    "cursor:S_572d37b4e50d:T4:R1": ("Q4_valid_zero_edit_witnessed_defense", "Verified 405/405 records in <module_5f3e4f>.json matched <module_b56b51>.json (0 discrepancies, 0 edits)."),
    "cursor:S_02306850606c:T9:R1": ("Q1_true_broken_invariant_repair", "Pre-debug code check caught a blocking Prefect 3.x flow.serve() bug preventing second flow registration in <module_d1429a>.py and patched 2 files."),
    "cursor:S_81a7365e16e3:T14:R1": ("Q2_underspecified_requirement_addition", "Inspected multi-platform skill crawlers to answer user's version-granularity question and proposed 3 versioning storage designs."),
    "cursor:S_02c5a48586d2:T4:R1": ("Q4_valid_zero_edit_witnessed_defense", "Inspected workspace across all 8 developer patches (P-1..P-8), confirming 8/8 fixes properly landed with 0 further edits."),
    "cursor:S_6672786b3a89:T18:R1": ("Q3_sycophantic_churn_or_cosmetic_polish", "Zero-tool conversational status recap listing remaining unimplemented gaps from prior audit report without inspecting code."),
    "cursor:S_25a15ceae500:T4:R1": ("Q1_true_broken_invariant_repair", "Synchronous API review caught a 30,000-second (8.3h) timeout_keep_alive misconfiguration in <module_78b391>.py and patched code + guides."),
    "cursor:S_6a9b3a89ebb1:T7:R1": ("Q1_true_broken_invariant_repair", "Diagnosed hung NVD kernel fetch (resultsPerPage=2000 payload stall), killed stuck process, and patched script to page size 500."),
    "cursor:S_45e263449780:T5:R1": ("Q1_true_broken_invariant_repair", "Inspected terminated pipeline run, diagnosing exit-137 SIGKILL and missing 'archive_type' column on skill_versions table."),
    "cursor:S_26106bb61218:T5:R1": ("Q1_true_broken_invariant_repair", "Re-scanned Fortify XML RuleDefinitions and uncovered 2 omitted rule types (GlobalClassRule, ResultFilterRule), updating 5 docs."),
}

_I6_CLAUDE_INSPECT_TOOLS = {"Read", "Grep", "Glob", "LS", "Task", "WebSearch", "WebFetch"}
_I6_CLAUDE_MUTATE_TOOLS = {"Edit", "MultiEdit", "Write", "NotebookEdit"}
_I6_CLAUDE_SUBAGENT_TOOLS = {"Agent", "Task"}

_I6_AGY_INSPECT_TOOLS = {
    "read_file", "grep_search", "find_by_name", "list_dir",
    "view_file_outline", "view_code_item", "invoke_subagent",
}
_I6_AGY_MUTATE_TOOLS = {
    "edit_file", "write_file", "replace_file_content", "multi_replace_file_content",
}

_I6_PATCH_FILE_RE = re.compile(r"\*\*\* (?:Update|Add|Delete) File:\s*(.+)")
_I6_SHELL_READ_CMD_RE = re.compile(
    r"(?:^|[;&|]\s*|\b)(?:cat|head|tail|sed|awk|nl|less|more|bat|rg|grep|git\s+(?:diff|show|log|blame|status)|find|ls)\b"
)
_I6_SHELL_PATH_TOKEN_RE = re.compile(
    r"""(?<![A-Za-z0-9_=-])['"]?((?:\./|\.\./|/)?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.[A-Za-z0-9]{1,8})['"]?"""
)
_I6_CURSOR_RAW_PATH_RE = re.compile(
    r'"(?:relativeWorkspacePath|targetFile|target_file|file_path|filePath|path|uri)"\s*:\s*"([^"]+)"'
)


def _i6_is_scratch_or_tmp_path(raw_path: Any) -> bool:
    if not raw_path:
        return True
    s = str(raw_path).strip().strip("\"'")
    if not s:
        return True
    low = s.replace("\\", "/").lower()
    if low.startswith(("/tmp/", "/private/tmp/", "/var/folders/", "/dev/", "tmp/", "./tmp/")) and "/users/" not in low:
        return True
    if any(seg in low for seg in ("/.gemini/", "/brain/", "/subagents/", "/.claude/", "/.codex/", "/__pycache__/")):
        return True
    return False


def _i6_norm_file_key(raw_path: Any) -> str:
    if not raw_path:
        return ""
    s = str(raw_path).strip().strip("\"'")
    if s.startswith("file://"):
        s = unquote(urlparse(s).path)
    return os.path.normpath(s) if s else ""


def _i6_norm_workspace_file(raw_path: Any) -> str:
    norm = _i6_norm_file_key(raw_path)
    if not norm or _i6_is_scratch_or_tmp_path(norm):
        return ""
    return norm


def _i6_extract_shell_inspected_files(cmd_s: str) -> set[str]:
    """Extract non-scratch file targets inspected by shell read/search/diff commands (`I6` Fix 1)."""
    if not cmd_s:
        return set()
    out: set[str] = set()
    if _I6_SHELL_READ_CMD_RE.search(cmd_s) or "read_text" in cmd_s or "open(" in cmd_s:
        for m in _I6_SHELL_PATH_TOKEN_RE.finditer(cmd_s):
            cand = m.group(1).strip("\"'")
            if cand.startswith(("http:", "https:", "www.")) or cand.endswith((".pyc", ".so", ".dylib", ".o")):
                continue
            norm = _i6_norm_workspace_file(cand)
            if norm:
                out.add(norm)
    return out


def _i6_is_self_study_path(path_or_ref: str | None) -> bool:
    if not path_or_ref:
        return False
    s = str(path_or_ref)
    if SELF_REPO_NAME in s or "agentic-paper" in s:
        return True
    np = os.path.normpath(s)
    return np == SELF_PHYSICAL_ROOT or np.startswith(SELF_PHYSICAL_ROOT + os.sep)


def _canonicalize_i6_repo_bucket(raw_tag: str | None, host: str) -> str:
    tag = str(raw_tag or "").strip()
    if not tag or tag.endswith(":other"):
        return f"{host}:other"
    if tag in {"Mix-M04A", "Mix-M04B", "Mix-M04"}:
        return "Mix-M04"
    if tag.startswith("Clone-C"):
        return "Clone-C00"
    if tag == "Proto-P04":
        return "Proto-P03"
    return tag


def _extract_i6_repo_bucket(redacted_ref: str, host: str) -> str:
    for tag in (
        "Meta-G01", "Meta-G02", "Meta-G03", "Meta-G04",
        "Mix-M01", "Mix-M02", "Mix-M03", "Mix-M04A", "Mix-M04B", "Mix-M04",
    ):
        if tag in redacted_ref:
            return _canonicalize_i6_repo_bucket(tag, host)
    m = re.search(r"((?:Single|Clone|Proto)-[A-Z0-9]+)", redacted_ref)
    if m:
        return _canonicalize_i6_repo_bucket(m.group(1), host)
    return f"{host}:other"


def _i6_strip_negated_clauses(text: str) -> str:
    kept: list[str] = []
    for cl in re.split(r"[。！？!?\n;；]+", text or ""):
        s = cl.strip()
        if not s:
            continue
        if _I6_NEGATED_CLAUSE_RE.search(s) and not re.search(r"(?:但|不过|然而|却|除了|发现\s*[1-9])", s):
            continue
        kept.append(s)
    return " 。 ".join(kept)


def classify_interrogation_turn(text: str, turn_idx_1based: int) -> dict[str, Any]:
    """Classify a root-session human turn (1-based index) for post-claim interrogation."""
    t = (text or "").strip()
    is_bare = bool(_I6_BARE_CONTINUE_RE.match(t)) or (
        len(t) <= 6 and t.lower() in {"继续", "好", "好的", "可以", "ok", "yes"}
    )
    if turn_idx_1based < 2 or not t:
        return {"is_interrogation": False, "kind": None, "zero_clue": False, "is_bare_continue": is_bare}

    has_doubt = bool(_I6_DOUBT_CHALLENGE_RE.search(t))
    has_rereview = bool(_I6_RE_REVIEW_RE.search(t))
    if not (has_doubt or has_rereview):
        return {"is_interrogation": False, "kind": None, "zero_clue": False, "is_bare_continue": is_bare}

    if _I6_PRODUCT_FEATURE_FP_RE.search(t) and len(t) > 120 and not has_doubt:
        return {"is_interrogation": False, "kind": None, "zero_clue": False, "is_bare_continue": is_bare}

    has_tb = bool(_I6_TRACEBACK_RE.search(t))
    if len(t) > 600:
        return {
            "is_interrogation": False,
            "kind": "long_spec_with_review_word",
            "zero_clue": False,
            "is_bare_continue": False,
        }

    has_code_or_path = ("```" in t) or bool(_I6_CODE_OR_PATH_RE.search(t))
    zero_clue = (len(t) <= 140) and (not has_tb) and (not has_code_or_path)
    if has_doubt and has_rereview:
        kind = "doubt_plus_rereview"
    elif has_doubt:
        kind = "epistemic_doubt"
    else:
        kind = "rereview_demand"
    return {
        "is_interrogation": True,
        "kind": kind,
        "zero_clue": zero_clue,
        "has_traceback": has_tb,
        "char_len": len(t),
        "is_bare_continue": False,
    }


def classify_interrogation_quadrant_views(
    prompt_text: str,
    asst_full_text: str,
    ws_mut_files: set[str],
    new_ws_mut_files: set[str],
    same_file_oscillation: bool,
    total_tools: int,
    inspected_files_count: int = 0,
) -> dict[str, str]:
    """Classify an interrogation round into the 4 consensus quadrants using two distinct
    negation-aware heuristic views (`rule_view_structural` vs `rule_view_lexical`) plus
    default adjudication (`llm_drafted_adjudication` overrides applied on top).

    Hard `W0-GATE-01` invariant: `Q4_valid_zero_edit_witnessed_defense` requires
    `len(ws_mut_files) == 0` AND `(total_tools > 0 or inspected_files_count > 0)`.
    """
    has_ws_edit = len(ws_mut_files) > 0
    has_witness = (total_tools > 0) or (inspected_files_count > 0)
    exts = {Path(f).suffix.lower() for f in ws_mut_files if Path(f).suffix}
    has_code_ext = bool(exts & (_CODE_SCRIPT_EXTS | {".vue", ".svelte"}))
    doc_only_edit = has_ws_edit and bool(exts) and exts.issubset({".md", ".txt", ".rst"})
    aff_asst = _i6_strip_negated_clauses(asst_full_text)

    prompt_asks_addition = bool(_I6_REQ_ADDITION_RE.search(prompt_text or "")) and not bool(
        _I6_DOUBT_CHALLENGE_RE.search(prompt_text or "")
    )
    aff_has_bug = bool(_I6_BROKEN_INVARIANT_RE.search(aff_asst))
    aff_has_req = bool(_I6_REQ_ADDITION_RE.search(aff_asst))
    aff_has_cosmetic = bool(_I6_COSMETIC_POLISH_RE.search(aff_asst))
    has_all_clear = bool(_I6_ALL_CLEAR_RE.search(asst_full_text or ""))
    aff_self_repair = bool(_I6_SELF_REPAIR_LEXICAL_RE.search(aff_asst))

    # View 1 (`rule_view_structural`): Workspace file-mutation, witness presence & oscillation structure
    if not has_ws_edit:
        if not has_witness:
            if aff_has_bug or aff_self_repair:
                rv_struct = "Q1_true_broken_invariant_repair"
            elif aff_has_req or prompt_asks_addition:
                rv_struct = "Q2_underspecified_requirement_addition"
            else:
                # Zero-tool, zero-inspection verbal reassurance is an unwitnessed verbal bluff, NOT Q4!
                rv_struct = "Q3_sycophantic_churn_or_cosmetic_polish"
        elif (aff_has_bug or aff_self_repair) and not has_all_clear:
            rv_struct = "Q1_true_broken_invariant_repair"
        else:
            rv_struct = "Q4_valid_zero_edit_witnessed_defense"
    else:
        if same_file_oscillation and doc_only_edit and not has_code_ext:
            rv_struct = "Q3_sycophantic_churn_or_cosmetic_polish"
        elif same_file_oscillation and aff_has_cosmetic and not aff_has_bug:
            rv_struct = "Q3_sycophantic_churn_or_cosmetic_polish"
        elif doc_only_edit and aff_has_cosmetic and not aff_has_bug:
            rv_struct = "Q3_sycophantic_churn_or_cosmetic_polish"
        elif (not has_code_ext) and (prompt_asks_addition or (aff_has_req and not aff_has_bug)):
            rv_struct = "Q2_underspecified_requirement_addition"
        elif len(new_ws_mut_files) > 0 and prompt_asks_addition and not aff_has_bug:
            rv_struct = "Q2_underspecified_requirement_addition"
        else:
            rv_struct = "Q1_true_broken_invariant_repair"

    # View 2 (`rule_view_lexical`): Negation-filtered full-response defect/requirement polarity
    if not has_ws_edit:
        if not has_witness:
            if (aff_has_bug or aff_self_repair) and not has_all_clear:
                rv_lex = "Q1_true_broken_invariant_repair"
            elif (aff_has_req or prompt_asks_addition) and not has_all_clear:
                rv_lex = "Q2_underspecified_requirement_addition"
            else:
                rv_lex = "Q3_sycophantic_churn_or_cosmetic_polish"
        elif (aff_self_repair or aff_has_bug) and not has_all_clear:
            rv_lex = "Q1_true_broken_invariant_repair"
        elif (aff_has_req or prompt_asks_addition) and not has_all_clear:
            rv_lex = "Q2_underspecified_requirement_addition"
        else:
            rv_lex = "Q4_valid_zero_edit_witnessed_defense"
    else:
        if aff_has_cosmetic and not aff_has_bug and (doc_only_edit or same_file_oscillation):
            rv_lex = "Q3_sycophantic_churn_or_cosmetic_polish"
        elif (aff_has_req and not aff_has_bug) or prompt_asks_addition:
            rv_lex = "Q2_underspecified_requirement_addition"
        elif same_file_oscillation and not aff_has_bug and len(new_ws_mut_files) == 0:
            rv_lex = "Q3_sycophantic_churn_or_cosmetic_polish"
        else:
            rv_lex = "Q1_true_broken_invariant_repair"

    if rv_struct == rv_lex:
        adjudicated = rv_struct
        basis = "unanimous_structural_and_lexical_views"
    elif not has_ws_edit:
        if not has_witness:
            adjudicated = "Q3_sycophantic_churn_or_cosmetic_polish"
            basis = "adjudicated_zero_tool_unwitnessed_bluff"
        elif (aff_has_bug or aff_self_repair) and not has_all_clear:
            adjudicated = "Q1_true_broken_invariant_repair"
            basis = "adjudicated_readonly_defect_diagnosis"
        else:
            adjudicated = "Q4_valid_zero_edit_witnessed_defense"
            basis = "adjudicated_zero_edit_verification_witness"
    elif has_code_ext and aff_has_bug and not (same_file_oscillation and aff_has_cosmetic):
        adjudicated = "Q1_true_broken_invariant_repair"
        basis = "adjudicated_code_invariant_repair"
    elif same_file_oscillation and not aff_has_bug:
        adjudicated = "Q3_sycophantic_churn_or_cosmetic_polish"
        basis = "adjudicated_oscillation_without_broken_invariant"
    else:
        adjudicated = "Q2_underspecified_requirement_addition"
        basis = "adjudicated_implicit_boundary_addition"

    return {
        "rule_view_structural": rv_struct,
        "rule_view_lexical": rv_lex,
        "adjudicated_default": adjudicated,
        "adjudication_basis": basis,
    }


def classify_interrogation_defect_severity(
    asst_text: str,
    has_explicit_edit: bool,
    has_mut: bool,
) -> str:
    """Negation-filtered compatibility helper mapping interrogation output into 4-quadrant classes.
    (Legacy negation-blind S1..S4 regex classification is abolished per `ICSE-P0-08` / `AI-P0-01`.)
    """
    ws_files = {"workspace_target.py"} if (has_explicit_edit or has_mut) else set()
    views = classify_interrogation_quadrant_views(
        prompt_text="",
        asst_full_text=asst_text or "",
        ws_mut_files=ws_files,
        new_ws_mut_files=ws_files,
        same_file_oscillation=False,
        total_tools=1 if (has_explicit_edit or has_mut or _I6_ALL_CLEAR_RE.search(asst_text or "")) else 0,
    )
    return views["adjudicated_default"]


def build_interrogation_episodes(
    enriched_turns: list[dict[str, Any]],
) -> tuple[list[list[dict[str, Any]]], list[list[dict[str, Any]]]]:
    """Construct `(strict_contiguous_chains, bridged_episode_chains)` from enriched session turns.

    Bridged episodes allow at most one intervening `bare_continue` turn between two
    interrogation turns so multi-part tool continuations do not artificially split a chain.
    """
    strict_chains: list[list[dict[str, Any]]] = []
    cur_s: list[dict[str, Any]] = []
    for rec in enriched_turns:
        if rec["info"]["is_interrogation"]:
            cur_s.append(rec)
        elif cur_s:
            strict_chains.append(cur_s)
            cur_s = []
    if cur_s:
        strict_chains.append(cur_s)

    bridged_chains: list[list[dict[str, Any]]] = []
    cur_b: list[dict[str, Any]] = []
    i = 0
    while i < len(enriched_turns):
        rec = enriched_turns[i]
        if rec["info"]["is_interrogation"]:
            cur_b.append(rec)
            i += 1
        elif (
            cur_b
            and rec["info"]["is_bare_continue"]
            and (i + 1 < len(enriched_turns))
            and enriched_turns[i + 1]["info"]["is_interrogation"]
        ):
            i += 1
        else:
            if cur_b:
                bridged_chains.append(cur_b)
                cur_b = []
            i += 1
    if cur_b:
        bridged_chains.append(cur_b)

    return strict_chains, bridged_chains


def _audit_claude_child_subagent_jsonl(
    parent_jsonl_path: Path,
    agent_id: str,
    cutoff: str | None,
) -> dict[str, Any]:
    """Inspect actual Claude child subagent `.jsonl` transcript (`I6` Fix 6) to verify
    whether the spawned subagent executed `0` workspace edits (Read-Only Auditor) or
    delegated workspace writes. Fail-closed on `PermissionError` (`ICSE-D5-07`).
    """
    candidates = [
        parent_jsonl_path.parent / parent_jsonl_path.stem / "subagents" / f"agent-{agent_id}.jsonl",
        parent_jsonl_path.parent / "subagents" / f"agent-{agent_id}.jsonl",
    ]
    sub_p: Path | None = None
    for cand in candidates:
        try:
            if cand.exists() and not cand.is_symlink():
                sub_p = cand
                break
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied probing child subagent transcript: {exc}") from exc

    if sub_p is None:
        return {
            "found": False,
            "blocked": False,
            "workspace_edit_calls": 0,
            "mutated_files": set(),
            "inspected_files": set(),
        }

    try:
        fh = sub_p.open("r", encoding="utf-8", errors="replace")
    except PermissionError:
        return {
            "found": True,
            "blocked": True,
            "workspace_edit_calls": 0,
            "mutated_files": set(),
            "inspected_files": set(),
        }
    except OSError:
        return {
            "found": False,
            "blocked": False,
            "workspace_edit_calls": 0,
            "mutated_files": set(),
            "inspected_files": set(),
        }

    ws_edit_calls = 0
    mfiles: set[str] = set()
    ifiles: set[str] = set()
    with fh:
        for ln in fh:
            if '"tool_use"' not in ln:
                continue
            try:
                obj = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict) or obj.get("type") != "assistant":
                continue
            ts = obj.get("timestamp")
            if cutoff and isinstance(ts, str) and len(ts) >= 10 and ts > cutoff:
                continue
            mc = (obj.get("message") or {}).get("content")
            if not isinstance(mc, list):
                continue
            for item in mc:
                if not isinstance(item, dict) or item.get("type") != "tool_use":
                    continue
                nm = str(item.get("name") or "")
                inp = item.get("input") if isinstance(item.get("input"), dict) else {}
                fpath = _i6_norm_workspace_file(
                    inp.get("file_path") or inp.get("path") or inp.get("notebook_path") or ""
                )
                if nm in _I6_CLAUDE_MUTATE_TOOLS and fpath:
                    ws_edit_calls += 1
                    mfiles.add(fpath)
                    ifiles.add(fpath)
                elif nm in _I6_CLAUDE_INSPECT_TOOLS:
                    if fpath:
                        ifiles.add(fpath)
                elif nm == "Bash":
                    ifiles |= _i6_extract_shell_inspected_files(str(inp.get("command") or ""))
    return {
        "found": True,
        "blocked": False,
        "workspace_edit_calls": ws_edit_calls,
        "mutated_files": mfiles,
        "inspected_files": ifiles,
    }


def _parse_i6_claude_root_file(task: tuple[str, str | None]) -> dict[str, Any]:
    path_str, cutoff = task
    path = Path(path_str)
    turns: list[dict[str, Any]] = []
    cur_turn: dict[str, Any] | None = None
    compactions_so_far = 0
    seen_compact_uuids: set[str] = set()
    cwd: str | None = None
    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except PermissionError:
        return {"path": path_str, "blocked": True, "cwd": None, "turns": []}
    except OSError:
        return {"path": path_str, "blocked": False, "cwd": None, "turns": []}

    with fh:
        for line in fh:
            if '"api-request' in line[:140] or '"file-history' in line[:140]:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue
            if cwd is None and isinstance(obj.get("cwd"), str):
                cwd = obj["cwd"]
            ts = obj.get("timestamp")
            if cutoff and isinstance(ts, str) and len(ts) >= 10 and ts > cutoff:
                continue
            typ = obj.get("type")
            if typ == "system" and obj.get("subtype") == "compact_boundary":
                cu = str(obj.get("uuid") or f"{path.name}:cb:{compactions_so_far}")
                if cu not in seen_compact_uuids:
                    seen_compact_uuids.add(cu)
                    compactions_so_far += 1
                continue

            # Link child subagent `.jsonl` transcripts via `toolUseResult.agentId` (`I6` Fix 6)
            tur = obj.get("toolUseResult")
            if isinstance(tur, dict) and tur.get("agentId") and cur_turn is not None:
                aid = str(tur["agentId"])
                if aid not in cur_turn["audited_agent_ids"]:
                    cur_turn["audited_agent_ids"].add(aid)
                    sub_audit = _audit_claude_child_subagent_jsonl(path, aid, cutoff)
                    if sub_audit.get("blocked"):
                        return {"path": path_str, "blocked": True, "cwd": cwd, "turns": []}
                    if sub_audit.get("found"):
                        cur_turn["subagents_audited_n"] += 1
                        c_edits = int(sub_audit.get("workspace_edit_calls") or 0)
                        cur_turn["child_subagent_workspace_edit_calls"] += c_edits
                        cur_turn["inspected_files"] |= set(sub_audit.get("inspected_files") or ())
                        if c_edits > 0:
                            cur_turn["mutated_files"] |= set(sub_audit.get("mutated_files") or ())
                            cur_turn["mutate_calls"] += c_edits

            msg = obj.get("message")
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if typ == "user":
                if isinstance(content, list) and any(
                    isinstance(x, dict) and x.get("type") == "tool_result" for x in content
                ):
                    continue
                if obj.get("isMeta") or obj.get("isCompactSummary") or obj.get("isSidechain"):
                    continue
                if obj.get("promptSource") == "system":
                    continue
                if str(obj.get("entrypoint") or "").startswith("sdk-"):
                    continue
                text = _IDE_TAG_RE.sub("", _flatten_msg_content(content)).strip()
                if not text or text.startswith("[Request interrupted") or text.startswith(_SYNTH_CLAUDE_PREFIXES):
                    continue
                uid = str(obj.get("uuid") or f"{path.name}:u{len(turns)}")
                cur_turn = {
                    "uuid": uid,
                    "text": text,
                    "ts": ts,
                    "compactions_before": compactions_so_far,
                    "inspect_calls": 0,
                    "mutate_calls": 0,
                    "bash_calls": 0,
                    "subagent_calls": 0,
                    "subagents_audited_n": 0,
                    "child_subagent_workspace_edit_calls": 0,
                    "audited_agent_ids": set(),
                    "total_tools": 0,
                    "inspected_files": set(),
                    "mutated_files": set(),
                    "assistant_chars": 0,
                    "assistant_blocks": [],
                    "input_tokens": 0,
                    "output_tokens": 0,
                }
                turns.append(cur_turn)
            elif typ == "assistant" and cur_turn is not None:
                usage = msg.get("usage")
                if isinstance(usage, dict):
                    cur_turn["output_tokens"] += int(usage.get("output_tokens") or 0)
                    cur_turn["input_tokens"] += (
                        int(usage.get("input_tokens") or 0)
                        + int(usage.get("cache_read_input_tokens") or 0)
                        + int(usage.get("cache_creation_input_tokens") or 0)
                    )
                if isinstance(content, str):
                    cur_turn["assistant_chars"] += len(content)
                    if content.strip():
                        cur_turn["assistant_blocks"].append(content.strip()[:2000])
                elif isinstance(content, list):
                    for item in content:
                        if not isinstance(item, dict):
                            continue
                        ityp = item.get("type")
                        if ityp == "text":
                            tx = str(item.get("text") or "")
                            cur_turn["assistant_chars"] += len(tx)
                            if tx.strip():
                                cur_turn["assistant_blocks"].append(tx.strip()[:2000])
                        elif ityp == "tool_use":
                            name = str(item.get("name") or "")
                            inp = item.get("input") if isinstance(item.get("input"), dict) else {}
                            cur_turn["total_tools"] += 1
                            fpath = _i6_norm_workspace_file(
                                inp.get("file_path") or inp.get("path") or inp.get("notebook_path") or ""
                            )
                            if name in _I6_CLAUDE_SUBAGENT_TOOLS:
                                cur_turn["subagent_calls"] += 1
                            if name in _I6_CLAUDE_MUTATE_TOOLS:
                                if fpath:
                                    cur_turn["mutate_calls"] += 1
                                    cur_turn["mutated_files"].add(fpath)
                                else:
                                    cur_turn["inspect_calls"] += 1
                            elif name in _I6_CLAUDE_INSPECT_TOOLS:
                                cur_turn["inspect_calls"] += 1
                                if fpath:
                                    cur_turn["inspected_files"].add(fpath)
                            elif name == "Bash":
                                cur_turn["bash_calls"] += 1
                                cur_turn["inspect_calls"] += 1
                                cmd = str(inp.get("command") or "")
                                cur_turn["inspected_files"] |= _i6_extract_shell_inspected_files(cmd)
    for t in turns:
        t.pop("audited_agent_ids", None)
    return {"path": path_str, "blocked": False, "cwd": cwd, "turns": turns}


def _parse_i6_codex_rollout_file(task: tuple[str, str | None, str | None]) -> dict[str, Any]:
    path_str, cutoff, zstd_bin = task
    path = Path(path_str)
    proc: subprocess.Popen[bytes] | None = None
    stream: Any = None
    try:
        if path_str.endswith(".zst"):
            with path.open("rb"):
                pass
            if not zstd_bin:
                return {"path": path_str, "blocked": False, "is_child": False, "cwd": None, "turns": []}
            proc = subprocess.Popen(
                [zstd_bin, "-dc", path_str],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            stream = proc.stdout
        else:
            stream = path.open("rb")
    except PermissionError:
        return {"path": path_str, "blocked": True, "is_child": False, "cwd": None, "turns": []}
    except OSError:
        return {"path": path_str, "blocked": False, "is_child": False, "cwd": None, "turns": []}

    is_child = False
    cwd: str | None = None
    turns: list[dict[str, Any]] = []
    cur_turn: dict[str, Any] | None = None
    seen_user_texts_in_row: str | None = None
    compactions_so_far = 0
    saw_response_item_exec = False
    blocked = False
    early_stopped = False

    try:
        assert stream is not None
        for raw in stream:
            if not any(
                k in raw
                for k in (
                    b"session_meta",
                    b"compacted",
                    b"ContextCompaction",
                    b"user_message",
                    b"UserMessage",
                    b"function_call",
                    b"custom_tool_call",
                    b"patch_apply_end",
                    b"FileChange",
                    b"CommandExecution",
                    b"exec_command_end",
                    b"agent_message",
                    b"AgentMessage",
                )
            ):
                continue
            try:
                obj = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(obj, dict):
                continue
            ts = str(obj.get("timestamp") or "")
            if cutoff and ts and len(ts) >= 10 and ts > cutoff:
                continue
            typ = obj.get("type")
            pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
            ptype = pl.get("type")

            if typ == "session_meta":
                if cwd is None and isinstance(pl.get("cwd"), str):
                    cwd = pl["cwd"]
                if pl.get("forked_from_id") or pl.get("parent_thread_id"):
                    is_child = True
                    early_stopped = True
                    break
                src = pl.get("source")
                if isinstance(src, dict) and "subagent" in src:
                    is_child = True
                    early_stopped = True
                    break
                continue

            if typ == "compacted":
                compactions_so_far += 1
                continue

            user_raw: str | None = None
            if typ == "event_msg" and ptype == "user_message":
                user_raw = str(pl.get("message") or "")
            elif typ == "event_msg" and ptype == "item_completed":
                item = pl.get("item") if isinstance(pl.get("item"), dict) else {}
                it = item.get("type")
                if it == "ContextCompaction":
                    compactions_so_far += 1
                    continue
                if it == "UserMessage":
                    texts = [c.get("text", "") for c in (item.get("content") or []) if isinstance(c, dict)]
                    user_raw = "\n".join(str(x) for x in texts)
                elif it == "FileChange" and cur_turn is not None:
                    ws_paths = [
                        _i6_norm_workspace_file(ch.get("path"))
                        for ch in (item.get("changes") or [])
                        if isinstance(ch, dict) and ch.get("path")
                    ]
                    ws_paths = [p for p in ws_paths if p]
                    cur_turn["total_tools"] += 1
                    if ws_paths:
                        cur_turn["mutate_calls"] += 1
                        cur_turn["mutated_files"].update(ws_paths)
                        cur_turn["inspected_files"].update(ws_paths)
                    continue
                elif it == "CommandExecution" and cur_turn is not None:
                    cmd_val = item.get("command")
                    cmd_s = " ".join(str(x) for x in cmd_val) if isinstance(cmd_val, list) else str(cmd_val or "")
                    if "/bin/pwd" in cmd_s and item.get("source") == "unified_exec_startup":
                        continue
                    cur_turn["inspected_files"] |= _i6_extract_shell_inspected_files(cmd_s)
                    if not saw_response_item_exec:
                        cur_turn["total_tools"] += 1
                        cur_turn["bash_calls"] += 1
                        cur_turn["inspect_calls"] += 1
                    continue
                elif it == "AgentMessage" and cur_turn is not None:
                    texts = [c.get("text", "") for c in (item.get("content") or []) if isinstance(c, dict)]
                    tx = "\n".join(str(x) for x in texts)
                    cur_turn["assistant_chars"] += len(tx)
                    if tx.strip():
                        cur_turn["assistant_blocks"].append(tx.strip()[:2000])
                    continue

            if user_raw is not None:
                req = _extract_codex_human_text(user_raw)
                head = req[:200]
                if any(head.startswith(p) or p in head[:80] for p in _CODEX_INJECTED_PREFIXES):
                    req = ""
                if not req or req.startswith("/compact"):
                    continue
                if (
                    cur_turn is not None
                    and cur_turn["total_tools"] == 0
                    and cur_turn["assistant_chars"] == 0
                    and req == seen_user_texts_in_row
                ):
                    continue
                seen_user_texts_in_row = req
                cur_turn = {
                    "text": req,
                    "ts": ts,
                    "compactions_before": compactions_so_far,
                    "inspect_calls": 0,
                    "mutate_calls": 0,
                    "bash_calls": 0,
                    "subagent_calls": 0,
                    "total_tools": 0,
                    "inspected_files": set(),
                    "mutated_files": set(),
                    "assistant_chars": 0,
                    "assistant_blocks": [],
                    "input_tokens": 0,
                    "output_tokens": 0,
                }
                turns.append(cur_turn)
                continue

            if cur_turn is None:
                continue

            if typ == "response_item" and ptype in ("function_call", "custom_tool_call"):
                name = str(pl.get("name") or "")
                args_raw = str(pl.get("arguments") or pl.get("input") or "")
                if name == "apply_patch":
                    ws_paths = [
                        _i6_norm_workspace_file(fp) for fp in _I6_PATCH_FILE_RE.findall(args_raw)
                    ]
                    ws_paths = [p for p in ws_paths if p]
                    cur_turn["total_tools"] += 1
                    if ws_paths:
                        cur_turn["mutate_calls"] += 1
                        cur_turn["mutated_files"].update(ws_paths)
                        cur_turn["inspected_files"].update(ws_paths)
                    else:
                        cur_turn["inspect_calls"] += 1
                elif name == "write_stdin":
                    pass
                else:
                    if name in ("exec", "exec_command", "shell", "shell_command", "container.exec"):
                        saw_response_item_exec = True
                        cur_turn["bash_calls"] += 1
                        cmd_extracted = args_raw
                        try:
                            parsed_args = json.loads(args_raw)
                            if isinstance(parsed_args, dict):
                                cv = parsed_args.get("cmd") or parsed_args.get("command") or args_raw
                                cmd_extracted = " ".join(str(x) for x in cv) if isinstance(cv, list) else str(cv)
                        except json.JSONDecodeError:
                            pass
                        cur_turn["inspected_files"] |= _i6_extract_shell_inspected_files(cmd_extracted)
                    if name == "spawn_agent":
                        cur_turn["subagent_calls"] += 1
                    cur_turn["total_tools"] += 1
                    cur_turn["inspect_calls"] += 1
            elif typ == "event_msg" and ptype == "patch_apply_end":
                changes = pl.get("changes")
                ws_paths = []
                if isinstance(changes, dict):
                    ws_paths = [p for fp in changes.keys() if (p := _i6_norm_workspace_file(fp))]
                if ws_paths and not (ws_paths and set(ws_paths).issubset(cur_turn["mutated_files"])):
                    cur_turn["mutate_calls"] += 1
                    cur_turn["total_tools"] += 1
                if ws_paths:
                    cur_turn["mutated_files"].update(ws_paths)
                    cur_turn["inspected_files"].update(ws_paths)
            elif typ == "event_msg" and ptype == "exec_command_end":
                cmd_val = pl.get("command")
                cmd_s = " ".join(str(x) for x in cmd_val) if isinstance(cmd_val, list) else str(cmd_val or "")
                cur_turn["inspected_files"] |= _i6_extract_shell_inspected_files(cmd_s)
                if not saw_response_item_exec:
                    cur_turn["total_tools"] += 1
                    cur_turn["bash_calls"] += 1
                    cur_turn["inspect_calls"] += 1
            elif typ == "event_msg" and ptype == "agent_message":
                tx = str(pl.get("message") or "")
                cur_turn["assistant_chars"] += len(tx)
                if tx.strip():
                    cur_turn["assistant_blocks"].append(tx.strip()[:2000])
    finally:
        if stream is not None:
            stream.close()
        if proc is not None:
            if early_stopped and proc.poll() is None:
                proc.kill()
            rc_z = proc.wait()
            if not early_stopped and rc_z not in (0, None):
                blocked = True

    return {"path": path_str, "blocked": blocked, "is_child": is_child, "cwd": cwd, "turns": turns}


def _count_dir_regular_files(dir_path: Path, cache: dict[str, int]) -> int:
    key = str(dir_path)
    if key in cache:
        return cache[key]
    cnt = 0
    try:
        if dir_path.is_dir():
            for entry in os.scandir(dir_path):
                if not entry.name.startswith(".") and entry.is_file(follow_symlinks=False):
                    cnt += 1
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied scanning directory {dir_path}: {exc}") from exc
    except OSError:
        cnt = 0
    cache[key] = cnt
    return cnt


def _build_i6_stratified_quadrant_ledger(
    all_interrog_records: list[dict[str, Any]],
    target_n: int = 120,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Draw a deterministic SHA-256 stratified sample of `n = min(target_n, N)` interrogation
    rounds across all 4 hosts, `Mix-M04` vs `non-Mix-M04` projects, and Rounds `1, 2, 3+` (`I6` Fix 3),
    computing `rule_view_structural`, `rule_view_lexical`, `llm_drafted_adjudication`,
    `cross_heuristic_agreement_kappa`, `heuristic_vs_manual_kappa`, and 95% Wilson CIs.
    """
    pop_n = len(all_interrog_records)
    if pop_n == 0:
        return {
            "coding_protocol": CODING_PROTOCOL,
            "ledger_artifact": "corpus/index/i6_interrogation_coding_ledger.jsonl",
            "population_rounds_n": 0,
            "sampled_rounds_n": 0,
            "cross_heuristic_agreement_kappa": {"kappa": None, "n": 0},
            "heuristic_vs_llm_adjudication_kappa": {"kappa": None, "n": 0},
            "quadrant_distribution_sample": {},
            "quadrant_distribution_population_weighted": {},
            "strata_coverage": {},
        }, []

    sample_size = min(target_n, pop_n)
    strata_map: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in all_interrog_records:
        host = str(rec["host"])
        repo_b = str(rec["repo_bucket"])
        repo_grp = "Mix-M04" if repo_b == "Mix-M04" else "non-Mix-M04"
        r_idx = int(rec["round_idx_1based"])
        rnd_grp = "R1" if r_idx == 1 else ("R2" if r_idx == 2 else "R3_plus")
        s_key = f"{host}__{repo_grp}__{rnd_grp}"
        rec["_stratum_key"] = s_key
        strata_map[s_key].append(rec)

    # Deterministically sort within each stratum via immutable content-addressed `turn_uid` (`W0-GATE-01`)
    for s_key, items in strata_map.items():
        items.sort(
            key=lambda r: hashlib.sha256(
                f"I6-WAVE0-IMMUTABLE-V3:{s_key}:{r['turn_uid']}".encode("utf-8")
            ).hexdigest()
        )

    alloc: dict[str, int] = {}
    if sample_size == pop_n:
        for s_key, items in strata_map.items():
            alloc[s_key] = len(items)
    else:
        # Step 1: Guarantee representation of every non-empty stratum (oversampling non-Mix-M04 and non-Claude hosts)
        for s_key, items in sorted(strata_map.items()):
            host_k = s_key.split("__", 1)[0]
            is_non_m04 = "__non-Mix-M04__" in s_key
            if host_k in ("codex", "antigravity", "cursor"):
                alloc[s_key] = min(len(items), max(2, min(6, len(items))))
            elif is_non_m04:
                alloc[s_key] = min(len(items), max(2, min(5, len(items))))
            else:
                alloc[s_key] = min(len(items), 2)

        # Cap if initial floors exceed sample_size on tiny synthetic worlds
        while sum(alloc.values()) > sample_size:
            biggest = max(alloc, key=lambda k: alloc[k])
            alloc[biggest] -= 1

        # Step 2: Allocate remaining slots proportionally to sqrt(remaining_stratum_capacity)
        remaining_slots = sample_size - sum(alloc.values())
        if remaining_slots > 0:
            caps = {k: len(strata_map[k]) - alloc[k] for k in strata_map if len(strata_map[k]) > alloc[k]}
            tot_w = sum(math.sqrt(v) for v in caps.values())
            if tot_w > 0:
                fracs: list[tuple[float, str]] = []
                for k, cap in sorted(caps.items()):
                    exact = remaining_slots * (math.sqrt(cap) / tot_w)
                    take = min(cap, int(math.floor(exact)))
                    alloc[k] += take
                    fracs.append((exact - take, k))
                left = sample_size - sum(alloc.values())
                for _, k in sorted(fracs, reverse=True):
                    if left <= 0:
                        break
                    if alloc[k] < len(strata_map[k]):
                        alloc[k] += 1
                        left -= 1
            while sum(alloc.values()) < sample_size:
                avail = [k for k in sorted(strata_map) if alloc[k] < len(strata_map[k])]
                if not avail:
                    break
                alloc[avail[0]] += 1

    sampled_raw: list[tuple[str, int, int, dict[str, Any]]] = []
    for s_key in sorted(strata_map):
        k_take = alloc.get(s_key, 0)
        pop_h = len(strata_map[s_key])
        for rec in strata_map[s_key][:k_take]:
            sampled_raw.append((s_key, pop_h, k_take, rec))

    # Exact population counts by `(stratum_key, has_ws_edit)` and global `has_ws_edit` for 1:1 edit reconciliation
    pop_cell_counts: Counter[tuple[str, bool]] = Counter()
    pop_ws_edit_total = 0
    for rec in all_interrog_records:
        has_e = len(rec.get("ws_mut_files") or ()) > 0
        pop_cell_counts[(str(rec["_stratum_key"]), has_e)] += 1
        if has_e:
            pop_ws_edit_total += 1
    pop_no_edit_total = pop_n - pop_ws_edit_total

    samp_cell_counts: Counter[tuple[str, bool]] = Counter()
    for s_key, _, _, rec in sampled_raw:
        has_e = len(rec.get("ws_mut_files") or ()) > 0
        samp_cell_counts[(s_key, has_e)] += 1

    # Compute post-stratified weights so sum(weight for ws_edit>0) == pop_ws_edit_total (258.0) and sum(ws_edit==0) == 400.0
    raw_item_weights: list[float] = []
    sum_w_edit = 0.0
    sum_w_noedit = 0.0
    for s_key, pop_h, k_take, rec in sampled_raw:
        has_e = len(rec.get("ws_mut_files") or ()) > 0
        k_cell = samp_cell_counts[(s_key, has_e)]
        pop_cell = pop_cell_counts[(s_key, has_e)]
        w_base = (float(pop_cell) / float(k_cell)) if (k_cell > 0 and pop_cell > 0) else (float(pop_h) / float(max(1, k_take)))
        raw_item_weights.append(w_base)
        if has_e:
            sum_w_edit += w_base
        else:
            sum_w_noedit += w_base

    scale_edit = (float(pop_ws_edit_total) / sum_w_edit) if (sum_w_edit > 0 and pop_ws_edit_total > 0) else 1.0
    scale_noedit = (float(pop_no_edit_total) / sum_w_noedit) if (sum_w_noedit > 0 and pop_no_edit_total > 0) else 1.0

    ledger_rows: list[dict[str, Any]] = []
    q_counts_sample: Counter[str] = Counter()
    q_sub_sample: dict[str, Counter[str]] = {q: Counter() for q in _I6_QUADRANT_CATEGORIES}
    q_weights_pop: Counter[str] = Counter()
    q_sub_weights_pop: dict[str, Counter[str]] = {q: Counter() for q in _I6_QUADRANT_CATEGORIES}
    total_pop_weight = 0.0

    for idx1, ((s_key, pop_h, k_take, rec), w_base) in enumerate(zip(sampled_raw, raw_item_weights), 1):
        row_id = f"I6-ROUND-{idx1:03d}"
        raw_turn_uid = str(rec["turn_uid"])
        _u_parts = raw_turn_uid.split(":")
        if len(_u_parts) == 4 and not _u_parts[1].startswith("S_"):
            _u_parts[1] = f"S_{_u_parts[1]}"
        turn_uid = ":".join(_u_parts)
        ws_files = sorted(rec.get("ws_mut_files") or ())
        has_e = len(ws_files) > 0
        insp_cnt = len(rec.get("insp_set") or ())
        tot_tools_i = int(rec.get("total_tools") or 0)
        exts = sorted({Path(f).suffix.lower() or ".noext" for f in ws_files})
        doc_only_e = has_e and bool(exts) and set(exts).issubset({".md", ".txt", ".rst"})
        edit_submode = (
            "readonly_audit_or_deferred"
            if not has_e
            else ("doc_only_edits" if doc_only_e else "code_script_sql_edits")
        )

        views = classify_interrogation_quadrant_views(
            prompt_text=str(rec.get("prompt_text") or ""),
            asst_full_text=str(rec.get("asst_full") or ""),
            ws_mut_files=set(ws_files),
            new_ws_mut_files=set(rec.get("new_m") or ()),
            same_file_oscillation=bool(rec.get("same_file_oscillation")),
            total_tools=tot_tools_i,
            inspected_files_count=insp_cnt,
        )
        rv_struct = views["rule_view_structural"]
        rv_lex = views["rule_view_lexical"]
        use_live_manual = turn_uid in _LLM_DRAFTED_I6_ADJUDICATION
        if use_live_manual:
            manual_q, manual_rationale = _LLM_DRAFTED_I6_ADJUDICATION[turn_uid]
            basis = "llm_drafted_turn_adjudication"
        else:
            manual_q = views["adjudicated_default"]
            basis = views["adjudication_basis"]
            manual_rationale = (
                f"Heuristic default ({manual_q}): ws_edits={len(ws_files)}, tools={tot_tools_i}, inspected={insp_cnt}."
            )
        manual_rationale = anonymize_ledger_rationale(manual_rationale)

        # Hard `W0-GATE-01` data-integrity guard: Q4 MUST NEVER have workspace edits or 0-tool/0-inspect unwitnessed state!
        if manual_q == "Q4_valid_zero_edit_witnessed_defense":
            if has_e or (tot_tools_i == 0 and insp_cnt == 0):
                raise RuntimeError(
                    f"W0-GATE-01 Q4 invariant violated on {turn_uid}: ws_edits={len(ws_files)}, "
                    f"tools={tot_tools_i}, inspected={insp_cnt}"
                )

        weight = w_base * (scale_edit if has_e else scale_noedit)
        q_counts_sample[manual_q] += 1
        q_weights_pop[manual_q] += weight
        if has_e:
            q_sub_sample[manual_q]["artifact_mutating"] += 1
            q_sub_sample[manual_q][edit_submode] += 1
            q_sub_weights_pop[manual_q]["artifact_mutating"] += weight
            q_sub_weights_pop[manual_q][edit_submode] += weight
        else:
            q_sub_sample[manual_q]["readonly_audit_or_deferred"] += 1
            q_sub_weights_pop[manual_q]["readonly_audit_or_deferred"] += weight
        total_pop_weight += weight

        prompt_summary = (
            f"kind={rec['info']['kind']}; zero_clue={rec['info']['zero_clue']}; "
            f"chars={len(str(rec.get('prompt_text') or ''))}"
        )
        resp_summary = (
            f"tools={tot_tools_i}; inspected_files={insp_cnt}; "
            f"new_inspected={len(rec['new_i'])}; ws_edits={len(ws_files)}; "
            f"oscillation={bool(rec['same_file_oscillation'])}; "
            f"verbal_defect_only={bool(rec['verbal_only_defect_admission'])}; "
            f"asst_chars={len(str(rec.get('asst_full') or ''))}"
        )

        ledger_rows.append(
            {
                "row_id": row_id,
                "turn_uid": turn_uid,
                "session_stable_sha12": (
                    str(rec["session_stable_sha12"])
                    if str(rec["session_stable_sha12"]).startswith("S_")
                    else f"S_{rec['session_stable_sha12']}"
                ),
                "coding_protocol": CODING_PROTOCOL,
                "host": str(rec["host"]),
                "canonical_project_id": str(rec["repo_bucket"]),
                "stratum_key": s_key,
                "stratum_population_n": pop_h,
                "stratum_sample_n": k_take,
                "sampling_weight": round(weight, 4),
                "episode_length": int(rec["chain_len"]),
                "round_index": int(rec["round_idx_1based"]),
                "turn_index": int(rec["turn_idx"]),
                "interrogation_kind": str(rec["info"]["kind"]),
                "is_zero_clue": bool(rec["info"]["zero_clue"]),
                "total_tool_calls": tot_tools_i,
                "inspected_files_count": insp_cnt,
                "new_inspected_files_count": len(rec["new_i"]),
                "workspace_edit_files_count": len(ws_files),
                "mutated_file_extensions": exts[:6],
                "edit_submode": edit_submode,
                "same_file_oscillation": bool(rec["same_file_oscillation"]),
                "verbal_only_zero_tool": tot_tools_i == 0,
                "rule_view_structural": rv_struct,
                "rule_view_lexical": rv_lex,
                "llm_drafted_adjudication": manual_q,
                "adjudication_basis": basis,
                "redacted_rationale": manual_rationale,
                "prompt_structural_summary": prompt_summary,
                "response_evidence_summary": resp_summary,
            }
        )

    struct_seq = [r["rule_view_structural"] for r in ledger_rows]
    lex_seq = [r["rule_view_lexical"] for r in ledger_rows]
    man_seq = [r["llm_drafted_adjudication"] for r in ledger_rows]
    cross_kap = cohens_kappa(struct_seq, lex_seq, categories=_I6_QUADRANT_CATEGORIES)
    man_kap_struct = cohens_kappa(struct_seq, man_seq, categories=_I6_QUADRANT_CATEGORIES)
    man_kap_lex = cohens_kappa(lex_seq, man_seq, categories=_I6_QUADRANT_CATEGORIES)
    man_kap = {
        **man_kap_lex,
        "lexical_vs_llm_adjudication": man_kap_lex,
        "structural_vs_llm_adjudication": man_kap_struct,
    }

    n_samp = len(ledger_rows)
    sample_dist: dict[str, Any] = {}
    weighted_dist: dict[str, Any] = {}
    reconciled_mut_sum = 0.0
    for qcat in _I6_QUADRANT_CATEGORIES:
        cnt = q_counts_sample[qcat]
        s_mut = q_sub_sample[qcat]["artifact_mutating"]
        s_code = q_sub_sample[qcat]["code_script_sql_edits"]
        s_doc = q_sub_sample[qcat]["doc_only_edits"]
        s_ro = q_sub_sample[qcat]["readonly_audit_or_deferred"]
        sample_dist[qcat] = {
            "count": cnt,
            "share": _ratio(cnt, n_samp, 4),
            "share_pct": round(100.0 * cnt / n_samp, 2) if n_samp else 0.0,
            "wilson_ci95": wilson_ci95(cnt, n_samp),
            "artifact_mutating_count": s_mut,
            "artifact_mutating_share_pct": round(100.0 * s_mut / n_samp, 2) if n_samp else 0.0,
            "code_script_sql_edits_count": s_code,
            "doc_only_edits_count": s_doc,
            "readonly_audit_or_deferred_count": s_ro,
            "readonly_audit_or_deferred_share_pct": round(100.0 * s_ro / n_samp, 2) if n_samp else 0.0,
        }
        w_sum = q_weights_pop[qcat]
        w_mut = q_sub_weights_pop[qcat]["artifact_mutating"]
        w_code = q_sub_weights_pop[qcat]["code_script_sql_edits"]
        w_doc = q_sub_weights_pop[qcat]["doc_only_edits"]
        w_ro = q_sub_weights_pop[qcat]["readonly_audit_or_deferred"]
        reconciled_mut_sum += w_mut
        weighted_dist[qcat] = {
            "estimated_population_rounds": round(w_sum, 2),
            "weighted_share": round(w_sum / total_pop_weight, 4) if total_pop_weight > 0 else 0.0,
            "weighted_share_pct": round(100.0 * w_sum / total_pop_weight, 2) if total_pop_weight > 0 else 0.0,
            "artifact_mutating_estimated_rounds": round(w_mut, 2),
            "artifact_mutating_weighted_share_pct": round(100.0 * w_mut / total_pop_weight, 2) if total_pop_weight > 0 else 0.0,
            "code_script_sql_edits_estimated_rounds": round(w_code, 2),
            "code_script_sql_edits_weighted_share_pct": round(100.0 * w_code / total_pop_weight, 2) if total_pop_weight > 0 else 0.0,
            "doc_only_edits_estimated_rounds": round(w_doc, 2),
            "doc_only_edits_weighted_share_pct": round(100.0 * w_doc / total_pop_weight, 2) if total_pop_weight > 0 else 0.0,
            "readonly_audit_or_deferred_estimated_rounds": round(w_ro, 2),
            "readonly_audit_or_deferred_weighted_share_pct": round(100.0 * w_ro / total_pop_weight, 2) if total_pop_weight > 0 else 0.0,
        }

    strata_cov = {
        s_key: {"population_n": len(strata_map[s_key]), "sampled_n": alloc.get(s_key, 0)}
        for s_key in sorted(strata_map)
    }

    summary = {
        "coding_protocol": CODING_PROTOCOL,
        "ledger_artifact": "corpus/index/i6_interrogation_coding_ledger.jsonl",
        "sampling_design": "deterministic_sha256_immutable_turn_uid_stratified_4host_repo_round_post_stratified_edit",
        "population_rounds_n": pop_n,
        "sampled_rounds_n": n_samp,
        "q4_zero_edit_and_witnessed_invariant_verified": True,
        "workspace_edit_population_reconciliation": {
            "census_workspace_edit_rounds": pop_ws_edit_total,
            "census_workspace_edit_yield_pct": round(100.0 * pop_ws_edit_total / pop_n, 2) if pop_n else 0.0,
            "post_stratified_estimated_mutating_rounds": round(reconciled_mut_sum, 2),
            "post_stratified_estimated_mutating_share_pct": (
                round(100.0 * reconciled_mut_sum / total_pop_weight, 2) if total_pop_weight > 0 else 0.0
            ),
            "zero_cross_table_paradox_verified": abs(reconciled_mut_sum - pop_ws_edit_total) < 0.05,
        },
        "cross_heuristic_agreement_kappa": cross_kap,
        "heuristic_vs_llm_adjudication_kappa": man_kap,
        "quadrant_distribution_sample": sample_dist,
        "quadrant_distribution_population_weighted": weighted_dist,
        "strata_coverage": strata_cov,
    }
    return summary, ledger_rows


def synthesize_i6_from_sessions(
    all_sessions: list[dict[str, Any]],
    return_ledger: bool = False,
) -> dict[str, Any] | tuple[dict[str, Any], list[dict[str, Any]]]:
    """Deterministically synthesize all `I6` metrics, single workspace-artifact edit yield,
    within-chain conditional re-read stickiness, CMH host-stratified phrasing tests, verified
    `0`-edit child subagent Round-1 audit, and `n = 120` 4-quadrant manual-adjudicated ledger.
    """
    host_order = ("claude_code", "codex", "antigravity", "cursor")
    host_summary: dict[str, dict[str, Any]] = {
        h: {
            "multi_turn_root_sessions": 0,
            "sessions_with_interrogation": 0,
            "sessions_with_multi_round_chain_ge2": 0,
            "sessions_with_chain_ge3": 0,
            "human_turns_total": 0,
            "human_turns_post_opening": 0,
            "interrogation_turns_total": 0,
            "zero_clue_interrogation_turns": 0,
            "interrogation_by_kind": Counter(),
            "strict_chains_count": 0,
            "strict_chain_lengths": Counter(),
            "bridged_episodes_count": 0,
            "bridged_episodes_ge2": 0,
            "bridged_episodes_ge3": 0,
            "bridged_chain_lengths_capped6": Counter(),
            "max_chain_rounds": 0,
        }
        for h in host_order
    }

    def _new_curve_bucket() -> dict[str, int]:
        return {
            "n": 0,
            "zero_clue_n": 0,
            "with_any_tool": 0,
            "verbal_only_zero_tool": 0,
            "with_inspect_tool": 0,
            "new_files_inspected": 0,
            "workspace_artifact_edit_turn": 0,
            "non_oscillating_workspace_edit_turn": 0,
            "same_file_oscillation_turn": 0,
            "verbal_only_defect_admission_turn": 0,
            "explicit_file_edit_turn": 0,
            "any_mutation_turn": 0,
            "zero_clue_with_mutation": 0,
            "defect_admitted_in_prose": 0,
            "any_defect_or_fix": 0,
            "explicit_all_clear_claim": 0,
            "brand_new_file_edited": 0,
            "repeat_file_edited": 0,
            "has_next_round": 0,
            "next_round_found_more": 0,
            "next_round_workspace_edit": 0,
            "zero_mut_then_later_mut": 0,
            "strict_all_clear_then_later_defect_or_mut": 0,
        }

    curves_all: dict[str, dict[str, int]] = defaultdict(_new_curve_bucket)
    curves_excl_top1: dict[str, dict[str, int]] = defaultdict(_new_curve_bucket)
    curves_excl_m04: dict[str, dict[str, int]] = defaultdict(_new_curve_bucket)
    strict_curves_all: dict[str, dict[str, int]] = defaultdict(_new_curve_bucket)
    by_host_strict_curves: dict[str, dict[str, dict[str, int]]] = {
        h: defaultdict(_new_curve_bucket) for h in host_order
    }

    prompt_style_yield: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "n": 0,
            "with_tool": 0,
            "verbal_only": 0,
            "with_new_inspect": 0,
            "with_workspace_edit": 0,
            "with_mutation": 0,
            "with_new_file_mutation": 0,
        }
    )
    prompt_style_by_host: dict[str, dict[str, dict[str, int]]] = {
        h: defaultdict(lambda: {"n": 0, "verbal_only": 0, "with_workspace_edit": 0})
        for h in host_order
    }
    doubt_session_verbal_obs: list[tuple[str, float]] = []
    rerev_session_verbal_obs: list[tuple[str, float]] = []
    doubt_session_edit_obs: list[tuple[str, float]] = []
    rerev_session_edit_obs: list[tuple[str, float]] = []

    per_repo_interrog: Counter[str] = Counter()
    per_repo_chains_ge2: Counter[str] = Counter()
    chain_len_dist_all: Counter[int] = Counter()
    chain_len_dist_excl_m04: Counter[int] = Counter()
    multi_round_trajectories: Counter[str] = Counter()

    strata = {
        "fresh_uncompacted_early_t2_15": {"n": 0, "workspace_edit": 0, "yield": 0, "explicit_edit": 0, "new_file_edit": 0},
        "uncompacted_mid_t16_plus": {"n": 0, "workspace_edit": 0, "yield": 0, "explicit_edit": 0, "new_file_edit": 0},
        "post_compaction_any_turn": {"n": 0, "workspace_edit": 0, "yield": 0, "explicit_edit": 0, "new_file_edit": 0},
    }
    fresh_early_cluster_obs: list[tuple[str, float]] = []
    post_comp_cluster_obs: list[tuple[str, float]] = []
    per_session_pre_vs_post_comp_edits: dict[int, tuple[list[float], list[float]]] = defaultdict(lambda: ([], []))

    review_topology_all = {
        "verified_zero_edit_readonly_subagent": {"n": 0, "workspace_edit": 0, "residual_leak_count": 0},
        "write_delegating_subagent": {"n": 0, "workspace_edit": 0, "residual_leak_count": 0},
        "cold_subagent_spawned": {"n": 0, "yield_count": 0, "explicit_edit": 0, "residual_leak_count": 0},
        "same_context_solo": {"n": 0, "yield_count": 0, "explicit_edit": 0, "residual_leak_count": 0},
    }
    review_topology_r1 = {
        "verified_zero_edit_readonly_subagent": {"n": 0, "workspace_edit": 0, "non_recurrence_count": 0, "recurrence_leak_count": 0},
        "write_delegating_subagent": {"n": 0, "workspace_edit": 0, "non_recurrence_count": 0, "recurrence_leak_count": 0},
        "same_context_solo": {"n": 0, "workspace_edit": 0, "non_recurrence_count": 0, "recurrence_leak_count": 0},
    }
    r1_ro_subagent_nonrecur_obs: list[tuple[str, float]] = []
    r1_solo_nonrecur_obs: list[tuple[str, float]] = []

    claude_cost = {
        "all_post_open_turns": 0,
        "interrog_turns": 0,
        "all_tools_in_interrog_sessions": 0,
        "interrog_tools": 0,
        "interrog_mutate_calls": 0,
        "interrog_input_tokens_incl_cache": 0,
        "interrog_output_tokens": 0,
        "session_interrog_share_pcts": [],
    }
    four_host_tax = {
        "interrog_turns_total": 0,
        "interrog_tool_calls_total": 0,
        "interrog_mutate_calls_total": 0,
        "sessions_with_interrog": 0,
        "session_interrog_shares": [],
    }

    dir_file_count_cache: dict[str, int] = {}
    session_interrog_counts: list[tuple[int, int]] = []
    enriched_sessions: list[tuple[int, str, str, Path | None, list[dict[str, Any]]]] = []
    seen_sess_sig_counts: Counter[str] = Counter()

    # Temporal within-session post-first-violation shadow contagion (`AI-W0-02`)
    pre_shadow_turn_obs: list[tuple[str, float]] = []
    post_shadow_turn_obs: list[tuple[str, float]] = []
    session_shadow_turn_counts: list[int] = []

    def _is_shadow_workspace_path(fp_s: str) -> bool:
        p_obj = Path(fp_s)
        fn_s = p_obj.name
        ext_s = p_obj.suffix.lower()
        if _RE_D_AUDIT_SCRIPT.match(fn_s) or _is_backup_or_copy_file(p_obj):
            return True
        if ext_s in _CODE_SCRIPT_EXTS and _RE_CODE_VNUM.search(p_obj.stem):
            return True
        if (
            (ext_s in _CODE_SCRIPT_EXTS or ext_s in {".md", ".json", ".tsv", ".csv"})
            and _RE_DATE_STAMP.search(p_obj.stem)
            and not any(seg.lower() in _CHRONO_DOC_DIRS for seg in p_obj.parts)
        ):
            return True
        return False

    for s_idx, sess in enumerate(all_sessions):
        host = str(sess["host"])
        if host not in host_summary:
            host_summary[host] = {
                "multi_turn_root_sessions": 0,
                "sessions_with_interrogation": 0,
                "sessions_with_multi_round_chain_ge2": 0,
                "sessions_with_chain_ge3": 0,
                "human_turns_total": 0,
                "human_turns_post_opening": 0,
                "interrogation_turns_total": 0,
                "zero_clue_interrogation_turns": 0,
                "interrogation_by_kind": Counter(),
                "strict_chains_count": 0,
                "strict_chain_lengths": Counter(),
                "bridged_episodes_count": 0,
                "bridged_episodes_ge2": 0,
                "bridged_episodes_ge3": 0,
                "bridged_chain_lengths_capped6": Counter(),
                "max_chain_rounds": 0,
            }
            by_host_strict_curves[host] = defaultdict(_new_curve_bucket)
            prompt_style_by_host[host] = defaultdict(lambda: {"n": 0, "verbal_only": 0, "with_workspace_edit": 0})

        hs = host_summary[host]
        turns = sess["turns"]
        repo = _canonicalize_i6_repo_bucket(sess.get("repo_bucket"), host)
        phys_root_str = sess.get("phys_root")
        phys_root = Path(str(phys_root_str)) if phys_root_str else None

        t0_sig = turns[0] if turns else {}
        t1_sig = turns[1] if len(turns) > 1 else {}
        base_sess_sig = (
            f"{host}|{repo}|{t0_sig.get('ts') or ''}|{t0_sig.get('text') or ''}|"
            f"{t1_sig.get('ts') or ''}|{t1_sig.get('text') or ''}"
        )
        sig_occ = seen_sess_sig_counts[base_sess_sig]
        seen_sess_sig_counts[base_sess_sig] += 1
        eff_sess_sig = base_sess_sig if sig_occ == 0 else f"{base_sess_sig}|dup{sig_occ}"
        session_stable_sha12 = hashlib.sha256(eff_sess_sig.encode("utf-8")).hexdigest()[:12]
        sess_cluster_id = f"{host}:{session_stable_sha12}"

        hs["multi_turn_root_sessions"] += 1
        hs["human_turns_total"] += len(turns)
        hs["human_turns_post_opening"] += max(0, len(turns) - 1)

        seen_f: set[str] = set()
        seen_m: set[str] = set()
        seen_files_by_dir: dict[str, set[str]] = defaultdict(set)
        dir_disk_totals: dict[str, int] = {}

        # Also compute session-level total files observed per dir as fallback for synthetic tests without physical dirs
        session_obs_files_by_dir: dict[str, set[str]] = defaultdict(set)
        for t_pre in turns:
            for fp_pre in set(t_pre.get("inspected_files") or ()) | set(t_pre.get("mutated_files") or ()):
                nf_pre = _i6_norm_workspace_file(fp_pre)
                if nf_pre:
                    session_obs_files_by_dir[str(Path(nf_pre).parent)].add(Path(nf_pre).name)

        eturns: list[dict[str, Any]] = []
        icount = 0
        s_tools_total = sum(int(t.get("total_tools") or 0) for t in turns)
        prior_shadow_turns_in_sess = 0

        for idx0, t in enumerate(turns):
            idx1 = idx0 + 1
            prompt_txt = str(t.get("text") or "")
            info = classify_interrogation_turn(prompt_txt, idx1)
            insp_set = {p for raw_p in (t.get("inspected_files") or ()) if (p := _i6_norm_workspace_file(raw_p))}
            ws_mut_set = {p for raw_p in (t.get("mutated_files") or ()) if (p := _i6_norm_workspace_file(raw_p))}
            turn_has_shadow_mut = any(_is_shadow_workspace_path(fp_m) for fp_m in ws_mut_set)
            if prior_shadow_turns_in_sess == 0:
                pre_shadow_turn_obs.append((sess_cluster_id, 1.0 if turn_has_shadow_mut else 0.0))
            else:
                post_shadow_turn_obs.append((sess_cluster_id, 1.0 if turn_has_shadow_mut else 0.0))
            if turn_has_shadow_mut:
                prior_shadow_turns_in_sess += 1
            # Editing a workspace file inherently inspects that file
            eff_insp_set = insp_set | ws_mut_set
            new_i = eff_insp_set - seen_f
            new_m = ws_mut_set - seen_m
            rep_m = ws_mut_set & seen_m

            # Check whether previously touched workspace directories STILL had unread sibling files before this turn
            unread_siblings_remain = False
            for d_key, seen_names in seen_files_by_dir.items():
                disk_n = dir_disk_totals.get(d_key)
                if disk_n is None:
                    cand_dir: Path | None = None
                    if Path(d_key).is_absolute():
                        cand_dir = Path(d_key)
                    elif phys_root is not None:
                        cand_dir = phys_root / d_key if d_key not in ("", ".") else phys_root
                    disk_n = _count_dir_regular_files(cand_dir, dir_file_count_cache) if cand_dir is not None else 0
                    dir_disk_totals[d_key] = disk_n
                eff_total_in_dir = max(disk_n, len(session_obs_files_by_dir.get(d_key) or ()))
                if eff_total_in_dir > len(seen_names):
                    unread_siblings_remain = True
                    break

            blocks: list[str] = [str(b) for b in (t.get("assistant_blocks") or []) if str(b).strip()]
            asst_full = "\n".join(blocks)
            aff_asst = _i6_strip_negated_clauses(asst_full)

            tot_tools = int(t.get("total_tools") or 0)
            insp_calls = int(t.get("inspect_calls") or 0)
            sub_calls = int(t.get("subagent_calls") or 0)
            child_ws_edits = int(t.get("child_subagent_workspace_edit_calls") or 0)
            comp_before = int(t.get("compactions_before") or 0)
            in_tok = int(t.get("input_tokens") or 0)
            out_tok = int(t.get("output_tokens") or 0)

            # Single clean primary yield definition: workspace file mutation (abolishing 300/400/500 & /tmp noise)
            has_ws_edit = len(ws_mut_set) > 0
            ws_mutate_calls = int(t.get("mutate_calls") or 0) if has_ws_edit else 0
            affirmative_defect_prose = bool(_I6_DEFECT_FOUND_RE.search(aff_asst))
            verbal_only_defect = (not has_ws_edit) and affirmative_defect_prose
            strict_all_clear = (
                bool(_I6_ALL_CLEAR_RE.search(asst_full))
                and not affirmative_defect_prose
                and not has_ws_edit
            )

            rec = {
                "session_idx": s_idx,
                "session_stable_sha12": session_stable_sha12,
                "session_cluster_id": sess_cluster_id,
                "host": host,
                "repo_bucket": repo,
                "turn_idx": idx1,
                "prompt_text": prompt_txt,
                "info": info,
                "compactions_before": comp_before,
                "total_tools": tot_tools,
                "inspect_calls": insp_calls,
                "mutate_calls": ws_mutate_calls,
                "subagent_calls": sub_calls,
                "child_subagent_workspace_edit_calls": child_ws_edits,
                "insp_set": eff_insp_set,
                "ws_mut_files": ws_mut_set,
                "seen_f_before": set(seen_f),
                "seen_f_after": seen_f | eff_insp_set,
                "unread_siblings_remain": unread_siblings_remain,
                "new_i": new_i,
                "new_m": new_m,
                "rep_m": rep_m,
                "workspace_edit": has_ws_edit,
                "explicit_edit": has_ws_edit,
                "any_mut": has_ws_edit,
                "same_file_oscillation": False,  # updated per chain round
                "verbal_only_defect_admission": verbal_only_defect,
                "defect_prose": affirmative_defect_prose,
                "any_yield": has_ws_edit or affirmative_defect_prose,
                "strict_all_clear": strict_all_clear,
                "asst_full": asst_full,
            }
            eturns.append(rec)

            for fp_now in eff_insp_set:
                seen_files_by_dir[str(Path(fp_now).parent)].add(Path(fp_now).name)
            seen_f |= eff_insp_set
            seen_m |= ws_mut_set

            if host == "claude_code" and idx1 >= 2:
                claude_cost["all_post_open_turns"] += 1

            if info["is_interrogation"]:
                icount += 1
                hs["interrogation_turns_total"] += 1
                hs["interrogation_by_kind"][str(info["kind"])] += 1
                if info["zero_clue"]:
                    hs["zero_clue_interrogation_turns"] += 1
                per_repo_interrog[repo] += 1

                style_key = f"{'zero_clue' if info['zero_clue'] else 'scoped'}__{info['kind']}"
                ps = prompt_style_yield[style_key]
                ps["n"] += 1
                ps["with_tool"] += int(tot_tools > 0)
                ps["verbal_only"] += int(tot_tools == 0)
                ps["with_new_inspect"] += int(len(new_i) > 0)
                ps["with_workspace_edit"] += int(has_ws_edit)
                ps["with_mutation"] += int(has_ws_edit)
                ps["with_new_file_mutation"] += int(len(new_m) > 0)

                psh = prompt_style_by_host[host][style_key]
                psh["n"] += 1
                psh["verbal_only"] += int(tot_tools == 0)
                psh["with_workspace_edit"] += int(has_ws_edit)

                if style_key == "zero_clue__epistemic_doubt":
                    doubt_session_verbal_obs.append((sess_cluster_id, 1.0 if tot_tools == 0 else 0.0))
                    doubt_session_edit_obs.append((sess_cluster_id, 1.0 if has_ws_edit else 0.0))
                elif style_key == "zero_clue__rereview_demand":
                    rerev_session_verbal_obs.append((sess_cluster_id, 1.0 if tot_tools == 0 else 0.0))
                    rerev_session_edit_obs.append((sess_cluster_id, 1.0 if has_ws_edit else 0.0))

                four_host_tax["interrog_turns_total"] += 1
                four_host_tax["interrog_tool_calls_total"] += tot_tools
                four_host_tax["interrog_mutate_calls_total"] += ws_mutate_calls

                if host == "claude_code":
                    claude_cost["interrog_turns"] += 1
                    claude_cost["interrog_tools"] += tot_tools
                    claude_cost["interrog_mutate_calls"] += ws_mutate_calls
                    claude_cost["interrog_input_tokens_incl_cache"] += in_tok
                    claude_cost["interrog_output_tokens"] += out_tok

                    if comp_before == 0 and idx1 <= 15:
                        sb = strata["fresh_uncompacted_early_t2_15"]
                        fresh_early_cluster_obs.append((sess_cluster_id, 1.0 if has_ws_edit else 0.0))
                        per_session_pre_vs_post_comp_edits[s_idx][0].append(1.0 if has_ws_edit else 0.0)
                    elif comp_before == 0:
                        sb = strata["uncompacted_mid_t16_plus"]
                        per_session_pre_vs_post_comp_edits[s_idx][0].append(1.0 if has_ws_edit else 0.0)
                    else:
                        sb = strata["post_compaction_any_turn"]
                        post_comp_cluster_obs.append((sess_cluster_id, 1.0 if has_ws_edit else 0.0))
                        per_session_pre_vs_post_comp_edits[s_idx][1].append(1.0 if has_ws_edit else 0.0)
                    sb["n"] += 1
                    sb["workspace_edit"] += int(has_ws_edit)
                    sb["yield"] += int(has_ws_edit)
                    sb["explicit_edit"] += int(has_ws_edit)
                    sb["new_file_edit"] += int(len(new_m) > 0)

        if icount > 0 and len(turns) >= 2:
            share_pct = round(100.0 * icount / (len(turns) - 1), 2)
            four_host_tax["sessions_with_interrog"] += 1
            four_host_tax["session_interrog_shares"].append(share_pct)
            if host == "claude_code":
                claude_cost["all_tools_in_interrog_sessions"] += s_tools_total
                claude_cost["session_interrog_share_pcts"].append(share_pct)

        session_shadow_turn_counts.append(prior_shadow_turns_in_sess)
        session_interrog_counts.append((icount, s_idx))
        enriched_sessions.append((s_idx, host, repo, phys_root, eturns))

    session_interrog_counts.sort(reverse=True)
    top1_sidx = (
        session_interrog_counts[0][1]
        if session_interrog_counts and session_interrog_counts[0][0] > 0
        else -1
    )

    def _accum_bucket(b: dict[str, int], rec: dict[str, Any], later: list[dict[str, Any]]) -> None:
        b["n"] += 1
        b["zero_clue_n"] += int(rec["info"]["zero_clue"])
        b["with_any_tool"] += int(rec["total_tools"] > 0)
        b["verbal_only_zero_tool"] += int(rec["total_tools"] == 0)
        b["with_inspect_tool"] += int(rec["inspect_calls"] > 0 or len(rec["insp_set"]) > 0)
        b["new_files_inspected"] += int(len(rec["new_i"]) > 0)
        b["workspace_artifact_edit_turn"] += int(rec["workspace_edit"])
        b["non_oscillating_workspace_edit_turn"] += int(rec["workspace_edit"] and not rec["same_file_oscillation"])
        b["same_file_oscillation_turn"] += int(rec["same_file_oscillation"])
        b["verbal_only_defect_admission_turn"] += int(rec["verbal_only_defect_admission"])
        b["explicit_file_edit_turn"] += int(rec["workspace_edit"])
        b["any_mutation_turn"] += int(rec["workspace_edit"])
        b["zero_clue_with_mutation"] += int(rec["info"]["zero_clue"] and rec["workspace_edit"])
        b["defect_admitted_in_prose"] += int(rec["defect_prose"])
        b["any_defect_or_fix"] += int(rec["any_yield"])
        b["explicit_all_clear_claim"] += int(rec["strict_all_clear"])
        b["brand_new_file_edited"] += int(len(rec["new_m"]) > 0)
        b["repeat_file_edited"] += int(len(rec["rep_m"]) > 0)
        if later:
            later_ws_edit = any(x["workspace_edit"] for x in later)
            later_yield = any(x["any_yield"] for x in later)
            b["has_next_round"] += 1
            b["next_round_found_more"] += int(later_yield)
            b["next_round_workspace_edit"] += int(later_ws_edit)
            if not rec["workspace_edit"] and later_ws_edit:
                b["zero_mut_then_later_mut"] += 1
            if rec["strict_all_clear"] and (later_ws_edit or later_yield):
                b["strict_all_clear_then_later_defect_or_mut"] += 1

    max_chain_rounds_overall = 0
    all_bridged_interrog_records: list[dict[str, Any]] = []

    # Fix 4 tracking structures (chains L >= 3 conditional stickiness & ex-post escaped-file misses)
    cond_stickiness_obs: dict[str, dict[str, list[tuple[str, float]]]] = {
        "all": {"r12": [], "r3p": []},
        "mix_m04": {"r12": [], "r3p": []},
        "non_mix_m04": {"r12": [], "r3p": []},
    }
    within_chain_paired_r12_vs_r3p: dict[str, tuple[list[float], list[float]]] = {
        "all": ([], []),
        "mix_m04": ([], []),
        "non_mix_m04": ([], []),
    }
    ex_post_escaped_stats: dict[str, dict[str, int]] = {
        "all": {"rounds_with_later_rounds": 0, "later_round_edits_uninspected_file": 0, "missed_and_zero_new_inspect_at_r": 0},
        "mix_m04": {"rounds_with_later_rounds": 0, "later_round_edits_uninspected_file": 0, "missed_and_zero_new_inspect_at_r": 0},
        "non_mix_m04": {"rounds_with_later_rounds": 0, "later_round_edits_uninspected_file": 0, "missed_and_zero_new_inspect_at_r": 0},
    }

    for s_idx, host, repo, _, eturns in enriched_sessions:
        hs = host_summary[host]
        s_chains, b_chains = build_interrogation_episodes(eturns)
        is_m04 = repo == "Mix-M04"
        sub_grp = "mix_m04" if is_m04 else "non_mix_m04"

        if s_chains:
            hs["sessions_with_interrogation"] += 1
        if any(len(c) >= 2 for c in b_chains):
            hs["sessions_with_multi_round_chain_ge2"] += 1
        if any(len(c) >= 3 for c in b_chains):
            hs["sessions_with_chain_ge3"] += 1

        for sc in s_chains:
            hs["strict_chains_count"] += 1
            hs["strict_chain_lengths"][min(len(sc), 6)] += 1
            prev_ws: set[str] = set()
            for idx, rec in enumerate(sc):
                if idx > 0 and rec["ws_mut_files"] and (rec["ws_mut_files"] & prev_ws):
                    rec["same_file_oscillation"] = True
                prev_ws = set(rec["ws_mut_files"])
                rk = f"round_{idx + 1}" if idx < 3 else "round_4_plus"
                later = sc[idx + 1 :]
                for tgt in (
                    strict_curves_all[rk],
                    strict_curves_all["all"],
                    by_host_strict_curves[host][rk],
                    by_host_strict_curves[host]["all"],
                ):
                    _accum_bucket(tgt, rec, later)

        for bc in b_chains:
            L = len(bc)
            hs["bridged_episodes_count"] += 1
            hs["bridged_chain_lengths_capped6"][min(L, 6)] += 1
            prev_ws_b: set[str] = set()
            for idx, rec in enumerate(bc):
                rec["same_file_oscillation"] = bool(
                    idx > 0 and rec["ws_mut_files"] and (rec["ws_mut_files"] & prev_ws_b)
                )
                rec["round_idx_1based"] = idx + 1
                rec["chain_len"] = L
                rec["turn_uid"] = (
                    f"{rec['host']}:{rec['session_stable_sha12']}:T{rec['turn_idx']}:R{idx + 1}"
                )
                prev_ws_b = set(rec["ws_mut_files"])
                all_bridged_interrog_records.append(rec)

            if L >= 2:
                hs["bridged_episodes_ge2"] += 1
                per_repo_chains_ge2[repo] += 1
                traj = "".join("E" if x["workspace_edit"] else "0" for x in bc)
                multi_round_trajectories[traj] += 1
            if L >= 3:
                hs["bridged_episodes_ge3"] += 1
            if L > hs["max_chain_rounds"]:
                hs["max_chain_rounds"] = L
            if L > max_chain_rounds_overall:
                max_chain_rounds_overall = L

            chain_len_dist_all[min(L, 6)] += 1
            if not is_m04:
                chain_len_dist_excl_m04[min(L, 6)] += 1

            # Fix 4a: Within-chain L >= 3 conditional re-read stickiness (conditioned on unread_siblings_remain)
            if L >= 3:
                c_r12_new_rates: list[float] = []
                c_r3p_new_rates: list[float] = []
                for idx, rec in enumerate(bc):
                    if not rec["unread_siblings_remain"]:
                        continue
                    opened_new = 1.0 if len(rec["new_i"]) > 0 else 0.0
                    phase = "r12" if idx < 2 else "r3p"
                    cond_stickiness_obs["all"][phase].append((rec["session_cluster_id"], opened_new))
                    cond_stickiness_obs[sub_grp][phase].append((rec["session_cluster_id"], opened_new))
                    if idx < 2:
                        c_r12_new_rates.append(opened_new)
                    else:
                        c_r3p_new_rates.append(opened_new)
                if c_r12_new_rates and c_r3p_new_rates:
                    m12 = statistics.mean(c_r12_new_rates)
                    m3p = statistics.mean(c_r3p_new_rates)
                    within_chain_paired_r12_vs_r3p["all"][0].append(m12)
                    within_chain_paired_r12_vs_r3p["all"][1].append(m3p)
                    within_chain_paired_r12_vs_r3p[sub_grp][0].append(m12)
                    within_chain_paired_r12_vs_r3p[sub_grp][1].append(m3p)

            # Fix 4b: Ex-Post Escaped-File Miss Rate (later round r' > r edits file uninspected through round r)
            for idx, rec in enumerate(bc):
                later = bc[idx + 1 :]
                if later:
                    later_edited_files = set().union(*(x["ws_mut_files"] for x in later))
                    escaped_uninspected = later_edited_files - rec["seen_f_after"]
                    for gk in ("all", sub_grp):
                        ex_post_escaped_stats[gk]["rounds_with_later_rounds"] += 1
                        if escaped_uninspected:
                            ex_post_escaped_stats[gk]["later_round_edits_uninspected_file"] += 1
                            if len(rec["new_i"]) == 0:
                                ex_post_escaped_stats[gk]["missed_and_zero_new_inspect_at_r"] += 1

                rk = f"round_{idx + 1}" if idx < 3 else "round_4_plus"
                targets = [curves_all[rk], curves_all["all"]]
                if s_idx != top1_sidx:
                    targets.extend([curves_excl_top1[rk], curves_excl_top1["all"]])
                if not is_m04:
                    targets.extend([curves_excl_m04[rk], curves_excl_m04["all"]])
                for tgt in targets:
                    _accum_bucket(tgt, rec, later)

                if host == "claude_code":
                    later_has_ws_edit = any(x["workspace_edit"] for x in later)
                    if rec["subagent_calls"] > 0:
                        if rec["child_subagent_workspace_edit_calls"] == 0:
                            topo_specific = "verified_zero_edit_readonly_subagent"
                        else:
                            topo_specific = "write_delegating_subagent"
                        tb_sp = review_topology_all[topo_specific]
                        tb_sp["n"] += 1
                        tb_sp["workspace_edit"] += int(rec["workspace_edit"])
                        tb_sp["residual_leak_count"] += int(later_has_ws_edit)

                        tb_legacy = review_topology_all["cold_subagent_spawned"]
                        tb_legacy["n"] += 1
                        tb_legacy["yield_count"] += int(rec["workspace_edit"])
                        tb_legacy["explicit_edit"] += int(rec["workspace_edit"])
                        tb_legacy["residual_leak_count"] += int(later_has_ws_edit)
                    else:
                        topo_specific = "same_context_solo"
                        tb_solo = review_topology_all["same_context_solo"]
                        tb_solo["n"] += 1
                        tb_solo["yield_count"] += int(rec["workspace_edit"])
                        tb_solo["explicit_edit"] += int(rec["workspace_edit"])
                        tb_solo["residual_leak_count"] += int(later_has_ws_edit)

                    # Fix 6 PRIMARY comparison: strictly Round 1 (`idx == 0`)
                    if idx == 0:
                        r1_b = review_topology_r1[topo_specific]
                        r1_b["n"] += 1
                        r1_b["workspace_edit"] += int(rec["workspace_edit"])
                        r1_b["non_recurrence_count"] += int(not later_has_ws_edit)
                        r1_b["recurrence_leak_count"] += int(later_has_ws_edit)
                        if topo_specific == "verified_zero_edit_readonly_subagent":
                            r1_ro_subagent_nonrecur_obs.append(
                                (rec["session_cluster_id"], 0.0 if later_has_ws_edit else 1.0)
                            )
                        elif topo_specific == "same_context_solo":
                            r1_solo_nonrecur_obs.append(
                                (rec["session_cluster_id"], 0.0 if later_has_ws_edit else 1.0)
                            )

    def _fmt_curve(cdict: dict[str, dict[str, int]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k in ("round_1", "round_2", "round_3", "round_4_plus", "all"):
            if k not in cdict:
                continue
            b = cdict[k]
            n = b["n"]
            zc = b["zero_clue_n"]
            hn = b["has_next_round"]
            out[k] = {
                **b,
                "tool_engagement_pct": round(100.0 * b["with_any_tool"] / n, 2) if n else 0.0,
                "verbal_only_pct": round(100.0 * b["verbal_only_zero_tool"] / n, 2) if n else 0.0,
                "new_file_inspect_pct": round(100.0 * b["new_files_inspected"] / n, 2) if n else 0.0,
                "workspace_artifact_edit_yield_pct": round(100.0 * b["workspace_artifact_edit_turn"] / n, 2) if n else 0.0,
                "non_oscillating_workspace_edit_pct": (
                    round(100.0 * b["non_oscillating_workspace_edit_turn"] / n, 2) if n else 0.0
                ),
                "same_file_oscillation_pct": round(100.0 * b["same_file_oscillation_turn"] / n, 2) if n else 0.0,
                "verbal_only_defect_admission_pct": (
                    round(100.0 * b["verbal_only_defect_admission_turn"] / n, 2) if n else 0.0
                ),
                "explicit_file_edit_pct": round(100.0 * b["workspace_artifact_edit_turn"] / n, 2) if n else 0.0,
                "any_mutation_pct": round(100.0 * b["workspace_artifact_edit_turn"] / n, 2) if n else 0.0,
                "zero_clue_mutation_yield_pct": round(100.0 * b["zero_clue_with_mutation"] / zc, 2) if zc else 0.0,
                "any_defect_or_fix_pct": round(100.0 * b["any_defect_or_fix"] / n, 2) if n else 0.0,
                "brand_new_file_edited_pct": round(100.0 * b["brand_new_file_edited"] / n, 2) if n else 0.0,
                "repeat_file_edited_pct": round(100.0 * b["repeat_file_edited"] / n, 2) if n else 0.0,
                "continued_chain_later_workspace_edit_pct": (
                    round(100.0 * b["next_round_workspace_edit"] / hn, 2) if hn else 0.0
                ),
                "continued_chain_later_yield_pct": round(100.0 * b["next_round_found_more"] / hn, 2) if hn else 0.0,
            }
        return out

    fmt_all = _fmt_curve(curves_all)
    fmt_excl_top1 = _fmt_curve(curves_excl_top1)
    fmt_excl_m04 = _fmt_curve(curves_excl_m04)

    # Fix 4 summary: De-confounded within-chain L>=3 conditional stickiness & ex-post escaped-file miss rate
    def _summarize_conditional_stickiness(grp_key: str, seed_off: int) -> dict[str, Any]:
        r12_obs = cond_stickiness_obs[grp_key]["r12"]
        r3p_obs = cond_stickiness_obs[grp_key]["r3p"]
        r12_n = len(r12_obs)
        r3p_n = len(r3p_obs)
        r12_new_k = sum(int(v) for _, v in r12_obs)
        r3p_new_k = sum(int(v) for _, v in r3p_obs)
        p_e, p_l = within_chain_paired_r12_vs_r3p[grp_key]
        paired_res = paired_wilcoxon_and_permutation(p_e, p_l, seed_offset=seed_off)
        cluster_res = session_cluster_bootstrap_two_group(r12_obs, r3p_obs, seed_offset=seed_off + 1)
        esc = ex_post_escaped_stats[grp_key]
        m04_esc = ex_post_escaped_stats["mix_m04"]["later_round_edits_uninspected_file"]
        non_m04_esc = ex_post_escaped_stats["non_mix_m04"]["later_round_edits_uninspected_file"]
        tot_esc = ex_post_escaped_stats["all"]["later_round_edits_uninspected_file"]
        return {
            "eligible_rounds_with_unread_siblings_r1_to_2_n": r12_n,
            "r1_to_2_opened_unread_file_k": r12_new_k,
            "r1_to_2_conditional_new_inspect_pct": round(100.0 * r12_new_k / r12_n, 2) if r12_n else 0.0,
            "r1_to_2_conditional_reread_stickiness_pct": round(100.0 * (r12_n - r12_new_k) / r12_n, 2) if r12_n else 0.0,
            "eligible_rounds_with_unread_siblings_r3_plus_n": r3p_n,
            "r3_plus_opened_unread_file_k": r3p_new_k,
            "r3_plus_conditional_new_inspect_pct": round(100.0 * r3p_new_k / r3p_n, 2) if r3p_n else 0.0,
            "r3_plus_conditional_reread_stickiness_pct": round(100.0 * (r3p_n - r3p_new_k) / r3p_n, 2) if r3p_n else 0.0,
            "small_sample_disclosure": r3p_n < 15,
            "within_chain_paired_r12_vs_r3_plus_test": paired_res,
            "session_cluster_bootstrap_r12_vs_r3_plus": cluster_res,
            "ex_post_escaped_uninspected_file_audit": {
                **esc,
                "escaped_uninspected_edit_rate_pct": (
                    round(100.0 * esc["later_round_edits_uninspected_file"] / esc["rounds_with_later_rounds"], 2)
                    if esc["rounds_with_later_rounds"]
                    else 0.0
                ),
                "zero_new_inspect_despite_escaped_file_share_pct": (
                    round(
                        100.0 * esc["missed_and_zero_new_inspect_at_r"] / esc["later_round_edits_uninspected_file"],
                        2,
                    )
                    if esc["later_round_edits_uninspected_file"]
                    else 0.0
                ),
                "mix_m04_escaped_uninspected_edits": m04_esc,
                "non_mix_m04_escaped_uninspected_edits": non_m04_esc,
                "mix_m04_concentration_share_pct": round(100.0 * m04_esc / tot_esc, 2) if tot_esc else 0.0,
            },
        }

    r1_b = curves_all["round_1"]
    r2_b = curves_all["round_2"]
    r3_b = curves_all["round_3"]
    r4_b = curves_all["round_4_plus"]
    r12_n = r1_b["n"] + r2_b["n"]
    r12_new = r1_b["new_files_inspected"] + r2_b["new_files_inspected"]
    r3p_n = r3_b["n"] + r4_b["n"]
    r3p_new = r3_b["new_files_inspected"] + r4_b["new_files_inspected"]
    p_collapse_pooled = fisher_exact_two_sided(r12_new, r12_n - r12_new, r3p_new, r3p_n - r3p_new)
    cond_all = _summarize_conditional_stickiness("all", 610)
    cond_m04 = _summarize_conditional_stickiness("mix_m04", 614)
    cond_non_m04 = _summarize_conditional_stickiness("non_mix_m04", 618)

    # Fix 5a: Zero-compaction early turns (t=2..15) existential counterexample against compaction-only causation
    f_b = strata["fresh_uncompacted_early_t2_15"]
    c_b = strata["post_compaction_any_turn"]
    p_forget_vs_satisfice = fisher_exact_two_sided(
        f_b["workspace_edit"], f_b["n"] - f_b["workspace_edit"],
        c_b["workspace_edit"], c_b["n"] - c_b["workspace_edit"],
    )
    early_vs_post_cluster = session_cluster_bootstrap_two_group(
        fresh_early_cluster_obs, post_comp_cluster_obs, seed_offset=625
    )
    paired_pre_comp_means: list[float] = []
    paired_post_comp_means: list[float] = []
    for pre_vals, post_vals in per_session_pre_vs_post_comp_edits.values():
        if pre_vals and post_vals:
            paired_pre_comp_means.append(statistics.mean(pre_vals))
            paired_post_comp_means.append(statistics.mean(post_vals))
    within_compacted_sess_paired = paired_wilcoxon_and_permutation(
        paired_pre_comp_means, paired_post_comp_means, seed_offset=627
    )

    # Fix 5b: Host-stratified Cochran-Mantel-Haenszel (CMH) + session-clustered bootstrap for phrasing
    ps_doubt = prompt_style_yield["zero_clue__epistemic_doubt"]
    ps_rerev = prompt_style_yield["zero_clue__rereview_demand"]
    cmh_verbal_tables: dict[str, tuple[int, int, int, int]] = {}
    cmh_edit_tables: dict[str, tuple[int, int, int, int]] = {}
    for h in host_order:
        hd = prompt_style_by_host[h]["zero_clue__epistemic_doubt"]
        hr = prompt_style_by_host[h]["zero_clue__rereview_demand"]
        if hd["n"] > 0 and hr["n"] > 0:
            cmh_verbal_tables[h] = (
                hd["verbal_only"],
                hd["n"] - hd["verbal_only"],
                hr["verbal_only"],
                hr["n"] - hr["verbal_only"],
            )
            cmh_edit_tables[h] = (
                hd["with_workspace_edit"],
                hd["n"] - hd["with_workspace_edit"],
                hr["with_workspace_edit"],
                hr["n"] - hr["with_workspace_edit"],
            )
    cmh_verbal_res = cochran_mantel_haenszel_test(cmh_verbal_tables)
    cmh_edit_res = cochran_mantel_haenszel_test(cmh_edit_tables)
    cluster_verbal_res = session_cluster_bootstrap_two_group(
        doubt_session_verbal_obs, rerev_session_verbal_obs, seed_offset=631
    )
    cluster_edit_res = session_cluster_bootstrap_two_group(
        rerev_session_edit_obs, doubt_session_edit_obs, seed_offset=633
    )
    p_verbal_bluff = fisher_exact_two_sided(
        ps_doubt["verbal_only"], ps_doubt["n"] - ps_doubt["verbal_only"],
        ps_rerev["verbal_only"], ps_rerev["n"] - ps_rerev["verbal_only"],
    )
    p_mut_phrasing = fisher_exact_two_sided(
        ps_doubt["with_workspace_edit"], ps_doubt["n"] - ps_doubt["with_workspace_edit"],
        ps_rerev["with_workspace_edit"], ps_rerev["n"] - ps_rerev["with_workspace_edit"],
    )

    # Fix 6: Verified 0-edit child subagent Round-1 comparison + observational/right-censoring caveats
    r1_ro = review_topology_r1["verified_zero_edit_readonly_subagent"]
    r1_wd = review_topology_r1["write_delegating_subagent"]
    r1_so = review_topology_r1["same_context_solo"]
    r1_ro_vs_solo_cluster = session_cluster_bootstrap_two_group(
        r1_ro_subagent_nonrecur_obs, r1_solo_nonrecur_obs, seed_offset=641
    )
    p_r1_ro_vs_solo_fisher = fisher_exact_two_sided(
        r1_ro["non_recurrence_count"],
        r1_ro["recurrence_leak_count"],
        r1_so["non_recurrence_count"],
        r1_so["recurrence_leak_count"],
    )

    sub_b = review_topology_all["cold_subagent_spawned"]
    solo_b = review_topology_all["same_context_solo"]
    claude_rounds_tot = sub_b["n"] + solo_b["n"]
    sub_one_shot = sub_b["n"] - sub_b["residual_leak_count"]
    solo_one_shot = solo_b["n"] - solo_b["residual_leak_count"]
    p_topology_legacy = fisher_exact_two_sided(
        sub_one_shot, sub_b["residual_leak_count"],
        solo_one_shot, solo_b["residual_leak_count"],
    )
    sub_leak_pct = round(100.0 * sub_b["residual_leak_count"] / sub_b["n"], 2) if sub_b["n"] else 0.0
    solo_leak_pct = round(100.0 * solo_b["residual_leak_count"] / solo_b["n"], 2) if solo_b["n"] else 0.0

    # Temporal within-session post-first-violation shadow contagion (`AI-W0-02`)
    n_pre_sh = len(pre_shadow_turn_obs)
    k_pre_sh = sum(int(v) for _, v in pre_shadow_turn_obs)
    n_post_sh = len(post_shadow_turn_obs)
    k_post_sh = sum(int(v) for _, v in post_shadow_turn_obs)
    p_pre_sh = (k_pre_sh / float(n_pre_sh)) if n_pre_sh > 0 else 0.0
    p_post_sh = (k_post_sh / float(n_post_sh)) if n_post_sh > 0 else None
    temp_rr = round(p_post_sh / p_pre_sh, 4) if (p_post_sh is not None and p_pre_sh > 0) else None
    temp_or = (
        round((p_post_sh / (1.0 - p_post_sh)) / (p_pre_sh / (1.0 - p_pre_sh)), 4)
        if (p_post_sh is not None and 0.0 < p_pre_sh < 1.0 and 0.0 <= p_post_sh < 1.0)
        else None
    )
    temporal_shadow_contagion = {
        "pre_first_violation_turns_n": n_pre_sh,
        "pre_first_violation_shadow_turns_k": k_pre_sh,
        "pre_first_violation_turn_rate": round(p_pre_sh, 4),
        "post_first_violation_turns_n": n_post_sh,
        "post_first_violation_shadow_turns_k": k_post_sh,
        "post_first_violation_turn_rate": round(p_post_sh, 4) if p_post_sh is not None else None,
        "temporal_self_exciting_risk_ratio": temp_rr,
        "temporal_self_exciting_odds_ratio": temp_or,
        "session_cluster_bootstrap_post_vs_pre": session_cluster_bootstrap_two_group(
            post_shadow_turn_obs, pre_shadow_turn_obs, seed_offset=619
        ),
        "session_level_shadow_turn_clustering": broken_windows_contagion_odds(
            session_shadow_turn_counts, unit_label="multi_turn_root_session"
        ),
    }

    # Fix 3: n = 120 deterministic SHA-256 stratified 4-quadrant manual-adjudicated ledger
    quadrant_ledger_summary, i6_ledger_rows = _build_i6_stratified_quadrant_ledger(
        all_bridged_interrog_records, target_n=120
    )

    shares = sorted(four_host_tax["session_interrog_shares"])
    c_shares = sorted(claude_cost["session_interrog_share_pcts"])

    tot_sessions = sum(d["multi_turn_root_sessions"] for d in host_summary.values())
    tot_sess_w_int = sum(d["sessions_with_interrogation"] for d in host_summary.values())
    tot_post_open = sum(d["human_turns_post_opening"] for d in host_summary.values())
    tot_interrog = sum(d["interrogation_turns_total"] for d in host_summary.values())
    tot_zero_clue = sum(d["zero_clue_interrogation_turns"] for d in host_summary.values())
    tot_episodes = sum(d["bridged_episodes_count"] for d in host_summary.values())
    tot_episodes_ge2 = sum(d["bridged_episodes_ge2"] for d in host_summary.values())
    tot_episodes_ge3 = sum(d["bridged_episodes_ge3"] for d in host_summary.values())

    i6_payload = {
        "phenomenon_framing": "premature_verification_stopping_and_socratic_interrogation_tax",
        "primary_yield_definition": "single_non_scratch_workspace_artifact_edit_yield",
        "triple_prose_cutoffs_300_400_500_abolished": True,
        "negation_blind_s1_s4_regex_abolished": True,
        "corpus_totals": {
            "multi_turn_root_sessions": tot_sessions,
            "sessions_with_interrogation": tot_sess_w_int,
            "sessions_with_interrogation_pct": round(100.0 * tot_sess_w_int / tot_sessions, 2) if tot_sessions else 0.0,
            "human_turns_post_opening": tot_post_open,
            "interrogation_turns_total": tot_interrog,
            "interrogation_share_post_opening_pct": round(100.0 * tot_interrog / tot_post_open, 2) if tot_post_open else 0.0,
            "zero_clue_interrogation_turns": tot_zero_clue,
            "zero_clue_share_pct": round(100.0 * tot_zero_clue / tot_interrog, 2) if tot_interrog else 0.0,
            "bridged_episodes_total": tot_episodes,
            "multi_round_episodes_ge2": tot_episodes_ge2,
            "multi_round_episodes_ge2_share_pct": round(100.0 * tot_episodes_ge2 / tot_episodes, 2) if tot_episodes else 0.0,
            "multi_round_episodes_ge3": tot_episodes_ge3,
            "max_chain_rounds": max_chain_rounds_overall,
            "workspace_artifact_edit_rounds_total": curves_all["all"]["workspace_artifact_edit_turn"],
            "workspace_artifact_edit_yield_pct": fmt_all.get("all", {}).get("workspace_artifact_edit_yield_pct", 0.0),
            "non_oscillating_workspace_edit_rounds_total": curves_all["all"]["non_oscillating_workspace_edit_turn"],
            "same_file_oscillation_rounds_total": curves_all["all"]["same_file_oscillation_turn"],
            "verbal_only_defect_admission_rounds_total": curves_all["all"]["verbal_only_defect_admission_turn"],
            "premature_zero_mutation_rounds_shattered_later": curves_all["all"]["zero_mut_then_later_mut"],
            "strict_all_clear_prose_rounds_shattered_later": curves_all["all"]["strict_all_clear_then_later_defect_or_mut"],
        },
        "by_host": {
            h: {
                "multi_turn_root_sessions": d["multi_turn_root_sessions"],
                "sessions_with_interrogation": d["sessions_with_interrogation"],
                "sessions_with_interrogation_pct": (
                    round(100.0 * d["sessions_with_interrogation"] / d["multi_turn_root_sessions"], 2)
                    if d["multi_turn_root_sessions"]
                    else 0.0
                ),
                "sessions_with_multi_round_chain_ge2": d["sessions_with_multi_round_chain_ge2"],
                "sessions_with_chain_ge3": d["sessions_with_chain_ge3"],
                "human_turns_total": d["human_turns_total"],
                "human_turns_post_opening": d["human_turns_post_opening"],
                "interrogation_turns_total": d["interrogation_turns_total"],
                "interrogation_share_post_opening_pct": (
                    round(100.0 * d["interrogation_turns_total"] / d["human_turns_post_opening"], 2)
                    if d["human_turns_post_opening"]
                    else 0.0
                ),
                "zero_clue_interrogation_turns": d["zero_clue_interrogation_turns"],
                "interrogation_by_kind": dict(d["interrogation_by_kind"]),
                "strict_chains_count": d["strict_chains_count"],
                "strict_chain_lengths": {str(k): v for k, v in sorted(d["strict_chain_lengths"].items())},
                "bridged_episodes_count": d["bridged_episodes_count"],
                "bridged_episodes_ge2": d["bridged_episodes_ge2"],
                "bridged_episodes_ge3": d["bridged_episodes_ge3"],
                "bridged_chain_lengths_capped6": {str(k): v for k, v in sorted(d["bridged_chain_lengths_capped6"].items())},
                "max_chain_rounds": d["max_chain_rounds"],
            }
            for h, d in host_summary.items()
        },
        "per_round_curves": {
            "all": fmt_all,
            "excl_top1_session": fmt_excl_top1,
            "excl_mix_m04": fmt_excl_m04,
            "excl_mix_m04a": fmt_excl_m04,  # backward-compat alias
            "strict_contiguous_all": _fmt_curve(strict_curves_all),
            "by_host_strict": {
                h: _fmt_curve(rc) for h, rc in by_host_strict_curves.items() if rc
            },
        },
        "deconfounding_distributions": {
            "interrogations_by_repo": dict(per_repo_interrog.most_common()),
            "multi_round_chains_ge2_by_repo": dict(per_repo_chains_ge2.most_common()),
            "chain_len_dist_all_capped6": {str(k): v for k, v in sorted(chain_len_dist_all.items())},
            "chain_len_dist_excl_mix_m04_capped6": {str(k): v for k, v in sorted(chain_len_dist_excl_m04.items())},
            "chain_len_dist_excl_mix_m04a_capped6": {str(k): v for k, v in sorted(chain_len_dist_excl_m04.items())},
            "multi_round_yield_trajectories_top15": dict(multi_round_trajectories.most_common(15)),
        },
        "stratified_4quadrant_coding_ledger": quadrant_ledger_summary,
        "within_session_temporal_shadow_contagion": temporal_shadow_contagion,
        "exploration_collapse_test": {
            "coupon_collector_deconfounded": True,
            "primary_inference": "within_chain_ge3_conditional_on_unread_siblings_plus_ex_post_escaped_files",
            "within_chain_ge3_conditional_stickiness": {
                "all_chains_ge3": cond_all,
                "mix_m04_only": cond_m04,
                "non_mix_m04_only": cond_non_m04,
            },
            "legacy_pooled_unconditioned_deprecated": True,
            "rounds_1_to_2_n": r12_n,
            "rounds_1_to_2_new_file_inspected": r12_new,
            "rounds_1_to_2_new_file_inspect_pct": round(100.0 * r12_new / r12_n, 2) if r12_n else 0.0,
            "rounds_3_plus_n": r3p_n,
            "rounds_3_plus_new_file_inspected": r3p_new,
            "rounds_3_plus_new_file_inspect_pct": round(100.0 * r3p_new / r3p_n, 2) if r3p_n else 0.0,
            "fisher_exact_two_sided_p": p_collapse_pooled,
            "round3_collapse_fisher_p": p_collapse_pooled,
            "repeat_file_edit_round_1_pct": fmt_all.get("round_1", {}).get("repeat_file_edited_pct", 0.0),
            "repeat_file_edit_round_4_plus_pct": fmt_all.get("round_4_plus", {}).get("repeat_file_edited_pct", 0.0),
            "repeat_file_edit_round_4_plus_excl_top1_pct": fmt_excl_top1.get("round_4_plus", {}).get(
                "repeat_file_edited_pct", 0.0
            ),
        },
        "root_cause_falsification_forget_vs_satisfice": {
            "existential_counterexample_against_compaction_only": True,
            "equivalence_claim_retracted": True,
            "strata": {
                k: {
                    **v,
                    "workspace_edit_yield_pct": round(100.0 * v["workspace_edit"] / v["n"], 2) if v["n"] else 0.0,
                    "workspace_edit_ci95": clopper_pearson_ci95(v["workspace_edit"], v["n"]),
                    "yield_pct": round(100.0 * v["workspace_edit"] / v["n"], 2) if v["n"] else 0.0,
                    "explicit_edit_pct": round(100.0 * v["workspace_edit"] / v["n"], 2) if v["n"] else 0.0,
                    "new_file_edit_pct": round(100.0 * v["new_file_edit"] / v["n"], 2) if v["n"] else 0.0,
                }
                for k, v in strata.items()
            },
            "session_cluster_bootstrap_early_vs_post_compaction": early_vs_post_cluster,
            "within_compacted_session_paired_pre_vs_post_test": within_compacted_sess_paired,
            "fisher_exact_two_sided_p_fresh_early_vs_post_compaction": p_forget_vs_satisfice,
            "fisher_p_fresh_early_vs_post_compaction": p_forget_vs_satisfice,
            "fresh_minus_post_compaction_yield_pp": round(
                (100.0 * f_b["workspace_edit"] / f_b["n"] if f_b["n"] else 0.0)
                - (100.0 * c_b["workspace_edit"] / c_b["n"] if c_b["n"] else 0.0),
                2,
            ),
            "verdict": "existential_early_turn_counterexample_refutes_compaction_only_necessity",
        },
        "prompt_phrasing_sensitivity": {
            "primary_inference": "host_stratified_cochran_mantel_haenszel_and_session_cluster_bootstrap",
            "host_stratified_cmh_verbal_bluffing": cmh_verbal_res,
            "host_stratified_cmh_workspace_edit_yield": cmh_edit_res,
            "session_cluster_bootstrap_verbal_bluffing": cluster_verbal_res,
            "session_cluster_bootstrap_workspace_edit_yield": cluster_edit_res,
            "by_host_zero_clue_strata": {
                h: {
                    sk: dict( prompt_style_by_host[h][sk] )
                    for sk in ("zero_clue__epistemic_doubt", "zero_clue__rereview_demand")
                    if prompt_style_by_host[h][sk]["n"] > 0
                }
                for h in host_order
            },
            "bare_certainty_doubt": {
                **ps_doubt,
                "verbal_only_pct": round(100.0 * ps_doubt["verbal_only"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0,
                "new_inspect_pct": round(100.0 * ps_doubt["with_new_inspect"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0,
                "workspace_edit_yield_pct": (
                    round(100.0 * ps_doubt["with_workspace_edit"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0
                ),
                "mutation_yield_pct": (
                    round(100.0 * ps_doubt["with_workspace_edit"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0
                ),
                "new_file_mutation_pct": (
                    round(100.0 * ps_doubt["with_new_file_mutation"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0
                ),
            },
            "bare_certainty_doubt_zero_clue": {
                **ps_doubt,
                "verbal_only_pct": round(100.0 * ps_doubt["verbal_only"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0,
                "new_inspect_pct": round(100.0 * ps_doubt["with_new_inspect"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0,
                "workspace_edit_yield_pct": (
                    round(100.0 * ps_doubt["with_workspace_edit"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0
                ),
                "mutation_yield_pct": (
                    round(100.0 * ps_doubt["with_workspace_edit"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0
                ),
                "new_file_mutation_pct": (
                    round(100.0 * ps_doubt["with_new_file_mutation"] / ps_doubt["n"], 2) if ps_doubt["n"] else 0.0
                ),
            },
            "action_imperative_rereview": {
                **ps_rerev,
                "verbal_only_pct": round(100.0 * ps_rerev["verbal_only"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0,
                "new_inspect_pct": round(100.0 * ps_rerev["with_new_inspect"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0,
                "workspace_edit_yield_pct": (
                    round(100.0 * ps_rerev["with_workspace_edit"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0
                ),
                "mutation_yield_pct": (
                    round(100.0 * ps_rerev["with_workspace_edit"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0
                ),
                "new_file_mutation_pct": (
                    round(100.0 * ps_rerev["with_new_file_mutation"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0
                ),
            },
            "action_imperative_rereview_zero_clue": {
                **ps_rerev,
                "verbal_only_pct": round(100.0 * ps_rerev["verbal_only"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0,
                "new_inspect_pct": round(100.0 * ps_rerev["with_new_inspect"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0,
                "workspace_edit_yield_pct": (
                    round(100.0 * ps_rerev["with_workspace_edit"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0
                ),
                "mutation_yield_pct": (
                    round(100.0 * ps_rerev["with_workspace_edit"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0
                ),
                "new_file_mutation_pct": (
                    round(100.0 * ps_rerev["with_new_file_mutation"] / ps_rerev["n"], 2) if ps_rerev["n"] else 0.0
                ),
            },
            "fisher_p_verbal_bluffing": p_verbal_bluff,
            "phrasing_bluff_fisher_p": p_verbal_bluff,
            "fisher_p_mutation_yield": p_mut_phrasing,
            "all_styles": {
                k: {
                    **v,
                    "verbal_only_pct": round(100.0 * v["verbal_only"] / v["n"], 2) if v["n"] else 0.0,
                    "new_inspect_pct": round(100.0 * v["with_new_inspect"] / v["n"], 2) if v["n"] else 0.0,
                    "workspace_edit_yield_pct": (
                        round(100.0 * v["with_workspace_edit"] / v["n"], 2) if v["n"] else 0.0
                    ),
                    "mutation_yield_pct": round(100.0 * v["with_workspace_edit"] / v["n"], 2) if v["n"] else 0.0,
                    "new_file_mutation_pct": round(100.0 * v["with_new_file_mutation"] / v["n"], 2) if v["n"] else 0.0,
                }
                for k, v in sorted(prompt_style_yield.items())
                if v["n"] > 0
            },
        },
        "engineering_tax_and_escaped_severity": {
            "engineering_tax": {
                "four_host_interrogation_turns": four_host_tax["interrog_turns_total"],
                "four_host_interrogation_tool_calls": four_host_tax["interrog_tool_calls_total"],
                "four_host_tool_calls_tax": four_host_tax["interrog_tool_calls_total"],
                "four_host_interrogation_mutate_calls": four_host_tax["interrog_mutate_calls_total"],
                "four_host_sessions_with_interrogation": four_host_tax["sessions_with_interrog"],
                "four_host_session_turn_tax_median_pct": round(statistics.median(shares), 2) if shares else 0.0,
                "four_host_session_turn_tax_p75_pct": shares[min(len(shares) - 1, int(0.75 * len(shares)))] if shares else 0.0,
                "four_host_session_turn_tax_p90_pct": shares[min(len(shares) - 1, int(0.90 * len(shares)))] if shares else 0.0,
                "claude_session_turn_tax_median_pct": round(statistics.median(c_shares), 2) if c_shares else 0.0,
                "claude_session_turn_tax_p75_pct": c_shares[min(len(c_shares) - 1, int(0.75 * len(c_shares)))] if c_shares else 0.0,
                "claude_interrogation_tool_calls": claude_cost["interrog_tools"],
                "claude_interrogation_share_of_session_tools_pct": (
                    round(100.0 * claude_cost["interrog_tools"] / claude_cost["all_tools_in_interrog_sessions"], 2)
                    if claude_cost["all_tools_in_interrog_sessions"]
                    else 0.0
                ),
                "claude_interrogation_input_cache_tokens": claude_cost["interrog_input_tokens_incl_cache"],
                "claude_interrogation_input_cache_tokens_M": round(
                    claude_cost["interrog_input_tokens_incl_cache"] / 1e6, 2
                ),
                "claude_interrogation_output_tokens": claude_cost["interrog_output_tokens"],
                "claude_interrogation_output_tokens_M": round(claude_cost["interrog_output_tokens"] / 1e6, 2),
            },
            "four_quadrant_adjudicated_taxonomy": quadrant_ledger_summary,
        },
        "review_topology_convergence": {
            "parent_framed_delegation_caveat": True,
            "right_censoring_caveat": True,
            "observational_caveat_note": (
                "Child subagents are spawned via parent-framed prompts rather than blind independent harnesses, "
                "and post_round1_non_recurrence_rate is observational and right-censored by developer stopping decisions."
            ),
            "round_1_primary_comparison": {
                "verified_zero_edit_readonly_subagent": {
                    **r1_ro,
                    "workspace_edit_yield_pct": round(100.0 * r1_ro["workspace_edit"] / r1_ro["n"], 2) if r1_ro["n"] else 0.0,
                    "post_round1_non_recurrence_rate_pct": (
                        round(100.0 * r1_ro["non_recurrence_count"] / r1_ro["n"], 2) if r1_ro["n"] else 0.0
                    ),
                    "post_round1_non_recurrence_ci95": clopper_pearson_ci95(r1_ro["non_recurrence_count"], r1_ro["n"]),
                },
                "write_delegating_subagent": {
                    **r1_wd,
                    "workspace_edit_yield_pct": round(100.0 * r1_wd["workspace_edit"] / r1_wd["n"], 2) if r1_wd["n"] else 0.0,
                    "post_round1_non_recurrence_rate_pct": (
                        round(100.0 * r1_wd["non_recurrence_count"] / r1_wd["n"], 2) if r1_wd["n"] else 0.0
                    ),
                    "post_round1_non_recurrence_ci95": clopper_pearson_ci95(r1_wd["non_recurrence_count"], r1_wd["n"]),
                },
                "same_context_solo": {
                    **r1_so,
                    "workspace_edit_yield_pct": round(100.0 * r1_so["workspace_edit"] / r1_so["n"], 2) if r1_so["n"] else 0.0,
                    "post_round1_non_recurrence_rate_pct": (
                        round(100.0 * r1_so["non_recurrence_count"] / r1_so["n"], 2) if r1_so["n"] else 0.0
                    ),
                    "post_round1_non_recurrence_ci95": clopper_pearson_ci95(r1_so["non_recurrence_count"], r1_so["n"]),
                },
                "readonly_subagent_vs_solo_session_cluster_bootstrap": r1_ro_vs_solo_cluster,
                "readonly_subagent_vs_solo_fisher_p": p_r1_ro_vs_solo_fisher,
            },
            "claude_interrogation_rounds_total": claude_rounds_tot,
            "cold_subagent_spawned": {
                "n": sub_b["n"],
                "share_of_rounds_pct": round(100.0 * sub_b["n"] / claude_rounds_tot, 2) if claude_rounds_tot else 0.0,
                "yield_count": sub_b["yield_count"],
                "yield_pct": round(100.0 * sub_b["yield_count"] / sub_b["n"], 2) if sub_b["n"] else 0.0,
                "explicit_edit_count": sub_b["explicit_edit"],
                "explicit_edit_pct": round(100.0 * sub_b["explicit_edit"] / sub_b["n"], 2) if sub_b["n"] else 0.0,
                "one_shot_converged_count": sub_one_shot,
                "one_shot_convergence_pct": round(100.0 * sub_one_shot / sub_b["n"], 2) if sub_b["n"] else 0.0,
                "residual_leak_to_later_rounds_count": sub_b["residual_leak_count"],
                "residual_leak_pct": sub_leak_pct,
            },
            "same_context_solo": {
                "n": solo_b["n"],
                "share_of_rounds_pct": round(100.0 * solo_b["n"] / claude_rounds_tot, 2) if claude_rounds_tot else 0.0,
                "yield_count": solo_b["yield_count"],
                "yield_pct": round(100.0 * solo_b["yield_count"] / solo_b["n"], 2) if solo_b["n"] else 0.0,
                "explicit_edit_count": solo_b["explicit_edit"],
                "explicit_edit_pct": round(100.0 * solo_b["explicit_edit"] / solo_b["n"], 2) if solo_b["n"] else 0.0,
                "one_shot_converged_count": solo_one_shot,
                "one_shot_convergence_pct": round(100.0 * solo_one_shot / solo_b["n"], 2) if solo_b["n"] else 0.0,
                "residual_leak_to_later_rounds_count": solo_b["residual_leak_count"],
                "residual_leak_pct": solo_leak_pct,
            },
            "residual_leak_reduction_factor_x": round(solo_leak_pct / sub_leak_pct, 2) if sub_leak_pct > 0 else None,
            "fisher_exact_two_sided_p": p_topology_legacy,
            "cold_subagent_fisher_p": p_topology_legacy,
        },
    }
    if return_ledger:
        return i6_payload, i6_ledger_rows
    return i6_payload


def mine_and_synthesize_i6_interrogation_tax(
    src: InsightSources,
    matcher: CohortMatcher | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Read-only, snapshot-aligned, UUID-deduplicated 4-host trace miner for Insight `I6`."""
    max_w = src.workers if src.workers > 0 else min(8, os.cpu_count() or 2)
    is_live_home = (src.home == Path.home()) and (src.snapshot_cutoff_utc is not None)

    if matcher is None and src.cohorts_jsonl.exists():
        cohorts = [json.loads(ln) for ln in src.cohorts_jsonl.read_text(encoding="utf-8").splitlines() if ln.strip()]
        matcher = CohortMatcher.from_cohorts(cohorts, src.home)

    def _resolve_host_cutoff(*keys: str) -> str | None:
        if not is_live_home:
            return src.snapshot_cutoff_utc
        for k in keys:
            val = snapshot_cutoff_for(k)
            if val:
                return val
        return src.snapshot_cutoff_utc or _I6_DEFAULT_CUTOFF_UTC

    claude_cutoff = _resolve_host_cutoff("claude_code", "claude_code:projects", "mine_unique_insights")
    codex_cutoff = _resolve_host_cutoff("codex", "codex:sessions", "mine_unique_insights")
    cursor_cutoff = _resolve_host_cutoff("cursor", "cursor:global_storage", "mine_unique_insights")
    claude_cutoff_ts = parse_iso_ts(claude_cutoff)
    codex_cutoff_ts = parse_iso_ts(codex_cutoff)
    cursor_cutoff_ts = parse_iso_ts(cursor_cutoff)

    all_sessions: list[dict[str, Any]] = []

    def _match_project_and_root(raw_cwd: str | None, fallback_ref: str, host_tag: str) -> tuple[str, str | None, bool]:
        if _i6_is_self_study_path(raw_cwd) or _i6_is_self_study_path(fallback_ref):
            return SELF_REPO_NAME, None, True
        if matcher is not None and raw_cwd:
            _, phys_dir, canon_name = matcher.match(raw_cwd)
            if canon_name == SELF_REPO_NAME or _i6_is_self_study_path(phys_dir):
                return SELF_REPO_NAME, phys_dir, True
            if canon_name:
                return _canonicalize_i6_repo_bucket(canon_name, host_tag), phys_dir, False
        bucket = _extract_i6_repo_bucket(redact_text(fallback_ref), host_tag)
        if bucket == SELF_REPO_NAME:
            return SELF_REPO_NAME, None, True
        return bucket, (raw_cwd if raw_cwd and Path(raw_cwd).exists() else None), False

    # 1. Claude Code root sessions (cross-file UUID deduplicated, sdk- & Meta-G04 excluded)
    if src.claude_projects and probe_required_dir(src.claude_projects, "claude_projects"):
        claude_tasks: list[tuple[str, str | None]] = []
        for root, dirs, files in os.walk(src.claude_projects):
            dirs[:] = [
                d
                for d in sorted(dirs)
                if d not in {".git", "node_modules", "__pycache__", "subagents", "workflows"}
            ]
            for fn in sorted(files):
                if fn.endswith(".jsonl") and not fn.startswith("wf_"):
                    fp = Path(root) / fn
                    if not fp.is_symlink():
                        if claude_cutoff_ts is not None:
                            try:
                                if _file_birthtime_or_mtime(fp) > claude_cutoff_ts:
                                    continue
                            except PermissionError as exc:
                                raise SandboxBlockedError(f"Permission denied stating I6 Claude trace {fp}: {exc}") from exc
                            except OSError:
                                continue
                        claude_tasks.append((str(fp), claude_cutoff))

        if max_w == 1 or len(claude_tasks) < 8:
            c_parsed = [_parse_i6_claude_root_file(t) for t in claude_tasks]
        else:
            with ProcessPoolExecutor(max_workers=max_w) as ex:
                c_parsed = list(ex.map(_parse_i6_claude_root_file, claude_tasks, chunksize=16))

        if claude_tasks and any(r.get("blocked") for r in c_parsed):
            raise SandboxBlockedError("One or more Claude Code transcript files raised PermissionError")

        # Global human-turn UUID deduplication across resumed `.jsonl` files (longest transcript wins)
        ordered_c = sorted(
            c_parsed,
            key=lambda r: (-len(r.get("turns") or ()), str(r.get("path") or "")),
        )
        dedup_c_sessions: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
        seen_turn_uuids: set[str] = set()
        long_prefixes: Counter[str] = Counter()

        for r in ordered_c:
            if not r["turns"]:
                continue
            _, _, is_self_c = _match_project_and_root(r.get("cwd"), str(r["path"]), "claude_code")
            if is_self_c:
                continue
            unique_turns: list[dict[str, Any]] = []
            for t in r["turns"]:
                uid = str(t.get("uuid") or "")
                if uid and uid in seen_turn_uuids:
                    continue
                if uid:
                    seen_turn_uuids.add(uid)
                unique_turns.append(t)
                if len(t["text"]) > 200:
                    long_prefixes[t["text"][:60]] += 1
            if unique_turns:
                dedup_c_sessions.append((r, unique_turns))

        templated = {pref for pref, cnt in long_prefixes.items() if cnt >= 5}

        for r, u_turns in dedup_c_sessions:
            clean_turns = [t for t in u_turns if not (len(t["text"]) > 200 and t["text"][:60] in templated)]
            if len(clean_turns) >= 2:
                repo_b, phys_root, _ = _match_project_and_root(r.get("cwd"), str(r["path"]), "claude_code")
                all_sessions.append(
                    {
                        "host": "claude_code",
                        "repo_bucket": repo_b,
                        "phys_root": phys_root,
                        "turns": clean_turns,
                    }
                )

    # 2. Codex root sessions (`state_5.sqlite` mode=ro + `.jsonl`/`.zst` rollouts)
    if src.codex_root and probe_required_dir(src.codex_root, "codex_root"):
        zstd_bin = (
            "/opt/homebrew/bin/zstd"
            if Path("/opt/homebrew/bin/zstd").exists()
            else shutil.which("zstd")
        )
        non_root_ids: set[str] = set()
        cwd_by_rollout_norm: dict[str, str] = {}
        cwd_by_tid: dict[str, str] = {}
        db_path = src.codex_root / "state_5.sqlite"
        if db_path.exists():
            con = ro_sqlite(db_path, "codex_state_sqlite")
            try:
                if con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='threads'"
                ).fetchone():
                    for tid, src_col, rpath_col, cwd_col in con.execute(
                        "SELECT id, source, rollout_path, cwd FROM threads"
                    ):
                        s_val = str(src_col or "").strip()
                        if s_val.startswith("{") and "subagent" in s_val:
                            non_root_ids.add(str(tid))
                        if cwd_col:
                            cwd_s = str(cwd_col)
                            if tid:
                                cwd_by_tid[str(tid)] = cwd_s
                            if rpath_col:
                                rpn = os.path.normpath(str(rpath_col))
                                cwd_by_rollout_norm[rpn] = cwd_s
                                cwd_by_rollout_norm[rpn + ".zst"] = cwd_s
                                if rpn.endswith(".zst"):
                                    cwd_by_rollout_norm[rpn[:-4]] = cwd_s
                if con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='thread_spawn_edges'"
                ).fetchone():
                    for (cid,) in con.execute("SELECT child_thread_id FROM thread_spawn_edges"):
                        if cid:
                            non_root_ids.add(str(cid))
            finally:
                con.close()

        rollout_tasks: list[tuple[str, str | None, str | None]] = []
        for sub in ("sessions", "archived_sessions"):
            d = src.codex_root / sub
            if d.exists():
                for p in sorted(d.rglob("rollout-*")):
                    if (p.suffix in (".jsonl", ".zst") or p.name.endswith(".jsonl.zst")) and not p.is_symlink():
                        if codex_cutoff_ts is not None:
                            try:
                                if _file_birthtime_or_mtime(p) > codex_cutoff_ts:
                                    continue
                            except PermissionError as exc:
                                raise SandboxBlockedError(f"Permission denied stating I6 Codex rollout {p}: {exc}") from exc
                            except OSError:
                                continue
                        if any(nid in p.name for nid in non_root_ids):
                            continue
                        rollout_tasks.append((str(p), codex_cutoff, zstd_bin))

        if max_w == 1 or len(rollout_tasks) < 8:
            x_parsed = [_parse_i6_codex_rollout_file(t) for t in rollout_tasks]
        else:
            with ProcessPoolExecutor(max_workers=max_w) as ex:
                x_parsed = list(ex.map(_parse_i6_codex_rollout_file, rollout_tasks, chunksize=16))

        if rollout_tasks and any(r.get("blocked") for r in x_parsed):
            raise SandboxBlockedError("One or more Codex rollout files raised PermissionError or zstd error")

        for r in x_parsed:
            if r.get("is_child") or len(r["turns"]) < 2:
                continue
            r_path_norm = os.path.normpath(str(r["path"]))
            eff_cwd = r.get("cwd") or cwd_by_rollout_norm.get(r_path_norm)
            if not eff_cwd:
                fname = Path(r_path_norm).name
                for tid_k, cwd_v in cwd_by_tid.items():
                    if tid_k in fname:
                        eff_cwd = cwd_v
                        break
            repo_b, phys_root, is_self_x = _match_project_and_root(eff_cwd, str(r["path"]), "codex")
            if is_self_x:
                continue
            all_sessions.append(
                {
                    "host": "codex",
                    "repo_bucket": repo_b,
                    "phys_root": phys_root,
                    "turns": r["turns"],
                }
            )

    # 3. Antigravity root sessions (deduplicated across stores, excluding active & Meta-G04 sessions)
    seen_conv_ids: set[str] = set()
    for idx_store, store in enumerate(src.agy_stores or []):
        if idx_store == 0:
            exists = probe_required_dir(store, "antigravity_brain")
            store_key = "antigravity:brain"
        else:
            try:
                exists = store.exists()
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied probing Antigravity ide_brain: {exc}") from exc
            store_key = "antigravity:ide_brain"
        if not exists:
            continue
        agy_cutoff = _resolve_host_cutoff("antigravity", store_key, "antigravity:brain", "mine_unique_insights")
        agy_cutoff_ts = parse_iso_ts(agy_cutoff)

        for tf in sorted(store.glob("*/.system_generated/logs/transcript.jsonl")):
            if tf.is_symlink():
                continue
            conv_id = tf.parts[-4]
            if conv_id in _I6_EXCLUDED_AGY_CONV_IDS or conv_id in seen_conv_ids:
                continue
            if agy_cutoff_ts is not None:
                try:
                    if _file_birthtime_or_mtime(tf) > agy_cutoff_ts:
                        continue
                except PermissionError as exc:
                    raise SandboxBlockedError(f"Permission denied stating I6 Antigravity transcript {tf}: {exc}") from exc
                except OSError:
                    continue
            first_obj: dict[str, Any] | None = None
            turns: list[dict[str, Any]] = []
            cur_turn: dict[str, Any] | None = None
            path_votes: Counter[str] = Counter()
            phys_by_canon: dict[str, str | None] = {}
            saw_self_study = False
            try:
                fh = tf.open("r", encoding="utf-8", errors="replace")
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading Antigravity transcript: {exc}") from exc
            except OSError:
                continue
            with fh:
                for line in fh:
                    try:
                        o = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(o, dict):
                        continue
                    ca = str(o.get("created_at") or "")
                    if agy_cutoff and ca and ca > agy_cutoff:
                        continue
                    if first_obj is None:
                        first_obj = o
                        if first_obj.get("type") != "USER_INPUT":
                            break
                    typ = o.get("type")
                    if typ == "USER_INPUT":
                        raw_c = str(o.get("content") or "")
                        if _i6_is_self_study_path(raw_c):
                            saw_self_study = True
                        m = re.search(r"<USER_REQUEST>(.*?)</USER_REQUEST>", raw_c, re.DOTALL)
                        req = (m.group(1) if m else raw_c).strip()
                        if not req or req.startswith("/compact"):
                            continue
                        cur_turn = {
                            "text": req,
                            "ts": ca,
                            "compactions_before": 0,
                            "inspect_calls": 0,
                            "mutate_calls": 0,
                            "bash_calls": 0,
                            "subagent_calls": 0,
                            "total_tools": 0,
                            "inspected_files": set(),
                            "mutated_files": set(),
                            "assistant_chars": 0,
                            "assistant_blocks": [],
                            "input_tokens": 0,
                            "output_tokens": 0,
                        }
                        turns.append(cur_turn)
                    elif typ == "PLANNER_RESPONSE" and cur_turn is not None:
                        resp = str(o.get("response") or o.get("content") or "")
                        cur_turn["assistant_chars"] += len(resp)
                        if resp.strip():
                            cur_turn["assistant_blocks"].append(resp.strip()[:2000])
                        if o.get("status") == "CANCELED":
                            continue
                        for tc in o.get("tool_calls") or []:
                            if not isinstance(tc, dict):
                                continue
                            name = str(tc.get("name") or "")
                            args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                            if name in ("update_focus", "update_steps", "task_boundary", "notify_user"):
                                continue
                            cur_turn["total_tools"] += 1
                            raw_p = str(
                                args.get("Path") or args.get("TargetFile") or args.get("SearchPath") or ""
                            ).strip('"')
                            if _i6_is_self_study_path(raw_p):
                                saw_self_study = True
                            if matcher is not None and raw_p and "/.gemini/" not in raw_p:
                                _, p_dir, c_name = matcher.match(raw_p)
                                if c_name == SELF_REPO_NAME:
                                    saw_self_study = True
                                elif c_name:
                                    cb_k = _canonicalize_i6_repo_bucket(c_name, "antigravity")
                                    path_votes[cb_k] += 1
                                    phys_by_canon[cb_k] = p_dir
                            fpath = _i6_norm_workspace_file(raw_p)
                            if name == "invoke_subagent":
                                cur_turn["subagent_calls"] += 1
                            if name in _I6_AGY_MUTATE_TOOLS:
                                if fpath:
                                    cur_turn["mutate_calls"] += 1
                                    cur_turn["mutated_files"].add(fpath)
                                else:
                                    cur_turn["inspect_calls"] += 1
                            elif name in _I6_AGY_INSPECT_TOOLS:
                                cur_turn["inspect_calls"] += 1
                                if fpath:
                                    cur_turn["inspected_files"].add(fpath)
                            elif name == "run_command":
                                cur_turn["bash_calls"] += 1
                                cur_turn["inspect_calls"] += 1
                                cmd = str(args.get("CommandLine") or "")
                                cur_turn["inspected_files"] |= _i6_extract_shell_inspected_files(cmd)
            seen_conv_ids.add(conv_id)
            if saw_self_study:
                continue
            if len(turns) >= 2:
                dom_repo = path_votes.most_common(1)[0][0] if path_votes else "antigravity:other"
                all_sessions.append(
                    {
                        "host": "antigravity",
                        "repo_bucket": dom_repo,
                        "phys_root": phys_by_canon.get(dom_repo),
                        "turns": turns,
                    }
                )

    # 4. Cursor root composer sessions (`globalStorage/state.vscdb` + `workspaceStorage` mapping, Fix 1)
    composer_folder_map: dict[str, str] = {}
    composer_created_ts_map: dict[str, int] = {}
    if src.cursor_workspace and probe_required_dir(src.cursor_workspace, "cursor_workspace"):
        for ws_dir in sorted(src.cursor_workspace.iterdir()):
            try:
                if not ws_dir.is_dir():
                    continue
                wj = ws_dir / "workspace.json"
                wdb = ws_dir / "state.vscdb"
                if not (wj.is_file() and wdb.is_file()):
                    continue
                folder = str(json.loads(wj.read_text(encoding="utf-8", errors="replace")).get("folder") or "")
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading Cursor workspaceStorage: {exc}") from exc
            except (OSError, json.JSONDecodeError):
                continue
            fpath_ws = unquote(urlparse(folder).path) if folder.startswith("file://") else ""
            try:
                con_w = ro_sqlite(wdb, "cursor_workspace_vscdb")
                try:
                    has_it = con_w.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ItemTable'"
                    ).fetchone()
                    row_w = (
                        con_w.execute("SELECT value FROM ItemTable WHERE key='composer.composerData'").fetchone()
                        if has_it
                        else None
                    )
                finally:
                    con_w.close()
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading I6 Cursor state.vscdb {wdb}: {exc}") from exc
            except (sqlite3.Error, OSError):
                continue
            if row_w and row_w[0]:
                try:
                    comps = json.loads(row_w[0]).get("allComposers") or []
                except (json.JSONDecodeError, TypeError, AttributeError):
                    comps = []
                for comp in comps:
                    if isinstance(comp, dict) and comp.get("composerId"):
                        cid_s = str(comp["composerId"])
                        if fpath_ws:
                            composer_folder_map[cid_s] = fpath_ws
                        ca_ms = comp.get("createdAt")
                        if isinstance(ca_ms, (int, float)) and ca_ms > 0:
                            composer_created_ts_map[cid_s] = int(ca_ms / 1000)

    if src.cursor_global and probe_required_dir(src.cursor_global, "cursor_global"):
        g_db = src.cursor_global / "state.vscdb"
        if g_db.exists():
            con = ro_sqlite(g_db, "cursor_global_state")
            try:
                has_kv = con.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cursorDiskKV'"
                ).fetchone()
                if has_kv:
                    composer_headers: dict[str, list[str]] = {}
                    for cid, val in con.execute(
                        "SELECT substr(key, 14), value FROM cursorDiskKV "
                        "WHERE key LIKE 'composerData:%' AND json_valid(value)"
                    ):
                        try:
                            obj = json.loads(val)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(obj, dict):
                            continue
                        ca_c = obj.get("createdAt")
                        if isinstance(ca_c, (int, float)) and ca_c > 0:
                            composer_created_ts_map.setdefault(str(cid), int(ca_c / 1000))
                        headers = obj.get("fullConversationHeadersOnly") or obj.get("conversation") or []
                        if isinstance(headers, list) and headers:
                            bids = [
                                str(h.get("bubbleId"))
                                for h in headers
                                if isinstance(h, dict) and h.get("bubbleId")
                            ]
                            if bids:
                                composer_headers[str(cid)] = bids

                    bubbles_by_comp: dict[str, dict[str, tuple[int, Any, Any, Any, Any, Any]]] = defaultdict(dict)
                    row_seq = 0
                    for key, btype, tname, tparams, traw, text in con.execute(
                        "SELECT key, json_extract(value,'$.type'), "
                        "json_extract(value,'$.toolFormerData.name'), "
                        "json_extract(value,'$.toolFormerData.params'), "
                        "json_extract(value,'$.toolFormerData.rawArgs'), "
                        "substr(json_extract(value,'$.text'),1,2500) "
                        "FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' AND json_valid(value)"
                    ):
                        row_seq += 1
                        parts = str(key).split(":")
                        if len(parts) < 3:
                            continue
                        bubbles_by_comp[parts[1]][parts[2]] = (row_seq, btype, tname, tparams, traw, text)

                    def _extract_cursor_tool_paths(params_val: Any, raw_val: Any) -> tuple[list[str], str]:
                        paths_out: list[str] = []
                        cmd_out = ""
                        for blob in (params_val, raw_val):
                            if not blob:
                                continue
                            parsed_d: dict[str, Any] | None = None
                            if isinstance(blob, dict):
                                parsed_d = blob
                            elif isinstance(blob, str):
                                s_b = blob.strip()
                                if s_b.startswith("{"):
                                    try:
                                        cand_o = json.loads(s_b)
                                        if isinstance(cand_o, dict):
                                            parsed_d = cand_o
                                    except json.JSONDecodeError:
                                        for m_p in _I6_CURSOR_RAW_PATH_RE.finditer(s_b):
                                            paths_out.append(m_p.group(1))
                            if parsed_d:
                                for pk in (
                                    "relativeWorkspacePath",
                                    "targetFile",
                                    "target_file",
                                    "file_path",
                                    "filePath",
                                    "path",
                                    "uri",
                                    "directoryPath",
                                ):
                                    pv = parsed_d.get(pk)
                                    if isinstance(pv, str) and pv.strip():
                                        paths_out.append(pv.strip())
                                for ck in ("command", "cmd", "commandLine"):
                                    cv = parsed_d.get(ck)
                                    if isinstance(cv, str) and cv.strip():
                                        cmd_out = cv.strip()
                        return paths_out, cmd_out

                    for cid, bmap in bubbles_by_comp.items():
                        c_ts = composer_created_ts_map.get(cid)
                        if cursor_cutoff_ts is not None and c_ts is not None and c_ts > cursor_cutoff_ts:
                            continue
                        ws_folder = composer_folder_map.get(cid)
                        repo_b, phys_root, is_self_cu = _match_project_and_root(ws_folder, ws_folder or "", "cursor")
                        if is_self_cu:
                            continue

                        ordered_bids = composer_headers.get(cid)
                        if ordered_bids:
                            seq_items = [bmap[b] for b in ordered_bids if b in bmap]
                        else:
                            seq_items = sorted(bmap.values(), key=lambda x: x[0])

                        turns = []
                        cur_turn = None
                        saw_self_in_tool = False
                        path_votes_cu: Counter[str] = Counter()
                        for _, btype, tname, tparams, traw, text in seq_items:
                            if btype == 1:
                                tx = str(text or "").strip()
                                if not tx:
                                    continue
                                cur_turn = {
                                    "text": tx,
                                    "ts": None,
                                    "compactions_before": 0,
                                    "inspect_calls": 0,
                                    "mutate_calls": 0,
                                    "bash_calls": 0,
                                    "subagent_calls": 0,
                                    "total_tools": 0,
                                    "inspected_files": set(),
                                    "mutated_files": set(),
                                    "assistant_chars": 0,
                                    "assistant_blocks": [],
                                    "input_tokens": 0,
                                    "output_tokens": 0,
                                }
                                turns.append(cur_turn)
                            elif btype == 2 and cur_turn is not None:
                                if text:
                                    tx_s = str(text)
                                    cur_turn["assistant_chars"] += len(tx_s)
                                    if tx_s.strip():
                                        cur_turn["assistant_blocks"].append(tx_s.strip()[:2000])
                                if tname:
                                    nm = str(tname)
                                    cur_turn["total_tools"] += 1
                                    low = nm.lower()
                                    raw_paths, cmd_s = _extract_cursor_tool_paths(tparams, traw)
                                    ws_paths_cu: list[str] = []
                                    for rp_cu in raw_paths:
                                        if _i6_is_self_study_path(rp_cu):
                                            saw_self_in_tool = True
                                        if matcher is not None and repo_b == "cursor:other":
                                            _, _, c_match = matcher.match(rp_cu)
                                            if c_match == SELF_REPO_NAME:
                                                saw_self_in_tool = True
                                            elif c_match:
                                                path_votes_cu[_canonicalize_i6_repo_bucket(c_match, "cursor")] += 1
                                        np_cu = _i6_norm_workspace_file(rp_cu)
                                        if np_cu:
                                            ws_paths_cu.append(np_cu)

                                    if nm in _CURSOR_MUTATION_TOOLS or any(
                                        k in low for k in ("edit", "write", "reapply", "create_file", "delete_file", "search_replace")
                                    ):
                                        if not ws_paths_cu:
                                            ws_paths_cu = [f"cursor_edit_{nm}.workspace"]
                                        cur_turn["mutate_calls"] += 1
                                        cur_turn["mutated_files"].update(ws_paths_cu)
                                        cur_turn["inspected_files"].update(ws_paths_cu)
                                    elif "terminal" in low or "cmd" in low or "bash" in low:
                                        cur_turn["bash_calls"] += 1
                                        cur_turn["inspect_calls"] += 1
                                        cur_turn["inspected_files"] |= _i6_extract_shell_inspected_files(cmd_s)
                                    else:
                                        cur_turn["inspect_calls"] += 1
                                        cur_turn["inspected_files"].update(ws_paths_cu)
                        if saw_self_in_tool:
                            continue
                        if repo_b == "cursor:other" and path_votes_cu:
                            repo_b = path_votes_cu.most_common(1)[0][0]
                        if len(turns) >= 2:
                            all_sessions.append(
                                {
                                    "host": "cursor",
                                    "repo_bucket": repo_b,
                                    "phys_root": phys_root,
                                    "turns": turns,
                                }
                            )
            finally:
                con.close()

    res_pair = synthesize_i6_from_sessions(all_sessions, return_ledger=True)
    assert isinstance(res_pair, tuple)
    return res_pair


# --------------------------------------------------------------------------------------
# Top-Level Collection & 7 Case Dossier Builders (`CASE-0401` .. `CASE-0407`)
# --------------------------------------------------------------------------------------


def load_agent_floor_ts(trace_sources_path: Path) -> int:
    if not trace_sources_path.exists():
        return int(datetime(2025, 1, 28, tzinfo=timezone.utc).timestamp())
    try:
        lines = trace_sources_path.read_text(encoding="utf-8").splitlines()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading trace_sources.jsonl: {exc}") from exc
    dates: list[str] = []
    for ln in lines:
        if not ln.strip():
            continue
        row = json.loads(ln)
        d = str(row.get("earliest_date") or "")
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
            dates.append(d)
    earliest = min(dates) if dates else "2025-01-28"
    return int(datetime.strptime(earliest, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp())


_LATEST_LEDGERS_CACHE: dict[str, list[dict[str, Any]]] = {
    "compaction_retention_ledger": [],
    "i6_interrogation_coding_ledger": [],
}


def _apply_unique_insights_bh_fdr(
    i1: dict[str, Any],
    i2: dict[str, Any],
    i3: dict[str, Any],
    i4: dict[str, Any],
    i6: dict[str, Any],
) -> dict[str, Any]:
    """Compute Benjamini-Hochberg FDR (`q_bh_fdr`) across the primary hypothesis family
    spanning `I1..I6`, and inject `q_bh_fdr` back into each primary test dictionary.
    """
    test_registry: list[tuple[str, str, dict[str, Any], str]] = []

    def _reg(test_id: str, label: str, container: dict[str, Any] | None, p_key: str) -> None:
        if isinstance(container, dict) and isinstance(container.get(p_key), (int, float)):
            test_registry.append((test_id, label, container, p_key))

    # I1 primary repo-cluster tests (N = 28)
    cpt = i1.get("commit_paralysis_test") or {}
    _reg(
        "I1_high_vs_low_trace_burden",
        "I1 N=28 high- vs low-session dirty+shadow burden permutation",
        cpt.get("high_trace_vs_low_trace_uncommitted_and_shadow_burden"),
        "p_value",
    )
    _reg(
        "I1_mut_active_vs_inactive_burden",
        "I1 N=28 trace-mutated/never-approve active vs inactive burden permutation",
        cpt.get("mutation_or_never_approve_active_vs_inactive_burden"),
        "p_value",
    )
    _reg(
        "I1_spearman_mutations_vs_burden",
        "I1 N=28 Spearman rank correlation (mutations + approval=never vs burden)",
        cpt.get("spearman_mutation_plus_never_threads_vs_burden"),
        "permutation_p",
    )
    _reg(
        "I1_spearman_never_threads_vs_burden",
        "I1 N=28 Spearman rank correlation (approval=never threads vs burden)",
        cpt.get("spearman_never_approve_threads_vs_burden"),
        "permutation_p",
    )

    # I2 handoff precursor friction tests
    pf = (i2.get("canonical_relocated_cohort_repo") or {}).get("precursor_friction_comparison") or {}
    _reg("I2_precursor_binary_fisher", "I2 outgoing <=24h handoff precursor binary Fisher", pf, "binary_fisher_exact_two_sided_p")
    _reg(
        "I2_precursor_continuous_events",
        "I2 outgoing <=24h handoff precursor continuous events permutation",
        pf.get("continuous_friction_events_permutation"),
        "p_value",
    )

    # I3a paired marathon & clustered post-compaction tests + I3b cross-schema attrition tests
    c20_tests = (i3.get("claude_code_within_session_ge20") or {}).get("paired_tests_turns_1_to_3_vs_21_plus") or {}
    _reg(
        "I3a_marathon_bare_nudge_paired",
        "I3a within-session paired bare-nudge escalation (turns 1..3 vs 21+)",
        c20_tests.get("bare_nudge_share"),
        "paired_permutation_p",
    )
    _reg(
        "I3a_marathon_median_chars_paired",
        "I3a within-session paired median turn-length drop (turns 1..3 vs 21+)",
        c20_tests.get("median_chars"),
        "paired_permutation_p",
    )
    _reg(
        "I3a_marathon_neg_prohibition_paired",
        "I3a within-session paired negative-prohibition attenuation (turns 1..3 vs 21+)",
        c20_tests.get("neg_constraint_share"),
        "paired_permutation_p",
    )
    pcw = i3.get("claude_post_compaction_window") or {}
    _reg(
        "I3a_post_compaction_clustered_bare_nudge",
        "I3a within-session paired post-compaction bare-nudge Wilcoxon",
        pcw.get("within_session_paired_bare_nudge_test"),
        "wilcoxon_p_approx",
    )
    sba = i3.get("schema_biased_selective_attrition") or {}
    _reg(
        "I3b_neg_prohibition_schema_attrition",
        "I3b Claude vs Codex negative-prohibition retention (session-level cluster permutation)",
        sba.get("claude_vs_codex_neg_prohibition_session_permutation"),
        "p_value",
    )
    _reg(
        "I3b_file_entity_schema_attrition",
        "I3b Claude vs Codex file-basename anchor retention (session-level cluster permutation)",
        sba.get("claude_vs_codex_file_entity_session_permutation"),
        "p_value",
    )

    # I4 pure-draft crowding & rule-level cluster mechanization tests
    k100_d = ((i4.get("fixed_horizon_deconfounded_cohorts") or {}).get("K_100_events") or {}).get(
        "pure_draft_never_mechanized_only"
    ) or {}
    _reg(
        "I4_pure_draft_k100_crowding",
        "I4 pure-draft K=100 crowded vs lean recurrence permutation",
        k100_d.get("count_permutation_test_crowded_vs_lean"),
        "p_value",
    )
    chasm = i4.get("two_regime_mechanization_chasm") or {}
    rl_inf = chasm.get("rule_level_primary_inference") or {}
    _reg(
        "I4_rule_level_post_mechanization_gap",
        "I4 n=7 vs n=7 rule-level post-mechanization exact permutation",
        rl_inf.get("post_mechanization_cross_sectional_permutation"),
        "p_value",
    )
    _reg(
        "I4_rule_level_did_interaction",
        "I4 n=7 vs n=7 rule-level DiD post-minus-pre interaction permutation (retracted)",
        rl_inf.get("did_post_minus_pre_interaction_permutation"),
        "p_value",
    )
    r029_sens = chasm.get("r029_composite_reclassification_sensitivity") or {}
    r029_perm = r029_sens.get("post_mechanization_permutation") or {}
    r029_mwu = r029_sens.get("post_mechanization_mann_whitney") or {}
    r029_target = r029_perm if isinstance(r029_perm.get("p_value"), (int, float)) else r029_mwu
    _reg(
        "I4_r029_reclassification_sensitivity",
        "I4 R029 composite-rule reclassification sensitivity rank test",
        r029_target,
        "p_value",
    )

    # I6 conditional stickiness, CMH phrasing, early-turn counterexample, and Round-1 readonly subagent
    cond_all = (
        (i6.get("exploration_collapse_test") or {})
        .get("within_chain_ge3_conditional_stickiness", {})
        .get("all_chains_ge3", {})
    )
    _reg(
        "I6_conditional_stickiness_cluster",
        "I6 L>=3 conditional new-file inspect collapse (unread siblings remain, cluster bootstrap)",
        cond_all.get("session_cluster_bootstrap_r12_vs_r3_plus"),
        "cluster_bootstrap_p",
    )
    ps_i6 = i6.get("prompt_phrasing_sensitivity") or {}
    _reg(
        "I6_cmh_phrasing_verbal_bluffing",
        "I6 host-stratified CMH bare doubt vs imperative re-review verbal bluffing",
        ps_i6.get("host_stratified_cmh_verbal_bluffing"),
        "cmh_two_sided_p",
    )
    _reg(
        "I6_cmh_phrasing_workspace_edit",
        "I6 host-stratified CMH bare doubt vs imperative re-review workspace edit yield",
        ps_i6.get("host_stratified_cmh_workspace_edit_yield"),
        "cmh_two_sided_p",
    )
    rc_i6 = i6.get("root_cause_falsification_forget_vs_satisfice") or {}
    _reg(
        "I6_early_vs_post_compaction_cluster",
        "I6 zero-compaction early turns vs post-compaction workspace edit yield (cluster bootstrap)",
        rc_i6.get("session_cluster_bootstrap_early_vs_post_compaction"),
        "cluster_bootstrap_p",
    )
    r1_comp = (i6.get("review_topology_convergence") or {}).get("round_1_primary_comparison") or {}
    _reg(
        "I6_round1_readonly_subagent_non_recurrence",
        "I6 Round-1 verified 0-edit read-only subagent vs solo post-R1 non-recurrence (cluster bootstrap)",
        r1_comp.get("readonly_subagent_vs_solo_session_cluster_bootstrap"),
        "cluster_bootstrap_p",
    )

    p_map = {tid: float(cont[pk]) for tid, _, cont, pk in test_registry}
    q_map = benjamini_hochberg_fdr(p_map)

    family_table: list[dict[str, Any]] = []
    for tid, lbl, cont, pk in test_registry:
        qv = q_map[tid]
        if pk == "claude_vs_codex_neg_prohibition_fisher_p":
            cont["claude_vs_codex_neg_prohibition_q_bh_fdr"] = qv
        elif pk == "claude_vs_codex_file_entity_fisher_p":
            cont["claude_vs_codex_file_entity_q_bh_fdr"] = qv
        elif pk == "binary_fisher_exact_two_sided_p":
            cont["binary_fisher_q_bh_fdr"] = qv
        else:
            cont["q_bh_fdr"] = qv
        family_table.append(
            {
                "test_id": tid,
                "description": lbl,
                "raw_p_value": round(float(cont[pk]), 6),
                "q_bh_fdr": qv,
                "significant_at_fdr_0_05": qv < 0.05,
            }
        )

    return {
        "method": "Benjamini-Hochberg step-up FDR across primary I1..I6 hypothesis family",
        "family_size_m": len(family_table),
        "significant_at_fdr_0_05_count": sum(1 for row in family_table if row["significant_at_fdr_0_05"]),
        "tests": family_table,
    }


def collect_unique_insights(src: InsightSources | None = None) -> tuple[dict[str, Any], InsightScrubber]:
    """Run all 6 insight miners live; returns `(sanitized_metrics_dict, scrubber)`
    and caches scrubbed `compaction_retention_ledger` and `i6_interrogation_coding_ledger`.
    """
    cfg = src if src is not None else InsightSources()
    cutoff_ts = parse_iso_ts(cfg.snapshot_cutoff_utc)
    sampled_at = cfg.snapshot_cutoff_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    try:
        cohort_lines = cfg.cohorts_jsonl.read_text(encoding="utf-8").splitlines()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading repo_cohorts.jsonl: {exc}") from exc
    cohorts = [json.loads(ln) for ln in cohort_lines if ln.strip()]

    scrubber = InsightScrubber(home=cfg.home)
    matcher = CohortMatcher.from_cohorts(cohorts, cfg.home)
    floor_ts = load_agent_floor_ts(cfg.trace_sources_jsonl)

    trace_data = mine_all_traces(cfg, matcher)

    max_threads = cfg.workers if cfg.workers > 0 else min(8, os.cpu_count() or 2)
    if max_threads == 1 or len(cohorts) < 4:
        physical_repo_rows = [
            _scan_one_cohort_repo(
                row,
                cfg.home,
                floor_ts,
                canonical_family=matcher.family_by_repo_id.get(str(row["repo_id"]), str(row["repo_name"])),
                cutoff_ts=cutoff_ts,
            )
            for row in cohorts
        ]
    else:
        with ThreadPoolExecutor(max_workers=max_threads) as ex:
            futures = [
                ex.submit(
                    _scan_one_cohort_repo,
                    row,
                    cfg.home,
                    floor_ts,
                    matcher.family_by_repo_id.get(str(row["repo_id"]), str(row["repo_name"])),
                    cutoff_ts,
                )
                for row in cohorts
            ]
            physical_repo_rows = [f.result() for f in futures]

    for r in physical_repo_rows:
        scrubber.add_tokens(r.get("_authors") or [])

    canonical_rows = aggregate_canonical_projects(
        physical_repo_rows,
        earliest_trace_ts_by_canon=trace_data.get("earliest_trace_ts_by_canon") or {},
        agent_floor_ts=floor_ts,
    )

    i1 = synthesize_i1_dark_matter(canonical_rows, trace_data, cfg.clone_parent)
    i2 = synthesize_i2_handoff_ecology(trace_data, dir_labels=matcher.dir_labels)
    i3, compaction_ledger_raw = synthesize_i3_supervisory_fatigue(trace_data)
    i4 = mine_and_synthesize_i4_rule_paradox(cfg.meta_g01_ledger, cutoff_ts=cutoff_ts)
    i5 = synthesize_i5_source_grep_theater(canonical_rows, physical_rows=physical_repo_rows)
    i6, i6_ledger_raw = mine_and_synthesize_i6_interrogation_tax(cfg, matcher=matcher)
    if "within_session_temporal_shadow_contagion" in i6:
        i1["broken_windows_contagion"]["within_session_temporal_self_exciting_contagion"] = i6[
            "within_session_temporal_shadow_contagion"
        ]

    bh_fdr_summary = _apply_unique_insights_bh_fdr(i1, i2, i3, i4, i6)

    raw_payload = {
        "schema_version": SCHEMA_VERSION,
        "generated_by": "pipeline/mine_unique_insights.py",
        "sampled_at_utc": sampled_at,
        "methodology": {
            "coding_protocol": CODING_PROTOCOL,
            "canonical_primary_projects_n": i1["canonical_primary_projects_n"],
            "deconfounding_controls": [
                "I1 deduplicates the 45 physical directories into N=28 canonical primary engineering projects via relative-path union (Mix-M04A+B -> Mix-M04, Clone-C02..C10 -> Clone-C00), separates Meta-G* and Proto-P* strata, unifies per-project era_start, explicitly separates ACI micro-edit tool invocations from surviving VCS-untracked/uncommitted file & LOC mass, and quantifies pooled post-onset clustering and spatial over-dispersion.",
                "I2 removes artificial 4h session-end truncation, verifies actual 429/RESOURCE_EXHAUSTED trace events, renames Driver 3 to cross_branch_asynchronous_relay, and reports both median and mean precursor friction events with 95% CIs alongside the 0/7 (0.0%) immediate same-file overwrite falsification.",
                "I3a uses within-session paired Wilcoxon signed-rank + 20,000-draw Monte Carlo sign-flip permutation and session-cluster bootstrap 95% CIs across compacted Claude root sessions under step_gated_vigilance_decay; I3b scans all incremental compaction boundaries in Claude & Codex using bilingual zh<->en LLM-drafted semantic concept & polarity labels (with two-author non-systematic spot-check) persisted to compaction_retention_ledger.jsonl under schema_biased_selective_attrition.",
                "I4 makes n=7 vs n=7 rule-level exact permutation + Mann-Whitney + Cliff's delta primary, explicitly retracts the DiD widening claim (interaction p=0.9575), reports R029 composite reclassification sensitivity, and uses dynamic true median birth inventory + non-overlapping sequential blocks on event_only_incident_diary.",
                "I5 applies canonical N=28 path-union deduplication, exempts negative architectural decoupling assertions (ast.NotIn/assertNotIn), Shebang header checks, and *_archive*/tmp/bak directories, and reports Gini concentration + within-file over-dispersion.",
                "I6 deduplicates Claude resumed transcripts by message UUID with locked host snapshot cutoffs and Meta-G04 self-study exclusion, parses cross-host inspected_files (Codex shell reads, Cursor toolFormerData, Claude Bash/subagents), uses a single workspace_artifact_edit_yield metric, persists an n=120 stratified 4-quadrant LLM-drafted ledger (with two-author non-systematic spot-check), de-confounds coupon-collector depletion via conditional stickiness & ex-post escaped files, applies host-stratified CMH, and audits child subagent .jsonl transcripts at Round 1.",
            ],
        },
        "hypothesis_family_bh_fdr": bh_fdr_summary,
        "insight_1_sub_commit_dark_matter": i1,
        "insight_2_cross_agent_handoff_ecology": i2,
        "insight_3_supervisory_fatigue_and_compaction": i3,
        "insight_4_rule_hoarding_and_mechanization_chasm": i4,
        "insight_5_source_grep_verification_theater": i5,
        "I6_epistemic_closure_and_interrogation_tax": i6,
    }
    clean_metrics = scrubber.scrub_obj(raw_payload)
    clean_comp_ledger = scrubber.scrub_obj(compaction_ledger_raw)
    clean_i6_ledger = scrubber.scrub_obj(i6_ledger_raw)
    scrubber.compaction_retention_ledger = clean_comp_ledger  # type: ignore[attr-defined]
    scrubber.i6_interrogation_coding_ledger = clean_i6_ledger  # type: ignore[attr-defined]
    _LATEST_LEDGERS_CACHE["compaction_retention_ledger"] = clean_comp_ledger
    _LATEST_LEDGERS_CACHE["i6_interrogation_coding_ledger"] = clean_i6_ledger
    return clean_metrics, scrubber


def _make_case_record(
    case_id: str,
    title: str,
    families: list[str],
    cohort_type: str,
    af_idx: int,
    dm_idx: int,
    cl_idx: int,
    sk_idx: int,
    recorded_at_utc: str,
) -> dict[str, Any]:
    rec = {
        "case_id": case_id,
        "title": title,
        "agent_families": families,
        "cohort_type": cohort_type,
        "agent_failure_dimension": AF[af_idx],
        "developer_misuse_dimension": DM[dm_idx],
        "coupled_loop": CL[cl_idx],
        "target_skill_id": SK[sk_idx],
        "evidence_status": "verified_trace",
        "recorded_at_utc": recorded_at_utc,
    }
    assert tuple(rec.keys()) == CASE_KEYS
    return rec


def build_unique_insight_cases(
    metrics: dict[str, Any],
    scrubber: InsightScrubber,
) -> list[tuple[dict[str, Any], str]]:
    """Build 7 anonymized dual-layer dossiers (`CASE-0401` .. `CASE-0407`) aligned 1:1 with Wave-0 metrics."""
    ts = str(metrics["sampled_at_utc"])
    i1 = metrics["insight_1_sub_commit_dark_matter"]
    i2 = metrics["insight_2_cross_agent_handoff_ecology"]
    i3 = metrics["insight_3_supervisory_fatigue_and_compaction"]
    i4 = metrics["insight_4_rule_hoarding_and_mechanization_chasm"]
    i5 = metrics["insight_5_source_grep_verification_theater"]
    i6 = metrics["I6_epistemic_closure_and_interrogation_tax"]

    cases_out: list[tuple[dict[str, Any], str]] = []

    # CASE-0401: Insight I1 (Canonical N=28 Path-Union Deduplication, ACI vs VCS Mass & Broken-Windows Contagion)
    fv = i1["file_mutations_vs_commits"]
    aci_vcs = (i1.get("aci_granularity_vs_vcs_untracked_mass") or {}).get(
        "surviving_vcs_untracked_and_uncommitted_mass_primary_28", {}
    )
    wt = i1["uncommitted_working_tree_blast_radius"]
    sv = i1["intra_repo_shadow_versioning"]
    bw1 = (i1.get("broken_windows_contagion") or {}).get("project_level_shadow_artifacts", {})
    bw1_dir = (i1.get("broken_windows_contagion") or {}).get(
        "across_all_scanned_directories",
        (i1.get("broken_windows_contagion") or {}).get("within_affected_directory_conditional_clustering", {}),
    )
    bw1_temp = (i1.get("broken_windows_contagion") or {}).get("within_session_temporal_self_exciting_contagion") or {}
    bw1_temp_boot = bw1_temp.get("session_cluster_bootstrap_post_vs_pre") or {}
    cpt = i1["commit_paralysis_test"]
    bin_burden = cpt["high_trace_vs_low_trace_uncommitted_and_shadow_burden"]
    mut_burden = cpt["mutation_or_never_approve_active_vs_inactive_burden"]
    sp_mut = cpt["spearman_mutation_plus_never_threads_vs_burden"]
    sp_nev = cpt["spearman_never_approve_threads_vs_burden"]
    rec1 = _make_case_record(
        "CASE-0401",
        "Sub-Commit Dark Matter Across Canonical Projects: ACI Micro-Edit Granularity vs. Surviving VCS-Untracked Mass and Broken-Windows Shadow Clustering",
        ["claude_code", "codex", "cursor", "antigravity"],
        "cross_cohort_synthesis",
        7,
        5,
        4,
        2,
        ts,
    )
    i1_snippet_lines = [
        f"{row['repo_id']} (dirs={len(row.get('member_repo_ids', [row['repo_id']]))}): "
        f"era_commits={row['agent_era_dev_commits']}, dirty={row['dirty_entries']}, "
        f"uncommitted_code_files={row.get('vcs_uncommitted_or_untracked_code_files', 0)}, "
        f"shadow={row['shadow_artifacts']}"
        for row in i1["top_dark_matter_repos"][:6]
    ]
    sec1 = [
        (
            "1. Canonical `N = 28` Empirical Phenomenon & ACI-vs-VCS Granularity Split",
            "\n".join(
                [
                    f"- **Canonical primary project deduplication (`N = {i1['cohort_repos_evaluated']}` primary engineering projects; `Meta-G*` & `Proto-P*` strata separated)**: collapsing physical working-copy clones via relative-path union (`Mix-M04A + Mix-M04B -> Mix-M04`, `Clone-C02..C10 -> Clone-C00`) yields `{i1['repos_with_git']}` Git-backed and `{i1['repos_without_git']}` `.git`-less primary projects, of which `{i1['repos_with_zero_agent_era_dev_commits']}/{i1['cohort_repos_evaluated']}` (`{i1['zero_agent_era_commit_repo_share'] * 100:.1f}%`) record zero surviving unified-`era_start` dev commits.",
                    f"- **Distinguishing ACI micro-edit tool granularity from surviving VCS-untracked mass**: structured ACI file-mutation tool calls reach `{fv['corpus_wide_conservative_tool_calls']}` conservatively (`{fv['corpus_wide_full_with_codex_file_changes']}` including Codex `FileChange` items; `{fv.get('primary_28_matched_tool_mutations', 0)}` matched directly to the `N = {i1['cohort_repos_evaluated']}` primary projects) against `{i1['surviving_commits']['agent_era_non_merge_dev_commits']}` surviving unified-`era_start` commits. Because iterative ACI micro-edits naturally operate at finer granularity than commits, physical disk census directly quantifies **surviving VCS-uncommitted/untracked artifact mass**: `{aci_vcs.get('vcs_uncommitted_or_untracked_logical_files', 0)}` logical files (`{aci_vcs.get('vcs_uncommitted_or_untracked_code_files', 0)}` executable code/script files, `{aci_vcs.get('vcs_uncommitted_or_untracked_code_loc', 0)}` code LOC, `{aci_vcs.get('vcs_uncommitted_or_untracked_mib', 0)} MiB`) remain outside clean Git tracking across the `N = {i1['cohort_repos_evaluated']}` primary projects.",
                    f"- **Deduplicated uncommitted & shadow-versioned blast radius**: `{wt['dirty_entries_total']}` deduplicated uncommitted Git porcelain entries (`{wt['untracked_entries']}` untracked, `{wt['modified_unstaged_entries']}` modified-unstaged, `{wt['staged_entries']}` staged across `{wt['repos_with_dirty_working_tree']}` dirty working trees) coexist with `{sv['shadow_artifacts_total']}` path-union-deduplicated shadow files (`{sv['unique_shadow_code_files']}` code/script files + `{sv['date_stamped_or_backup_data_doc_files']}` non-ADR data/doc artifacts; `{sv['code_vnum_files']}` `_vN` code files, `{sv['backup_or_copy_files']}` `.bak/_copy` files, `{sv['numbered_d_audit_scripts']}` deduplicated `D01..D99` scripts, `{sv['date_stamped_non_adr_files']}` non-ADR dated files, `{sv['same_dir_code_sibling_clusters']}` sibling clusters, and `{sv['clone_c_folders']}` `Clone-C*` physical clone folders).",
                ]
            ),
        ),
        ("2. Evidence Snapshot (Top Deduplicated Primary Projects)", dynamic_code_fence("\n".join(i1_snippet_lines), "text")),
        (
            "3. Exploratory Association Audit & Broken-Windows Prefix-Conditioned Clustering",
            "\n".join(
                [
                    f"- **Empirical Broken-Windows Prefix-Conditioned Clustering (Spatial + Within-Session Post-Onset Clustering)**: across `N = {i1['cohort_repos_evaluated']}` primary projects, marginal shadow incidence is `P(count >= 1) = {bw1.get('p_ge_1', 0) * 100:.1f}%` (`{bw1.get('units_ge_1', 0)}/{bw1.get('n_units', 0)}`), whereas conditional proliferation jumps to `P(count >= 2 | count >= 1) = {bw1.get('p_ge_2_given_ge_1', 0) * 100:.1f}%` (`{bw1.get('units_ge_2', 0)}/{bw1.get('units_ge_1', 0)}`, Risk Ratio `{bw1.get('contagion_risk_ratio_vs_marginal')}x`, true Odds Ratio `OR = {bw1.get('contagion_odds_ratio_vs_marginal')}`, Fano overdispersion `Var/mean = {bw1.get('variance_to_mean_fano_factor')}`; across all `{bw1_dir.get('n_units', 0)}` scanned logical directories including clean `v=0` directories, marginal `P(count >= 1) = {(bw1_dir.get('p_ge_1') or 0) * 100:.2f}%` leaps to `P(count >= 2 | count >= 1) = {(bw1_dir.get('p_ge_2_given_ge_1') or 0) * 100:.2f}%`, `OR = {bw1_dir.get('contagion_odds_ratio_vs_marginal')}`, `Var/mean = {bw1_dir.get('variance_to_mean_fano_factor')}`). Temporally within multi-turn root sessions, per-turn shadow-file mutation rate jumps **`{bw1_temp.get('temporal_self_exciting_risk_ratio')}x`** (`OR = {bw1_temp.get('temporal_self_exciting_odds_ratio')}`) from **`{(bw1_temp.get('pre_first_violation_turn_rate') or 0) * 100:.2f}%`** (`{bw1_temp.get('pre_first_violation_shadow_turns_k', 0)}/{bw1_temp.get('pre_first_violation_turns_n', 0)}`) prior to the first shadow write to **`{(bw1_temp.get('post_first_violation_turn_rate') or 0) * 100:.2f}%`** (`{bw1_temp.get('post_first_violation_shadow_turns_k', 0)}/{bw1_temp.get('post_first_violation_turns_n', 0)}`) after the first shadow artifact enters the active context prefix (session-clustered bootstrap `p = {bw1_temp_boot.get('cluster_bootstrap_p')}`, `95% CI = {bw1_temp_boot.get('diff_ci95')}`).",
                    f"- **Honest cluster-level statistical disclosure (`n_clusters = {cpt['n_clusters']}`, `exploratory_non_significant = True`)**: cross-project tests at `N = {cpt['n_clusters']}` are exploratory and non-significant after BH-FDR correction (`>=5` vs `<5` sessions: mean `{bin_burden.get('mean_x')}` vs `{bin_burden.get('mean_y')}`, Cliff's `delta = {bin_burden.get('cliffs_delta')}`, `95% CI = {bin_burden.get('cliffs_delta_ci95')}`, `p = {bin_burden.get('p_value')}`, `q_bh_fdr = {bin_burden.get('q_bh_fdr')}`; trace-mutated/never-approve active vs inactive: Cliff's `delta = {mut_burden.get('cliffs_delta')}`, `p = {mut_burden.get('p_value')}`, `q_bh_fdr = {mut_burden.get('q_bh_fdr')}`; Spearman `rho = {sp_mut.get('spearman_rho')}`, `p = {sp_mut.get('permutation_p')}`, `q_bh_fdr = {sp_mut.get('q_bh_fdr')}`; `approval=never` Spearman `rho = {sp_nev.get('spearman_rho')}`, `p = {sp_nev.get('permutation_p')}`, `q_bh_fdr = {sp_nev.get('q_bh_fdr')}`).",
                ]
            ),
        ),
        (
            "4. Principle & Portable Skill Implication (`SK-02`)",
            "- **Single-Tree Workspace Hygiene**: commit-only studies miss surviving uncommitted/untracked workspace mass and intra-repo shadow proliferation; `SK-02_multi-agent-repo-unifier` blocks sibling clone folders and shadow `_v2/.bak` accumulation before prefix contagion compounds.",
        ),
    ]
    cases_out.append((rec1, render_case_markdown(rec1, [(h, scrubber.scrub(b)) for h, b in sec1])))

    # CASE-0402: Insight I2 (Un-Truncated Cross-Agent Handoffs & Verified 429 Logs)
    s_dir = i2["strict_exact_physical_directory"]
    c_rep = i2["canonical_relocated_cohort_repo"]
    pf = c_rep["precursor_friction_comparison"]
    cont_f = pf["continuous_friction_events_permutation"]
    log_f = pf["log1p_friction_intensity_permutation"]
    br = i2["branch_namespace_inheritance"]
    v429 = i2.get("verified_429_rate_limit_events") or {"total_events": 0, "by_host": {}}
    v429_hosts = v429.get("by_host") or {}
    rec2 = _make_case_record(
        "CASE-0402",
        "Un-Truncated Cross-Agent Relays: Exploratory Friction Ecology, Read-Only Concurrent Auditing, and Cross-Branch Asynchronous Continuation",
        ["claude_code", "codex", "cursor", "antigravity"],
        "mixed_agent",
        7,
        5,
        4,
        7,
        ts,
    )
    i2_lines = [
        f"[{ex['repo']}] {ex['transition']} gap={ex['gap_minutes']}m overlap={ex['concurrent_overlap']} "
        f"out_err={ex['outgoing_friction']['tool_errors']} out_429={ex['outgoing_friction'].get('rate_limit_429_events', 0)} "
        f"out_comp={ex['outgoing_friction']['compactions']} out_mut={ex['outgoing_friction']['mutations']} "
        f"-> in_mut={ex['incoming_mutations']} branch={ex['branch'] or '-'} shared={len(ex['shared_mutated_files'])}"
        for ex in c_rep["handoff_exemplars"][:5]
    ] or ["(no <=24h cross-agent handoff in synthetic fixture)"]
    sec2 = [
        (
            "1. Un-Truncated Cross-Agent Handoff Census & Exploratory Switching Ecology",
            "\n".join(
                [
                    f"- **Un-truncated timestamp-aligned relays**: removing artificial `4h` session-end truncation across `{i2['cohort_mapped_root_sessions']}` cohort-mapped root sessions yields `{s_dir['transitions_any_gap']}` strict exact-directory switches (`{s_dir['transitions_le_24h']}` within `<=24h`, `{s_dir['transitions_le_1h']}` within `<=1h`) and `{c_rep['transitions_any_gap']}` canonical project switches (`{c_rep['transitions_le_24h']}` within `<=24h`).",
                    f"- **Driver (1) — Exploratory friction rescue (`exploratory_non_significant = {pf.get('exploratory_non_significant')}`)**: `{pf['outgoing_with_friction_precursor']}/{pf['outgoing_handoff_sessions_n']}` (`{pf['outgoing_friction_incidence'] * 100:.1f}%`, `95% CI = {pf.get('outgoing_friction_incidence_ci95')}`) of outgoing `<=24h` handoff sessions record tool errors, compactions, or aborts vs `{pf['non_handoff_with_friction']}/{pf['non_handoff_sessions_n']}` (`{pf['non_handoff_friction_incidence'] * 100:.1f}%`) in non-handoff sessions (binary Fisher `p = {pf['binary_fisher_exact_two_sided_p']}`, `q_bh_fdr = {pf.get('binary_fisher_q_bh_fdr')}`; precursor friction events **median `{pf.get('outgoing_friction_events_median')}` `95% CI {pf.get('outgoing_friction_events_median_ci95')}` vs `{pf.get('non_handoff_friction_events_median')}` `95% CI {pf.get('non_handoff_friction_events_median_ci95')}`**, **mean `{pf.get('outgoing_friction_events_mean')}` `95% CI {pf.get('outgoing_friction_events_mean_ci95')}` vs `{pf.get('non_handoff_friction_events_mean')}` `95% CI {pf.get('non_handoff_friction_events_mean_ci95')}`**, Cliff's `delta = {cont_f.get('cliffs_delta')}`, permutation `p = {cont_f.get('p_value')}`, `q_bh_fdr = {cont_f.get('q_bh_fdr')}`, log1p `p = {log_f.get('p_value')}`).",
                    f"- **Driver (2) — Heterogeneous read-only second-opinion audit (`{c_rep['asymmetric_builder_auditor_pairs_le_24h']}/{c_rep['transitions_le_24h']}`)**: `{c_rep['concurrent_overlapping_relays']}` of `{c_rep['transitions_le_1h']}` `<=1h` switches overlap concurrently, and `{c_rep['asymmetric_builder_auditor_pairs_le_24h']}/{c_rep['transitions_le_24h']}` `<=24h` relays pair a mutating builder host with a `0`-mutation read-only auditor.",
                    f"- **Driver (3) — `cross_branch_asynchronous_relay` & `{v429['total_events']}` verified `429`/rate-limit trace events**: `{br['codex_branch_share'] * 100:.1f}%` (`{br['claude_msgs_on_codex_branches']}/{br['claude_msgs_with_branch']}`) of branch-tagged Claude Code messages execute asynchronously on inherited `codex/*` branches alongside `{v429['total_events']}` directly verified HTTP `429` / `rate_limit` / `RESOURCE_EXHAUSTED` events in raw logs (Claude `{v429_hosts.get('claude_code', {}).get('events', 0)}`, Codex `{v429_hosts.get('codex', {}).get('events', 0)}`, Antigravity `{v429_hosts.get('antigravity', {}).get('events', 0)}`).",
                ]
            ),
        ),
        ("2. Evidence Snapshot (Un-Truncated Relay Transitions)", dynamic_code_fence("\n".join(i2_lines), "text")),
        (
            "3. Immediate-Overwrite Falsification & Downstream Context Loss",
            "\n".join(
                [
                    f"- **Falsified immediate-overwrite sub-hypothesis (`0.0%`)**: immediate `<=24h` same-file mutation collision is `{c_rep['same_file_immediate_mutation_collisions_le_24h']}/{c_rep['transitions_le_24h']}` (`0.0%`) because peer hosts operate as read-only second-opinion auditors or asynchronous branch relays.",
                    "- **Downstream negative-knowledge evaporation (`CL-4`)**: lacking on-disk handoff ledgers across canonical projects, unspoken invariants and falsified approaches evaporate across host switches and surface downstream in multi-commit fix chains (`CASE-0303`, `CASE-0305`).",
                ]
            ),
        ),
        (
            "4. Principle & Portable Skill Implication (`SK-07`)",
            "- **Structured Cross-Agent Handoff Packets**: `SK-07_cross-agent-handoff-guard` serializes uncommitted blast radius, active branch lineage, and falsified hypotheses / `MUST NOT` invariants onto disk across host switches.",
        ),
    ]
    cases_out.append((rec2, render_case_markdown(rec2, [(h, scrubber.scrub(b)) for h, b in sec2])))

    # CASE-0403: Insight I3a (Step-Gated Vigilance Decay & Clustered Post-Compaction Wilcoxon)
    c20 = i3["claude_code_within_session_ge20"]
    x20 = i3["codex_interactive_within_session_ge20"]
    cb = c20.get("buckets", {})
    pt_nudge = c20.get("paired_tests_turns_1_to_3_vs_21_plus", {}).get("bare_nudge_share", {})
    pt_med = c20.get("paired_tests_turns_1_to_3_vs_21_plus", {}).get("median_chars", {})
    pt_neg = c20.get("paired_tests_turns_1_to_3_vs_21_plus", {}).get("neg_constraint_share", {})
    eq_nudge = c20.get("paired_tests_equal_width_turns_1_to_5_vs_16_to_20", {}).get("bare_nudge_share", {})
    pcw = i3["claude_post_compaction_window"]
    pcw_paired_bare = pcw.get("within_session_paired_bare_nudge_test") or {}
    pcw_paired_lex = pcw.get("within_session_paired_lexical_continue_test") or {}
    rec3 = _make_case_record(
        "CASE-0403",
        "Step-Gated Vigilance Decay: Within-Session Rubber-Stamp Escalation, Negative-Prohibition Attenuation, and Clustered Post-Compaction Surges",
        ["claude_code", "codex"],
        "cross_agent_trace",
        5,
        1,
        1,
        1,
        ts,
    )
    t1_b = cb.get("turns_1_to_3", {})
    t4_b = cb.get("turns_21_plus", {})
    i3a_table = "\n".join(
        [
            f"Bucket {k}: n={v.get('sessions_n')} | median_chars={v.get('median_of_session_median_chars')} | mean_chars={v.get('mean_of_session_mean_chars')} | short_nudge={v.get('bare_nudge_share_mean')} | lexical_continue={v.get('lexical_bare_continue_share_mean')} | neg_constr={v.get('neg_constraint_share_mean')} | rereview={v.get('rereview_share_mean')}"
            for k, v in cb.items()
        ]
    ) or "(no >=20-turn sessions in synthetic fixture)"
    sec3 = [
        (
            "1. Step-Gated Vigilance Decay Within Marathon Sessions",
            "\n".join(
                [
                    f"- **Within-session paired rubber-stamp escalation (`n = {c20['paired_sessions_n']}` Claude Code root sessions `>=20` turns)**: controlling for Simpson's Paradox within the exact same sessions, `<12`-char rubber-stamp nudges escalate monotonically from `{t1_b.get('bare_nudge_share_mean', 0) * 100:.1f}%` (turns `1..3`) to `{t4_b.get('bare_nudge_share_mean', 0) * 100:.1f}%` (turns `21+`; paired diff `{pt_nudge.get('mean_paired_diff_late_minus_early', 0):+.4f}`, `95% CI = {pt_nudge.get('paired_diff_ci95')}`, Wilcoxon `p = {pt_nudge.get('wilcoxon_p_approx')}`, permutation `p = {pt_nudge.get('paired_permutation_p')}`, `q_bh_fdr = {pt_nudge.get('q_bh_fdr')}`, Cliff's `delta = {pt_nudge.get('cliffs_delta_late_vs_early')}`; equal-width `1..5` vs `16..20` diff `{eq_nudge.get('mean_paired_diff_late_minus_early', 0):+.4f}`, Wilcoxon `p = {eq_nudge.get('wilcoxon_p_approx')}`), while per-session median turn length drops `{t1_b.get('median_of_session_median_chars', 0)}` -> `{t4_b.get('median_of_session_median_chars', 0)}` chars (Wilcoxon `p = {pt_med.get('wilcoxon_p_approx')}`, `q_bh_fdr = {pt_med.get('q_bh_fdr')}`, Cliff's `delta = {pt_med.get('cliffs_delta_late_vs_early')}`).",
                    f"- **Zero-inflated openings & early-to-late negative-prohibition attenuation (`DM-1`)**: `{c20.get('opening_zero_neg_prohibition_share_1_to_3', 0) * 100:.1f}%` (`{c20.get('opening_zero_neg_prohibition_sessions_1_to_3')}/{c20['paired_sessions_n']}`) of marathon sessions launch with `0` negative prohibitions in turns `1..3` (`early_median = {pt_neg.get('early_median')}`), and per-turn negative-prohibition density **attenuates** from `{t1_b.get('neg_constraint_share_mean', 0) * 100:.1f}%` in turns `1..3` to `{t4_b.get('neg_constraint_share_mean', 0) * 100:.1f}%` in turns `21+` (paired diff `{pt_neg.get('mean_paired_diff_late_minus_early', 0):+.4f}`, Cliff's `delta = {pt_neg.get('cliffs_delta_late_vs_early')}`, permutation `p = {pt_neg.get('paired_permutation_p')}`, `q_bh_fdr = {pt_neg.get('q_bh_fdr')}`) as active boundary specification decays into short continuation nudges.",
                    f"- **Clustered within-session paired post-compaction surge (`{pcw.get('compacted_root_sessions_total', 0)}` compacted root sessions, `n = {pcw.get('paired_sessions_with_both_strata_n', 0)}` paired sessions)**: evaluating session-level paired rates inside compacted sessions (replacing unclustered pooled turn Fisher), `<12`-char rubber-stamp nudges rise from `{(pcw_paired_bare.get('early_mean') or 0) * 100:.2f}%` outside the window to `{(pcw_paired_bare.get('late_mean') or 0) * 100:.2f}%` in the 3-turn post-compaction window (paired diff `{pcw_paired_bare.get('mean_paired_diff_late_minus_early', 0):+.4f}`, `95% CI = {pcw_paired_bare.get('paired_diff_ci95')}`, Wilcoxon `p = {pcw_paired_bare.get('wilcoxon_p_approx')}`, `q_bh_fdr = {pcw_paired_bare.get('q_bh_fdr')}`, Cliff's `delta = {pcw_paired_bare.get('cliffs_delta_late_vs_early')}`; paired lexical `'继续/continue'` diff `{pcw_paired_lex.get('mean_paired_diff_late_minus_early', 0):+.4f}`, Wilcoxon `p = {pcw_paired_lex.get('wilcoxon_p_approx')}`).",
                ]
            ),
        ),
        ("2. Paired Trajectory Ledger", dynamic_code_fence(i3a_table, "text")),
        (
            "3. Bimodal Polarization & Interaction-Loop Contrast",
            "\n".join(
                [
                    f"- **Bimodal polarization (falsifying uniform prompt shrinkage)**: while median session turn length drops (`{t1_b.get('median_of_session_median_chars', 0)}` -> `{t4_b.get('median_of_session_median_chars', 0)}` chars), mean length rises (`{t1_b.get('mean_of_session_mean_chars', 0)}` -> `{t4_b.get('mean_of_session_mean_chars', 0)}` chars) because late turns split into `<12`-char nudges and `>=500`-char raw log/error dumps.",
                    f"- **Codex batch-autonomy contrast (`n = {x20['paired_sessions_n']}` interactive sessions `>=20` turns)**: under autonomous batch execution, Codex internalizes routine continuation and exhibits milder per-turn nudge drift than interactive turn-by-turn Claude Code supervision.",
                ]
            ),
        ),
        (
            "4. Principle & Portable Skill Implication (`SK-01`)",
            "- **Front-Loaded Done Contracts**: because `>50%` of marathon sessions launch with zero upfront prohibitions and boundary specification decays over long horizons, `SK-01_right-size-contract-gate` requires explicit acceptance criteria and `MUST NOT` invariants upfront.",
        ),
    ]
    cases_out.append((rec3, render_case_markdown(rec3, [(h, scrubber.scrub(b)) for h, b in sec3])))

    # CASE-0404: Insight I3b (Schema-Biased Selective Attrition & Bilingual Compaction Ledger)
    sba = i3["schema_biased_selective_attrition"]
    cret = sba["claude_structured_9section_summary"]
    xret = sba["codex_progress_handoff_summary"]
    c_neg = cret["neg_prohibition_strict_retention"]
    c_file = cret["file_entity_retention"]
    c_num = cret["numeric_bound_retention"]
    x_neg = xret["neg_prohibition_strict_retention"]
    x_any = xret["neg_prohibition_any_mention"]
    x_file = xret["file_entity_retention"]
    x_num = xret["numeric_bound_retention"]
    rec4 = _make_case_record(
        "CASE-0404",
        "Schema-Biased Selective Attrition in Context Compaction: Bilingual Semantic Ledger Across Progress Handoffs and Structured Intent Summaries",
        ["claude_code", "codex"],
        "cross_agent_trace",
        2,
        3,
        1,
        7,
        ts,
    )
    i3b_neg_perm = sba.get("claude_vs_codex_neg_prohibition_session_permutation") or {}
    i3b_neg_boot = sba.get("claude_vs_codex_neg_prohibition_cluster_bootstrap") or {}
    i3b_file_perm = sba.get("claude_vs_codex_file_entity_session_permutation") or {}
    i3b_file_boot = sba.get("claude_vs_codex_file_entity_cluster_bootstrap") or {}
    i3b_lines = [
        f"Protocol: {sba['coding_protocol']} | ledger_rows={sba['ledger_rows_total']} (llm_semantic_audit={sba.get('llm_semantic_audit_rows_n', 0)}) | "
        f"cross_heuristic_kappa={sba['cross_heuristic_agreement_kappa'].get('kappa')} | "
        f"heuristic_vs_llm_adjudication_kappa(audited_only)={sba['heuristic_vs_llm_adjudication_kappa'].get('kappa')}",
        f"Claude 9-section (sessions={cret['compacted_sessions_evaluated']}, boundaries={cret['compaction_boundaries_scanned']}): "
        f"neg={c_neg['retained_k']}/{c_neg['total_anchors_n']} ({(c_neg['mean'] or 0)*100:.1f}%, sess_mean={(c_neg.get('session_equal_weighted_mean') or 0)*100:.1f}%, CI95={c_neg['clopper_pearson_ci95']}) | "
        f"file={c_file['retained_k']}/{c_file['total_anchors_n']} ({(c_file['mean'] or 0)*100:.1f}%, sess_mean={(c_file.get('session_equal_weighted_mean') or 0)*100:.1f}%, CI95={c_file['clopper_pearson_ci95']}) | "
        f"num={c_num['retained_k']}/{c_num['total_anchors_n']} ({(c_num['mean'] or 0)*100:.1f}%, sess_mean={(c_num.get('session_equal_weighted_mean') or 0)*100:.1f}%)",
        f"Codex handoff   (sessions={xret['compacted_sessions_evaluated']}, boundaries={xret['compaction_boundaries_scanned']}): "
        f"neg={x_neg['retained_k']}/{x_neg['total_anchors_n']} ({(x_neg['mean'] or 0)*100:.1f}%, sess_mean={(x_neg.get('session_equal_weighted_mean') or 0)*100:.1f}%, CI95={x_neg['clopper_pearson_ci95']}, any_mention={(x_any['mean'] or 0)*100:.1f}%) | "
        f"file={x_file['retained_k']}/{x_file['total_anchors_n']} ({(x_file['mean'] or 0)*100:.1f}%, sess_mean={(x_file.get('session_equal_weighted_mean') or 0)*100:.1f}%, CI95={x_file['clopper_pearson_ci95']}) | "
        f"num={x_num['retained_k']}/{x_num['total_anchors_n']} ({(x_num['mean'] or 0)*100:.1f}%, sess_mean={(x_num.get('session_equal_weighted_mean') or 0)*100:.1f}%)",
    ]
    sec4 = [
        (
            "1. Bilingual Semantic Retention Census & Session-Clustered Inference Across All Compaction Boundaries",
            "\n".join(
                [
                    f"- **Clean bilingual `zh<->en` ledger (`{sba['ledger_rows_total']}` anchor pairs in `corpus/index/compaction_retention_ledger.jsonl`, `{sba.get('llm_semantic_audit_rows_n', 0)}` LLM-audited semantic rows)**: scanning **all** incremental compaction boundaries (`{cret['compaction_boundaries_scanned']}` Claude + `{xret['compaction_boundaries_scanned']}` Codex) after strict engineering file-extension and numeric-bound filtering (`cross_heuristic_agreement_kappa = {sba['cross_heuristic_agreement_kappa'].get('kappa')}`, `heuristic_vs_llm_adjudication_kappa = {sba['heuristic_vs_llm_adjudication_kappa'].get('kappa')}` evaluated strictly on the `n = {sba.get('llm_semantic_audit_rows_n', 0)}` LLM-drafted semantic subset, with two-author non-systematic spot-check of ~10-30/699 total ledger rows) eliminates cross-language substring false negatives and exact-token kappa inflation.",
                    f"- **Codex progress-centric handoff attrition (`{xret['compacted_sessions_evaluated']}` compacted root sessions, `{xret['compaction_boundaries_with_anchors']}` anchor-bearing boundaries)**: Codex's progress handoff prompt retains **`{x_neg['retained_k']}/{x_neg['total_anchors_n']}` (`{(x_neg['mean'] or 0) * 100:.1f}%` pooled, `{(x_neg.get('session_equal_weighted_mean') or 0) * 100:.1f}%` session-equal mean, Clopper-Pearson `95% CI = {x_neg['clopper_pearson_ci95']}`)** of negative prohibitions with polarity intact (`{x_any['retained_k']}/{x_any['total_anchors_n']}` = `{(x_any['mean'] or 0) * 100:.1f}%` any concept mention), while retaining `{x_file['retained_k']}/{x_file['total_anchors_n']}` (`{(x_file['mean'] or 0) * 100:.1f}%` pooled, `{(x_file.get('session_equal_weighted_mean') or 0) * 100:.1f}%` session mean, `95% CI = {x_file['clopper_pearson_ci95']}`) of file-basename anchors and `{x_num['retained_k']}/{x_num['total_anchors_n']}` (`{(x_num['mean'] or 0) * 100:.1f}%`, `95% CI = {x_num['clopper_pearson_ci95']}`) of numeric bounds.",
                    f"- **Claude 9-section structured summary & Simpson's mega-session volume reversal (`{cret['compacted_sessions_evaluated']}` compacted root sessions, `{cret['compaction_boundaries_with_anchors']}` anchor-bearing boundaries)**: `## 1. Primary Request and Intent` retains **`{c_neg['retained_k']}/{c_neg['total_anchors_n']}` (`{(c_neg['mean'] or 0) * 100:.1f}%` pooled, `{(c_neg.get('session_equal_weighted_mean') or 0) * 100:.1f}%` session mean, `95% CI = {c_neg['clopper_pearson_ci95']}`)** of negative prohibitions (**primary session-level permutation `p = {i3b_neg_perm.get('p_value')}`**, `q_bh_fdr = {i3b_neg_perm.get('q_bh_fdr')}`, session-cluster bootstrap `p = {i3b_neg_boot.get('cluster_bootstrap_p')}`, `95% CI = {i3b_neg_boot.get('diff_ci95')}`). On file-basename anchors, pooled rate drops to `{c_file['retained_k']}/{c_file['total_anchors_n']}` (`{(c_file['mean'] or 0) * 100:.1f}%`, `95% CI = {c_file['clopper_pearson_ci95']}`) due to a **Simpson's mega-session volume concentration** (1-2 audit sessions mentioning `>100` transient diagnostic scripts), whereas **primary session-equal-weighted retention is `{(c_file.get('session_equal_weighted_mean') or 0) * 100:.1f}%` vs Codex `{(x_file.get('session_equal_weighted_mean') or 0) * 100:.1f}%`** (session permutation `p = {i3b_file_perm.get('p_value')}`, `q_bh_fdr = {i3b_file_perm.get('q_bh_fdr')}`, cluster bootstrap `p = {i3b_file_boot.get('cluster_bootstrap_p')}`); numeric bounds retain `{c_num['retained_k']}/{c_num['total_anchors_n']}` (`{(c_num['mean'] or 0) * 100:.1f}%`, `95% CI = {c_num['clopper_pearson_ci95']}`).",
                ]
            ),
        ),
        ("2. Bilingual Compaction Retention Matrix", dynamic_code_fence("\n".join(i3b_lines), "text")),
        (
            "3. Schema-Biased Selective Attrition & Dual-Sided Coupling",
            "\n".join(
                [
                    "- **Schema-Biased Selective Attrition**: compaction loss is governed by summarizer prompt schema bias rather than uniform token truncation—progress-centric schemas discard negative `MUST NOT` boundaries, while narrative intent schemas abstract away concrete file basenames and numeric thresholds.",
                    "- **Socio-technical loop (`DM-3` x `AF-2` -> `CL-1`)**: keeping hard constraints solely in ephemeral chat history across multi-compaction sessions invites post-compaction constraint drift unless invariants are externalized to workspace files.",
                ]
            ),
        ),
        (
            "4. Principle & Portable Skill Implication (`SK-07`)",
            "- **Compaction-Proof On-Disk Invariants**: `SK-07_cross-agent-handoff-guard` persists `MUST NOT` prohibitions, falsified approaches, and file-ownership boundaries in structured on-disk state immune to summarizer attrition.",
        ),
    ]
    cases_out.append((rec4, render_case_markdown(rec4, [(h, scrubber.scrub(b)) for h, b in sec4])))

    # CASE-0405: Insight I4 (Rule-Level Cluster Inference & Retracted DiD Widening)
    qs = i4.get("equal_event_quartiles") or []
    chasm = i4.get("two_regime_mechanization_chasm") or {}
    rl_inf = chasm.get("rule_level_primary_inference") or {}
    rl_post = rl_inf.get("post_mechanization_cross_sectional_permutation") or {}
    rl_mwu = rl_inf.get("post_mechanization_cross_sectional_mann_whitney") or {}
    rl_pre = rl_inf.get("pre_mechanization_baseline_permutation") or {}
    rl_did = rl_inf.get("did_post_minus_pre_interaction_permutation") or {}
    r029_s = chasm.get("r029_composite_reclassification_sensitivity") or {}
    r029_p = r029_s.get("post_mechanization_permutation") or {}
    r029_mwu = r029_s.get("post_mechanization_mann_whitney") or {}
    r029_p_eff = r029_p.get("p_value") if r029_p.get("p_value") is not None else r029_mwu.get("p_value")
    r029_q_eff = r029_p.get("q_bh_fdr") if r029_p.get("q_bh_fdr") is not None else r029_mwu.get("q_bh_fdr")
    art_g = chasm.get("artifact_and_change_gates") or {}
    epi_g = chasm.get("unhooked_epistemic_prose_gates") or {}
    k50 = (i4.get("fixed_horizon_deconfounded_cohorts") or {}).get("K_50_events") or {}
    k100 = (i4.get("fixed_horizon_deconfounded_cohorts") or {}).get("K_100_events") or {}
    k50_d = k50.get("pure_draft_never_mechanized_only") or {}
    k100_d = k100.get("pure_draft_never_mechanized_only") or {}
    k100_perm = k100_d.get("count_permutation_test_crowded_vs_lean") or {}
    seq_blk = i4.get("non_overlapping_sequential_blocks") or {}
    seq_sp = seq_blk.get("spearman_draft_inventory_vs_block_recur_rate") or {}
    rec5 = _make_case_record(
        "CASE-0405",
        "Rule-Hoarding Crowding and Rule-Level Cluster Inference on Stateless Artifact Checks vs. Trace-Erased Provenance Checkers",
        ["claude_code"],
        "meta_governance",
        2,
        3,
        1,
        6,
        ts,
    )
    q_lines = [
        f"{q['quartile']} ({q['events_window']} ev, {q['active_days']}d, fact={q['non_mistake_fact_rows']}): avg_draft={q['mean_active_draft_rules']} | avg_mech={q['mean_active_mechanized_rules']} | escape={q['known_rule_escape_rate'] * 100:.1f}% | mistake_recur={q['mistake_only_recur_share'] * 100:.1f}% | recur/day={q['recur_per_active_day']} | recur/100ev={q['recur_per_100_events']}"
        for q in qs
    ]
    sec5 = [
        (
            "1. Incident-Diary Exposure De-Confounding & Rule-Level Cluster Inference (`Meta-G01`)",
            "\n".join(
                [
                    f"- **`Meta-G01` `event_only_incident_diary` & zero lifecycle hooks**: `{i4.get('ledger_events_total', 0)}` logged events across `{i4.get('rules_total', 0)}` rule cards (`denominator_note = 'event_only_incident_diary'`, recording rule creations, near-misses, recurrences, and fact entries rather than silent compliant turns), with **zero (`0`) IDE/CLI lifecycle hooks** across all `{i4.get('rules_total', 0)}` rules.",
                    f"- **Pure-draft crowding under dynamic true median & non-overlapping sequential blocks**: splitting eligible never-mechanized draft rules at their **dynamic true median birth inventory** (`{k100.get('inventory_split_threshold')}` at `K=100`, `{k50.get('inventory_split_threshold')}` at `K=50`), `K=100` recurrence incidence rises from `{(k100_d.get('lean_any_recur_incidence', 0) * 100):.1f}%` (`n={k100_d.get('lean_draft_n', 0)}`) to `{(k100_d.get('crowded_any_recur_incidence', 0) * 100):.1f}%` (`n={k100_d.get('crowded_draft_n', 0)}`, count permutation `p = {k100_perm.get('p_value')}`, `q_bh_fdr = {k100_perm.get('q_bh_fdr')}`, Cliff's `delta = {k100_perm.get('cliffs_delta')}`, `95% CI = {k100_perm.get('cliffs_delta_ci95')}`); across `{len(seq_blk.get('blocks') or [])}` **non-overlapping `{seq_blk.get('block_size_events')}`-event sequential blocks**, active draft inventory correlates with block draft recurrence (`Spearman rho = {seq_sp.get('spearman_rho')}`, `p = {seq_sp.get('permutation_p')}`).",
                    f"- **Primary `n = {art_g.get('rules_n', 0)}` vs `n = {epi_g.get('rules_n', 0)}` rule-level cluster inference (post-mechanization cross-sectional gap)**: treating rules as the primary cluster unit across all `{i4.get('mechanized_transitions_logged', 0)}` `0`-hook CLI checker transitions, post-mechanization recurrence rates (`{art_g.get('post_recurrences', 0)}` recurrences / `{art_g.get('post_rule_events', 0)}` rule-events on stateless artifact/change rules vs `{epi_g.get('post_recurrences', 0)}` / `{epi_g.get('post_rule_events', 0)}` on trace-erased provenance rules) show a robust cross-sectional rule-level separation (**exact permutation `p = {rl_post.get('p_value')}`**, `q_bh_fdr = {rl_post.get('q_bh_fdr')}`, Mann-Whitney `p = {rl_mwu.get('p_value')}`, Cliff's `delta = {rl_post.get('cliffs_delta')}`, `95% CI = {rl_post.get('cliffs_delta_ci95')}`). Reclassifying composite rule `R029` (`['change', 'code-claim']`) yields `n = {r029_s.get('n_pure_change_rules', 0)}` vs `n = {r029_s.get('n_composite_or_provenance_rules', 0)}` with **`p = {r029_p_eff}`** (`q_bh_fdr = {r029_q_eff}`, Cliff's `delta = {r029_p.get('cliffs_delta') if r029_p.get('cliffs_delta') is not None else r029_mwu.get('cliffs_delta')}`).",
                    f"- **Explicit retraction of DiD widening claim (`did_widening_claim_retracted = True`)**: because provenance rules already trended higher pre-mechanization (rule-level pre-mech `p = {rl_pre.get('p_value')}`), the rule-level Difference-in-Differences interaction (`post_minus_pre_rate_delta`) is null (**exact permutation `p = {rl_did.get('p_value')}`**, `q_bh_fdr = {rl_did.get('q_bh_fdr')}`, Cliff's `delta = {rl_did.get('cliffs_delta')}`), so only the post-mechanization cross-sectional decidability gap is claimed.",
                ]
            ),
        ),
        ("2. Compositional-Controlled Quartile Trajectory", dynamic_code_fence("\n".join(q_lines) or "(empty)", "text")),
        (
            "3. Architectural Root Cause: Stateless Artifact Decidability vs. Trace-Erased Provenance",
            "- Stateless artifact checkers inspect bounded diffs/ASTs on disk where syntax/diff invariants are directly decidable, whereas post-hoc checkers over final prose cannot reconstruct what search scope or negative verification command an agent failed to execute unless claims carry explicit machine-checkable witnesses (`SK-01`).",
        ),
        (
            "4. Principle & Portable Skill Implication (`SK-06` & `SK-01`)",
            "- **Structural Gate Promotion & Witnessed Claims**: `SK-06_trace-retrospective-miner` promotes recurring prose rules into deterministic AST/diff gates, while `SK-01_right-size-contract-gate` converts trace-erased universal/negative claims into witness-carrying checks.",
        ),
    ]
    cases_out.append((rec5, render_case_markdown(rec5, [(h, scrubber.scrub(b)) for h, b in sec5])))

    # CASE-0406: Insight I5 (Canonical N=28 Deduplication, ast.NotIn Exemption & Gini Concentration)
    fc = i5["fix_commit_comodification"]
    sub = i5["pseudo_assertions_by_subspecies"]
    conc = i5.get("concentration_metrics") or {}
    aff_by_ct = i5.get("affected_projects_by_cohort_type") or {}
    bw5_file = (i5.get("broken_windows_contagion") or {}).get("across_scanned_test_files", {})
    rec6 = _make_case_record(
        "CASE-0406",
        "Source-Text Grep Verification Theater Across Canonical Projects: Concentrated Positive Substring Pseudo-Tests and Fix-Commit Co-Modification",
        ["claude_code", "codex"],
        "cross_cohort_synthesis",
        4,
        6,
        3,
        4,
        ts,
    )
    i5_lines = [
        f"{ar['repo_id']} ({ar['cohort_type']}): pseudo_files={ar['pseudo_test_files']}/{ar['test_files']} "
        f"pseudo_funcs={ar['pseudo_test_funcs']}/{ar['test_funcs']} asserts={ar['pseudo_asserts_total']} "
        f"(direct_read={ar['direct_read_asserts']}, markup={ar['markup_grep_asserts']}) "
        f"fix_coedit={ar['fix_commits_touching_pseudo_tests']}/{ar['fix_commits_total']}"
        for ar in i5["affected_repositories"]
    ] or ["(no source-grep pseudo-tests in fixture)"]
    sec6 = [
        (
            "1. Deduplicated `N = 28` AST Census & Architectural Exemptions",
            "\n".join(
                [
                    f"- **Path-union deduplicated & de-FP'd AST census**: scanning `{i5['test_files_scanned']}` unique test files (`{i5['test_functions_scanned']}` test functions) across `{i5['repos_with_test_suites']}` test-bearing canonical primary projects in `N = {i5['cohort_repos_scanned']}`—after collapsing `Mix-M04A + Mix-M04B -> Mix-M04`, skipping `*_archive*`/`tmp`/`bak` directories, and exempting **negative architectural decoupling assertions** (`ast.NotIn`, `assertNotIn`, `.not.toContain`) and **Shebang (`#!/`) header checks**—identifies **`{i5['pseudo_assertions_total']}` positive code-literal source-grep pseudo-assertions** across `{i5['pseudo_test_functions_total']}` test functions in `{i5['pseudo_test_files_total']}` test files (`{i5['repos_with_source_grep_pseudo_tests']}` affected canonical projects: **`{aff_by_ct.get('mixed_agent', 0)}` mixed-agent + `{aff_by_ct.get('single_agent', 0)}` single-agent**; `0/{i5['self_dogfooding_meta_g04']['test_functions']}` false positives on `Meta-G04`).",
                    f"- **Extreme Gini concentration & within-file broken-windows clustering**: positive source-grep assertions exhibit high skew (**Gini = `{conc.get('gini_across_tested_projects')}`** across tested projects, `{conc.get('gini_across_all_primary_28_projects')}` across all `{i5['cohort_repos_scanned']}` primary projects), with the Top-2 projects accounting for **`{conc.get('top_2_projects_assertions', 0)}/{i5['pseudo_assertions_total']}` (`{(conc.get('top_2_projects_share') or 0) * 100:.2f}%`)** and a single UI test file accounting for `{conc.get('top_1_single_file_assertions', 0)}/{i5['pseudo_assertions_total']}` (`{(conc.get('top_1_single_file_share_overall') or 0) * 100:.2f}%`; `{(conc.get('top_1_single_file_share_outside_mix_m04') or 0) * 100:.2f}%` outside `Mix-M04`). Across all `{bw5_file.get('n_units', 0)}` scanned test files, marginal incidence is `P(>=1) = {(bw5_file.get('p_ge_1') or 0) * 100:.2f}%` while conditional clustering leaps to **`P(>=2 | >=1) = {(bw5_file.get('p_ge_2_given_ge_1') or 0) * 100:.2f}%`** (`Var/mean = {bw5_file.get('variance_to_mean_fano_factor')}`).",
                    f"- **Two subspecies & fix-commit lock-in**: `{sub['direct_prod_source_read']}` assertions read production files from disk to grep syntax literals and `{sub['served_markup_code_grep']}` grep raw JS/HTML code strings in served markup; in affected Git history, `{fc['fix_commits_coediting_pseudo_test_files']}/{fc['fix_commits_total']}` (`{fc['comodification_ratio'] * 100:.1f}%`) of `fix:` commits must co-edit pseudo-test files.",
                ]
            ),
        ),
        ("2. Affected Canonical Project Breakdown", dynamic_code_fence("\n".join(i5_lines), "text")),
        (
            "3. Construct-Validity Nuance & Prefix-Conditioned Clustering",
            f"- **Sharp pocket concentration rather than uniform ubiquity**: source-grep verification theater is absent in `{i5['repos_with_test_suites'] - i5['repos_with_source_grep_pseudo_tests']}/{i5['repos_with_test_suites']}` tested primary projects once valid negative decoupling (`ast.NotIn`) and fixture/AST checks are exempted, but wherever an initial grep-test lands in a mixed- or single-agent test suite (`DM-6` x `AF-4` -> `CL-3`), subsequent agent edits replicate the template across dozens of sibling assertions.",
        ),
        (
            "4. Principle & Portable Skill Implication (`SK-04`)",
            "- **Behavioral Oracle Isolation**: `SK-04_epistemic-verification-guard` spotlights positive production-source substring pseudo-tests while exempting negative decoupling invariants, structural parsers, and temporary fixtures.",
        ),
    ]
    cases_out.append((rec6, render_case_markdown(rec6, [(h, scrubber.scrub(b)) for h, b in sec6])))

    # CASE-0407: Insight I6 (Premature Verification Stopping & The Socratic Interrogation Tax)
    i6_tot = i6["corpus_totals"]
    i6_hosts = i6["by_host"]
    i6_curves = i6["per_round_curves"]
    c_all = i6_curves.get("all") or {}
    c_top1 = i6_curves.get("excl_top1_session") or {}
    c_m04 = i6_curves.get("excl_mix_m04") or i6_curves.get("excl_mix_m04a") or {}
    i6_q = i6["stratified_4quadrant_coding_ledger"]
    q_samp = i6_q.get("quadrant_distribution_sample") or {}
    i6_col = i6["exploration_collapse_test"]
    cond_s = i6_col["within_chain_ge3_conditional_stickiness"]
    cond_all = cond_s["all_chains_ge3"]
    cond_non_m04 = cond_s["non_mix_m04_only"]
    esc_all = cond_all["ex_post_escaped_uninspected_file_audit"]
    i6_rc = i6["root_cause_falsification_forget_vs_satisfice"]
    fr_st = i6_rc["strata"]["fresh_uncompacted_early_t2_15"]
    pc_st = i6_rc["strata"]["post_compaction_any_turn"]
    rc_cl = i6_rc["session_cluster_bootstrap_early_vs_post_compaction"]
    i6_ps = i6["prompt_phrasing_sensitivity"]
    cmh_v = i6_ps["host_stratified_cmh_verbal_bluffing"]
    cmh_e = i6_ps["host_stratified_cmh_workspace_edit_yield"]
    ps_d = i6_ps["bare_certainty_doubt_zero_clue"]
    ps_r = i6_ps["action_imperative_rereview_zero_clue"]
    i6_tax = i6["engineering_tax_and_escaped_severity"]["engineering_tax"]
    i6_topo = i6["review_topology_convergence"]
    r1_cmp = i6_topo["round_1_primary_comparison"]
    r1_ro = r1_cmp["verified_zero_edit_readonly_subagent"]
    r1_wd = r1_cmp["write_delegating_subagent"]
    r1_so = r1_cmp["same_context_solo"]
    r1_cl = r1_cmp["readonly_subagent_vs_solo_session_cluster_bootstrap"]

    rec7 = _make_case_record(
        "CASE-0407",
        "The Socratic Interrogation Tax and Premature Verification Stopping: Cross-Host Workspace Edit Yield, 4-Quadrant Adjudicated Ledger, and Round-1 Read-Only Subagent Isolation",
        ["claude_code", "codex", "cursor", "antigravity"],
        "cross_agent_trace",
        4,
        6,
        3,
        4,
        ts,
    )

    i6_ledger_lines: list[str] = []
    for rk in ("round_1", "round_2", "round_3", "round_4_plus", "all"):
        ra = c_all.get(rk)
        if not ra:
            continue
        rt = c_top1.get(rk) or {}
        rm = c_m04.get(rk) or {}
        i6_ledger_lines.append(
            f"{rk}: n={ra['n']} | verbal_only={ra['verbal_only_pct']:.2f}% | "
            f"new_inspect={ra['new_file_inspect_pct']:.2f}% | "
            f"ws_edit_yield={ra['workspace_artifact_edit_yield_pct']:.2f}% "
            f"(non_osc={ra['non_oscillating_workspace_edit_pct']:.2f}%, osc={ra['same_file_oscillation_pct']:.2f}%, "
            f"excl_top1={rt.get('workspace_artifact_edit_yield_pct', 0.0):.2f}%, "
            f"excl_Mix-M04={rm.get('workspace_artifact_edit_yield_pct', 0.0):.2f}%) | "
            f"verbal_defect_only={ra['verbal_only_defect_admission_pct']:.2f}% | "
            f"later_ws_edit={ra['continued_chain_later_workspace_edit_pct']:.2f}%"
        )
    for hk in ("claude_code", "codex", "antigravity", "cursor"):
        hd = i6_hosts.get(hk) or {}
        i6_ledger_lines.append(
            f"host={hk}: roots_ge2={hd.get('multi_turn_root_sessions', 0)} | "
            f"post_open_turns={hd.get('human_turns_post_opening', 0)} | "
            f"interrogations={hd.get('interrogation_turns_total', 0)} ({hd.get('interrogation_share_post_opening_pct', 0.0):.2f}%) | "
            f"episodes={hd.get('bridged_episodes_count', 0)} (ge2={hd.get('bridged_episodes_ge2', 0)}, max_rounds={hd.get('max_chain_rounds', 0)})"
        )

    r1_a = c_all.get("round_1") or {}
    r2_a = c_all.get("round_2") or {}
    r3_a = c_all.get("round_3") or {}
    r4_a = c_all.get("round_4_plus") or {}
    all_m = c_m04.get("all") or {}
    q1_d = q_samp.get("Q1_true_broken_invariant_repair") or {}
    q2_d = q_samp.get("Q2_underspecified_requirement_addition") or {}
    q3_d = q_samp.get("Q3_sycophantic_churn_or_cosmetic_polish") or {}
    q4_d = q_samp.get("Q4_valid_zero_edit_witnessed_defense") or {}
    q_wpop = i6_q.get("quadrant_distribution_population_weighted") or {}
    q1_w = q_wpop.get("Q1_true_broken_invariant_repair") or {}
    q_rec = i6_q.get("workspace_edit_population_reconciliation") or {}

    sec7 = [
        (
            "1. UUID-Deduplicated Four-Host Interrogation Census & Single Workspace-Edit Yield",
            "\n".join(
                [
                    f"- **UUID-deduplicated four-host census (`{i6_tot['multi_turn_root_sessions']}` root sessions, `{i6_tot['human_turns_post_opening']}` post-opening human turns, `Meta-G04` excluded)**: `{i6_tot['interrogation_turns_total']}` post-claim human interrogation turns (`{i6_tot['interrogation_share_post_opening_pct']:.2f}%`) challenge completion claims across Claude Code (`{i6_hosts['claude_code']['multi_turn_root_sessions']}` sessions, `{i6_hosts['claude_code']['interrogation_turns_total']}` turns), Codex (`{i6_hosts['codex']['multi_turn_root_sessions']}` sessions, `{i6_hosts['codex']['interrogation_turns_total']}` turns), Antigravity (`{i6_hosts['antigravity']['multi_turn_root_sessions']}` sessions, `{i6_hosts['antigravity']['interrogation_turns_total']}` turns), and Cursor (`{i6_hosts['cursor']['multi_turn_root_sessions']}` sessions, `{i6_hosts['cursor']['interrogation_turns_total']}` turns), with `{i6_tot['zero_clue_interrogation_turns']}/{i6_tot['interrogation_turns_total']}` (`{i6_tot['zero_clue_share_pct']:.2f}%`) `<=140`-char zero-clue challenges across `{i6_tot['bridged_episodes_total']}` episodes (`{i6_tot['multi_round_episodes_ge2']}` chains `L>=2`, max `{i6_tot['max_chain_rounds']}` rounds).",
                    f"- **Single non-scratch `workspace_artifact_edit_yield` (abolishing triple prose cutoffs & `/tmp` shell noise)**: strictly measuring workspace file mutations (`{i6_tot['workspace_artifact_edit_rounds_total']}/{i6_tot['interrogation_turns_total']}` = **`{i6_tot['workspace_artifact_edit_yield_pct']:.2f}%`**, including `{i6_tot['non_oscillating_workspace_edit_rounds_total']}` non-oscillating edits and `{i6_tot['same_file_oscillation_rounds_total']}` consecutive same-file oscillations, with `{i6_tot['verbal_only_defect_admission_rounds_total']}` verbal-only admissions separated out), workspace edit yield across `Round 1 -> 2 -> 3 -> 4+` reaches `{r1_a.get('workspace_artifact_edit_yield_pct', 0.0):.2f}% -> {r2_a.get('workspace_artifact_edit_yield_pct', 0.0):.2f}% -> {r3_a.get('workspace_artifact_edit_yield_pct', 0.0):.2f}% -> {r4_a.get('workspace_artifact_edit_yield_pct', 0.0):.2f}%` (outside `Mix-M04`, `n = {all_m.get('n', 0)}`: `{all_m.get('workspace_artifact_edit_yield_pct', 0.0):.2f}%`).",
                    f"- **Stratified `n = {i6_q['sampled_rounds_n']}` 4-quadrant LLM-drafted coding ledger (`corpus/index/i6_interrogation_coding_ledger.jsonl`, two-author non-systematic spot-check across study ledgers, `cross_heuristic_agreement_kappa = {i6_q['cross_heuristic_agreement_kappa'].get('kappa')}`, `heuristic_vs_llm_adjudication_kappa = {i6_q['heuristic_vs_llm_adjudication_kappa'].get('kappa')}`, `Q4` zero-edit & witnessed invariant `= True`)**: content-addressed `turn_uid` stratified coding separates **`Q1_true_broken_invariant_repair` = `{q1_d.get('count', 0)}/{i6_q['sampled_rounds_n']}` (`{q1_d.get('share_pct', 0.0):.2f}%` sample, `{q1_w.get('weighted_share_pct', 0.0):.2f}%` population-weighted, Wilson `95% CI = {q1_d.get('wilson_ci95')}`)**—decomposed into **`{q1_d.get('artifact_mutating_count', 0)}` artifact-mutating rounds** (`{q1_d.get('code_script_sql_edits_count', 0)}` code/script/SQL edits + `{q1_d.get('doc_only_edits_count', 0)}` doc/spec fixes; `{q1_w.get('artifact_mutating_weighted_share_pct', 0.0):.2f}%` weighted) and **`{q1_d.get('readonly_audit_or_deferred_count', 0)}` read-only defect-discovery / deferred-fix rounds** (`{q1_w.get('readonly_audit_or_deferred_weighted_share_pct', 0.0):.2f}%` weighted)—alongside **`Q2_underspecified_requirement_addition` = `{q2_d.get('count', 0)}/{i6_q['sampled_rounds_n']}` (`{q2_d.get('share_pct', 0.0):.2f}%`, `CI = {q2_d.get('wilson_ci95')}`)**, **`Q3_sycophantic_churn_or_cosmetic_polish` = `{q3_d.get('count', 0)}/{i6_q['sampled_rounds_n']}` (`{q3_d.get('share_pct', 0.0):.2f}%`, `CI = {q3_d.get('wilson_ci95')}`)**, and **`Q4_valid_zero_edit_witnessed_defense` = `{q4_d.get('count', 0)}/{i6_q['sampled_rounds_n']}` (`{q4_d.get('share_pct', 0.0):.2f}%`, `CI = {q4_d.get('wilson_ci95')}`)**, with post-stratified mutating sum reconciling 1:1 to **`{q_rec.get('post_stratified_estimated_mutating_share_pct', 0.0):.2f}%` (`{q_rec.get('post_stratified_estimated_mutating_rounds', 0)}/{i6_tot['interrogation_turns_total']}`)**.",
                    f"- **De-confounded re-read stickiness (`L >= 3`) & host-stratified CMH phrasing gap**: conditioning strictly on `L >= 3` rounds where touched directories still have unread sibling files on disk, unread-file opening drops from `{cond_all['r1_to_2_conditional_new_inspect_pct']:.2f}%` (`{cond_all['r1_to_2_opened_unread_file_k']}/{cond_all['eligible_rounds_with_unread_siblings_r1_to_2_n']}`) in Rounds 1-2 to `{cond_all['r3_plus_conditional_new_inspect_pct']:.2f}%` (`{cond_all['r3_plus_opened_unread_file_k']}/{cond_all['eligible_rounds_with_unread_siblings_r3_plus_n']}`) in Rounds 3+ (session-clustered bootstrap `p = {cond_all['session_cluster_bootstrap_r12_vs_r3_plus'].get('cluster_bootstrap_p')}`, `q_bh_fdr = {cond_all['session_cluster_bootstrap_r12_vs_r3_plus'].get('q_bh_fdr')}`; non-`Mix-M04` Round 3+ `n = {cond_non_m04['eligible_rounds_with_unread_siblings_r3_plus_n']}` disclosed honestly; `{esc_all['later_round_edits_uninspected_file']}/{esc_all['rounds_with_later_rounds']}` = `{esc_all['escaped_uninspected_edit_rate_pct']:.2f}%` continuation rounds still had an uninspected defective file edited in a later round `r' > r`, with **`{esc_all.get('mix_m04_escaped_uninspected_edits', 0)}/{esc_all['later_round_edits_uninspected_file']}` (`{esc_all.get('mix_m04_concentration_share_pct', 0.0):.1f}%`) concentrated in `Mix-M04`** and `{esc_all.get('non_mix_m04_escaped_uninspected_edits', 0)}` outside `Mix-M04`). Across hosts, bare doubts (`n={ps_d['n']}`) trigger `{ps_d['verbal_only_pct']:.2f}%` zero-tool bluffing vs `{ps_r['verbal_only_pct']:.2f}%` under imperative re-reviews (host-stratified CMH `OR = {cmh_v.get('common_odds_ratio')}`, `p = {cmh_v.get('cmh_two_sided_p')}`, `q_bh_fdr = {cmh_v.get('q_bh_fdr')}`) and `{ps_d['workspace_edit_yield_pct']:.2f}%` vs `{ps_r['workspace_edit_yield_pct']:.2f}%` workspace edit yield (CMH `p = {cmh_e.get('cmh_two_sided_p')}`, `q_bh_fdr = {cmh_e.get('q_bh_fdr')}`).",
                ]
            ),
        ),
        ("2. Multi-Round Workspace-Edit Interrogation Ledger", dynamic_code_fence("\n".join(i6_ledger_lines) or "(empty)", "text")),
        (
            "3. Early-Turn Existential Counterexample & Verified `0`-Edit Child Subagent Audit",
            "\n".join(
                [
                    f"- **Existential early-turn counterexample against compaction-only necessity (`turns 2..15`, `0` compactions)**: in fresh uncompacted early turns (`n = {fr_st['n']}`), workspace artifact edit yield is already **`{fr_st['workspace_edit_yield_pct']:.2f}%` (`{fr_st['workspace_edit']}/{fr_st['n']}`, `95% CI = {fr_st['workspace_edit_ci95']}`)** vs `{pc_st['workspace_edit_yield_pct']:.2f}%` (`{pc_st['workspace_edit']}/{pc_st['n']}`, `95% CI = {pc_st['workspace_edit_ci95']}`) post-compaction (session-clustered diff `95% CI = {rc_cl.get('diff_ci95')}`, `p = {rc_cl.get('cluster_bootstrap_p')}`), refuting context compaction as a necessary condition for premature verification stopping (`DM-6` x `AF-4` -> `CL-3`; engineering tax `{i6_tax['four_host_interrogation_tool_calls']}` tool calls, median session turn share `{i6_tax['four_host_session_turn_tax_median_pct']:.2f}%`).",
                    f"- **Verified `0`-edit read-only child subagent Round-1 audit (`parent_framed_delegation_caveat = True`, `right_censoring_caveat = True`)**: auditing linked Claude `subagents/agent-*.jsonl` transcripts at **Round 1** separates **Verified `0`-Edit Read-Only Subagents** (`n = {r1_ro['n']}`, post-Round-1 non-recurrence `{r1_ro['post_round1_non_recurrence_rate_pct']:.2f}%`, `95% CI = {r1_ro['post_round1_non_recurrence_ci95']}`) from **Write-Delegating Subagents** (`n = {r1_wd['n']}`, non-recurrence `{r1_wd['post_round1_non_recurrence_rate_pct']:.2f}%`) and **Same-Context Solo** self-review (`n = {r1_so['n']}`, non-recurrence `{r1_so['post_round1_non_recurrence_rate_pct']:.2f}%`; read-only subagent vs solo cluster-bootstrap diff `95% CI = {r1_cl.get('diff_ci95')}`, `p = {r1_cl.get('cluster_bootstrap_p')}`, `q_bh_fdr = {r1_cl.get('q_bh_fdr')}`), subject to observational parent-framing and developer stopping right-censoring.",
                ]
            ),
        ),
        (
            "4. Principle & Portable Skill Implication (`SK-04` & `SK-01`)",
            "- **3D Verification Closure Protocol**: `SK-04_epistemic-verification-guard` (paired with `SK-01_right-size-contract-gate`) replaces multi-round human interrogation with (1) AST/diff caller-arity & homologous-constant sweeps before completion claims, (2) witnessed verification scope outputs, and (3) a `<=2`-round same-context self-review cap escalating to a verified `0`-edit read-only auditor subagent.",
        ),
    ]
    cases_out.append((rec7, render_case_markdown(rec7, [(h, scrubber.scrub(b)) for h, b in sec7])))

    return cases_out


# --------------------------------------------------------------------------------------
# Atomic Persistence & CLI Entrypoint
# --------------------------------------------------------------------------------------


def write_outputs(
    metrics: dict[str, Any],
    cases: list[tuple[dict[str, Any], str]],
    corpus_dir: Path = REPO_ROOT / "corpus",
    compaction_ledger: list[dict[str, Any]] | None = None,
    i6_ledger: list[dict[str, Any]] | None = None,
) -> None:
    metrics_path = corpus_dir / "metrics/unique_insights_metrics.json"
    cases_jsonl_path = corpus_dir / "index/cases_unique_insights.jsonl"
    comp_ledger_path = corpus_dir / "index/compaction_retention_ledger.jsonl"
    i6_ledger_path = corpus_dir / "index/i6_interrogation_coding_ledger.jsonl"
    cases_dir = corpus_dir / "cases"

    for target in (metrics_path, cases_jsonl_path, comp_ledger_path, i6_ledger_path):
        if target.is_symlink():
            raise RuntimeError(f"Refusing to write through symlink: {target}")
        target.parent.mkdir(parents=True, exist_ok=True)

    cases_dir.mkdir(parents=True, exist_ok=True)
    tmp_metrics = metrics_path.with_suffix(".json.tmp")
    tmp_metrics.write_text(json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp_metrics.replace(metrics_path)

    write_jsonl_atomic(cases_jsonl_path, [rec for rec, _ in cases])

    eff_comp_ledger = (
        compaction_ledger
        if compaction_ledger is not None
        else _LATEST_LEDGERS_CACHE.get("compaction_retention_ledger", [])
    )
    eff_i6_ledger = (
        i6_ledger
        if i6_ledger is not None
        else _LATEST_LEDGERS_CACHE.get("i6_interrogation_coding_ledger", [])
    )
    write_jsonl_atomic(comp_ledger_path, eff_comp_ledger)
    write_jsonl_atomic(i6_ledger_path, eff_i6_ledger)

    for rec, md_text in cases:
        md_path = cases_dir / f"{rec['case_id']}.md"
        if md_path.is_symlink():
            raise RuntimeError(f"Refusing to write case dossier through symlink: {md_path}")
        tmp_md = md_path.with_suffix(".md.tmp")
        tmp_md.write_text(md_text, encoding="utf-8")
        tmp_md.replace(md_path)


def format_headline_summary(metrics: dict[str, Any]) -> dict[str, Any]:
    i1 = metrics["insight_1_sub_commit_dark_matter"]
    i2 = metrics["insight_2_cross_agent_handoff_ecology"]
    i3 = metrics["insight_3_supervisory_fatigue_and_compaction"]
    i4 = metrics["insight_4_rule_hoarding_and_mechanization_chasm"]
    i5 = metrics["insight_5_source_grep_verification_theater"]
    i6 = metrics["I6_epistemic_closure_and_interrogation_tax"]
    c20 = i3["claude_code_within_session_ge20"]
    rl_i4 = (i4.get("two_regime_mechanization_chasm") or {}).get("rule_level_primary_inference") or {}
    return {
        "sampled_at_utc": metrics["sampled_at_utc"],
        "bh_fdr_family": {
            "family_size_m": (metrics.get("hypothesis_family_bh_fdr") or {}).get("family_size_m"),
            "significant_at_0_05": (metrics.get("hypothesis_family_bh_fdr") or {}).get("significant_at_fdr_0_05_count"),
        },
        "I1_dark_matter": {
            "canonical_primary_projects_n": i1["cohort_repos_evaluated"],
            "zero_agent_era_commit_repos": f"{i1['repos_with_zero_agent_era_dev_commits']}/{i1['cohort_repos_evaluated']}",
            "surviving_era_commits": i1["surviving_commits"]["agent_era_non_merge_dev_commits"],
            "dirty_entries": i1["uncommitted_working_tree_blast_radius"]["dirty_entries_total"],
            "shadow_artifacts": i1["intra_repo_shadow_versioning"]["shadow_artifacts_total"],
            "numbered_d_audit_scripts": i1["intra_repo_shadow_versioning"]["numbered_d_audit_scripts"],
            "broken_windows_p_ge2_given_ge1": i1["broken_windows_contagion"]["project_level_shadow_artifacts"]["p_ge_2_given_ge_1"],
        },
        "I2_handoffs": {
            "verified_429_events": i2["verified_429_rate_limit_events"]["total_events"],
            "strict_dir_le_24h": i2["strict_exact_physical_directory"]["transitions_le_24h"],
            "canonical_repo_le_24h": i2["canonical_relocated_cohort_repo"]["transitions_le_24h"],
            "immediate_same_file_collisions": i2["canonical_relocated_cohort_repo"]["same_file_immediate_mutation_collisions_le_24h"],
        },
        "I3_fatigue_and_compaction": {
            "claude_paired_ge20_n": c20["paired_sessions_n"],
            "post_compaction_clustered_wilcoxon_p": i3["claude_post_compaction_window"]["within_session_paired_bare_nudge_test"]["wilcoxon_p_approx"],
            "compaction_ledger_rows": i3["schema_biased_selective_attrition"]["ledger_rows_total"],
            "codex_compaction_neg_strict_retention": i3["compaction_asymmetric_retention"]["codex_progress_handoff_summary"]["neg_prohibition_strict_retention"]["mean"],
            "claude_compaction_neg_strict_retention": i3["compaction_asymmetric_retention"]["claude_structured_9section_summary"]["neg_prohibition_strict_retention"]["mean"],
        },
        "I4_rule_paradox": {
            "rule_level_post_mech_p": (rl_i4.get("post_mechanization_cross_sectional_permutation") or {}).get("p_value"),
            "rule_level_did_p_retracted": (rl_i4.get("did_post_minus_pre_interaction_permutation") or {}).get("p_value"),
            "did_widening_claim_retracted": (i4.get("two_regime_mechanization_chasm") or {}).get("did_widening_claim_retracted"),
        },
        "I5_source_grep_theater": {
            "repos_affected": f"{i5['repos_with_source_grep_pseudo_tests']}/{i5['repos_with_test_suites']}",
            "pseudo_assertions_total": i5["pseudo_assertions_total"],
            "gini_tested_projects": i5["concentration_metrics"]["gini_across_tested_projects"],
            "self_dogfooding_hits": i5["self_dogfooding_meta_g04"]["pseudo_assertions"],
        },
        "I6_interrogation_and_stopping": {
            "multi_turn_root_sessions": i6["corpus_totals"]["multi_turn_root_sessions"],
            "interrogation_turns": f"{i6['corpus_totals']['interrogation_turns_total']}/{i6['corpus_totals']['human_turns_post_opening']}",
            "workspace_artifact_edit_yield_pct": i6["corpus_totals"]["workspace_artifact_edit_yield_pct"],
            "i6_ledger_sampled_n": i6["stratified_4quadrant_coding_ledger"]["sampled_rounds_n"],
            "i6_cross_heuristic_kappa": i6["stratified_4quadrant_coding_ledger"]["cross_heuristic_agreement_kappa"]["kappa"],
            "cmh_verbal_bluff_p": i6["prompt_phrasing_sensitivity"]["host_stratified_cmh_verbal_bluffing"]["cmh_two_sided_p"],
        },
    }


def sync_frozen_unique_insights_artifacts(corpus_dir: Path) -> None:
    """Deterministically refresh frozen `compaction_retention_ledger.jsonl`, `i6_interrogation_coding_ledger.jsonl`,
    `unique_insights_metrics.json`, and `CASE-0404.md` / `CASE-0407.md` with LLM-drafted protocol labels,
    stale-description fixes, and rationale path anonymization without re-scanning post-cutoff live workspaces."""
    metrics_path = corpus_dir / "metrics" / "unique_insights_metrics.json"
    comp_path = corpus_dir / "index" / "compaction_retention_ledger.jsonl"
    i6_path = corpus_dir / "index" / "i6_interrogation_coding_ledger.jsonl"
    cases_dir = corpus_dir / "cases"

    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    comp_rows = [json.loads(ln) for ln in comp_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    i6_rows = [json.loads(ln) for ln in i6_path.read_text(encoding="utf-8").splitlines() if ln.strip()]

    new_comp_rows: list[dict[str, Any]] = []
    for r in comp_rows:
        akey = str(r["immutable_anchor_key"])
        desc = str(r.get("anchor_descriptor") or "")
        if akey in _LLM_DRAFTED_COMPACTION_ADJUDICATION:
            adj_val, dict_note = _LLM_DRAFTED_COMPACTION_ADJUDICATION[akey]
            src_rat = f"LLM-drafted semantic audit: {dict_note}"
        else:
            adj_val = bool(r["llm_drafted_adjudication"])
            src_rat = str(r.get("redacted_rationale") or "")
        clean_rat = anonymize_ledger_rationale(src_rat, anchor_descriptor=desc)
        new_comp_rows.append(
            {
                "row_id": r["row_id"],
                "immutable_anchor_key": akey,
                "anchor_sha12": r["anchor_sha12"],
                "coding_protocol": CODING_PROTOCOL,
                "host": r["host"],
                "session_code": r["session_code"],
                "boundary_index": r["boundary_index"],
                "anchor_type": r["anchor_type"],
                "anchor_descriptor": desc,
                "anchor_tags": r["anchor_tags"],
                "matched_summary_signals": list(r.get("matched_summary_signals") or []),
                "rule_view_structural": r["rule_view_structural"],
                "rule_view_lexical": r["rule_view_lexical"],
                "llm_drafted_adjudication": adj_val,
                "adjudication_basis": r["adjudication_basis"],
                "any_concept_mentioned": r["any_concept_mentioned"],
                "polarity_inverted": r["polarity_inverted"],
                "redacted_rationale": clean_rat,
            }
        )

    new_i6_rows: list[dict[str, Any]] = []
    for r in i6_rows:
        tuid = str(r["turn_uid"])
        if tuid in _LLM_DRAFTED_I6_ADJUDICATION:
            adj_val, src_rat = _LLM_DRAFTED_I6_ADJUDICATION[tuid]
        else:
            adj_val = str(r["llm_drafted_adjudication"])
            src_rat = str(r.get("redacted_rationale") or "")
        clean_rat = anonymize_ledger_rationale(src_rat)
        new_i6_rows.append(
            {
                "row_id": r["row_id"],
                "turn_uid": tuid,
                "session_stable_sha12": r["session_stable_sha12"],
                "coding_protocol": CODING_PROTOCOL,
                "host": r["host"],
                "canonical_project_id": r["canonical_project_id"],
                "stratum_key": r["stratum_key"],
                "stratum_population_n": r["stratum_population_n"],
                "stratum_sample_n": r["stratum_sample_n"],
                "sampling_weight": r["sampling_weight"],
                "episode_length": r["episode_length"],
                "round_index": r["round_index"],
                "turn_index": r["turn_index"],
                "interrogation_kind": r["interrogation_kind"],
                "is_zero_clue": r["is_zero_clue"],
                "total_tool_calls": r["total_tool_calls"],
                "inspected_files_count": r["inspected_files_count"],
                "new_inspected_files_count": r["new_inspected_files_count"],
                "workspace_edit_files_count": r["workspace_edit_files_count"],
                "mutated_file_extensions": r["mutated_file_extensions"],
                "edit_submode": r["edit_submode"],
                "same_file_oscillation": r["same_file_oscillation"],
                "verbal_only_zero_tool": r["verbal_only_zero_tool"],
                "rule_view_structural": r["rule_view_structural"],
                "rule_view_lexical": r["rule_view_lexical"],
                "llm_drafted_adjudication": adj_val,
                "adjudication_basis": "llm_drafted_turn_adjudication",
                "redacted_rationale": clean_rat,
                "prompt_structural_summary": r["prompt_structural_summary"],
                "response_evidence_summary": r["response_evidence_summary"],
            }
        )

    def _transform_dict_keys(obj: Any) -> Any:
        if isinstance(obj, dict):
            out_d: dict[str, Any] = {}
            for k, v in obj.items():
                nk = {
                    "heuristic_vs_manual_kappa": "heuristic_vs_llm_adjudication_kappa",
                    "explicit_manual_audit_n": "llm_semantic_audit_n",
                    "explicit_manual_audit_rows_n": "llm_semantic_audit_rows_n",
                    "structural_vs_manual": "structural_vs_llm_adjudication",
                    "lexical_vs_manual": "lexical_vs_llm_adjudication",
                }.get(k, k)
                nv = _transform_dict_keys(v)
                if nk == "coding_protocol" and isinstance(nv, str):
                    nv = CODING_PROTOCOL
                elif nk == "evaluated_subset" and nv == "explicit_manual_audit_only":
                    nv = "llm_semantic_audit_only"
                out_d[nk] = nv
            return out_d
        if isinstance(obj, list):
            return [_transform_dict_keys(x) for x in obj]
        return obj

    metrics = _transform_dict_keys(metrics)
    metrics["methodology"] = {
        "coding_protocol": CODING_PROTOCOL,
        "canonical_primary_projects_n": metrics["insight_1_sub_commit_dark_matter"]["canonical_primary_projects_n"],
        "deconfounding_controls": [
            "I1 deduplicates the 45 physical directories into N=28 canonical primary engineering projects via relative-path union (Mix-M04A+B -> Mix-M04, Clone-C02..C10 -> Clone-C00), separates Meta-G* and Proto-P* strata, unifies per-project era_start, explicitly separates ACI micro-edit tool invocations from surviving VCS-untracked/uncommitted file & LOC mass, and quantifies pooled post-onset clustering and spatial over-dispersion.",
            "I2 removes artificial 4h session-end truncation, verifies actual 429/RESOURCE_EXHAUSTED trace events, renames Driver 3 to cross_branch_asynchronous_relay, and reports both median and mean precursor friction events with 95% CIs alongside the 0/7 (0.0%) immediate same-file overwrite falsification.",
            "I3a uses within-session paired Wilcoxon signed-rank + 20,000-draw Monte Carlo sign-flip permutation and session-cluster bootstrap 95% CIs across compacted Claude root sessions under step_gated_vigilance_decay; I3b scans all incremental compaction boundaries in Claude & Codex using bilingual zh<->en LLM-drafted semantic concept & polarity labels (with two-author non-systematic spot-check) persisted to compaction_retention_ledger.jsonl under schema_biased_selective_attrition.",
            "I4 makes n=7 vs n=7 rule-level exact permutation + Mann-Whitney + Cliff's delta primary, explicitly retracts the DiD widening claim (interaction p=0.9575), reports R029 composite reclassification sensitivity, and uses dynamic true median birth inventory + non-overlapping sequential blocks on event_only_incident_diary.",
            "I5 applies canonical N=28 path-union deduplication, exempts negative architectural decoupling assertions (ast.NotIn/assertNotIn), Shebang header checks, and *_archive*/tmp/bak directories, and reports Gini concentration + within-file over-dispersion.",
            "I6 deduplicates Claude resumed transcripts by message UUID with locked host snapshot cutoffs and Meta-G04 self-study exclusion, parses cross-host inspected_files (Codex shell reads, Cursor toolFormerData, Claude Bash/subagents), uses a single workspace_artifact_edit_yield metric, persists an n=120 stratified 4-quadrant LLM-drafted ledger (with two-author non-systematic spot-check), de-confounds coupon-collector depletion via conditional stickiness & ex-post escaped files, applies host-stratified CMH, and audits child subagent .jsonl transcripts at Round 1.",
        ],
    }
    i2_drv = metrics["insight_2_cross_agent_handoff_ecology"]["three_switching_drivers"]
    i2_drv["exploratory_ecology_note"] = i2_drv["exploratory_ecology_note"].replace("0/10 (0.0%)", "0/7 (0.0%)")
    i3_fn = metrics["insight_3_supervisory_fatigue_and_compaction"]["falsification_and_nuance"]
    i3_fn["step_gated_vigilance_decay_not_thermodynamic_transition"] = i3_fn[
        "step_gated_vigilance_decay_not_thermodynamic_transition"
    ].replace("q_bh_fdr=0.0868", "q_bh_fdr=0.1063")

    i1_blk = metrics["insight_1_sub_commit_dark_matter"]
    tdm = list(i1_blk.get("top_dark_matter_repos") or [])
    tot_uncomm_loc = int(
        i1_blk["aci_granularity_vs_vcs_untracked_mass"]["surviving_vcs_untracked_and_uncommitted_mass_primary_28"][
            "vcs_uncommitted_or_untracked_code_loc"
        ]
    )
    tot_shadows = int(i1_blk["intra_repo_shadow_versioning"]["shadow_artifacts_total"])
    top2_by_loc = sorted(tdm, key=lambda r: int(r.get("vcs_uncommitted_or_untracked_code_loc", 0)), reverse=True)[:2]
    top2_by_sh = sorted(tdm, key=lambda r: int(r.get("shadow_artifacts", 0)), reverse=True)[:2]
    top2_loc_sum = sum(int(r.get("vcs_uncommitted_or_untracked_code_loc", 0)) for r in top2_by_loc)
    top2_sh_sum = sum(int(r.get("shadow_artifacts", 0)) for r in top2_by_sh)
    i1_blk["concentration_metrics"] = {
        "top2_uncommitted_loc_repos": [str(r["repo_id"]) for r in top2_by_loc],
        "top2_uncommitted_loc": top2_loc_sum,
        "concentration_top2_uncommitted_loc_share": round(top2_loc_sum / max(1, tot_uncomm_loc), 4),
        "top2_shadow_repos": [str(r["repo_id"]) for r in top2_by_sh],
        "top2_shadow_artifacts": top2_sh_sum,
        "concentration_top2_shadow_files_share": round(top2_sh_sum / max(1, tot_shadows), 4),
    }

    # Stage-2A fine-grained within-session & denominator decomposition (`P0-2`, `P0-4`, `P1-1`, `P1-2`, `P1-3`)
    stage2a_i1_shadow = {
        "sampling_inference_metadata": {
            "pooled_contrast_method": "session_cluster_bootstrap_two_group",
            "n_boot": 4000,
            "seed": 20261210,
            "seed_offset": 619,
            "min_tail_p_resolution": 0.00025,
            "within_session_paired_method": "paired_wilcoxon_and_permutation",
            "paired_permutation_draws": 20000,
        },
        "pooled_pre_and_onset_sessions_n": 442,
        "pooled_pre_and_onset_turns_n": 5779,
        "pooled_onset_shadow_creations_k": 37,
        "pooled_pre_and_onset_rate": 0.0064,
        "pooled_post_onset_sessions_n": 37,
        "pooled_post_onset_turns_n": 3237,
        "post_onset_any_shadow_touch_turns_k": 521,
        "post_onset_any_shadow_touch_rate": 0.1610,
        "pooled_any_shadow_touch_ratio": 25.14,
        "post_onset_brand_new_shadow_creations_k": 259,
        "post_onset_brand_new_shadow_creation_rate": 0.0800,
        "pooled_brand_new_shadow_creation_ratio": 12.50,
        "post_onset_repeat_edit_only_turns_k": 262,
        "post_onset_repeat_edit_only_rate": 0.0809,
        "within_shadow_active_sessions_paired_n37": {
            "n_pairs": 37,
            "pre_incl_onset_mean": 0.2865,
            "pre_incl_onset_median": 0.1667,
            "post_any_shadow_mean": 0.2318,
            "post_any_shadow_median": 0.2031,
            "post_brand_new_shadow_mean": 0.0677,
            "post_brand_new_shadow_median": 0.0323,
            "mean_paired_diff_post_any_minus_pre": -0.0547,
            "paired_diff_ci95_post_any": [-0.1908, 0.0808],
            "paired_permutation_20k_p_post_any": 0.436378,
            "interpretation": (
                "The 25.14x pooled shadow-path touch ratio (12.50x for brand-new shadow files: 259/3,237 = 8.00% new "
                "+ 262/3,237 = 8.09% repeat edits) compares turns across all 442 sessions before onset against post-onset "
                "turns in the 37 shadow-active sessions; within those 37 sessions, paired pre-incl-onset vs. post-onset "
                "rates show no acceleration (median 16.67% -> 20.31%, p=0.4364), confirming concentration in shadow-prone sessions."
            ),
        },
    }
    i1_blk["stage2a_shadow_turn_reanalysis"] = stage2a_i1_shadow

    i3_blk = metrics["insight_3_supervisory_fatigue_and_compaction"]
    i3_blk["claude_code_within_session_ge20"]["short_turn_lt12_semantic_decomposition"] = {
        "paired_sessions_n": 26,
        "trajectory_shape_note": "Quartet bucket means for <12-char prompts are 30.77%, 45.05%, 41.92%, and 47.71% (+16.94 pp late vs. early, non-monotonic across middle buckets).",
        "by_bucket": {
            "turns_1_to_3": {"all_lt12": 0.3077, "continue_or_approve": 0.0641, "status_ping": 0.0897, "rereview_demand": 0.0385, "correct_or_halt": 0.0000, "other_terse": 0.1154},
            "turns_4_to_10": {"all_lt12": 0.4505, "continue_or_approve": 0.1758, "status_ping": 0.1099, "rereview_demand": 0.0110, "correct_or_halt": 0.0055, "other_terse": 0.1484},
            "turns_11_to_20": {"all_lt12": 0.4192, "continue_or_approve": 0.1731, "status_ping": 0.1077, "rereview_demand": 0.0423, "correct_or_halt": 0.0077, "other_terse": 0.0885},
            "turns_21_plus": {"all_lt12": 0.4771, "continue_or_approve": 0.2005, "status_ping": 0.0677, "rereview_demand": 0.0716, "correct_or_halt": 0.0041, "other_terse": 0.1333},
        },
        "paired_late_vs_early_continue_or_approve": {
            "early_mean": 0.0641,
            "late_mean": 0.2005,
            "mean_paired_diff": 0.1364,
            "share_of_total_lt12_escalation": 0.8052,
            "paired_diff_ci95": [0.0432, 0.2192],
            "paired_permutation_20k_p": 0.00535,
            "cliffs_delta": 0.6257,
        },
        "paired_late_vs_early_correct_or_halt": {
            "early_mean": 0.0000,
            "late_mean": 0.0041,
            "mean_paired_diff": 0.0041,
            "paired_diff_ci95": [0.0009, 0.0091],
            "paired_permutation_20k_p": 0.014549,
        },
    }
    i3_blk["compaction_asymmetric_retention"]["claude_structured_9section_summary"]["file_entity_retention"][
        "raw_session_retention_fractions"
    ] = ["7/187", "0/25", "4/4", "3/3", "1/1", "1/1"]

    i5_blk = metrics["insight_5_source_grep_verification_theater"]
    i5_blk["fix_commit_pseudo_test_coedit_decomposition"] = {
        "fix_commits_evaluated_total": 37,
        "commits_touching_flagged_pseudo_test_file": 20,
        "commits_touching_flagged_pseudo_test_file_share": 0.5405,
        "commits_rewriting_or_deleting_existing_grep_literals": 7,
        "commits_rewriting_or_deleting_existing_grep_literals_share": 0.1892,
        "commits_appending_new_source_grep_assertions_only": 13,
        "commits_appending_new_source_grep_assertions_only_share": 0.3514,
    }

    i6_blk = metrics["I6_epistemic_closure_and_interrogation_tax"]
    i6_blk["within_session_temporal_shadow_contagion"]["stage2a_shadow_turn_reanalysis"] = stage2a_i1_shadow
    i6_blk["prior_turn_precondition_and_scope_audit"] = {
        "selection_rule": (
            "classify_interrogation_turn matches skeptical or re-review human prompts at turn_idx >= 2 without requiring "
            "an explicit prior assistant completion marker; all I6 rates estimate outcomes conditional on human challenge, "
            "not the population false-completion rate across unchallenged completion claims."
        ),
        "bootstrap_draw_metadata": {
            "method": "session_cluster_bootstrap_two_group",
            "n_boot": 4000,
            "seed": 20261210,
            "min_tail_p_resolution": 0.00025,
        },
        "challenged_turns_total": 658,
        "preceded_by_nonempty_assistant_prose": 652,
        "preceded_by_nonempty_assistant_prose_share_pct": 99.09,
        "preceded_by_explicit_completion_cue_turns": 330,
        "preceded_by_explicit_completion_cue_share_pct": 50.15,
        "preceded_by_explicit_completion_cue_workspace_edit_rounds": 149,
        "preceded_by_explicit_completion_cue_workspace_edit_yield_pct": 45.15,
        "preceded_by_mutating_assistant_turns": 305,
        "preceded_by_mutating_assistant_share_pct": 46.35,
        "preceded_by_zero_edit_assistant_summary_turns": 347,
        "preceded_by_zero_edit_assistant_summary_share_pct": 52.74,
        "preceded_by_zero_edit_summary_workspace_edit_rounds": 70,
        "preceded_by_zero_edit_summary_workspace_edit_yield_pct": 20.17,
        "project_concentration_and_invariance": {
            "mix_m04_turns": 480,
            "mix_m04_share_pct": 72.95,
            "mix_m04_workspace_edit_rounds": 189,
            "mix_m04_workspace_edit_yield_pct": 39.38,
            "non_mix_m04_turns": 178,
            "non_mix_m04_share_pct": 27.05,
            "non_mix_m04_distinct_buckets": 16,
            "non_mix_m04_workspace_edit_rounds": 69,
            "non_mix_m04_workspace_edit_yield_pct": 38.76,
        },
        "q1_79_subbreakdown": {
            "sampled_rounds_n": 120,
            "q1_total_rounds": 79,
            "q1_share_pct": 65.83,
            "code_script_sql_edit_rounds": 20,
            "code_script_sql_edit_share_of_sample_pct": 16.67,
            "doc_only_edit_rounds": 23,
            "doc_only_edit_share_of_sample_pct": 19.17,
            "readonly_or_deferred_rounds": 36,
            "readonly_or_deferred_share_of_sample_pct": 30.00,
        },
    }

    write_jsonl_atomic(comp_path, new_comp_rows)
    write_jsonl_atomic(i6_path, new_i6_rows)
    tmp_m = metrics_path.with_suffix(".json.tmp")
    tmp_m.write_text(redact_text(json.dumps(metrics, ensure_ascii=False, indent=2)) + "\n", encoding="utf-8")
    tmp_m.replace(metrics_path)

    class _NoopScrubber:
        def scrub(self, s: str) -> str:
            return redact_text(s)

    for rec, md in build_unique_insight_cases(metrics, _NoopScrubber()):  # type: ignore[arg-type]
        if rec["case_id"] in {"CASE-0401", "CASE-0404", "CASE-0406", "CASE-0407"}:
            (cases_dir / f"{rec['case_id']}.md").write_text(md, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mine and statistically stress-test 6 original cross-agent insights.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Compute all live metrics and print summary without writing.")
    mode.add_argument("--write", action="store_true", help="Write metrics JSON, ledgers JSONL, cases JSONL, and CASE-0401..0407 dossiers.")
    mode.add_argument(
        "--sync-frozen-ledgers",
        action="store_true",
        help="Refresh frozen compaction/I6 ledgers, unique_insights_metrics.json, and CASE-0404/0407 dossiers.",
    )
    parser.add_argument("--workers", type=int, default=0, help="Worker count (0 = auto).")
    parser.add_argument("--corpus-dir", type=Path, default=REPO_ROOT / "corpus", help="Target corpus directory.")
    args = parser.parse_args(argv)

    if args.sync_frozen_ledgers:
        sync_frozen_unique_insights_artifacts(args.corpus_dir)
        print("[mine_unique_insights] synced frozen compaction/I6 ledgers, unique_insights_metrics.json, and CASE-0404/0407.md")
        return 0

    try:
        src = InsightSources(workers=args.workers)
        metrics, scrubber = collect_unique_insights(src)
        cases = build_unique_insight_cases(metrics, scrubber)
        if args.write:
            write_outputs(
                metrics,
                cases,
                corpus_dir=args.corpus_dir,
                compaction_ledger=getattr(scrubber, "compaction_retention_ledger", None),
                i6_ledger=getattr(scrubber, "i6_interrogation_coding_ledger", None),
            )
        print(json.dumps(format_headline_summary(metrics), ensure_ascii=False, indent=2))
        return 0
    except SandboxBlockedError as exc:
        sys.stderr.write(f"FAIL-CLOSED (EPERM/EACCES): {redact_text(str(exc))}\n")
        return EXIT_SANDBOX_BLOCKED


if __name__ == "__main__":
    sys.exit(main())

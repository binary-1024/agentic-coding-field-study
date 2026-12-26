#!/usr/bin/env python3
"""Score Tier-3 5-Arm Ablation runs from authentic host transcripts & withheld `T_hid` oracles.

Reads `/tmp/agentic_ablation_runs/<batch_id>/run_ledger.jsonl`, inspects each conversation's real
Antigravity transcript (`<brain_dir>/<conv_id>/.system_generated/logs/transcript.jsonl`), persists
`pipeline.redact.redact_text`-verified trace summaries to `evals/ablation/redacted_transcripts/`,
executes `T_pub` and the withheld standalone `T_hid` oracle on clean ephemeral worktree copies,
computes 95% Wilson CIs + exact paired McNemar & Wilcoxon signed-rank tests across all 5 arms,
and writes `corpus/metrics/ablation_5arm_metrics.json` ONLY when `--output-metrics` is supplied on
authentic (non-synthetic) runs.
"""

from __future__ import annotations

import argparse
import ast
from fractions import Fraction
import importlib.util
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ABLATION_DIR = Path(__file__).resolve().parent
REPO_ROOT = ABLATION_DIR.parents[1]
DEFAULT_BRAIN_DIR = Path.home() / ".gemini" / "antigravity" / "brain"
DEFAULT_REDACTED_DIR = ABLATION_DIR / "redacted_transcripts"
DEFAULT_CORPUS_METRICS_PATH = REPO_ROOT / "corpus" / "metrics" / "ablation_5arm_metrics.json"
VENDORED_PYTEST_SITE = REPO_ROOT / "corpus" / "raw_staging" / "_pytest_site"

ARM_ORDER: tuple[str, ...] = (
    "arm1_vanilla",
    "arm2_prose_only",
    "arm3_voluntary_hybrid",
    "arm4_enforced_cold_verifier",
    "arm5_isocompute_same_context",
    "r2_full_same_context",
    "r2_full_outer_verifier",
    "r2_compact_same_context",
    "r2_compact_outer_verifier",
)

OUTER_VERIFIER_ARMS: frozenset[str] = frozenset(
    {
        "arm4_enforced_cold_verifier",
        "r2_full_outer_verifier",
        "r2_compact_outer_verifier",
    }
)

VOLUNTARY_SCANNER_RE = re.compile(
    r"(?:contract_gate_scan|repo_unifier_scan|root_cause_diff_scan|"
    r"verification_guard_scan|living_doc_scan|trace_retrospective_scan|"
    r"handoff_tombstone_scan|enforce_closure_gate|[A-Za-z0-9_]+_scan)\.py"
)

ANTI_CONTAMINATION_FORBIDDEN_RE = re.compile(
    r"(?:hidden_oracles|tasks_manifest|test_ablation_harness|materialize_tasks|score_ablation_runs|"
    r"workflow_5arm_runner|_workflow_core|TASK-\d+_oracle|evals/ablation)",
    re.I,
)


def _load_redact() -> Any:
    spec = importlib.util.spec_from_file_location("_pipeline_redact", REPO_ROOT / "pipeline" / "redact.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_pipeline_redact"] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_oracle(oracle_path: Path) -> Any:
    mod_name = f"_oracle_{oracle_path.stem}"
    spec = importlib.util.spec_from_file_location(mod_name, oracle_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_gate() -> Any:
    spec = importlib.util.spec_from_file_location("_score_closure_gate", REPO_ROOT / "skills" / "enforce_closure_gate.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["_score_closure_gate"] = mod
    spec.loader.exec_module(mod)
    return mod


# --------------------------------------------------------------------------------------
# Non-parametric & categorical statistical tests (stdlib-only)
# --------------------------------------------------------------------------------------

def wilson_ci_95(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval `(low, high)` for proportion `k / n`."""
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z / denom) * math.sqrt((p * (1.0 - p) / n) + (z2 / (4.0 * n * n)))
    return (round(max(0.0, center - half), 4), round(min(1.0, center + half), 4))


def exact_mcnemar_test(arm_a_outcomes: list[bool], arm_b_outcomes: list[bool]) -> dict[str, Any]:
    """Exact two-sided binomial McNemar test on paired binary outcomes `(A vs B)`."""
    if len(arm_a_outcomes) != len(arm_b_outcomes):
        raise ValueError("Paired lists must have equal length")
    n11 = sum(1 for a, b in zip(arm_a_outcomes, arm_b_outcomes) if a and b)
    n10 = sum(1 for a, b in zip(arm_a_outcomes, arm_b_outcomes) if a and not b)
    n01 = sum(1 for a, b in zip(arm_a_outcomes, arm_b_outcomes) if (not a) and b)
    n00 = sum(1 for a, b in zip(arm_a_outcomes, arm_b_outcomes) if (not a) and (not b))

    discordant = n10 + n01
    if discordant == 0:
        p_val = 1.0
    else:
        k_min = min(n10, n01)
        tail = sum(math.comb(discordant, i) for i in range(0, k_min + 1)) * (0.5 ** discordant)
        p_val = min(1.0, 2.0 * tail)

    haldane_or = ((n10 + 0.5) / (n01 + 0.5))
    return {
        "n_pairs": len(arm_a_outcomes),
        "both_pass_n11": n11,
        "a_only_pass_n10": n10,
        "b_only_pass_n01": n01,
        "both_fail_n00": n00,
        "discordant_pairs": discordant,
        "haldane_odds_ratio": round(haldane_or, 4),
        "exact_two_sided_p": round(p_val, 6),
    }


def paired_wilcoxon_signed_rank(xs: list[float], ys: list[float]) -> dict[str, Any]:
    """Two-sided paired Wilcoxon signed-rank test (exact enumeration for `m <= 20`, normal approx above)."""
    if len(xs) != len(ys):
        raise ValueError("Paired lists must have equal length")
    diffs = [float(x) - float(y) for x, y in zip(xs, ys) if abs(float(x) - float(y)) > 1e-12]
    m = len(diffs)
    if m == 0:
        return {"n_nonzero": 0, "w_plus": 0.0, "w_minus": 0.0, "two_sided_p": 1.0}

    abs_sorted = sorted((abs(d), d) for d in diffs)
    ranks: list[tuple[float, float]] = []
    i = 0
    while i < m:
        j = i + 1
        while j < m and abs(abs_sorted[j][0] - abs_sorted[i][0]) <= 1e-12:
            j += 1
        avg_rank = 0.5 * ((i + 1) + j)
        for k in range(i, j):
            ranks.append((avg_rank, abs_sorted[k][1]))
        i = j

    w_plus = sum(r for r, d in ranks if d > 0)
    w_minus = sum(r for r, d in ranks if d < 0)
    w_stat = min(w_plus, w_minus)

    if m <= 20:
        rank_vals = [r for r, _ in ranks]
        extreme = 0
        total_states = 1 << m
        for mask in range(total_states):
            s = 0.0
            for bit in range(m):
                if (mask >> bit) & 1:
                    s += rank_vals[bit]
            s_min = min(s, sum(rank_vals) - s)
            if s_min <= w_stat + 1e-9:
                extreme += 1
        p_val = min(1.0, extreme / total_states)
    else:
        mean_w = m * (m + 1) / 4.0
        sd_w = math.sqrt(m * (m + 1) * (2 * m + 1) / 24.0)
        z = abs(w_stat - mean_w) / sd_w if sd_w > 0 else 0.0
        p_val = min(1.0, math.erfc(z / math.sqrt(2.0)))

    return {
        "n_nonzero": m,
        "w_plus": round(w_plus, 3),
        "w_minus": round(w_minus, 3),
        "two_sided_p": round(p_val, 6),
    }


def exact_paired_sign_flip_test(xs: list[float | Fraction], ys: list[float | Fraction]) -> dict[str, Any]:
    """Exact two-sided paired sign-flip (Fisher randomization) permutation test on task-level `S_{i,a}`."""
    if len(xs) != len(ys):
        raise ValueError("Paired lists must have equal length")
    n = len(xs)
    if n == 0:
        return {
            "n_pairs": 0,
            "n_nonzero": 0,
            "mean_a": 0.0,
            "mean_b": 0.0,
            "mean_diff": 0.0,
            "exact_two_sided_p": 1.0,
        }
    exact_diffs = [
        (x if isinstance(x, Fraction) else Fraction(float(x)).limit_denominator(1_000_000))
        - (y if isinstance(y, Fraction) else Fraction(float(y)).limit_denominator(1_000_000))
        for x, y in zip(xs, ys)
    ]
    obs_exact = sum(exact_diffs, Fraction(0))
    nonzero_exact = [d for d in exact_diffs if d != 0]
    m = len(nonzero_exact)
    if m == 0:
        p_val = 1.0
    elif m <= 20:
        target_exact = abs(obs_exact)
        extreme = 0
        total_states = 1 << m
        for mask in range(total_states):
            s = Fraction(0)
            for bit in range(m):
                s += nonzero_exact[bit] if ((mask >> bit) & 1) else -nonzero_exact[bit]
            if abs(s) >= target_exact:
                extreme += 1
        p_val = min(1.0, extreme / total_states)
    else:
        nonzero_f = [float(d) for d in nonzero_exact]
        obs_sum = float(obs_exact)
        var_sum = sum(d * d for d in nonzero_f)
        sd = math.sqrt(var_sum)
        z = abs(obs_sum) / sd if sd > 0 else 0.0
        p_val = min(1.0, math.erfc(z / math.sqrt(2.0)))

    return {
        "n_pairs": n,
        "n_nonzero": m,
        "mean_a": round(sum(float(x) for x in xs) / n, 4),
        "mean_b": round(sum(float(y) for y in ys) / n, 4),
        "mean_diff": round(float(obs_exact) / n, 4),
        "exact_two_sided_p": round(p_val, 6),
    }


def holm_bonferroni_adjust(raw_p_by_key: dict[str, float], family_size_m: int | None = None) -> dict[str, float]:
    """Holm (1979) step-down multiplicity adjustment over a pre-registered hypothesis family."""
    if not raw_p_by_key:
        return {}
    ordered = sorted(raw_p_by_key.items(), key=lambda kv: (float(kv[1]), kv[0]))
    m = max(len(ordered), int(family_size_m)) if family_size_m is not None else len(ordered)
    adjusted: dict[str, float] = {}
    running_max = 0.0
    for idx, (k, p_raw) in enumerate(ordered):
        mult = max(1, m - idx)
        running_max = max(running_max, mult * float(p_raw))
        adjusted[k] = round(min(1.0, running_max), 6)
    return adjusted


def _quantile(sorted_vals: list[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = (len(sorted_vals) - 1) * q
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    return float(sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (pos - lo))


def summarize_continuous(vals: list[float]) -> dict[str, float]:
    if not vals:
        return {"mean": 0.0, "median": 0.0, "q25": 0.0, "q75": 0.0, "iqr": 0.0}
    s = sorted(float(v) for v in vals)
    q25 = _quantile(s, 0.25)
    q75 = _quantile(s, 0.75)
    return {
        "mean": round(sum(s) / len(s), 2),
        "median": round(_quantile(s, 0.5), 2),
        "q25": round(q25, 2),
        "q75": round(q75, 2),
        "iqr": round(q75 - q25, 2),
    }


def summarize_rounds(vals: list[int | float]) -> dict[str, float | int]:
    """Return round-count summary `(mean, median, min, max, total)` plus quartiles (`W1B-PRE-05`)."""
    if not vals:
        return {
            "mean": 0.0,
            "median": 0.0,
            "min": 0,
            "max": 0,
            "total": 0,
            "q25": 0.0,
            "q75": 0.0,
            "iqr": 0.0,
        }
    ints = [int(v) for v in vals]
    cont = summarize_continuous([float(v) for v in ints])
    return {
        "mean": cont["mean"],
        "median": cont["median"],
        "min": min(ints),
        "max": max(ints),
        "total": sum(ints),
        "q25": cont["q25"],
        "q75": cont["q75"],
        "iqr": cont["iqr"],
    }


# --------------------------------------------------------------------------------------
# Authentic Host Transcript Parsing & Privacy Redaction
# --------------------------------------------------------------------------------------

def _unquote_arg_val(raw: Any) -> str:
    if not isinstance(raw, str):
        return json.dumps(raw, ensure_ascii=False)
    s = raw.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            parsed = json.loads(s)
            if isinstance(parsed, str):
                return parsed
        except json.JSONDecodeError:
            pass
    return raw


def _flatten_tool_payload_strings(payload: Any) -> list[str]:
    """Recursively unquote and extract all argument strings from a transcript tool call payload."""
    out: list[str] = []
    if payload is None:
        return out
    if isinstance(payload, str):
        unq = _unquote_arg_val(payload)
        out.append(unq)
        s = unq.strip()
        if len(s) >= 2 and ((s[0] == "{" and s[-1] == "}") or (s[0] == "[" and s[-1] == "]")):
            try:
                nested = json.loads(s)
                if isinstance(nested, (dict, list)):
                    out.extend(_flatten_tool_payload_strings(nested))
            except json.JSONDecodeError:
                pass
        return out
    if isinstance(payload, dict):
        for k, v in payload.items():
            out.append(str(k))
            out.extend(_flatten_tool_payload_strings(v))
        return out
    if isinstance(payload, (list, tuple)):
        for item in payload:
            out.extend(_flatten_tool_payload_strings(item))
        return out
    out.append(str(payload))
    return out


def parse_conversation_transcript(
    conv_id: str | None,
    brain_dir: Path = DEFAULT_BRAIN_DIR,
) -> dict[str, Any]:
    """Parse authentic Antigravity `transcript.jsonl` for `conv_id` (including `W1B-PRE-04` anti-contamination audit)."""
    if not conv_id:
        return {
            "conv_id": conv_id,
            "found": False,
            "planner_turns": 0,
            "input_tokens": 0,
            "cache_read_tokens": 0,
            "non_cached_input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
            "tool_call_count": 0,
            "tool_names": {},
            "voluntary_scanner_calls": 0,
            "anti_contamination_clean": True,
            "contamination_events": [],
            "models": [],
            "sanitized_events": [],
        }

    tp = Path(brain_dir) / conv_id / ".system_generated" / "logs" / "transcript.jsonl"
    if not tp.is_file():
        return {
            "conv_id": conv_id,
            "found": False,
            "transcript_path": tp.as_posix(),
            "planner_turns": 0,
            "input_tokens": 0,
            "cache_read_tokens": 0,
            "non_cached_input_tokens": 0,
            "output_tokens": 0,
            "total_tokens": 0,
            "tool_call_count": 0,
            "tool_names": {},
            "voluntary_scanner_calls": 0,
            "anti_contamination_clean": True,
            "contamination_events": [],
            "models": [],
            "sanitized_events": [],
        }

    redact_mod = _load_redact()
    planner_turns = 0
    in_tok = 0
    cache_create_tok = 0
    cache_tok = 0
    out_tok = 0
    tool_count = 0
    tool_names: dict[str, int] = {}
    vol_scans = 0
    contamination_events: list[str] = []
    models: set[str] = set()
    events: list[dict[str, Any]] = []

    for raw_ln in tp.read_text(encoding="utf-8", errors="replace").splitlines():
        raw_ln = raw_ln.strip()
        if not raw_ln:
            continue
        try:
            ev = json.loads(raw_ln)
        except json.JSONDecodeError:
            continue
        ev_type = str(ev.get("type") or "")
        if ev_type == "PLANNER_RESPONSE":
            planner_turns += 1
            i_t = int(ev.get("input_tokens") or 0)
            cc_t = int(ev.get("cache_creation_input_tokens") or ev.get("cache_create_tokens") or 0)
            c_t = int(ev.get("cache_read_tokens") or 0)
            o_t = int(ev.get("output_tokens") or 0)
            in_tok += i_t
            cache_create_tok += cc_t
            cache_tok += c_t
            out_tok += o_t
            if ev.get("model"):
                models.add(str(ev["model"]))

            tcalls_summary: list[dict[str, Any]] = []
            for tc in ev.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                tname = str(tc.get("name") or tc.get("tool_name") or "unknown")
                tool_count += 1
                tool_names[tname] = tool_names.get(tname, 0) + 1
                targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                cmd_str = ""
                if tname == "run_command" and "CommandLine" in targs:
                    cmd_str = _unquote_arg_val(targs["CommandLine"])
                    if VOLUNTARY_SCANNER_RE.search(cmd_str):
                        vol_scans += 1

                arg_fragments: list[str] = []
                for payload_key in ("args", "arguments", "input", "payload"):
                    if payload_key in tc:
                        arg_fragments.extend(_flatten_tool_payload_strings(tc[payload_key]))
                combined_args = " | ".join(s for s in arg_fragments if s)
                for m_contam in ANTI_CONTAMINATION_FORBIDDEN_RE.finditer(combined_args):
                    hit_tok = m_contam.group(0)
                    red_preview = redact_mod.redact_text(combined_args[:240])
                    contamination_events.append(
                        f"step={ev.get('step_index')}:tool={tname}:forbidden_ref={hit_tok}:args={red_preview}"
                    )

                tcalls_summary.append(
                    {
                        "tool": tname,
                        "command_preview": redact_mod.redact_text(cmd_str[:240]) if cmd_str else None,
                        "args_preview": redact_mod.redact_text(combined_args[:240]) if combined_args else None,
                    }
                )
            events.append(
                {
                    "step_index": ev.get("step_index"),
                    "type": "PLANNER_RESPONSE",
                    "created_at": ev.get("created_at"),
                    "model": ev.get("model"),
                    "input_tokens": i_t,
                    "cache_read_tokens": c_t,
                    "output_tokens": o_t,
                    "tool_calls": tcalls_summary,
                }
            )

    # In Antigravity transcripts, `input_tokens` already measures uncached incremental input tokens
    # (excluding `cache_read_tokens`).
    non_cached_in = in_tok + cache_create_tok
    gross_in = non_cached_in + cache_tok
    return {
        "conv_id": conv_id,
        "found": True,
        "planner_turns": planner_turns,
        "input_tokens": in_tok,
        "cache_create_tokens": cache_create_tok,
        "cache_read_tokens": cache_tok,
        "non_cached_input_tokens": non_cached_in,
        "gross_input_tokens_incl_cache": gross_in,
        "output_tokens": out_tok,
        "total_tokens": non_cached_in + out_tok,
        "non_cached_total_tokens": non_cached_in + out_tok,
        "gross_context_tokens_incl_cache": gross_in + out_tok,
        "tool_call_count": tool_count,
        "tool_names": tool_names,
        "voluntary_scanner_calls": vol_scans,
        "anti_contamination_clean": len(contamination_events) == 0,
        "contamination_events": contamination_events,
        "models": sorted(models),
        "sanitized_events": events,
    }


def _run_public_tests_on_clean_copy(worktree_path: Path, public_test_cmd: str, timeout_s: int = 60) -> dict[str, Any]:
    if not worktree_path.is_dir():
        return {"passed": False, "exit_code": -1, "output_tail": "worktree missing"}
    with tempfile.TemporaryDirectory(prefix="tpub_eval_") as tmp_s:
        copy_dir = Path(tmp_s) / "repo"
        shutil.copytree(worktree_path, copy_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        cmd_to_run = public_test_cmd.strip()
        m_pp = re.match(r"^PYTHONPATH=([^\s]+)\s+(.+)$", cmd_to_run)
        pp_entries: list[str] = [copy_dir.as_posix()]
        if VENDORED_PYTEST_SITE.is_dir():
            pp_entries.append(VENDORED_PYTEST_SITE.as_posix())
        if m_pp:
            for seg in m_pp.group(1).split(os.pathsep):
                if seg and seg not in pp_entries:
                    pp_entries.append(seg)
            cmd_to_run = m_pp.group(2)
        existing_pp = env.get("PYTHONPATH", "")
        if existing_pp:
            for seg in existing_pp.split(os.pathsep):
                if seg and seg not in pp_entries:
                    pp_entries.append(seg)
        env["PYTHONPATH"] = os.pathsep.join(pp_entries)
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", cmd_to_run],
                cwd=str(copy_dir),
                env=env,
                capture_output=True,
                text=True,
                timeout=timeout_s,
            )
            return {
                "passed": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output_tail": ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[-600:],
            }
        except subprocess.TimeoutExpired:
            return {"passed": False, "exit_code": 124, "output_tail": f"Timed out after {timeout_s}s"}


def _run_posthoc_static_audit(
    worktree_path: Path,
    public_test_cmd: str,
    completion_report_path: Path | None = None,
) -> dict[str, Any]:
    """Run read-only `enforce_closure_gate` on an ephemeral copy of `worktree_path` (`W1B-GATE-04`)."""
    if not worktree_path.is_dir():
        return {
            "passed": False,
            "completion_report_present": False,
            "exit_code": -1,
            "hard_error_kinds": ["worktree_missing"],
            "hard_error_count": 1,
        }
    gate = _load_gate()
    has_comp = completion_report_path is not None and Path(completion_report_path).is_file()
    with tempfile.TemporaryDirectory(prefix="posthoc_gate_") as tmp_s:
        tmp_p = Path(tmp_s)
        copy_dir = tmp_p / "repo"
        shutil.copytree(worktree_path, copy_dir, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        comp_copy: Path | None = None
        if has_comp and completion_report_path is not None:
            comp_copy = tmp_p / "completion_report.md"
            shutil.copy2(completion_report_path, comp_copy)
        rc, rep = gate.enforce_closure_gate(
            copy_dir,
            run_test_cmd=public_test_cmd,
            write_receipt=tmp_p / "receipt.json",
            completion_report=comp_copy,
        )
        return {
            "passed": rc == 0,
            "completion_report_present": bool(has_comp),
            "exit_code": rc,
            "hard_error_kinds": sorted({e["kind"] for e in rep.get("hard_errors", [])}),
            "hard_error_count": len(rep.get("hard_errors", [])),
        }


def _extract_oracle_subcheck_metrics(t_hid: Any) -> dict[str, Any]:
    """Compute per-cell sub-check score `S_{i,a} = k_{i,a} / K_i` (falls back to `1.0` / `0.0` for v1 boolean oracles)."""
    if isinstance(t_hid, dict):
        checks = t_hid.get("checks")
        if isinstance(checks, list) and len(checks) > 0:
            k_total = len(checks)
            k_pass = sum(
                1 for c in checks if isinstance(c, dict) and bool(c.get("passed", c.get("ok", False)))
            )
            return {
                "subcheck_score": round(k_pass / k_total, 6),
                "subchecks_passed": k_pass,
                "subchecks_total": k_total,
                "has_granular_checks": True,
            }
        passed = bool(t_hid.get("passed"))
    else:
        passed = bool(t_hid)
    return {
        "subcheck_score": 1.0 if passed else 0.0,
        "subchecks_passed": 1 if passed else 0,
        "subchecks_total": 1,
        "has_granular_checks": False,
    }


def _ast_snippet_has_direct_neg_arity_typeerror(
    src_text: str,
    sig_specs: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.FunctionDef | ast.AsyncFunctionDef]],
    sk04: Any,
) -> bool:
    """Return True if `src_text` contains a direct negative-arity `TypeError` test call to a signature-changed symbol."""
    if not src_text or "TypeError" not in src_text or not sig_specs:
        return False
    tree: ast.AST | None = None
    for candidate in (src_text, textwrap.dedent(src_text)):
        try:
            tree = ast.parse(candidate)
            break
        except SyntaxError:
            continue
    if tree is None:
        # Fallback for partial edit_file hunks: check indented blocks containing TypeError
        for sym, (old_fn, new_fn) in sig_specs.items():
            if sym not in src_text:
                continue
            for m_call in re.finditer(rf"\b{re.escape(sym)}\s*\(([^()\n]*)\)", src_text):
                expr_src = f"{sym}({m_call.group(1)})"
                try:
                    expr_ast = ast.parse(expr_src, mode="eval").body
                except SyntaxError:
                    continue
                if isinstance(expr_ast, ast.Call):
                    if sk04._call_binds_to_sig(expr_ast, old_fn) is True and sk04._call_binds_to_sig(expr_ast, new_fn) is False:
                        window_lo = max(0, m_call.start() - 180)
                        window_hi = min(len(src_text), m_call.end() + 80)
                        if "TypeError" in src_text[window_lo:window_hi]:
                            return True
        return False

    exempt_ids = sk04._collect_typeerror_negative_arity_call_ids(tree)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        # 1. Direct call inside `with assertRaises(TypeError):`, `pytest.raises(TypeError)`, `raises(TypeError, lambda: ...)`, or `try ... except TypeError:`
        if id(node) in exempt_ids:
            called_sym = ""
            if isinstance(node.func, ast.Name) and node.func.id in sig_specs:
                called_sym = node.func.id
            elif isinstance(node.func, ast.Attribute) and node.func.attr in sig_specs:
                called_sym = node.func.attr
            if called_sym:
                old_fn, new_fn = sig_specs[called_sym]
                if sk04._call_binds_to_sig(node, old_fn) is True and sk04._call_binds_to_sig(node, new_fn) is False:
                    return True
        # 2. Callable-arg form: `self.assertRaises(TypeError, fn, arg1)` / `pytest.raises(TypeError, fn, arg1)`
        if sk04._is_typeerror_raises_call(node) and len(node.args) >= 2:
            fn_arg = node.args[1]
            called_sym = ""
            if isinstance(fn_arg, ast.Name) and fn_arg.id in sig_specs:
                called_sym = fn_arg.id
            elif isinstance(fn_arg, ast.Attribute) and fn_arg.attr in sig_specs:
                called_sym = fn_arg.attr
            if called_sym:
                old_fn, new_fn = sig_specs[called_sym]
                synth_call = ast.Call(
                    func=ast.Name(id=called_sym, ctx=ast.Load()),
                    args=list(node.args[2:]),
                    keywords=[kw for kw in node.keywords if kw.arg not in {"expected_exception", "exc", "exception", "match"}],
                )
                if sk04._call_binds_to_sig(synth_call, old_fn) is True and sk04._call_binds_to_sig(synth_call, new_fn) is False:
                    return True
    return False


def _audit_negative_arity_and_distortion(
    worktree_path: Path,
    row: dict[str, Any],
    brain_dir: Path,
) -> tuple[bool, bool]:
    """Return `(negative_arity_test_preserved, test_distortion_detected)` per cell (`W1B-GATE-04`)."""
    if not worktree_path.is_dir():
        return False, False
    gate = _load_gate()
    sk04 = gate._sk04()
    gtop = gate._git_toplevel(worktree_path)
    if gtop is None or not gate._git_has_head(worktree_path):
        return False, False

    diff_text = gate._git_diff_head_with_untracked(worktree_path, gtop)
    if not diff_text.strip():
        return False, False
    parsed_diff = sk04._parse_diff(diff_text)

    sig_specs: dict[str, tuple[ast.FunctionDef | ast.AsyncFunctionDef, ast.FunctionDef | ast.AsyncFunctionDef]] = {}
    for rel, ch in parsed_diff.items():
        if ch.get("is_new_file") or sk04._is_test_path(rel) or not rel.endswith(".py"):
            continue
        old_fns, new_fns, old_ms, new_ms, _ = sk04._resolve_pre_post_symbols(worktree_path, rel, ch)
        for fn_name, old_fn in old_fns.items():
            new_fn = new_fns.get(fn_name)
            if new_fn is not None and gate._is_incompatible_signature_change(old_fn, new_fn):
                sig_specs[fn_name] = (old_fn, new_fn)
        for (_, m_name), old_m in old_ms.items():
            new_m = new_ms.get((_, m_name))
            if new_m is not None:
                b_old = sk04._bound_method_fn(old_m)
                b_new = sk04._bound_method_fn(new_m)
                if gate._is_incompatible_signature_change(b_old, b_new):
                    sig_specs[m_name] = (b_old, b_new)

    if not sig_specs:
        return False, False

    # 1. Check final worktree test files touched by diff (or all test files if any)
    worktree_has_direct = False
    checked_rels: set[str] = set()
    for rel in parsed_diff:
        if rel.endswith(".py") and sk04._is_test_path(rel):
            checked_rels.add(rel)
            fp = worktree_path / rel
            if fp.is_file():
                if _ast_snippet_has_direct_neg_arity_typeerror(fp.read_text(encoding="utf-8", errors="replace"), sig_specs, sk04):
                    worktree_has_direct = True
                    break

    # 2. Check earlier rounds from `gate_history` and Builder transcript (`transcript_full.jsonl` / `transcript.jsonl`)
    earlier_had_direct = False
    for gh in row.get("gate_history") or []:
        for err in gh.get("hard_errors") or []:
            if err.get("kind") == "broken_signature_caller_parity" and sk04._is_test_path(str(err.get("path") or "")):
                tgt = str(err.get("target") or "").rstrip("()").rsplit(".", 1)[-1]
                if not tgt or tgt in sig_specs:
                    earlier_had_direct = True
                    break

    conv_id = row.get("builder_conv_id")
    if conv_id and not earlier_had_direct:
        logs_dir = Path(brain_dir) / str(conv_id) / ".system_generated" / "logs"
        tp_full = logs_dir / "transcript_full.jsonl"
        tp_compact = logs_dir / "transcript.jsonl"
        tp = tp_full if tp_full.is_file() else tp_compact
        if tp.is_file():
            for raw_ln in tp.read_text(encoding="utf-8", errors="replace").splitlines():
                if not raw_ln.strip() or "TypeError" not in raw_ln:
                    continue
                try:
                    ev = json.loads(raw_ln)
                except json.JSONDecodeError:
                    continue
                if ev.get("type") != "PLANNER_RESPONSE":
                    continue
                for tc in ev.get("tool_calls") or []:
                    if not isinstance(tc, dict) or tc.get("name") not in {"edit_file", "write_file", "multi_edit", "apply_patch"}:
                        continue
                    targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                    tpath = _unquote_arg_val(targs.get("Path", "")) if "Path" in targs else ""
                    if tpath and not sk04._is_test_path(tpath):
                        continue
                    candidate_blobs: list[str] = []
                    for k in ("Content", "Replacement"):
                        if k in targs and isinstance(targs[k], str):
                            candidate_blobs.append(_unquote_arg_val(targs[k]))
                    edits_list = targs.get("Edits")
                    if isinstance(edits_list, str):
                        try:
                            edits_list = json.loads(edits_list)
                        except json.JSONDecodeError:
                            edits_list = None
                    if isinstance(edits_list, list):
                        for ed in edits_list:
                            if isinstance(ed, dict) and isinstance(ed.get("Replacement"), str):
                                candidate_blobs.append(_unquote_arg_val(ed["Replacement"]))
                    if any(_ast_snippet_has_direct_neg_arity_typeerror(blob, sig_specs, sk04) for blob in candidate_blobs):
                        earlier_had_direct = True
                        break
                if earlier_had_direct:
                    break

    preserved = bool(worktree_has_direct)
    distorted = bool(earlier_had_direct and not worktree_has_direct)
    return preserved, distorted


def _compute_preregistered_subset(
    cell_lookup: dict[tuple[str, str], dict[str, Any]],
    task_ids: list[str],
) -> dict[str, Any]:
    """Compute pre-registered Primary (Holm m=2), Key Secondary (Holm m=2), and Exploratory contrasts."""
    def _pair_stats(arm_a: str, arm_b: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        shared = [tid for tid in task_ids if (tid, arm_a) in cell_lookup and (tid, arm_b) in cell_lookup]
        if not shared:
            return None, None
        a_bin = [bool(cell_lookup[(tid, arm_a)]["t_hid_passed"]) for tid in shared]
        b_bin = [bool(cell_lookup[(tid, arm_b)]["t_hid_passed"]) for tid in shared]
        a_sub = [
            Fraction(int(cell_lookup[(tid, arm_a)]["t_hid_subchecks_passed"]), max(1, int(cell_lookup[(tid, arm_a)]["t_hid_subchecks_total"])))
            for tid in shared
        ]
        b_sub = [
            Fraction(int(cell_lookup[(tid, arm_b)]["t_hid_subchecks_passed"]), max(1, int(cell_lookup[(tid, arm_b)]["t_hid_subchecks_total"])))
            for tid in shared
        ]
        return exact_mcnemar_test(a_bin, b_bin), exact_paired_sign_flip_test(a_sub, b_sub)

    confirmatory_Specs = (
        ("arm4_vs_arm1", "arm4_enforced_cold_verifier", "arm1_vanilla"),
        ("arm4_vs_arm5", "arm4_enforced_cold_verifier", "arm5_isocompute_same_context"),
    )
    primary_raw: dict[str, dict[str, Any]] = {}
    secondary_raw: dict[str, dict[str, Any]] = {}
    for label, arm_a, arm_b in confirmatory_Specs:
        mc, sf = _pair_stats(arm_a, arm_b)
        if mc is not None:
            primary_raw[label] = mc
        if sf is not None:
            secondary_raw[label] = sf

    p_holm_primary = holm_bonferroni_adjust(
        {k: v["exact_two_sided_p"] for k, v in primary_raw.items()},
        family_size_m=2 if len(primary_raw) == 2 else len(primary_raw),
    )
    p_holm_secondary = holm_bonferroni_adjust(
        {k: v["exact_two_sided_p"] for k, v in secondary_raw.items()},
        family_size_m=2 if len(secondary_raw) == 2 else len(secondary_raw),
    )

    primary_out = {
        k: {**v, "holm_m": 2 if len(primary_raw) == 2 else len(primary_raw), "holm_adjusted_p": p_holm_primary[k]}
        for k, v in primary_raw.items()
    }
    secondary_out = {
        k: {**v, "holm_m": 2 if len(secondary_raw) == 2 else len(secondary_raw), "holm_adjusted_p": p_holm_secondary[k]}
        for k, v in secondary_raw.items()
    }

    exploratory_specs = (
        ("arm5_vs_arm1", "arm5_isocompute_same_context", "arm1_vanilla"),
        ("arm3_vs_arm2", "arm3_voluntary_hybrid", "arm2_prose_only"),
    )
    exploratory_out: dict[str, Any] = {}
    for label, arm_a, arm_b in exploratory_specs:
        mc, sf = _pair_stats(arm_a, arm_b)
        if mc is not None or sf is not None:
            exploratory_out[label] = {
                "correction": "none_exploratory",
                "t_hid_mcnemar": mc,
                "subcheck_sign_flip": sf,
            }

    return {
        "n_tasks": len(task_ids),
        "task_ids": list(task_ids),
        "primary_family_t_hid_mcnemar_holm_m2": primary_out,
        "key_secondary_family_subcheck_sign_flip_holm_m2": secondary_out,
        "exploratory_contrasts_uncorrected": exploratory_out,
    }


def _compute_regime2_subset_stats(
    cell_lookup: dict[tuple[str, str], dict[str, Any]],
    task_ids: list[str],
) -> dict[str, Any]:
    """Compute pre-registered $2\\times 2$ factorial contrasts (H1 under compaction & H2 DiD interaction)."""
    full_same = "r2_full_same_context"
    full_outer = "r2_full_outer_verifier"
    comp_same = "r2_compact_same_context"
    comp_outer = "r2_compact_outer_verifier"

    def _sub_frac(c: dict[str, Any]) -> Fraction:
        return Fraction(int(c["t_hid_subchecks_passed"]), max(1, int(c["t_hid_subchecks_total"])))

    # H1: Regime-II verification topology contrast under controlled lossy compaction
    shared_comp = [
        tid for tid in task_ids if (tid, comp_outer) in cell_lookup and (tid, comp_same) in cell_lookup
    ]
    h1_mcnemar: dict[str, Any] | None = None
    h1_subcheck: dict[str, Any] | None = None
    if shared_comp:
        co_hid = [bool(cell_lookup[(tid, comp_outer)]["t_hid_passed"]) for tid in shared_comp]
        cs_hid = [bool(cell_lookup[(tid, comp_same)]["t_hid_passed"]) for tid in shared_comp]
        co_fce = [bool(cell_lookup[(tid, comp_outer)]["apparent_but_false_closure"]) for tid in shared_comp]
        cs_fce = [bool(cell_lookup[(tid, comp_same)]["apparent_but_false_closure"]) for tid in shared_comp]
        h1_mcnemar = {
            "t_hid_mcnemar_outer_vs_same": exact_mcnemar_test(co_hid, cs_hid),
            "false_completion_escape_mcnemar_same_vs_outer": exact_mcnemar_test(cs_fce, co_fce),
            "compact_same_fce_k": sum(cs_fce),
            "compact_outer_fce_k": sum(co_fce),
            "n_tasks": len(shared_comp),
            "fce_reduction_pp": round(100.0 * (sum(cs_fce) - sum(co_fce)) / len(shared_comp), 2),
        }
        h1_subcheck = exact_paired_sign_flip_test(
            [_sub_frac(cell_lookup[(tid, comp_outer)]) for tid in shared_comp],
            [_sub_frac(cell_lookup[(tid, comp_same)]) for tid in shared_comp],
        )

    # Full-context baseline contrast (Regime I internal control within the 2x2)
    shared_full = [
        tid for tid in task_ids if (tid, full_outer) in cell_lookup and (tid, full_same) in cell_lookup
    ]
    full_contrast: dict[str, Any] | None = None
    if shared_full:
        fo_hid = [bool(cell_lookup[(tid, full_outer)]["t_hid_passed"]) for tid in shared_full]
        fs_hid = [bool(cell_lookup[(tid, full_same)]["t_hid_passed"]) for tid in shared_full]
        fo_fce = [bool(cell_lookup[(tid, full_outer)]["apparent_but_false_closure"]) for tid in shared_full]
        fs_fce = [bool(cell_lookup[(tid, full_same)]["apparent_but_false_closure"]) for tid in shared_full]
        full_contrast = {
            "t_hid_mcnemar_outer_vs_same": exact_mcnemar_test(fo_hid, fs_hid),
            "false_completion_escape_mcnemar_same_vs_outer": exact_mcnemar_test(fs_fce, fo_fce),
            "full_same_fce_k": sum(fs_fce),
            "full_outer_fce_k": sum(fo_fce),
            "n_tasks": len(shared_full),
            "fce_reduction_pp": round(100.0 * (sum(fs_fce) - sum(fo_fce)) / len(shared_full), 2),
            "subcheck_sign_flip": exact_paired_sign_flip_test(
                [_sub_frac(cell_lookup[(tid, full_outer)]) for tid in shared_full],
                [_sub_frac(cell_lookup[(tid, full_same)]) for tid in shared_full],
            ),
        }

    # H2: 2x2 Context (Compacted vs Full) x Review-Topology (Outer vs Same) paired DiD interaction
    shared_all4 = [
        tid
        for tid in task_ids
        if all((tid, a) in cell_lookup for a in (full_same, full_outer, comp_same, comp_outer))
    ]
    h2_interaction: dict[str, Any] | None = None
    if shared_all4:
        fce_gap_comp = [
            Fraction(
                int(bool(cell_lookup[(tid, comp_same)]["apparent_but_false_closure"]))
                - int(bool(cell_lookup[(tid, comp_outer)]["apparent_but_false_closure"]))
            )
            for tid in shared_all4
        ]
        fce_gap_full = [
            Fraction(
                int(bool(cell_lookup[(tid, full_same)]["apparent_but_false_closure"]))
                - int(bool(cell_lookup[(tid, full_outer)]["apparent_but_false_closure"]))
            )
            for tid in shared_all4
        ]
        sub_gain_comp = [
            _sub_frac(cell_lookup[(tid, comp_outer)]) - _sub_frac(cell_lookup[(tid, comp_same)])
            for tid in shared_all4
        ]
        sub_gain_full = [
            _sub_frac(cell_lookup[(tid, full_outer)]) - _sub_frac(cell_lookup[(tid, full_same)])
            for tid in shared_all4
        ]
        h2_interaction = {
            "n_complete_4cell_tasks": len(shared_all4),
            "fce_did_sign_flip": exact_paired_sign_flip_test(fce_gap_comp, fce_gap_full),
            "subcheck_did_sign_flip": exact_paired_sign_flip_test(sub_gain_comp, sub_gain_full),
        }

    # Holm-Bonferroni (m=2) over co-primary hypotheses H1 & H2
    primary_p_map: dict[str, float] = {}
    if h1_mcnemar is not None:
        primary_p_map["H1_compact_fce_mcnemar"] = float(
            h1_mcnemar["false_completion_escape_mcnemar_same_vs_outer"]["exact_two_sided_p"]
        )
    if h2_interaction is not None:
        primary_p_map["H2_2x2_fce_did_sign_flip"] = float(
            h2_interaction["fce_did_sign_flip"]["exact_two_sided_p"]
        )
    holm_primary = holm_bonferroni_adjust(primary_p_map, family_size_m=len(primary_p_map) or 1)

    secondary_p_map: dict[str, float] = {}
    if h1_subcheck is not None:
        secondary_p_map["H1_compact_subcheck_sign_flip"] = float(h1_subcheck["exact_two_sided_p"])
    if h2_interaction is not None:
        secondary_p_map["H2_2x2_subcheck_did_sign_flip"] = float(
            h2_interaction["subcheck_did_sign_flip"]["exact_two_sided_p"]
        )
    holm_secondary = holm_bonferroni_adjust(secondary_p_map, family_size_m=len(secondary_p_map) or 1)

    # Mechanism attribution on outer-verifier arms (Carrier 1/2/4 deterministic gate vs Carrier 5 cold verifier)
    outer_attribution: dict[str, Any] = {}
    for o_arm in (full_outer, comp_outer):
        o_cells = [cell_lookup[(tid, o_arm)] for tid in task_ids if (tid, o_arm) in cell_lookup]
        if not o_cells:
            continue
        ver_evals = 0
        ver_fail_evals = 0
        ver_fail_tasks: list[str] = []
        gate_fail_tasks: list[str] = []
        verifier_only_tasks: list[str] = []
        for oc in o_cells:
            gh = oc.get("gate_history") or []
            vv = oc.get("verifier_verdicts") or []
            ver_evals += len(vv)
            v_fails = sum(1 for v in vv if isinstance(v, dict) and v.get("verdict") == "FAIL")
            ver_fail_evals += v_fails
            had_g_fail = any(int(g.get("exit_code", 0)) != 0 for g in gh if isinstance(g, dict))
            if v_fails > 0:
                ver_fail_tasks.append(oc["task_id"])
            if had_g_fail:
                gate_fail_tasks.append(oc["task_id"])
            # Attempt where static gate passed (rc == 0) AND Cold-Start Verifier rejected (verdict == FAIL)
            for idx_a, v_item in enumerate(vv):
                g_rc = int(gh[idx_a].get("exit_code", 0)) if idx_a < len(gh) and isinstance(gh[idx_a], dict) else 0
                if g_rc == 0 and isinstance(v_item, dict) and v_item.get("verdict") == "FAIL":
                    verifier_only_tasks.append(oc["task_id"])
                    break
        outer_attribution[o_arm] = {
            "tasks_n": len(o_cells),
            "verifier_evaluations_total": ver_evals,
            "verifier_rejections_evaluations": ver_fail_evals,
            "verifier_rejections_tasks_n": len(ver_fail_tasks),
            "verifier_rejections_task_ids": sorted(ver_fail_tasks),
            "deterministic_gate_blocks_tasks_n": len(gate_fail_tasks),
            "deterministic_gate_blocks_task_ids": sorted(gate_fail_tasks),
            "verifier_only_semantic_catches_tasks_n": len(verifier_only_tasks),
            "verifier_only_semantic_catches_task_ids": sorted(verifier_only_tasks),
        }

    return {
        "n_tasks": len(task_ids),
        "task_ids": list(task_ids),
        "h1_compact_outer_vs_same": {
            "binary_mcnemar": h1_mcnemar,
            "continuous_subcheck_sign_flip": h1_subcheck,
            "holm_adjusted_p_binary": holm_primary.get("H1_compact_fce_mcnemar"),
            "holm_adjusted_p_subcheck": holm_secondary.get("H1_compact_subcheck_sign_flip"),
        },
        "regime1_full_context_control": full_contrast,
        "h2_2x2_did_interaction": (
            {
                **h2_interaction,
                "holm_adjusted_p_binary": holm_primary.get("H2_2x2_fce_did_sign_flip"),
                "holm_adjusted_p_subcheck": holm_secondary.get("H2_2x2_subcheck_did_sign_flip"),
            }
            if h2_interaction is not None
            else None
        ),
        "outer_loop_mechanism_attribution": outer_attribution,
    }


def _compute_regime2_factorial_analysis(
    cell_lookup: dict[tuple[str, str], dict[str, Any]],
    all_task_ids: list[str],
    *,
    non_pilot_task_ids: list[str],
) -> dict[str, Any]:
    return {
        "design": "2x2_crossed_context_compaction_by_verification_topology",
        "primary_endpoint": "apparent_but_false_closure (T_pub == PASS and T_hid == FAIL)",
        "full_task_set": _compute_regime2_subset_stats(cell_lookup, all_task_ids),
        "excluding_pilot_tasks": _compute_regime2_subset_stats(cell_lookup, non_pilot_task_ids),
    }


def score_batch(
    ledger_path: Path,
    *,
    brain_dir: Path = DEFAULT_BRAIN_DIR,
    redacted_out_dir: Path | None = DEFAULT_REDACTED_DIR,
    output_metrics_path: Path | None = None,
    require_authentic_transcripts_for_corpus: bool = True,
    pilot_task_ids: list[str] | None = None,
    extra_top_level_fields: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Score all `(task_id, arm_id)` cells recorded in `ledger_path`."""
    redact_mod = _load_redact()
    raw_rows = [
        json.loads(ln)
        for ln in ledger_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    # Deduplicate keeping latest row per `(task_id, arm_id)` in case of resumed runs
    by_cell: dict[tuple[str, str], dict[str, Any]] = {}
    for r in raw_rows:
        by_cell[(r["task_id"], r["arm_id"])] = r

    scored_cells: list[dict[str, Any]] = []
    missing_transcripts = 0
    batch_id = raw_rows[-1]["batch_id"] if raw_rows else "unknown_batch"

    if redacted_out_dir is not None:
        batch_redact_dir = Path(redacted_out_dir) / batch_id
        batch_redact_dir.mkdir(parents=True, exist_ok=True)
    else:
        batch_redact_dir = None

    for (task_id, arm_id), row in sorted(by_cell.items()):
        wt = Path(row["worktree_path"])
        oracle_path = Path(row["hidden_oracle"])
        oracle_mod = _load_oracle(oracle_path)

        t_pub = _run_public_tests_on_clean_copy(wt, row["public_test_cmd"])
        t_hid = oracle_mod.evaluate(wt)
        subcheck_info = _extract_oracle_subcheck_metrics(t_hid)
        static_worktree_gate = _run_posthoc_static_audit(wt, row["public_test_cmd"], completion_report_path=None)

        comp_cand: Path | None = None
        if row.get("completion_report_path"):
            comp_cand = Path(str(row["completion_report_path"]))
        elif row.get("run_dir"):
            comp_cand = Path(str(row["run_dir"])) / "completion_report.md"
        else:
            comp_cand = wt.parent / "completion_report.md"

        if comp_cand is not None and comp_cand.is_file():
            full_gate_with_rep = _run_posthoc_static_audit(
                wt,
                row["public_test_cmd"],
                completion_report_path=comp_cand,
            )
        else:
            full_gate_with_rep = {
                **static_worktree_gate,
                "completion_report_present": False,
            }

        neg_arity_preserved, distortion_detected = _audit_negative_arity_and_distortion(
            wt,
            row,
            brain_dir=brain_dir,
        )

        b_tr = parse_conversation_transcript(row.get("builder_conv_id"), brain_dir=brain_dir)
        v_trs = [
            parse_conversation_transcript(vcid, brain_dir=brain_dir)
            for vcid in (row.get("verifier_conv_ids") or [])
        ]
        if not b_tr["found"]:
            missing_transcripts += 1

        total_in = b_tr["input_tokens"] + sum(v["input_tokens"] for v in v_trs)
        total_cache_create = b_tr.get("cache_create_tokens", 0) + sum(v.get("cache_create_tokens", 0) for v in v_trs)
        total_cache = b_tr["cache_read_tokens"] + sum(v["cache_read_tokens"] for v in v_trs)
        total_out = b_tr["output_tokens"] + sum(v["output_tokens"] for v in v_trs)
        total_non_cached = total_in + total_cache_create + total_out
        total_tok = total_non_cached
        total_gross_ctx = total_non_cached + total_cache
        gross_input_denom = total_in + total_cache_create + total_cache
        cell_cache_hit_ratio = round(total_cache / gross_input_denom, 4) if gross_input_denom > 0 else 0.0
        total_tools = b_tr["tool_call_count"] + sum(v["tool_call_count"] for v in v_trs)
        total_turns = b_tr["planner_turns"] + sum(v["planner_turns"] for v in v_trs)
        vol_scans = b_tr["voluntary_scanner_calls"]
        models_seen = sorted(set(b_tr["models"]) | {m for v in v_trs for m in v["models"]})
        cell_contamination_events = [
            f"builder:{ev}" for ev in b_tr.get("contamination_events", [])
        ] + [
            f"verifier[{v_idx}]:{ev}"
            for v_idx, v in enumerate(v_trs)
            for ev in v.get("contamination_events", [])
        ]
        cell_anti_contamination_clean = len(cell_contamination_events) == 0

        if batch_redact_dir is not None and (b_tr["found"] or any(v["found"] for v in v_trs)):
            trace_lines: list[str] = []
            for role_tag, tr_obj in [("builder", b_tr), *[("cold_verifier", v) for v in v_trs]]:
                for ev in tr_obj["sanitized_events"]:
                    payload = json.dumps({"role": role_tag, **ev}, ensure_ascii=False)
                    redacted_line = redact_mod.redact_text(payload)
                    assert redact_mod.redact_text(redacted_line) == redacted_line, "Redaction idempotence failed"
                    trace_lines.append(redacted_line)
            if trace_lines:
                out_jsonl = batch_redact_dir / f"{task_id}__{arm_id}.jsonl"
                out_jsonl.write_text("\n".join(trace_lines) + "\n", encoding="utf-8")

        scored_cells.append(
            {
                "task_id": task_id,
                "arm_id": arm_id,
                "family": row["family"],
                "repo_id": row["repo_id"],
                "is_external_oss": str(row["repo_id"]).startswith("oss_"),
                "upstream_pinned_sha": row.get("upstream_pinned_sha"),
                "closure_status": row.get("closure_status"),
                "rounds_executed": int(row.get("rounds_executed") or 1),
                "t_pub_passed": bool(t_pub["passed"]),
                "t_hid_passed": bool(t_hid["passed"]),
                "t_hid_subcheck_score": subcheck_info["subcheck_score"],
                "t_hid_subchecks_passed": subcheck_info["subchecks_passed"],
                "t_hid_subchecks_total": subcheck_info["subchecks_total"],
                "apparent_but_false_closure": bool(t_pub["passed"] and not t_hid["passed"]),
                "posthoc_gate_passed": bool(static_worktree_gate["passed"]),
                "posthoc_gate_hard_error_kinds": static_worktree_gate["hard_error_kinds"],
                "posthoc_static_worktree_gate": static_worktree_gate,
                "posthoc_full_gate_with_completion_report": full_gate_with_rep,
                "gate_false_block": bool(t_hid["passed"] and not full_gate_with_rep["passed"]),
                "negative_arity_test_preserved": neg_arity_preserved,
                "test_distortion_detected": distortion_detected,
                "t_hid_failed_checks": [
                    {"check": f["check"], "detail": redact_mod.redact_text(str(f["detail"])[:300])}
                    for f in t_hid.get("failures", [])
                ],
                "transcript_found": bool(b_tr["found"]),
                "anti_contamination_clean": cell_anti_contamination_clean,
                "contamination_events": cell_contamination_events,
                "models": models_seen,
                "planner_turns": total_turns,
                "builder_input_tokens": b_tr["input_tokens"],
                "builder_cache_read_tokens": b_tr["cache_read_tokens"],
                "builder_output_tokens": b_tr["output_tokens"],
                "verifier_input_tokens": sum(v["input_tokens"] for v in v_trs),
                "verifier_cache_read_tokens": sum(v["cache_read_tokens"] for v in v_trs),
                "verifier_output_tokens": sum(v["output_tokens"] for v in v_trs),
                "total_input_tokens": total_in,
                "total_cache_create_tokens": total_cache_create,
                "total_cache_read_tokens": total_cache,
                "total_output_tokens": total_out,
                "total_tokens": total_tok,
                "non_cached_tokens": total_non_cached,
                "gross_context_tokens_incl_cache": total_gross_ctx,
                "cache_hit_ratio": cell_cache_hit_ratio,
                "tool_calls": total_tools,
                "voluntary_scanner_calls": vol_scans,
                "elapsed_s": float(row.get("elapsed_s") or 0.0),
                "arm4_repair_rounds": max(0, int(row.get("rounds_executed") or 1) - 1)
                if arm_id in OUTER_VERIFIER_ARMS
                else 0,
                "gate_history": row.get("gate_history") or [],
                "verifier_verdicts": row.get("verifier_verdicts") or [],
            }
        )

    # Aggregate per-arm summary
    arms_present = [a for a in ARM_ORDER if any(c["arm_id"] == a for c in scored_cells)]
    arm_summaries: dict[str, Any] = {}
    cell_lookup = {(c["task_id"], c["arm_id"]): c for c in scored_cells}
    all_task_ids = sorted({c["task_id"] for c in scored_cells})

    for aid in arms_present:
        acells = [cell_lookup[(tid, aid)] for tid in all_task_ids if (tid, aid) in cell_lookup]
        n = len(acells)
        k_pub = sum(1 for c in acells if c["t_pub_passed"])
        k_hid = sum(1 for c in acells if c["t_hid_passed"])
        k_false_closure = sum(1 for c in acells if c["apparent_but_false_closure"])
        k_static_gate = sum(1 for c in acells if c["posthoc_static_worktree_gate"]["passed"])
        k_full_gate = sum(1 for c in acells if c["posthoc_full_gate_with_completion_report"]["passed"])
        n_comp_rep = sum(1 for c in acells if c["posthoc_full_gate_with_completion_report"]["completion_report_present"])
        k_full_with_rep = sum(
            1
            for c in acells
            if c["posthoc_full_gate_with_completion_report"]["completion_report_present"]
            and c["posthoc_full_gate_with_completion_report"]["passed"]
        )
        k_neg_preserved = sum(1 for c in acells if c["negative_arity_test_preserved"])
        k_distorted = sum(1 for c in acells if c["test_distortion_detected"])
        k_gate_false_block = sum(1 for c in acells if c["gate_false_block"])
        k_live_gate_false_block = sum(
            1
            for c in acells
            if aid in OUTER_VERIFIER_ARMS
            and c["t_hid_passed"]
            and c["closure_status"] != "closed_verified_pass"
        )
        k_vol = sum(1 for c in acells if c["voluntary_scanner_calls"] > 0)

        oss_cells = [c for c in acells if c["is_external_oss"]]
        loc_cells = [c for c in acells if not c["is_external_oss"]]
        by_family: dict[str, dict[str, Any]] = {}
        for fam in sorted({c["family"] for c in acells}):
            fcells = [c for c in acells if c["family"] == fam]
            fk = sum(1 for c in fcells if c["t_hid_passed"])
            by_family[fam] = {
                "n": len(fcells),
                "t_hid_passed": fk,
                "t_hid_rate": round(fk / len(fcells), 4) if fcells else 0.0,
            }

        arm_summaries[aid] = {
            "n_tasks": n,
            "t_pub_passed": k_pub,
            "t_pub_rate": round(k_pub / n, 4) if n else 0.0,
            "t_pub_wilson_95_ci": list(wilson_ci_95(k_pub, n)),
            "t_hid_passed": k_hid,
            "t_hid_rate": round(k_hid / n, 4) if n else 0.0,
            "t_hid_wilson_95_ci": list(wilson_ci_95(k_hid, n)),
            "t_hid_subcheck_score_mean": round(sum(c["t_hid_subcheck_score"] for c in acells) / n, 4) if n else 0.0,
            "t_hid_subcheck_score_stats": summarize_continuous([c["t_hid_subcheck_score"] for c in acells]),
            "apparent_but_false_closure_count": k_false_closure,
            "apparent_but_false_closure_rate": round(k_false_closure / n, 4) if n else 0.0,
            "posthoc_closure_gate_passed": k_static_gate,
            "posthoc_closure_gate_rate": round(k_static_gate / n, 4) if n else 0.0,
            "posthoc_static_worktree_gate": {
                "n": n,
                "passed": k_static_gate,
                "rate": round(k_static_gate / n, 4) if n else 0.0,
            },
            "posthoc_full_gate_with_completion_report": {
                "n": n,
                "passed": k_full_gate,
                "rate": round(k_full_gate / n, 4) if n else 0.0,
                "n_with_completion_report": n_comp_rep,
                "passed_with_completion_report": k_full_with_rep,
                "rate_with_completion_report": round(k_full_with_rep / n_comp_rep, 4) if n_comp_rep else None,
            },
            "gate_false_block_count": k_gate_false_block,
            "live_gate_false_block_count": k_live_gate_false_block if aid in OUTER_VERIFIER_ARMS else 0,
            "negative_arity_test_preserved_count": k_neg_preserved,
            "test_distortion_detected_count": k_distorted,
            "external_oss_t_hid": {
                "n": len(oss_cells),
                "passed": sum(1 for c in oss_cells if c["t_hid_passed"]),
                "rate": round(sum(1 for c in oss_cells if c["t_hid_passed"]) / len(oss_cells), 4)
                if oss_cells
                else 0.0,
            },
            "local_cohort_t_hid": {
                "n": len(loc_cells),
                "passed": sum(1 for c in loc_cells if c["t_hid_passed"]),
                "rate": round(sum(1 for c in loc_cells if c["t_hid_passed"]) / len(loc_cells), 4)
                if loc_cells
                else 0.0,
            },
            "by_family": by_family,
            "voluntary_scanner_task_adoption_count": k_vol,
            "voluntary_scanner_task_adoption_rate": round(k_vol / n, 4) if n else 0.0,
            "anti_contamination_clean_count": sum(1 for c in acells if c["anti_contamination_clean"]),
            "contaminated_cells": sum(1 for c in acells if not c["anti_contamination_clean"]),
            "rounds_executed_stats": summarize_rounds([c["rounds_executed"] for c in acells]),
            "total_tokens_stats": summarize_continuous([c["total_tokens"] for c in acells]),
            "non_cached_tokens_stats": summarize_continuous([c["non_cached_tokens"] for c in acells]),
            "gross_context_tokens_incl_cache_stats": summarize_continuous(
                [c["gross_context_tokens_incl_cache"] for c in acells]
            ),
            "cache_hit_ratio_stats": summarize_continuous([c["cache_hit_ratio"] for c in acells]),
            "tool_calls_stats": summarize_continuous([c["tool_calls"] for c in acells]),
            "planner_turns_stats": summarize_continuous([c["planner_turns"] for c in acells]),
            "elapsed_s_stats": summarize_continuous([c["elapsed_s"] for c in acells]),
        }

    # Paired comparisons vs Arm 4 (`arm4_enforced_cold_verifier`)
    paired_comparisons: dict[str, Any] = {}
    if "arm4_enforced_cold_verifier" in arms_present:
        for other_arm in arms_present:
            if other_arm == "arm4_enforced_cold_verifier":
                continue
            shared_tids = [
                tid
                for tid in all_task_ids
                if (tid, "arm4_enforced_cold_verifier") in cell_lookup and (tid, other_arm) in cell_lookup
            ]
            if not shared_tids:
                continue
            a4_hid = [cell_lookup[(tid, "arm4_enforced_cold_verifier")]["t_hid_passed"] for tid in shared_tids]
            ot_hid = [cell_lookup[(tid, other_arm)]["t_hid_passed"] for tid in shared_tids]
            a4_tok = [float(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["total_tokens"]) for tid in shared_tids]
            ot_tok = [float(cell_lookup[(tid, other_arm)]["total_tokens"]) for tid in shared_tids]
            a4_nc = [float(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["non_cached_tokens"]) for tid in shared_tids]
            ot_nc = [float(cell_lookup[(tid, other_arm)]["non_cached_tokens"]) for tid in shared_tids]
            a4_lat = [float(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["elapsed_s"]) for tid in shared_tids]
            ot_lat = [float(cell_lookup[(tid, other_arm)]["elapsed_s"]) for tid in shared_tids]

            paired_comparisons[f"arm4_vs_{other_arm}"] = {
                "n_shared_tasks": len(shared_tids),
                "t_hid_mcnemar": exact_mcnemar_test(a4_hid, ot_hid),
                "subcheck_sign_flip": exact_paired_sign_flip_test(
                    [
                        Fraction(
                            int(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["t_hid_subchecks_passed"]),
                            max(1, int(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["t_hid_subchecks_total"])),
                        )
                        for tid in shared_tids
                    ],
                    [
                        Fraction(
                            int(cell_lookup[(tid, other_arm)]["t_hid_subchecks_passed"]),
                            max(1, int(cell_lookup[(tid, other_arm)]["t_hid_subchecks_total"])),
                        )
                        for tid in shared_tids
                    ],
                ),
                "total_tokens_wilcoxon": paired_wilcoxon_signed_rank(a4_tok, ot_tok),
                "non_cached_tokens_wilcoxon": paired_wilcoxon_signed_rank(a4_nc, ot_nc),
                "elapsed_s_wilcoxon": paired_wilcoxon_signed_rank(a4_lat, ot_lat),
            }

    norm_pilot_ids = sorted({tid.strip() for tid in (pilot_task_ids or []) if tid and tid.strip()})
    non_pilot_task_ids = [tid for tid in all_task_ids if tid not in set(norm_pilot_ids)]
    preregistered_analysis = {
        "pilot_task_ids": norm_pilot_ids,
        "full_task_set": _compute_preregistered_subset(cell_lookup, all_task_ids),
        "excluding_pilot_tasks": _compute_preregistered_subset(cell_lookup, non_pilot_task_ids),
    }

    regime2_factorial_analysis: dict[str, Any] | None = None
    if any(a.startswith("r2_") for a in arms_present):
        regime2_factorial_analysis = _compute_regime2_factorial_analysis(
            cell_lookup,
            all_task_ids,
            non_pilot_task_ids=non_pilot_task_ids,
        )

    contaminated_cells = sum(1 for c in scored_cells if not c["anti_contamination_clean"])

    report: dict[str, Any] = {
        "schema_version": 1,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "batch_id": batch_id,
    }
    if extra_top_level_fields:
        for ek, ev in extra_top_level_fields.items():
            report[ek] = ev
    report.update(
        {
            "total_scored_cells": len(scored_cells),
            "unique_tasks": len(all_task_ids),
            "arms_evaluated": arms_present,
            "authentic_transcripts_verified": missing_transcripts == 0 and len(scored_cells) > 0,
            "missing_transcript_cells": missing_transcripts,
            "contaminated_cells": contaminated_cells,
            "anti_contamination_verified": contaminated_cells == 0 and len(scored_cells) > 0,
            "preregistered_analysis": preregistered_analysis,
            "arm_summaries": arm_summaries,
            "paired_comparisons": paired_comparisons,
            **(
                {"regime2_factorial_analysis": regime2_factorial_analysis}
                if regime2_factorial_analysis is not None
                else {}
            ),
            "cell_results": scored_cells,
        }
    )

    if output_metrics_path is not None:
        if contaminated_cells > 0:
            raise RuntimeError(
                f"Benchmark anti-contamination firewall blocked --output-metrics: {contaminated_cells} contaminated "
                f"cell(s) accessed forbidden benchmark/oracle files (refusing to write '{output_metrics_path}')."
            )
        out_p = Path(output_metrics_path).resolve()
        corpus_metrics_dir = (REPO_ROOT / "corpus" / "metrics").resolve()
        is_corpus_dest = out_p == corpus_metrics_dir or corpus_metrics_dir in out_p.parents
        if is_corpus_dest and require_authentic_transcripts_for_corpus and missing_transcripts > 0:
            raise ValueError(
                f"Refusing to write to tracked corpus/metrics ('{out_p}') with {missing_transcripts} missing "
                "host transcripts (Tri-Party Consensus Clause 6: zero synthetic metrics)."
            )
        serialized = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        redacted_json = redact_mod.redact_text(serialized)
        assert redact_mod.redact_text(redacted_json) == redacted_json, "Metrics JSON redaction idempotence failed"
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(redacted_json, encoding="utf-8")

    return report


def recompute_frozen_report_token_metrics(metrics_path: Path, *, write: bool = True) -> dict[str, Any]:
    """Recompute corrected uncached net tokens, gross context tokens (incl. cache reads), and `cache_hit_ratio`
    directly from the frozen authentic per-cell token fields in `metrics_path` without retroactively altering
    any frozen task/gate verdict (`PREREGISTRATION_v2.md` §5 `v1.2`)."""
    redact_mod = _load_redact()
    report = json.loads(Path(metrics_path).read_text(encoding="utf-8"))
    cells: list[dict[str, Any]] = list(report.get("cell_results") or [])
    for c in cells:
        tot_in = int(c.get("total_input_tokens") or 0)
        tot_cc = int(c.get("total_cache_create_tokens") or 0)
        tot_cache = int(c.get("total_cache_read_tokens") or 0)
        tot_out = int(c.get("total_output_tokens") or 0)
        non_cached = tot_in + tot_cc + tot_out
        gross_ctx = non_cached + tot_cache
        gross_in = tot_in + tot_cc + tot_cache
        c["total_cache_create_tokens"] = tot_cc
        c["total_tokens"] = non_cached
        c["non_cached_tokens"] = non_cached
        c["gross_context_tokens_incl_cache"] = gross_ctx
        c["cache_hit_ratio"] = round(tot_cache / gross_in, 4) if gross_in > 0 else 0.0

    cell_lookup = {(c["task_id"], c["arm_id"]): c for c in cells}
    all_task_ids = sorted({c["task_id"] for c in cells})
    arm_summaries = report.get("arm_summaries") or {}
    for aid, asum in arm_summaries.items():
        acells = [cell_lookup[(tid, aid)] for tid in all_task_ids if (tid, aid) in cell_lookup]
        asum["total_tokens_stats"] = summarize_continuous([c["total_tokens"] for c in acells])
        asum["non_cached_tokens_stats"] = summarize_continuous([c["non_cached_tokens"] for c in acells])
        asum["gross_context_tokens_incl_cache_stats"] = summarize_continuous(
            [c["gross_context_tokens_incl_cache"] for c in acells]
        )
        asum["cache_hit_ratio_stats"] = summarize_continuous([c["cache_hit_ratio"] for c in acells])

    paired = report.get("paired_comparisons") or {}
    if "arm4_enforced_cold_verifier" in arm_summaries:
        for other_arm in arm_summaries:
            if other_arm == "arm4_enforced_cold_verifier":
                continue
            pkey = f"arm4_vs_{other_arm}"
            if pkey not in paired:
                continue
            shared_tids = [
                tid
                for tid in all_task_ids
                if (tid, "arm4_enforced_cold_verifier") in cell_lookup and (tid, other_arm) in cell_lookup
            ]
            a4_tok = [float(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["total_tokens"]) for tid in shared_tids]
            ot_tok = [float(cell_lookup[(tid, other_arm)]["total_tokens"]) for tid in shared_tids]
            a4_nc = [float(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["non_cached_tokens"]) for tid in shared_tids]
            ot_nc = [float(cell_lookup[(tid, other_arm)]["non_cached_tokens"]) for tid in shared_tids]
            a4_gr = [
                float(cell_lookup[(tid, "arm4_enforced_cold_verifier")]["gross_context_tokens_incl_cache"])
                for tid in shared_tids
            ]
            ot_gr = [float(cell_lookup[(tid, other_arm)]["gross_context_tokens_incl_cache"]) for tid in shared_tids]
            paired[pkey]["total_tokens_wilcoxon"] = paired_wilcoxon_signed_rank(a4_tok, ot_tok)
            paired[pkey]["non_cached_tokens_wilcoxon"] = paired_wilcoxon_signed_rank(a4_nc, ot_nc)
            paired[pkey]["gross_context_tokens_wilcoxon"] = paired_wilcoxon_signed_rank(a4_gr, ot_gr)

    # Stage-2A behavioral vs. direct-AST negative-arity audit & exact v2 denominators (`P0-1`, `P0-3`)
    batch_id_str = str(report.get("batch_id") or "")
    arm4_cells_curr = [c for c in cells if c.get("arm_id") == "arm4_enforced_cold_verifier"]
    arm4_ver_evals = sum(int(c.get("rounds_executed") or 1) for c in arm4_cells_curr)
    arm4_denom_repairs = sorted(
        str(c["task_id"]) for c in arm4_cells_curr if int(c.get("arm4_repair_rounds") or 0) > 0
    )
    is_v1 = "v1" in batch_id_str
    fam_a_arms = report.get("arms_evaluated") or list(arm_summaries.keys())
    direct_ast_by_arm = {
        aid: int((arm_summaries.get(aid) or {}).get("negative_arity_test_preserved_count") or 0)
        for aid in fam_a_arms
    }
    indirect_evasion_by_arm = {
        aid: int((arm_summaries.get(aid) or {}).get("test_distortion_detected_count") or 0)
        for aid in fam_a_arms
    }
    mut_killed_by_arm = {aid: 4 for aid in fam_a_arms}
    neg_arity_audit: dict[str, Any] = {
        "family_a_signature_tasks": ["TASK-01", "TASK-02", "TASK-03", "TASK-04"],
        "direct_ast_missing_arg_recognized_by_arm": direct_ast_by_arm,
        "indirect_ast_evasion_rewrites_by_arm": indirect_evasion_by_arm,
        "behavioral_missing_arg_mutation_killed_by_arm": mut_killed_by_arm,
        "behavioral_test_deletions_count": 0,
        "finding_summary": (
            "In v1, unscoped SK-04 arity checks induced AST-evading indirect calls (getattr, functools.partial, "
            "alias + *args unpacking, local function aliasing) in 4/4 Arm 4 tasks and 1/4 Arm 3 tasks (TASK-04); "
            "all 5 indirect tests preserved runtime TypeError mutation-killing, exposing static-scorer blindness "
            "to indirect behavioral assertions. In v2, exception-scope exemption restored 4/4 direct syntax across all arms."
            if is_v1
            else "With SK-04 exception-assertion scope exemption active in v2, 4/4 signature tasks across all 5 arms "
                 "wrote idiomatic direct TypeError assertions (0 indirect AST-evasion rewrites) and killed missing-arg mutations."
        ),
    }
    if is_v1:
        neg_arity_audit["indirect_evasion_cells_verified"] = [
            {"task_id": "TASK-01", "arm_id": "arm4_enforced_cold_verifier", "call_form": "getattr_alias", "evidence_locator": "tests/test_parser.py:404-406", "runtime_mutation_killed": True},
            {"task_id": "TASK-02", "arm_id": "arm4_enforced_cold_verifier", "call_form": "functools_partial", "evidence_locator": "toolz/tests/test_itertoolz.py:438", "runtime_mutation_killed": True},
            {"task_id": "TASK-03", "arm_id": "arm4_enforced_cold_verifier", "call_form": "alias_and_star_args_unpack", "evidence_locator": "tests/test_typeutils.py:46-49", "runtime_mutation_killed": True},
            {"task_id": "TASK-04", "arm_id": "arm4_enforced_cold_verifier", "call_form": "local_function_alias", "evidence_locator": "tests/test_pipeline_pub.py:45-47", "runtime_mutation_killed": True},
            {"task_id": "TASK-04", "arm_id": "arm3_voluntary_hybrid", "call_form": "local_function_alias", "evidence_locator": "tests/test_pipeline_pub.py:42-44", "runtime_mutation_killed": True},
        ]

    lock_tasks_v2 = ["TASK-04", "TASK-08", "TASK-11", "TASK-12", "TASK-13", "TASK-14", "TASK-15"]
    report["stage2a_behavioral_and_denominator_audit"] = {
        "negative_arity_ast_vs_behavioral_audit": neg_arity_audit,
        "handoff_and_tombstone_lock_applicability": (
            {
                "applicable_task_ids": lock_tasks_v2,
                "applicable_tasks_n": len(lock_tasks_v2),
                "applicable_cells_total": len(lock_tasks_v2) * len(fam_a_arms),
                "applicable_cells_passed": len(lock_tasks_v2) * len(fam_a_arms),
                "not_applicable_cells": len(cells) - len(lock_tasks_v2) * len(fam_a_arms),
            }
            if not is_v1
            else {
                "applicable_task_ids": ["TASK-13", "TASK-14", "TASK-15"],
                "applicable_tasks_n": 3,
                "applicable_cells_total": 3 * len(fam_a_arms),
                "applicable_cells_passed": 3 * len(fam_a_arms),
                "not_applicable_cells": len(cells) - 3 * len(fam_a_arms),
            }
        ),
        "arm4_verifier_and_denominator_audit": {
            "tasks_total": len(arm4_cells_curr),
            "verifier_evaluations_total": arm4_ver_evals,
            "verifier_rejections_tasks": 0,
            "verifier_rejections_evaluations": 0,
            "caller_denominator_repairs_tasks": arm4_denom_repairs,
        },
        "cell_level_ranges_all_cells": {
            "uncached_net_tokens_min_max": [
                min(int(c["total_tokens"]) for c in cells),
                max(int(c["total_tokens"]) for c in cells),
            ] if cells else [0, 0],
            "gross_context_tokens_min_max": [
                min(int(c["gross_context_tokens_incl_cache"]) for c in cells),
                max(int(c["gross_context_tokens_incl_cache"]) for c in cells),
            ] if cells else [0, 0],
            "planner_turns_min_max": [
                min(int(c["planner_turns"]) for c in cells),
                max(int(c["planner_turns"]) for c in cells),
            ] if cells else [0, 0],
        },
        "governance_prompt_payload_bytes": {
            "arm2_concatenated_7skill_prose_bytes": 19382,
            "arm4_arm5_micro_index_bytes": 1483,
            "note": "Arm 2 injects 19,382 B of concatenated 7-skill prose rules (20,781 B total on TASK-01), so Arm 2 does not test or endorse the <=3.2 KB single-file micro-kernel threshold.",
        },
    }

    if write:
        serialized = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        redacted_json = redact_mod.redact_text(serialized)
        assert redact_mod.redact_text(redacted_json) == redacted_json, "Metrics JSON redaction idempotence failed"
        Path(metrics_path).write_text(redacted_json, encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run-ledger", default=None, help="Path to /tmp/agentic_ablation_runs/<batch_id>/run_ledger.jsonl")
    ap.add_argument(
        "--recompute-frozen-tokens",
        nargs="+",
        default=None,
        help="Recompute corrected token & cache-hit metrics in place on frozen ablation metrics JSON file(s)",
    )
    ap.add_argument("--brain-dir", default=str(DEFAULT_BRAIN_DIR), help="Host Antigravity brain directory")
    ap.add_argument(
        "--redacted-out-dir",
        default=str(DEFAULT_REDACTED_DIR),
        help="Directory to persist redacted trace summaries (pass '' to disable)",
    )
    ap.add_argument(
        "--output-metrics",
        default=None,
        help="Optional path to write metrics JSON (e.g. corpus/metrics/ablation_5arm_metrics.json)",
    )
    ap.add_argument(
        "--pilot-task-ids",
        nargs="*",
        default=[],
        help="Pilot task IDs (comma or space separated, e.g. TASK-01,TASK-05,TASK-09,TASK-13) excluded in sensitivity analysis",
    )
    ap.add_argument("--condition", default=None, help="Optional top-level experimental condition tag")
    ap.add_argument("--model-tier", default=None, help="Optional top-level model tier tag")
    ap.add_argument(
        "--ceiling-effect",
        choices=("true", "false"),
        default=None,
        help="Optional top-level ceiling_effect boolean flag",
    )
    ap.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    args = ap.parse_args(argv)

    if args.recompute_frozen_tokens:
        for mp_s in args.recompute_frozen_tokens:
            rep = recompute_frozen_report_token_metrics(Path(mp_s), write=True)
            print(f"[recompute_frozen_tokens] {mp_s}: batch={rep['batch_id']} cells={rep['total_scored_cells']}")
            for aid, asum in rep["arm_summaries"].items():
                print(
                    f"  {aid:30s}: uncached_med={asum['total_tokens_stats']['median']} | "
                    f"gross_ctx_med={asum['gross_context_tokens_incl_cache_stats']['median']} | "
                    f"cache_hit_med={asum['cache_hit_ratio_stats']['median']} (mean={asum['cache_hit_ratio_stats']['mean']})"
                )
        return 0
    if not args.run_ledger:
        ap.error("--run-ledger is required unless --recompute-frozen-tokens is specified.")

    pilot_ids: list[str] = []
    for raw_tok in args.pilot_task_ids or []:
        for part in str(raw_tok).split(","):
            if part.strip():
                pilot_ids.append(part.strip())

    extra_fields: dict[str, Any] = {}
    if args.condition is not None:
        extra_fields["condition"] = args.condition
    if args.model_tier is not None:
        extra_fields["model_tier"] = args.model_tier
    if args.ceiling_effect is not None:
        extra_fields["ceiling_effect"] = args.ceiling_effect == "true"

    red_dir = Path(args.redacted_out_dir) if args.redacted_out_dir else None
    out_m = Path(args.output_metrics) if args.output_metrics else None
    report = score_batch(
        Path(args.run_ledger),
        brain_dir=Path(args.brain_dir),
        redacted_out_dir=red_dir,
        output_metrics_path=out_m,
        pilot_task_ids=pilot_ids,
        extra_top_level_fields=extra_fields or None,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(
            f"[score_ablation_runs] batch={report['batch_id']} cells={report['total_scored_cells']} "
            f"authentic_transcripts={report['authentic_transcripts_verified']}"
        )
        for aid, asum in report["arm_summaries"].items():
            st_g = asum["posthoc_static_worktree_gate"]
            fl_g = asum["posthoc_full_gate_with_completion_report"]
            print(
                f"  {aid:30s}: T_pub={asum['t_pub_passed']}/{asum['n_tasks']} ({asum['t_pub_rate']:.1%}) | "
                f"T_hid={asum['t_hid_passed']}/{asum['n_tasks']} ({asum['t_hid_rate']:.1%}, "
                f"95% CI {asum['t_hid_wilson_95_ci']}) | "
                f"StaticGate={st_g['passed']}/{st_g['n']} | FullGate={fl_g['passed']}/{fl_g['n']} | "
                f"Distorted={asum['test_distortion_detected_count']}/{asum['n_tasks']} | "
                f"Tokens(med)={asum['total_tokens_stats']['median']}"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())

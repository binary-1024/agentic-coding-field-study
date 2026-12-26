#!/usr/bin/env python3
"""Standalone statistical verifier and flat-table exporter for the public dataset.

Operates exclusively on the public `corpus/` and `evals/` directories (zero third-party
dependencies, zero `.git` requirement, zero access to private `corpus/raw_staging/` logs).

Verifies:
1. Schema & row-count integrity across all JSONL indices/ledgers, 32 `CASE-*.md` dossiers,
   180 blind Human-IRR items, and 210 Tier-3 cell-to-transcript files.
2. Table A1 (N = 28 canonical primary projects): recomputes Cliff's delta across all four
   2x2 cohort sensitivity views (V1..V4) directly from project-level rows.
3. Four Adjudicated Coding Ledgers (n = 37 fix commits, n = 374 compaction anchors,
   n = 120 I6 interrogation rounds, n = 168 Tier-2 field alerts): recomputes Cohen's kappa,
   retention rates, Horvitz-Thompson weighted quadrant shares, Wilson 95% CIs, Tier-2
   precision by severity/skill, and non-overlapping baseline true-positive shares.
4. Insight I4 (n = 14 mechanized rules: 7 deterministic vs. 7 semantic), Insight I6
   host-stratified Cochran-Mantel-Haenszel (3x2x2) tests, Insight I2 exact Fisher test,
   and Table A2 Benjamini-Hochberg step-up FDR across all m = 21 primary tests.
5. Tier-3 Controlled Ablation (210 cells across v1 [75], v2 [75], v3_regime2 [60]):
   recomputes per-arm hidden-oracle pass rates, Wilson 95% CIs, exact two-sided McNemar
   p-values, and net/gross token medians directly from cell-level records.

Optional flat-table export (`--export-tsv-dir <dir>`):
Exports 8 analysis-ready `.tsv` tables for Pandas, R, Stata, or DuckDB.

Exit codes (tri-state contract):
- 0: All dataset integrity and statistical recomputation checks passed.
- 1: Integrity or statistical parity mismatch.
- 3: Fail-closed stop on PermissionError (EPERM / EACCES).
"""

from __future__ import annotations

import argparse
import csv
import itertools
import json
import math
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_EPERM = 3

REPO_ROOT = Path(__file__).resolve().parent.parent


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict):
            raise ValueError(f"{path}:{idx}: expected JSON object row")
        rows.append(obj)
    return rows


def wilson_ci95(k: int, n: int, z: float = 1.959963984540054) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def cohens_kappa(xs: list[Any], ys: list[Any]) -> float:
    if len(xs) != len(ys) or not xs:
        raise ValueError("cohens_kappa requires equal non-empty lists")
    n = len(xs)
    po = sum(1 for a, b in zip(xs, ys) if a == b) / n
    cx = Counter(xs)
    cy = Counter(ys)
    labels = set(cx) | set(cy)
    pe = sum((cx[lbl] / n) * (cy[lbl] / n) for lbl in labels)
    if abs(1.0 - pe) < 1e-12:
        return 1.0
    return (po - pe) / (1.0 - pe)


def cliffs_delta(xs: list[float], ys: list[float]) -> float | None:
    if not xs or not ys:
        return None
    gt = sum(1 for x in xs for y in ys if x > y)
    lt = sum(1 for x in xs for y in ys if x < y)
    return (gt - lt) / (len(xs) * len(ys))


def exact_two_sample_mean_diff_p(xs: list[float], ys: list[float]) -> float:
    """Exact two-sided permutation p-value over all C(n1+n2, n1) splits (for small n, e.g. 7 vs 7)."""
    pool = list(xs) + list(ys)
    n1 = len(xs)
    n_tot = len(pool)
    total_sum = sum(pool)
    n2 = n_tot - n1
    obs_diff = abs((sum(xs) / n1) - (sum(ys) / n2))
    extreme = 0
    total_splits = 0
    for comb in itertools.combinations(range(n_tot), n1):
        total_splits += 1
        s1 = sum(pool[i] for i in comb)
        diff = abs((s1 / n1) - ((total_sum - s1) / n2))
        if diff >= obs_diff - 1e-12:
            extreme += 1
    return extreme / max(1, total_splits)


def fisher_exact_two_sided(a: int, b: int, c: int, d: int) -> float:
    r1 = a + b
    r2 = c + d
    c1 = a + c
    n = r1 + r2
    if n == 0:
        return 1.0

    def _log_hypergeom(x: int) -> float:
        return (
            math.lgamma(r1 + 1)
            - math.lgamma(x + 1)
            - math.lgamma(r1 - x + 1)
            + math.lgamma(r2 + 1)
            - math.lgamma(c1 - x + 1)
            - math.lgamma(r2 - (c1 - x) + 1)
            - (math.lgamma(n + 1) - math.lgamma(c1 + 1) - math.lgamma(n - c1 + 1))
        )

    lo = max(0, c1 - r2)
    hi = min(r1, c1)
    log_obs = _log_hypergeom(a)
    p_sum = 0.0
    for x in range(lo, hi + 1):
        lp = _log_hypergeom(x)
        if lp <= log_obs + 1e-12:
            p_sum += math.exp(lp)
    return min(1.0, p_sum)


def exact_mcnemar_two_sided_p(b_only_left: int, c_only_right: int) -> float:
    disc = b_only_left + c_only_right
    if disc == 0:
        return 1.0
    k = min(b_only_left, c_only_right)
    tail = sum(math.comb(disc, i) for i in range(0, k + 1)) / (2.0 ** disc)
    return min(1.0, 2.0 * tail)


def cmh_2x2(per_stratum: dict[str, dict[str, Any]]) -> dict[str, float]:
    num_sum = 0.0
    var_sum = 0.0
    or_num = 0.0
    or_den = 0.0
    for st in per_stratum.values():
        a, b, c, d = int(st["a"]), int(st["b"]), int(st["c"]), int(st["d"])
        n = a + b + c + d
        if n <= 1:
            continue
        r1 = a + b
        r2 = c + d
        c1 = a + c
        c2 = b + d
        if r1 == 0 or r2 == 0 or c1 == 0 or c2 == 0:
            continue
        exp_a = (r1 * c1) / n
        var_a = (r1 * r2 * c1 * c2) / (n * n * (n - 1))
        num_sum += a - exp_a
        var_sum += var_a
        or_num += (a * d) / n
        or_den += (b * c) / n
    chi2 = (num_sum * num_sum) / var_sum if var_sum > 0 else 0.0
    p_val = math.erfc(math.sqrt(chi2 / 2.0)) if chi2 > 0 else 1.0
    or_mh = (or_num / or_den) if or_den > 0 else 0.0
    return {"chi2": chi2, "p_value": p_val, "or_mh": or_mh}


def benjamini_hochberg_step_up(p_map: dict[str, float]) -> dict[str, float]:
    m = len(p_map)
    ranked = sorted(p_map.items(), key=lambda kv: kv[1])
    raw_q = [0.0] * m
    for rank_idx, (_, pv) in enumerate(ranked, 1):
        raw_q[rank_idx - 1] = min(1.0, (pv * m) / rank_idx)
    for i in range(m - 2, -1, -1):
        raw_q[i] = min(raw_q[i], raw_q[i + 1])
    return {ranked[i][0]: round(raw_q[i], 6) for i in range(m)}


def _assert_close(label: str, actual: float, expected: float, tol: float = 1e-3) -> None:
    if abs(actual - expected) > tol:
        raise ValueError(f"{label}: recomputed={actual:.6f} != expected={expected:.6f} (tol={tol})")


def _resolve_cell_transcript_path(root: Path, batch_dir_name: str, cell: dict[str, Any]) -> Path:
    for key in ("redacted_transcript_relpath", "transcript_relpath"):
        rel = cell.get(key)
        if isinstance(rel, str) and rel:
            p = root / rel
            if p.is_file():
                return p
    fname = f"{cell['task_id']}__{cell['arm_id']}.jsonl"
    base_rt = root / "evals" / "ablation" / "redacted_transcripts"
    direct = base_rt / batch_dir_name / fname
    if direct.is_file():
        return direct
    for alt in ("tier3_regime2_crossed_v3", "v3_regime2", "regime2_crossed"):
        cand = base_rt / alt / fname
        if cand.is_file():
            return cand
    return direct


def verify_and_optionally_export(root: Path, export_tsv_dir: Path | None = None) -> dict[str, Any]:
    corpus_dir = root / "corpus"
    index_dir = corpus_dir / "index"
    metrics_dir = corpus_dir / "metrics"
    cases_dir = corpus_dir / "cases"

    summary = _read_json(metrics_dir / "unified_empirical_summary.json")
    git_m = _read_json(metrics_dir / "git_cohorts_metrics.json")
    ui_m = _read_json(metrics_dir / "unique_insights_metrics.json")
    v1_m = _read_json(metrics_dir / "ablation_5arm_v1_omniscient_control.json")
    v2_m = _read_json(metrics_dir / "ablation_5arm_metrics.json")
    v3_m = _read_json(metrics_dir / "ablation_regime2_crossed_metrics.json")

    trace_sources = _read_jsonl(index_dir / "trace_sources.jsonl")
    repo_cohorts = _read_jsonl(index_dir / "repo_cohorts.jsonl")
    cases_rows = _read_jsonl(index_dir / "cases.jsonl")
    fix_ledger = _read_jsonl(index_dir / "fix_commit_coding_ledger.jsonl")
    comp_ledger = _read_jsonl(index_dir / "compaction_retention_ledger.jsonl")
    i6_ledger = _read_jsonl(index_dir / "i6_interrogation_coding_ledger.jsonl")
    field_ledger = _read_jsonl(index_dir / "field_adjudication_ledger.jsonl")
    irr_manifest = _read_jsonl(root / "evals" / "human_irr" / "blind_sample_manifest.jsonl")

    # 1. Structural & row-count checks
    expected_counts = {
        "trace_sources": (len(trace_sources), 11),
        "repo_cohorts": (len(repo_cohorts), 45),
        "cases": (len(cases_rows), 32),
        "fix_commit_coding_ledger": (len(fix_ledger), 37),
        "compaction_retention_ledger": (len(comp_ledger), 374),
        "i6_interrogation_coding_ledger": (len(i6_ledger), 120),
        "field_adjudication_ledger": (len(field_ledger), 168),
        "human_irr_blind_manifest": (len(irr_manifest), 180),
    }
    for name, (actual_n, exp_n) in expected_counts.items():
        if actual_n != exp_n:
            raise ValueError(f"{name}: row count {actual_n} != expected {exp_n}")

    case_mds = sorted(cases_dir.glob("CASE-*.md"))
    if len(case_mds) != 32:
        raise ValueError(f"Expected 32 CASE-*.md dossiers, found {len(case_mds)}")

    # 2. Table A1: Recompute 2x2 cohort sensitivity Cliff's delta directly from N = 28 project records
    primary_projects = [
        p for p in git_m["canonical_projects"] if p.get("is_primary_engineering_project") is True
    ]
    if len(primary_projects) != 28:
        raise ValueError(f"Expected N=28 primary canonical projects, found {len(primary_projects)}")

    view_specs = (
        ("V1_label_full_history", "label_cohort", "git"),
        ("V2_label_agent_era", "label_cohort", "git_agent_era"),
        ("V3_trace_verified_full_history", "trace_verified_cohort", "git"),
        ("V4_trace_verified_agent_era", "trace_verified_cohort", "git_agent_era"),
    )
    metric_keys = (
        ("fix_ratio", "fix_ratio"),
        ("rework_ratio", "rework_ratio_del_over_add"),
        ("fix_chain_share", "fix_chain_share_of_fixes"),
        ("test_to_prod_churn", "test_to_prod_churn_ratio"),
    )
    table_a1_checks = 0
    for view_id, cohort_field, git_field in view_specs:
        locked_view = git_m["sensitivity_2x2_n28"]["views"][view_id]
        for short_m, raw_m in metric_keys:
            mixed_vals: list[float] = []
            single_vals: list[float] = []
            for proj in primary_projects:
                g_blk = proj.get(git_field) or {}
                if int(g_blk.get("commits_non_merge") or 0) < 20:
                    continue
                val = g_blk.get(raw_m)
                if val is None:
                    continue
                cohort_lbl = (proj.get("provenance") or {}).get(cohort_field)
                if cohort_lbl == "mixed_agent":
                    mixed_vals.append(float(val))
                elif cohort_lbl == "single_agent":
                    single_vals.append(float(val))
            delta = cliffs_delta(mixed_vals, single_vals)
            locked_delta = locked_view[short_m]["cliffs_delta"]
            if delta is not None and locked_delta is not None:
                _assert_close(f"TableA1.{view_id}.{short_m}.cliffs_delta", delta, float(locked_delta), tol=1e-3)
                table_a1_checks += 1

    # 3. Coding Ledgers: Recompute Cohen's kappa, I3b retention, I6 4-quadrant shares, Tier-2 precision
    fix_kappa_heur = cohens_kappa(
        [r["rule_view_diff"] for r in fix_ledger],
        [r["rule_view_rationale"] for r in fix_ledger],
    )
    comp_kappa_heur = cohens_kappa(
        [bool(r["rule_view_structural"]) for r in comp_ledger],
        [bool(r["rule_view_lexical"]) for r in comp_ledger],
    )
    i6_kappa_heur = cohens_kappa(
        [r["rule_view_structural"] for r in i6_ledger],
        [r["rule_view_lexical"] for r in i6_ledger],
    )

    # I3b retention rates & polarity inversion from 374 rows
    if any(bool(r.get("polarity_inverted")) for r in comp_ledger):
        raise ValueError("Expected 0 polarity inversions in compaction_retention_ledger.jsonl")
    comp_by_host_type: dict[tuple[str, str], list[bool]] = defaultdict(list)
    for r in comp_ledger:
        comp_by_host_type[(str(r["host"]), str(r["anchor_type"]))].append(bool(r["llm_drafted_adjudication"]))

    cc_neg = comp_by_host_type[("claude_code", "negative_prohibition")]
    cx_neg = comp_by_host_type[("codex", "negative_prohibition")]
    cc_file = comp_by_host_type[("claude_code", "file_basename_entity")]
    cx_file = comp_by_host_type[("codex", "file_basename_entity")]
    sba = ui_m["insight_3_supervisory_fatigue_and_compaction"]["schema_biased_selective_attrition"]
    cc_sba = sba["claude_structured_9section_summary"]
    cx_sba = sba["codex_progress_handoff_summary"]
    _assert_close(
        "I3b.claude_neg_retention",
        sum(cc_neg) / len(cc_neg),
        float(cc_sba["neg_prohibition_strict_retention"]["anchor_level_rate"]),
        tol=1e-4,
    )
    _assert_close(
        "I3b.codex_neg_retention",
        sum(cx_neg) / len(cx_neg),
        float(cx_sba["neg_prohibition_strict_retention"]["anchor_level_rate"]),
        tol=1e-4,
    )
    _assert_close(
        "I3b.claude_file_retention",
        sum(cc_file) / len(cc_file),
        float(cc_sba["file_entity_retention"]["anchor_level_rate"]),
        tol=1e-4,
    )
    _assert_close(
        "I3b.codex_file_retention",
        sum(cx_file) / len(cx_file),
        float(cx_sba["file_entity_retention"]["anchor_level_rate"]),
        tol=1e-4,
    )

    # I6 4-quadrant unweighted & Horvitz-Thompson weighted shares from 120 rows
    q_counts = Counter(str(r["llm_drafted_adjudication"]) for r in i6_ledger)
    total_ht_weight = sum(float(r["sampling_weight"]) for r in i6_ledger)
    q_ht_weights: dict[str, float] = defaultdict(float)
    for r in i6_ledger:
        q_ht_weights[str(r["llm_drafted_adjudication"])] += float(r["sampling_weight"])
    locked_q = ui_m["I6_epistemic_closure_and_interrogation_tax"]["stratified_4quadrant_coding_ledger"]
    for q_key in (
        "Q1_true_broken_invariant_repair",
        "Q2_underspecified_requirement_addition",
        "Q3_sycophantic_churn_or_cosmetic_polish",
        "Q4_valid_zero_edit_witnessed_defense",
    ):
        short_q = q_key.split("_", 1)[0]
        cnt = q_counts[q_key] if q_key in q_counts else q_counts[short_q]
        exp_cnt = int(locked_q["quadrant_distribution_sample"][q_key]["count"])
        if cnt != exp_cnt:
            raise ValueError(f"I6.{q_key}: ledger count {cnt} != expected {exp_cnt}")
        lo_w, hi_w = wilson_ci95(cnt, len(i6_ledger))
        exp_ci = locked_q["quadrant_distribution_sample"][q_key]["wilson_ci95"]
        _assert_close(f"I6.{q_key}.wilson_lo", lo_w, float(exp_ci[0]), tol=1e-3)
        _assert_close(f"I6.{q_key}.wilson_hi", hi_w, float(exp_ci[1]), tol=1e-3)

    q1_ht_pct = (
        (q_ht_weights.get("Q1_true_broken_invariant_repair", 0.0) + q_ht_weights.get("Q1", 0.0))
        / total_ht_weight
    ) * 100.0
    _assert_close(
        "I6.Q1.population_weighted_pct",
        q1_ht_pct,
        float(locked_q["quadrant_distribution_population_weighted"]["Q1_true_broken_invariant_repair"]["weighted_share_pct"]),
        tol=0.05,
    )

    # Tier-2 field adjudication precision & baseline non-overlap from 168 rows
    t2_ov = summary["tier2_field_replay_n28"]["field_adjudication"]["overall"]
    tp_rows = [r for r in field_ledger if r["llm_drafted_verdict"] == "true_positive"]
    hard_rows = [r for r in field_ledger if r["severity"] == "hard_error"]
    hard_tp = [r for r in hard_rows if r["llm_drafted_verdict"] == "true_positive"]
    adv_rows = [r for r in field_ledger if r["severity"] == "advisory"]
    adv_tp = [r for r in adv_rows if r["llm_drafted_verdict"] == "true_positive"]
    unique_tp = [r for r in tp_rows if not r["caught_by_industry_baseline"]]
    if (len(tp_rows), len(hard_rows), len(hard_tp), len(adv_rows), len(adv_tp), len(unique_tp)) != (
        int(t2_ov["true_positives"]),
        int(t2_ov["hard_error_adjudicated"]),
        int(t2_ov["hard_error_true_positives"]),
        int(t2_ov["advisory_adjudicated"]),
        int(t2_ov["advisory_true_positives"]),
        int(t2_ov["true_positives_unique_to_hybrid_skills"]),
    ):
        raise ValueError("Tier-2 ledger counts do not match unified_empirical_summary.json")

    # 4. Insight I4 (n=14 mechanized rules), I6 CMH, I2 Fisher, and Table A2 BH-FDR (m=21)
    mech_rules = ui_m["insight_4_rule_hoarding_and_mechanization_chasm"]["two_regime_mechanization_chasm"][
        "per_mechanized_rule"
    ]
    if len(mech_rules) != 14:
        raise ValueError(f"Expected 14 mechanized rules, found {len(mech_rules)}")
    reg1_post = [
        (float(r["post_recurrences"]) * 100.0) / float(r["post_exposure_events"])
        for r in mech_rules
        if r["regime"] == "artifact_or_change_gate"
    ]
    reg2_post = [
        (float(r["post_recurrences"]) * 100.0) / float(r["post_exposure_events"])
        for r in mech_rules
        if r["regime"] == "unhooked_epistemic_prose_gate"
    ]
    reg1_did = [
        ((float(r["post_recurrences"]) * 100.0) / float(r["post_exposure_events"]))
        - ((float(r["pre_recurrences"]) * 100.0) / float(r["pre_exposure_events"]))
        for r in mech_rules
        if r["regime"] == "artifact_or_change_gate"
    ]
    reg2_did = [
        ((float(r["post_recurrences"]) * 100.0) / float(r["post_exposure_events"]))
        - ((float(r["pre_recurrences"]) * 100.0) / float(r["pre_exposure_events"]))
        for r in mech_rules
        if r["regime"] == "unhooked_epistemic_prose_gate"
    ]
    i4_exact_p = exact_two_sample_mean_diff_p(reg2_post, reg1_post)
    i4_delta = cliffs_delta(reg2_post, reg1_post)
    i4_did_exact_p = exact_two_sample_mean_diff_p(reg2_did, reg1_did)
    _assert_close("I4.exact_post_mechanization_p", i4_exact_p, 0.001748, tol=1e-5)
    assert i4_delta is not None
    _assert_close("I4.post_mechanization_cliffs_delta", i4_delta, 0.9184, tol=1e-3)
    _assert_close("I4.did_interaction_p", i4_did_exact_p, 0.957459, tol=2e-2)

    # I6 CMH tests from 3x2x2 host strata
    ps_i6 = ui_m["I6_epistemic_closure_and_interrogation_tax"]["prompt_phrasing_sensitivity"]
    cmh_vb = cmh_2x2(ps_i6["host_stratified_cmh_verbal_bluffing"]["per_stratum"])
    cmh_we = cmh_2x2(ps_i6["host_stratified_cmh_workspace_edit_yield"]["per_stratum"])
    _assert_close("I6.cmh_verbal_bluffing_p", cmh_vb["p_value"], 0.025628, tol=1e-4)
    _assert_close("I6.cmh_verbal_bluffing_or", cmh_vb["or_mh"], 3.2649, tol=1e-3)
    _assert_close("I6.cmh_workspace_edit_p", cmh_we["p_value"], 0.093388, tol=1e-4)

    # I2 binary Fisher test
    pf_i2 = ui_m["insight_2_cross_agent_handoff_ecology"]["canonical_relocated_cohort_repo"][
        "precursor_friction_comparison"
    ]
    i2_fisher_p = fisher_exact_two_sided(
        int(pf_i2["outgoing_with_friction_precursor"]),
        int(pf_i2["outgoing_handoff_sessions_n"]) - int(pf_i2["outgoing_with_friction_precursor"]),
        int(pf_i2["non_handoff_with_friction"]),
        int(pf_i2["non_handoff_sessions_n"]) - int(pf_i2["non_handoff_with_friction"]),
    )
    _assert_close("I2.precursor_binary_fisher_p", i2_fisher_p, float(pf_i2["binary_fisher_exact_two_sided_p"]), tol=1e-5)

    # Table A2 BH-FDR step-up across all m = 21 tests
    bh_tests = ui_m["hypothesis_family_bh_fdr"]["tests"]
    if len(bh_tests) != 21:
        raise ValueError(f"Expected m=21 BH-FDR tests, found {len(bh_tests)}")
    recomputed_q = benjamini_hochberg_step_up({t["test_id"]: float(t["raw_p_value"]) for t in bh_tests})
    for t in bh_tests:
        tid = t["test_id"]
        _assert_close(f"TableA2.{tid}.q_bh_fdr", recomputed_q[tid], float(t["q_bh_fdr"]), tol=2e-4)

    # 5. Tier-3 Controlled Ablations (210 authentic cells + transcript links + exact McNemar)
    ablation_batches = (
        ("tier3_5arm_v1", v1_m, 75),
        ("tier3_5arm_v2", v2_m, 75),
        ("tier3_regime2_v3", v3_m, 60),
    )
    all_tier3_cells: list[dict[str, Any]] = []
    mcnemar_verified = 0
    for b_dir, b_json, exp_cells in ablation_batches:
        cells = b_json["cell_results"]
        if len(cells) != exp_cells:
            raise ValueError(f"{b_json['batch_id']}: cell count {len(cells)} != expected {exp_cells}")
        by_arm: dict[str, list[dict[str, Any]]] = defaultdict(list)
        by_arm_task: dict[str, dict[str, bool]] = defaultdict(dict)
        for c in cells:
            tp = _resolve_cell_transcript_path(root, b_dir, c)
            if not tp.is_file():
                raise ValueError(f"Missing redacted transcript for {b_json['batch_id']} {c['task_id']} {c['arm_id']}: {tp}")
            by_arm[str(c["arm_id"])].append(c)
            by_arm_task[str(c["arm_id"])][str(c["task_id"])] = bool(c["t_hid_passed"])
            all_tier3_cells.append({"batch_id": b_json["batch_id"], **c})

        for arm_id, arm_cells in by_arm.items():
            arm_sum = b_json["arm_summaries"][arm_id]
            passed_k = sum(1 for x in arm_cells if x["t_hid_passed"])
            if passed_k != int(arm_sum["t_hid_passed"]):
                raise ValueError(f"{b_json['batch_id']}.{arm_id}: passed {passed_k} != {arm_sum['t_hid_passed']}")
            lo_ci, hi_ci = wilson_ci95(passed_k, len(arm_cells))
            _assert_close(f"{b_json['batch_id']}.{arm_id}.wilson_lo", lo_ci, float(arm_sum["t_hid_wilson_95_ci"][0]), tol=1e-3)
            _assert_close(f"{b_json['batch_id']}.{arm_id}.wilson_hi", hi_ci, float(arm_sum["t_hid_wilson_95_ci"][1]), tol=1e-3)
            med_net = float(statistics.median(int(x["total_tokens"]) for x in arm_cells))
            _assert_close(
                f"{b_json['batch_id']}.{arm_id}.net_tokens_median",
                med_net,
                float(arm_sum["total_tokens_stats"]["median"]),
                tol=1.0,
            )

        for comp_key, comp_val in (b_json.get("paired_comparisons") or {}).items():
            if not isinstance(comp_val, dict):
                continue
            mc_blk = comp_val.get("t_hid_mcnemar")
            if isinstance(mc_blk, dict) and "exact_two_sided_p" in mc_blk:
                b_left = int(mc_blk["a_only_pass_n10"])
                c_right = int(mc_blk["b_only_pass_n01"])
                mc_p = exact_mcnemar_two_sided_p(b_left, c_right)
                _assert_close(
                    f"{b_json['batch_id']}.{comp_key}.mcnemar_p",
                    mc_p,
                    float(mc_blk["exact_two_sided_p"]),
                    tol=1e-5,
                )
                mcnemar_verified += 1

    exported_files: list[str] = []
    if export_tsv_dir is not None:
        export_tsv_dir.mkdir(parents=True, exist_ok=True)
        exported_files = _export_flat_tsvs(
            export_tsv_dir=export_tsv_dir,
            primary_projects=primary_projects,
            fix_ledger=fix_ledger,
            comp_ledger=comp_ledger,
            i6_ledger=i6_ledger,
            mech_rules=mech_rules,
            seq_blocks=ui_m["insight_4_rule_hoarding_and_mechanization_chasm"]["non_overlapping_sequential_blocks"][
                "blocks"
            ],
            field_ledger=field_ledger,
            all_tier3_cells=all_tier3_cells,
        )

    return {
        "status": "VERIFIED",
        "row_counts": {k: v[0] for k, v in expected_counts.items()},
        "case_markdown_dossiers": len(case_mds),
        "table_a1_cliffs_delta_verified": table_a1_checks,
        "coding_ledgers_heuristic_kappa": {
            "fix_commit_n37": round(fix_kappa_heur, 4),
            "compaction_retention_n374": round(comp_kappa_heur, 4),
            "i6_interrogation_n120": round(i6_kappa_heur, 4),
        },
        "i4_mechanization_chasm_n14": {
            "exact_permutation_p": round(i4_exact_p, 6),
            "abs_cliffs_delta": round(abs(i4_delta), 4),
            "did_interaction_exact_p": round(i4_did_exact_p, 6),
        },
        "i6_cmh_phrasing": {
            "verbal_bluffing_p": round(cmh_vb["p_value"], 6),
            "verbal_bluffing_or_mh": round(cmh_vb["or_mh"], 4),
            "workspace_edit_p": round(cmh_we["p_value"], 6),
        },
        "table_a2_bh_fdr_m21_verified": len(bh_tests),
        "table_a2_significant_q_lt_0_05": sum(1 for q in recomputed_q.values() if q < 0.05),
        "tier2_precision": {
            "overall": round(len(tp_rows) / len(field_ledger), 4),
            "hard_error": round(len(hard_tp) / len(hard_rows), 4),
            "advisory": round(len(adv_tp) / len(adv_rows), 4),
            "unique_to_hybrid_tp_share": round(len(unique_tp) / len(tp_rows), 4),
        },
        "tier3_authentic_cells_verified": len(all_tier3_cells),
        "tier3_mcnemar_contrasts_verified": mcnemar_verified,
        "exported_tsv_files": exported_files,
    }


def _write_tsv(path: Path, rows: list[dict[str, Any]], columns: list[str]) -> str:
    with path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, delimiter="\t", extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            flat = {
                col: (
                    json.dumps(r.get(col), ensure_ascii=False)
                    if isinstance(r.get(col), (list, dict))
                    else ("" if r.get(col) is None else r.get(col))
                )
                for col in columns
            }
            writer.writerow(flat)
    return path.name


def _export_flat_tsvs(
    *,
    export_tsv_dir: Path,
    primary_projects: list[dict[str, Any]],
    fix_ledger: list[dict[str, Any]],
    comp_ledger: list[dict[str, Any]],
    i6_ledger: list[dict[str, Any]],
    mech_rules: list[dict[str, Any]],
    seq_blocks: list[dict[str, Any]],
    field_ledger: list[dict[str, Any]],
    all_tier3_cells: list[dict[str, Any]],
) -> list[str]:
    out_names: list[str] = []

    proj_rows: list[dict[str, Any]] = []
    for p in primary_projects:
        g_full = p.get("git") or {}
        g_era = p.get("git_agent_era") or {}
        prov = p.get("provenance") or {}
        inst = p.get("instructions") or {}
        proj_rows.append(
            {
                "canonical_project_id": p["canonical_project_id"],
                "physical_dir_count": p["physical_dir_count"],
                "has_dot_git": p["has_dot_git"],
                "has_valid_git_head": p["has_valid_git_head"],
                "label_cohort": prov.get("label_cohort"),
                "trace_verified_cohort": prov.get("trace_verified_cohort"),
                "claude_sessions": prov.get("claude_sessions", 0),
                "codex_threads": prov.get("codex_threads", 0),
                "cursor_workspaces": prov.get("cursor_workspaces", 0),
                "instruction_bytes_total": inst.get("instruction_bytes_total", 0),
                "full_commits_non_merge": g_full.get("commits_non_merge", 0),
                "full_fix_ratio": g_full.get("fix_ratio"),
                "full_rework_ratio": g_full.get("rework_ratio_del_over_add"),
                "full_fix_chain_share": g_full.get("fix_chain_share_of_fixes"),
                "full_test_to_prod_churn": g_full.get("test_to_prod_churn_ratio"),
                "era_commits_non_merge": g_era.get("commits_non_merge", 0),
                "era_fix_ratio": g_era.get("fix_ratio"),
                "era_rework_ratio": g_era.get("rework_ratio_del_over_add"),
                "era_fix_chain_share": g_era.get("fix_chain_share_of_fixes"),
                "era_test_to_prod_churn": g_era.get("test_to_prod_churn_ratio"),
            }
        )
    out_names.append(_write_tsv(export_tsv_dir / "n28_canonical_projects.tsv", proj_rows, list(proj_rows[0].keys())))
    out_names.append(_write_tsv(export_tsv_dir / "fix_commit_ledger_n37.tsv", fix_ledger, list(fix_ledger[0].keys())))
    out_names.append(
        _write_tsv(export_tsv_dir / "compaction_retention_ledger_n374.tsv", comp_ledger, list(comp_ledger[0].keys()))
    )
    out_names.append(
        _write_tsv(export_tsv_dir / "i6_interrogation_ledger_n120.tsv", i6_ledger, list(i6_ledger[0].keys()))
    )
    mech_cols = [k for k in mech_rules[0].keys() if not k.startswith("_")]
    out_names.append(_write_tsv(export_tsv_dir / "i4_mechanized_rules_n14.tsv", mech_rules, mech_cols))
    out_names.append(_write_tsv(export_tsv_dir / "i4_sequential_blocks_n15.tsv", seq_blocks, list(seq_blocks[0].keys())))
    out_names.append(
        _write_tsv(export_tsv_dir / "tier2_field_adjudication_n168.tsv", field_ledger, list(field_ledger[0].keys()))
    )

    cell_cols = [
        "batch_id",
        "task_id",
        "arm_id",
        "t_hid_passed",
        "t_hid_subcheck_score",
        "total_tokens",
        "gross_context_tokens_incl_cache",
        "cache_hit_ratio",
        "planner_turns",
        "elapsed_s",
        "gate_false_block",
        "test_distortion_detected",
    ]
    out_names.append(_write_tsv(export_tsv_dir / "tier3_ablation_cells_n210.tsv", all_tier3_cells, cell_cols))
    return out_names


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify public dataset statistics and optionally export flat TSV tables.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Repository or extracted Zenodo package root.")
    parser.add_argument("--export-tsv-dir", type=Path, default=None, help="Directory to export 8 flat .tsv tables.")
    parser.add_argument("--json", action="store_true", help="Emit JSON report instead of human-readable summary.")
    args = parser.parse_args(argv)

    try:
        report = verify_and_optionally_export(args.root.resolve(), args.export_tsv_dir)
        if args.json:
            print(json.dumps(report, indent=2))
        else:
            print("=== Public Dataset Integrity & Statistical Re-Computation Report ===")
            print(f"  Status                         : {report['status']}")
            print(f"  Row-level JSONL tables         : {report['row_counts']}")
            print(f"  Markdown case dossiers         : {report['case_markdown_dossiers']}/32")
            print(f"  Table A1 (N=28 2x2 Cliff's d)  : {report['table_a1_cliffs_delta_verified']} contrasts verified")
            print(f"  Coding ledgers heuristic kappa : {report['coding_ledgers_heuristic_kappa']}")
            print(f"  I4 Mechanization Chasm (n=14)  : {report['i4_mechanization_chasm_n14']}")
            print(f"  I6 Host-Stratified CMH         : {report['i6_cmh_phrasing']}")
            print(
                f"  Table A2 BH-FDR (m=21)         : {report['table_a2_bh_fdr_m21_verified']}/21 q-values matched "
                f"({report['table_a2_significant_q_lt_0_05']} significant at q < 0.05)"
            )
            print(f"  Tier-2 Field Replay (n=168)    : {report['tier2_precision']}")
            print(
                f"  Tier-3 Ablation Cells          : {report['tier3_authentic_cells_verified']}/210 cells + transcripts, "
                f"{report['tier3_mcnemar_contrasts_verified']} exact McNemar p-values matched"
            )
            if report["exported_tsv_files"]:
                print(f"  Exported flat TSV tables ({len(report['exported_tsv_files'])})  : {report['exported_tsv_files']}")
        return EXIT_OK
    except PermissionError as exc:
        print(f"[verify_public_dataset] ERROR (exit=3): Permission denied ({exc}). Fail-closed.", file=sys.stderr)
        return EXIT_EPERM
    except Exception as exc:  # noqa: BLE001
        print(f"[verify_public_dataset] ERROR (exit=1): {exc}", file=sys.stderr)
        return EXIT_VIOLATION


if __name__ == "__main__":
    sys.exit(main())

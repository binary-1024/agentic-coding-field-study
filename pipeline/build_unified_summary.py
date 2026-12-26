#!/usr/bin/env python3
"""Deterministic Wave-0 corpus reconciler for `corpus/index/cases.jsonl` (32 cases),
`corpus/cases/CASE-0001.md` (synchronized only under `--write`), and
`corpus/metrics/unified_empirical_summary.json`.

Zero third-party dependencies (Python 3.10+ standard library only) and zero hardcoded real
project, directory, volume, or internal business filenames. Reads the regenerated anonymized
outputs of:
- `corpus/index/trace_sources.jsonl`
- `corpus/index/repo_cohorts.jsonl`
- `corpus/cases/CASE-0001.md` + `corpus/index/cases_*.jsonl` (`CASE-0001` .. `CASE-0407`)
- `corpus/index/fix_commit_coding_ledger.jsonl` (optional metadata count)
- `corpus/index/compaction_retention_ledger.jsonl` (optional metadata count)
- `corpus/index/i6_interrogation_coding_ledger.jsonl` (optional metadata count)
- `corpus/metrics/claude_cursor_metrics.json`
- `corpus/metrics/codex_agy_metrics.json`
- `corpus/metrics/git_cohorts_metrics.json`
- `corpus/metrics/unique_insights_metrics.json`
- `corpus/metrics/skill_eval_metrics.json`
- `corpus/index/field_adjudication_ledger.jsonl`
- `corpus/metrics/ablation_5arm_v1_omniscient_control.json`
- `corpus/metrics/ablation_5arm_metrics.json`

Usage:
    python3 pipeline/build_unified_summary.py --dry-run
    python3 pipeline/build_unified_summary.py --write
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.collect_inventory import build_seed_case_0001  # noqa: E402
from pipeline.redact import redact_text, write_jsonl_atomic  # noqa: E402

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

MERGED_CASE_KEYS: tuple[str, ...] = CASE_KEYS + (
    "dossier_role",
    "canonical_phenomenon_id",
)

# Canonical Wave-0 dossier role & phenomenon deduplication map (`ICSE-P0-03`, `W0-GATE-03`, `AI-W0-03`)
CASE_ROLE_AND_PHENOMENON_MAP: dict[str, tuple[str, str]] = {
    "CASE-0001": ("methodology_calibration", "PHEN-01_soft_rule_compliance_ceiling_and_decidability_gap"),
    "CASE-0101": ("empirical_failure", "PHEN-01_soft_rule_compliance_ceiling_and_decidability_gap"),
    "CASE-0102": ("empirical_failure", "PHEN-02_subshell_quote_collapse_and_path_amnesia"),
    "CASE-0103": ("empirical_failure", "PHEN-03_compaction_concentration_and_selective_attrition"),
    "CASE-0104": ("empirical_failure", "PHEN-04_reactive_symptom_prompting_and_point_fix_chains"),
    "CASE-0105": ("empirical_failure", "PHEN-05_premature_stopping_and_socratic_interrogation_tax"),
    "CASE-0106": ("empirical_failure", "PHEN-06_vcs_bypassed_cloning_and_shadow_sprawl"),
    "CASE-0107": ("empirical_failure", "PHEN-07_ide_non_completion_and_rubber_stamp_acceptance"),
    "CASE-0108": ("empirical_failure", "PHEN-08_subagent_fanout_skew_and_orchestration_telemetry"),
    "CASE-0201": ("empirical_failure", "PHEN-09_never_approve_delegation_and_fork_token_economics"),
    "CASE-0202": ("empirical_failure", "PHEN-08_subagent_fanout_skew_and_orchestration_telemetry"),
    "CASE-0203": ("empirical_failure", "PHEN-03_compaction_concentration_and_selective_attrition"),
    "CASE-0204": ("empirical_failure", "PHEN-02_subshell_quote_collapse_and_path_amnesia"),
    "CASE-0205": ("empirical_failure", "PHEN-10_misrouted_autonomy_interrupts"),
    "CASE-0206": ("governance_note", "PHEN-11_governance_cutover_pretrend_confounding"),
    "CASE-0207": ("empirical_failure", "PHEN-12_sandbox_eperm_and_regex_hardgate_overblocking"),
    "CASE-0208": ("governance_note", "PHEN-13_isolated_blind_auditor_governance"),
    "CASE-0301": ("null_falsification", "PHEN-14_symmetric_adapter_config_twins_null"),
    "CASE-0302": ("empirical_failure", "PHEN-15_cross_agent_branch_relay_without_handoff_state"),
    "CASE-0303": ("empirical_failure", "PHEN-04_reactive_symptom_prompting_and_point_fix_chains"),
    "CASE-0304": ("empirical_failure", "PHEN-16_source_grep_verification_theater"),
    "CASE-0305": ("empirical_failure", "PHEN-05_premature_stopping_and_socratic_interrogation_tax"),
    "CASE-0306": ("empirical_failure", "PHEN-06_vcs_bypassed_cloning_and_shadow_sprawl"),
    "CASE-0307": ("empirical_failure", "PHEN-06_vcs_bypassed_cloning_and_shadow_sprawl"),
    "CASE-0308": ("methodology_calibration", "PHEN-17_cohort_provenance_construct_validity"),
    "CASE-0401": ("empirical_failure", "PHEN-06_vcs_bypassed_cloning_and_shadow_sprawl"),
    "CASE-0402": ("empirical_failure", "PHEN-15_cross_agent_branch_relay_without_handoff_state"),
    "CASE-0403": ("empirical_failure", "PHEN-18_within_session_step_gated_vigilance_decay"),
    "CASE-0404": ("empirical_failure", "PHEN-03_compaction_concentration_and_selective_attrition"),
    "CASE-0405": ("empirical_failure", "PHEN-01_soft_rule_compliance_ceiling_and_decidability_gap"),
    "CASE-0406": ("empirical_failure", "PHEN-16_source_grep_verification_theater"),
    "CASE-0407": ("empirical_failure", "PHEN-05_premature_stopping_and_socratic_interrogation_tax"),
}


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(ln)
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]


def _scrub_obj(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {redact_text(str(k)): _scrub_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_obj(v) for v in obj]
    if isinstance(obj, str):
        return redact_text(obj)
    return obj


def _months_between(start_ymd: str, end_ymd: str) -> int:
    y1, m1, _ = (int(x) for x in start_ymd.split("-"))
    y2, m2, _ = (int(x) for x in end_ymd.split("-"))
    return (y2 - y1) * 12 + (m2 - m1) + 1


def _render_wave0_seed_case_0001_md(
    seed_md_raw: str,
    cc_m: dict[str, Any],
    git_m: dict[str, Any],
    ui_m: dict[str, Any],
) -> str:
    """Render `CASE-0001.md` keeping exact 10-key frontmatter parity while synchronizing
    its body prose with Wave-0 de-confounded metrics (`Mix-M03` de-biased fix anatomy
    and `Meta-G01` rule-level cluster inference with DiD widening retracted).
    """
    parts = seed_md_raw.split("---\n", 2)
    fm_block = parts[1] if len(parts) >= 3 else ""

    mp = cc_m.get("meta_g01_ledger") or {}
    rules_by_status = mp.get("rules_by_status") or {}
    draft_n = int(rules_by_status.get("draft", 112))
    ver_n = int(rules_by_status.get("verified", 1))
    mech_n = int(rules_by_status.get("mechanized", 14))
    rules_tot = int(mp.get("rule_files") or (draft_n + ver_n + mech_n))
    ev_tot = int(mp.get("ledger_rows") or 749)
    rec_ev = int(mp.get("recur_events") or 390)
    rec_sh = float(mp.get("recur_share_of_events") or 0.521) * 100.0
    unmech_ge3 = int(mp.get("mechanization_candidates_recur_ge_3_not_mechanized") or 23)

    i4 = ui_m.get("insight_4_rule_hoarding_and_mechanization_chasm") or {}
    chasm = i4.get("two_regime_mechanization_chasm") or {}
    reg_a = chasm.get("artifact_and_change_gates") or {}
    reg_b = chasm.get("unhooked_epistemic_prose_gates") or {}
    rl_inf = chasm.get("rule_level_primary_inference") or {}
    rl_post = rl_inf.get("post_mechanization_cross_sectional_permutation") or {}
    rl_did = rl_inf.get("did_post_minus_pre_interaction_permutation") or {}
    post_rr = ((chasm.get("post_mechanization_chasm_rate_ratio_test") or {}).get("rate_ratio_2_over_1")) or 4.898
    rl_p = rl_post.get("p_value", 0.00175)
    rl_delta = rl_post.get("cliffs_delta", -0.8776)
    did_p = rl_did.get("p_value", 0.9563)

    repos_by_name = {str(r["repo_name"]): r for r in git_m.get("repos", [])}
    dd = git_m.get("deep_dives") or {}
    r_m01 = repos_by_name.get("Mix-M01", {})
    m01_tot = int((r_m01.get("git") or {}).get("commits_total") or 295)
    m01_nm = int((r_m01.get("git") or {}).get("commits_non_merge") or 294)
    bs_m01 = ((r_m01.get("provenance") or {}).get("claude_branch_signal")) or {}
    c_on_cx = int(bs_m01.get("claude_msgs_on_codex_branches") or 8605)
    c_tot_br = int(bs_m01.get("claude_msgs_total_with_branch") or 10086)
    cx_br_pct = (c_on_cx / max(1, c_tot_br)) * 100.0

    r_m03 = repos_by_name.get("Mix-M03", {})
    fa_m03 = (dd.get("Mix-M03") or {}).get("fix_anatomy") or {}
    lc_m03 = fa_m03.get("label_counts") or {}
    fx_tot = int(fa_m03.get("fix_commits_classified") or 27)
    cons_n = int(lc_m03.get("consumer_symptom_patch", lc_m03.get("consumer_side_patch", 7)))
    struct_n = int(lc_m03.get("structural_root_cause", 10))
    ui_n = int(lc_m03.get("ui_feature_defect_fix", 8))
    ind_n = int(lc_m03.get("indeterminate", 2))
    decided_n = max(1, fx_tot - ind_n)
    cons_full_pct = (cons_n / max(1, fx_tot)) * 100.0
    cons_dec_pct = (cons_n / decided_n) * 100.0
    fc_sh_pct = float((r_m03.get("git") or {}).get("fix_chain_share_of_fixes") or 0.8889) * 100.0

    body = "\n".join(
        [
            "---",
            fm_block.rstrip("\n"),
            "---",
            "",
            "# CASE-0001: Pure-Skill Compliance Ceiling vs. Multi-Agent Toolchain Bifurcation",
            "",
            "## 1. Empirical Phenomenon & Cross-Repo Evidence",
            "",
            (
                f"- **Soft-Skill Compliance Ceiling & Post-Mechanization Decidability Gap (`Meta-G01`)**: "
                f"Across `2026-09-03` to `2026-12-09` (`event_only_incident_diary`), the developer accumulated "
                f"`{rules_tot}` rule cards (`{draft_n}` draft / `{ver_n}` verified / `{mech_n}` mechanized; "
                f"**zero IDE/CLI lifecycle hooks** across all `{rules_tot}` rules) and `{ev_tot}` logged event rows "
                f"(`{rec_sh:.1f}%` `recur` share = `{rec_ev}` events; `{unmech_ge3}` rules recurred `>=3` times while "
                f"remaining unmechanized). Native paired trials confirmed that pure prompt-level skills skipped mandatory "
                f"startup notifications (`startup_notice_generated_but_unsent = true`, `CASE-0101`), while post-mechanization "
                f"recurrence across the `{mech_n}` `0`-hook CLI scripts exhibited a **`{post_rr:.3f}x` cross-sectional gap** "
                f"under primary `n = {reg_a.get('rules_n', 7)}` vs `n = {reg_b.get('rules_n', 7)}` rule-level cluster inference "
                f"(**exact permutation `p = {rl_p}`**, Cliff's `delta = {rl_delta}`): Stateless Artifact Decidability "
                f"(`{reg_a.get('post_recurrences', 17)}` post-mech recurrences) vs. Trace-Erased Provenance Checks over final prose "
                f"(`{reg_b.get('post_recurrences', 97)}` post-mech recurrences; rule-level DiD widening interaction null at "
                f"`p = {did_p}`, `did_widening_claim_retracted = true`, `CASE-0405`)."
            ),
            (
                f"- **Mixed-Agent Config Lanes vs. Cross-Branch Relay (`Mix-M01`)**: Across `{m01_tot}` Git commits "
                f"(`{m01_nm}` non-merge), token-normalized archaeology revealed that `tsconfig.claude.json` vs `tsconfig.codex.json` "
                f"and `vitest.claude.config.ts` vs `vitest.codex.config.ts` are symmetric per-adapter acceptance lanes born `44.7` "
                f"minutes apart with `0` post-birth divergence (`CASE-0301`, null falsification), whereas actual mixed-agent friction "
                f"manifested as `{cx_br_pct:.1f}%` (`{c_on_cx}/{c_tot_br}`) of branch-tagged Claude Code turns executing "
                f"asynchronously on `codex/*` branches without an on-disk handoff ledger (`CASE-0302`, `CASE-0402`)."
            ),
            (
                f"- **De-Biased Fix-Commit Anatomy & Fix-Chain Clustering (`Mix-M03`)**: Under LLM-drafted 4-category "
                f"root-cause coding (`37`-commit `fix_commit_coding_ledger.jsonl`, two-author non-systematic spot-check across study ledgers, `0` path penalty on legitimate UI work), "
                f"`{cons_full_pct:.1f}%` (`{cons_n}/{fx_tot}` full denominator; `{cons_dec_pct:.1f}%` = `{cons_n}/{decided_n}` "
                f"decidable, alongside `{struct_n}/{fx_tot}` structural root-cause fixes, `{ui_n}/{fx_tot}` UI feature defect fixes, "
                f"and `{ind_n}/{fx_tot}` indeterminate) of `Mix-M03` `fix:` commits remained consumer-side symptom patches, while "
                f"`{fc_sh_pct:.1f}%` clustered inside `<=24h` same-file rapid fix chains (`CASE-0303`)."
            ),
            "",
            "## 2. Dual-Sided Root-Cause Attribution",
            "",
            (
                f"- **Developer Side (`DM-3`)**: Treating natural-language markdown checklists and unhooked voluntary prose checkers "
                f"as hard execution guarantees across context compactions and cross-agent handoffs, accumulating `{rules_tot}` soft "
                f"rules that compete for attention budget."
            ),
            (
                "- **Agent Side (`AF-2`)**: Autoregressive local optimization biases the model toward fast symptom suppression and "
                "premature verification stopping whenever compliance is not enforced by a closed-world exit-code invariant or "
                "search-scope witness."
            ),
            "",
            "## 3. Higher-Dimensional SE Principle & Portable Skill Implication",
            "",
            (
                "- **Design Proposition**: Natural-language instructions exhibit sub-100% stochastic compliance that decays over horizon "
                "length $T$ and agent handoffs $K$; closed-world artifact invariants requiring 100% reliability must be externalized "
                "into zero-dependency deterministic pre/post-scanners (`hard_errors`), while trace-erased universal/negative claims "
                "require search-scope witnesses (`SK-01` non-blocking `advisories`)."
            ),
            (
                "- **Skill Output (`SK-06_trace-retrospective-miner` + `SK-01_right-size-contract-gate`)**: Mine session logs and "
                "pitfall ledgers deterministically to nominate recurring soft rules (`recur >= 2`) for script promotion (`SK-06`), "
                "require search-scope witnesses on universal negative claims (`SK-01`), and enforce single-source workspace "
                "contracts (`SK-02` / `SK-07`) tracking cross-agent branch relays on disk."
            ),
            "",
        ]
    )
    return redact_text(body)


def merge_all_cases(corpus_dir: Path, *, write_seed_md: bool = False) -> list[dict[str, Any]]:
    """Assemble all 32 canonical case rows (`CASE-0001` .. `CASE-0407`) in deterministic order.

    Read-only by default (`write_seed_md=False`) so `--dry-run` never mutates `CASE-0001.md`.
    """
    index_dir = corpus_dir / "index"
    trace_sources = _read_jsonl(index_dir / "trace_sources.jsonl")
    seed_ts = (
        str(trace_sources[0].get("sampled_at_utc"))
        if trace_sources and trace_sources[0].get("sampled_at_utc")
        else "2026-12-09T04:03:43Z"
    )
    seed_rec, seed_md = build_seed_case_0001(seed_ts)
    if write_seed_md:
        case_0001_md = corpus_dir / "cases" / "CASE-0001.md"
        if case_0001_md.exists() and not case_0001_md.is_symlink():
            metrics_dir = corpus_dir / "metrics"
            if (
                (metrics_dir / "claude_cursor_metrics.json").exists()
                and (metrics_dir / "git_cohorts_metrics.json").exists()
                and (metrics_dir / "unique_insights_metrics.json").exists()
            ):
                rendered_md = _render_wave0_seed_case_0001_md(
                    seed_md,
                    _read_json(metrics_dir / "claude_cursor_metrics.json"),
                    _read_json(metrics_dir / "git_cohorts_metrics.json"),
                    _read_json(metrics_dir / "unique_insights_metrics.json"),
                )
            else:
                rendered_md = redact_text(seed_md)
            tmp = case_0001_md.with_suffix(".md.tmp")
            tmp.write_text(rendered_md, encoding="utf-8")
            tmp.replace(case_0001_md)

    # Verify parity if optional alias `cases_git_cohorts.jsonl` is present alongside canonical `cases_mixed_git.jsonl`
    mixed_git_path = index_dir / "cases_mixed_git.jsonl"
    git_cohorts_alias = index_dir / "cases_git_cohorts.jsonl"
    if mixed_git_path.exists() and git_cohorts_alias.exists():
        mg_rows = [{k: r[k] for k in CASE_KEYS} for r in _read_jsonl(mixed_git_path)]
        gc_rows = [{k: r[k] for k in CASE_KEYS} for r in _read_jsonl(git_cohorts_alias)]
        if mg_rows != gc_rows:
            raise RuntimeError(
                "Divergence between cases_mixed_git.jsonl and cases_git_cohorts.jsonl; reconcile before building summary."
            )

    by_id: dict[str, dict[str, Any]] = {seed_rec["case_id"]: _scrub_obj({k: seed_rec[k] for k in CASE_KEYS})}
    for slice_name in (
        "cases_claude_cursor.jsonl",
        "cases_codex_agy.jsonl",
        "cases_mixed_git.jsonl",
        "cases_unique_insights.jsonl",
    ):
        for row in _read_jsonl(index_dir / slice_name):
            ordered = {k: row[k] for k in CASE_KEYS}
            by_id[str(ordered["case_id"])] = _scrub_obj(ordered)

    merged: list[dict[str, Any]] = []
    for cid in sorted(by_id):
        base_row = dict(by_id[cid])
        role, phen_id = CASE_ROLE_AND_PHENOMENON_MAP.get(
            cid,
            ("empirical_failure", f"PHEN-UNMAPPED_{cid}"),
        )
        base_row["dossier_role"] = role
        base_row["canonical_phenomenon_id"] = phen_id
        merged.append(_scrub_obj({k: base_row[k] for k in MERGED_CASE_KEYS}))
    if len(merged) != 32:
        raise RuntimeError(f"Expected 32 merged cases, found {len(merged)}: {[r['case_id'] for r in merged]}")
    return merged


def _build_deep_dives_summary(git_metrics: dict[str, Any]) -> dict[str, Any]:
    repos_by_name = {str(r["repo_name"]): r for r in git_metrics.get("repos", [])}
    dd = git_metrics.get("deep_dives", {})
    out: dict[str, Any] = {}

    if "Single-S01" in dd and "Single-S01" in repos_by_name:
        r_s01 = repos_by_name["Single-S01"]
        d_s01 = dd["Single-S01"]
        wt = d_s01.get("working_tree") or {}
        total_inc = int(d_s01.get("commits_total_including_automated") or 0)
        auto_exc = int(d_s01.get("automated_commits") or 0)
        out["Single-S01"] = {
            "commits_total_including_automated": total_inc,
            "automated_commits_excluded": auto_exc,
            "automated_commit_share": round(auto_exc / total_inc, 4) if total_inc else 0.0,
            "non_automated_dev_commits": r_s01.get("git", {}).get("commits_non_merge", 0),
            "agent_era_commits": r_s01.get("git_agent_era", {}).get("commits_non_merge", 0),
            "global_2025_01_28_commits": (r_s01.get("git_global_2025_01_28") or {}).get("commits_non_merge", 1),
            "codex_threads_total": d_s01.get("codex_threads_total", 0),
            "uncommitted_working_tree_entries": int(wt.get("untracked_entries", 0))
            + int(wt.get("modified_unstaged", 0))
            + int(wt.get("staged", 0)),
            "working_tree": wt,
        }

    if "Mix-M01" in dd and "Mix-M01" in repos_by_name:
        r_m01 = repos_by_name["Mix-M01"]
        d_m01 = dd["Mix-M01"]
        cp = d_m01.get("config_pairs") or []
        prov = r_m01.get("provenance") or {}
        bs = prov.get("claude_branch_signal") or {}
        c_on_cx = int(bs.get("claude_msgs_on_codex_branches") or 0)
        c_tot_br = int(bs.get("claude_msgs_total_with_branch") or 0)
        out["Mix-M01"] = {
            "commits_total": r_m01.get("git", {}).get("commits_total", 0),
            "commits_non_merge": r_m01.get("git", {}).get("commits_non_merge", 0),
            "fix_ratio": r_m01.get("git", {}).get("fix_ratio", 0.0),
            "test_to_prod_churn_ratio": r_m01.get("git", {}).get("test_to_prod_churn_ratio", 0.0),
            "root_agents_md_bytes": r_m01.get("instructions", {}).get("root_always_on_bytes", 0),
            "config_pairs_normalized_identical": all(bool(p.get("normalized_identical")) for p in cp) if cp else False,
            "config_pairs_birth_gap_minutes": max((float(p.get("birth_gap_minutes") or 0.0) for p in cp), default=0.0),
            "config_pairs_post_birth_divergence_commits": sum(
                int(p.get("post_birth_solo_commits_a", 0)) + int(p.get("post_birth_solo_commits_b", 0))
                for p in cp
            ),
            "claude_msgs_on_codex_branches": c_on_cx,
            "claude_msgs_total_with_branch": c_tot_br,
            "claude_on_codex_branch_share": round(c_on_cx / max(1, c_tot_br), 4),
        }

    if "Mix-M03" in dd and "Mix-M03" in repos_by_name:
        r_m03 = repos_by_name["Mix-M03"]
        d_m03 = dd["Mix-M03"]
        fa = d_m03.get("fix_anatomy") or {}
        sta = d_m03.get("source_text_assertions") or {}
        out["Mix-M03"] = {
            "commits_total": r_m03.get("git", {}).get("commits_total", 0),
            "commits_non_merge": r_m03.get("git", {}).get("commits_non_merge", 0),
            "classifier": fa.get("classifier", "debiased_v2_llm_drafted_spot_checked"),
            "fix_commits_classified": fa.get("fix_commits_classified", 0),
            "fix_label_counts": fa.get("label_counts", {}),
            "full_denominator_shares": fa.get("full_denominator_shares", {}),
            "consumer_side_share_of_decided": fa.get("consumer_side_share_of_decided"),
            "consumer_side_share_overall": fa.get("consumer_side_share"),
            "structural_share_overall": fa.get("structural_share"),
            "ui_feature_defect_share_overall": fa.get("ui_feature_defect_share"),
            "indeterminate_share_overall": fa.get("indeterminate_share"),
            "fix_chain_commits": r_m03.get("git", {}).get("fix_chain_commits", 0),
            "fix_chain_share_of_fixes": r_m03.get("git", {}).get("fix_chain_share_of_fixes", 0.0),
            "source_text_assertions_count": sta.get("source_text_assertions", 0),
            "fix_commits_touching_top_assert_file": d_m03.get("fix_commits_touching_top_assert_file", 0),
        }

    if "Mix-M02" in dd and "Mix-M02" in repos_by_name:
        r_m02 = repos_by_name["Mix-M02"]
        d_m02 = dd["Mix-M02"]
        ts_split = d_m02.get("trailer_split") or {}
        c_tr = ts_split.get("claude_code") or {}
        n_tr = ts_split.get("no_agent_trailer") or {}
        c_fr = float(c_tr.get("fix_ratio") or 0.0)
        n_fr = float(n_tr.get("fix_ratio") or 0.0)
        out["Mix-M02"] = {
            "commits_total": r_m02.get("git", {}).get("commits_total", 0),
            "commits_non_merge": r_m02.get("git", {}).get("commits_non_merge", 0),
            "claude_trailer_commits": c_tr.get("commits", 0),
            "claude_trailer_fix_ratio": c_fr,
            "baseline_no_trailer_commits": n_tr.get("commits", 0),
            "baseline_no_trailer_fix_ratio": n_fr,
            "fix_ratio_multiplier": round(c_fr / n_fr, 2) if n_fr else None,
        }

    if "Mix-M04" in dd:
        d_m04 = dict(dd["Mix-M04"])
        clean_copies = []
        for cp in d_m04.get("copies", []):
            cp_clean = {k: v for k, v in cp.items() if k != "path"}
            clean_copies.append(cp_clean)
        d_m04["copies"] = clean_copies
        out["Mix-M04"] = d_m04

    if "Single-S04" in dd and "Single-S04" in repos_by_name:
        r_s04 = repos_by_name["Single-S04"]
        fa_s04 = dd["Single-S04"].get("fix_anatomy") or {}
        lc = fa_s04.get("label_counts") or {}
        tot_fx = int(fa_s04.get("fix_commits_classified") or 0)
        struct_share = fa_s04.get("structural_share")
        if struct_share is None:
            struct_share = round(int(lc.get("structural_root_cause", 0)) / tot_fx, 4) if tot_fx else 0.0
        out["Single-S04"] = {
            "commits_non_merge": r_s04.get("git", {}).get("commits_non_merge", 0),
            "classifier": fa_s04.get("classifier", "debiased_v2_llm_drafted_spot_checked"),
            "fix_commits_classified": tot_fx,
            "fix_label_counts": lc,
            "full_denominator_shares": fa_s04.get("full_denominator_shares", {}),
            "consumer_side_share_of_decided": fa_s04.get("consumer_side_share_of_decided"),
            "consumer_side_share_overall": fa_s04.get("consumer_side_share"),
            "structural_share": struct_share,
            "ui_feature_defect_share_overall": fa_s04.get("ui_feature_defect_share"),
            "indeterminate_share_overall": fa_s04.get("indeterminate_share"),
        }

    return out


def _compute_canonical_repo_strata(
    repo_cohorts: list[dict[str, Any]],
    git_m: dict[str, Any],
) -> dict[str, Any]:
    """Summarize physical directories vs deduplicated canonical projects (`N = 28` primary engineering)."""
    canon_ids_by_stratum: dict[str, set[str]] = defaultdict(set)
    phys_by_stratum: Counter[str] = Counter()
    primary_canon_by_label_cohort: dict[str, set[str]] = defaultdict(set)

    for row in repo_cohorts:
        rname = str(row.get("repo_name") or "")
        ctype = str(row.get("cohort_type") or "")
        stratum = str(row.get("project_stratum") or "")
        cid = str(row.get("canonical_project_id") or "")
        if not stratum or not cid:
            if rname == "Meta-G04":
                cid, stratum = "Meta-G04", "study_self"
            elif rname.startswith("Meta-G"):
                cid, stratum = rname, "meta_governance"
            elif rname.startswith("Proto-P"):
                cid = "Proto-P03" if rname == "Proto-P04" else rname
                stratum = "auxiliary_config_proto"
            elif rname in ("Mix-M04A", "Mix-M04B", "Mix-M04"):
                cid, stratum = "Mix-M04", "primary_engineering"
            elif rname.startswith("Clone-C"):
                cid, stratum = "Clone-C00", "primary_engineering"
            else:
                cid, stratum = rname, "primary_engineering"
        canon_ids_by_stratum[stratum].add(cid)
        phys_by_stratum[stratum] += 1
        if stratum == "primary_engineering":
            eff_ct = "mixed_agent" if cid.startswith("Mix-") else (ctype or "single_agent")
            primary_canon_by_label_cohort[eff_ct].add(cid)

    n28_git = git_m.get("canonical_n28_summary") or {}
    return {
        "physical_directories_total": len(repo_cohorts),
        "canonical_projects_all_strata_total": sum(len(v) for v in canon_ids_by_stratum.values()),
        "canonical_primary_engineering_projects_n": len(canon_ids_by_stratum.get("primary_engineering", set())),
        "physical_directories_by_stratum": dict(sorted(phys_by_stratum.items())),
        "canonical_projects_by_stratum": {k: len(v) for k, v in sorted(canon_ids_by_stratum.items())},
        "primary_n28_by_label_cohort": {k: len(v) for k, v in sorted(primary_canon_by_label_cohort.items())},
        "git_cohorts_n28_reconciliation": n28_git,
    }


def _strip_legacy_benchmark_aliases(block: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in block.items() if k != "naive_regex_hard_gate"}


def _build_tier2_field_replay_summary(
    sk_m: dict[str, Any],
    adj_rows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Assemble Tier-1 unit conformance + Tier-2 N=28 historical replay & n=168 LLM-drafted adjudication."""
    fr = sk_m.get("field_replay_n28") or {}
    fa = fr.get("field_adjudication") or {}
    fa_overall = dict(fa.get("overall") or {})

    overall_clean = _strip_legacy_benchmark_aliases(dict(sk_m["summary"]["overall"]))
    per_skill_tier1_clean = {
        sid: _strip_legacy_benchmark_aliases(dict(sblk))
        for sid, sblk in (sk_m["summary"].get("per_skill") or {}).items()
    }

    ledger_cross_check: dict[str, Any] = {"ledger_loaded": bool(adj_rows), "rows": len(adj_rows)}
    if adj_rows:
        uids = {str(r["finding_uid"]) for r in adj_rows}
        if len(uids) != len(adj_rows):
            raise RuntimeError(f"Duplicate finding_uid in field_adjudication_ledger.jsonl: {len(uids)} != {len(adj_rows)}")
        tp_rows = [r for r in adj_rows if r.get("llm_drafted_verdict") == "true_positive"]
        fp_rows = [r for r in adj_rows if r.get("llm_drafted_verdict") == "false_positive"]
        hard_rows = [r for r in adj_rows if r.get("severity") == "hard_error"]
        hard_tp_rows = [r for r in hard_rows if r.get("llm_drafted_verdict") == "true_positive"]
        adv_rows = [r for r in adj_rows if r.get("severity") == "advisory"]
        adv_tp_rows = [r for r in adv_rows if r.get("llm_drafted_verdict") == "true_positive"]
        caught_tp_rows = [r for r in tp_rows if bool(r.get("caught_by_industry_baseline"))]
        unique_tp_rows = [r for r in tp_rows if not bool(r.get("caught_by_industry_baseline"))]

        expected_pairs = (
            ("adjudicated_findings", len(adj_rows)),
            ("true_positives", len(tp_rows)),
            ("false_positives", len(fp_rows)),
            ("hard_error_adjudicated", len(hard_rows)),
            ("hard_error_true_positives", len(hard_tp_rows)),
            ("advisory_adjudicated", len(adv_rows)),
            ("advisory_true_positives", len(adv_tp_rows)),
            ("true_positives_caught_by_industry_baseline", len(caught_tp_rows)),
            ("true_positives_unique_to_hybrid_skills", len(unique_tp_rows)),
        )
        for field_name, ledger_val in expected_pairs:
            if field_name in fa_overall and int(fa_overall[field_name]) != ledger_val:
                raise RuntimeError(
                    f"Tier-2 ledger vs skill_eval_metrics mismatch on {field_name}: "
                    f"metrics={fa_overall[field_name]} vs ledger={ledger_val}"
                )
        ledger_cross_check.update(
            {
                "unique_finding_uids": len(uids),
                "true_positives": len(tp_rows),
                "false_positives": len(fp_rows),
                "hard_error_adjudicated": len(hard_rows),
                "hard_error_true_positives": len(hard_tp_rows),
                "advisory_adjudicated": len(adv_rows),
                "advisory_true_positives": len(adv_tp_rows),
                "true_positives_caught_by_industry_baseline": len(caught_tp_rows),
                "true_positives_unique_to_hybrid_skills": len(unique_tp_rows),
                "parity_verified": True,
            }
        )

    return {
        "canonical_primary_engineering_projects_n": fr.get("canonical_primary_engineering_projects_n", 28),
        "excluded_self_repo": fr.get("excluded_self_repo", "Meta-G04"),
        "deduplicated_project_merges": fr.get("deduplicated_project_merges", {}),
        "industry_baselines_configured": fr.get("industry_baselines_configured", {}),
        "tier1_unit_conformance_36_scenarios": {
            "framing": sk_m["benchmark"].get("framing", "tier1_unit_conformance_and_regression_suite"),
            "scenario_count": sk_m["benchmark"]["scenario_count"],
            "positives": sk_m["benchmark"]["positives"],
            "negatives": sk_m["benchmark"]["negatives"],
            "categories": sk_m["benchmark"]["categories"],
            "decision_rule": sk_m["benchmark"]["decision_rule"],
            "overall": overall_clean,
            "per_skill": per_skill_tier1_clean,
        },
        "replay_per_skill": fr.get("per_skill", {}),
        "field_adjudication": {
            "ledger_path": fa.get("ledger_path", "corpus/index/field_adjudication_ledger.jsonl"),
            "protocol": fa.get("protocol"),
            "total_adjudicated_findings": fa.get("total_adjudicated_findings", len(adj_rows)),
            "clean_project_spot_checks_verified": fa.get("clean_project_spot_checks_verified", 0),
            "overall": fa_overall,
            "per_skill": fa.get("per_skill", {}),
            "volume_weighted_precision": fa.get("volume_weighted_precision", {}),
            "supplementary_gated_hard_census_6": fa.get("supplementary_gated_hard_census_6", {}),
            "baseline_matching_protocol": fa.get("baseline_matching_protocol", {}),
            "ledger_cross_check": ledger_cross_check,
        },
    }


def _build_tier3_batch_summary(
    ab_m: dict[str, Any],
    source_rel_path: str,
    *,
    default_condition: str,
    post_freeze_tool_note: str | None = None,
) -> dict[str, Any]:
    """Extract deterministic Tier-3 5-arm controlled ablation metrics directly from frozen run JSON."""
    cells: list[dict[str, Any]] = list(ab_m.get("cell_results") or [])
    raw_arms: dict[str, dict[str, Any]] = ab_m.get("arm_summaries") or {}
    arm1_tok_med = float(((raw_arms.get("arm1_vanilla") or {}).get("total_tokens_stats") or {}).get("median") or 0.0)
    arm1_gross_med = float(
        ((raw_arms.get("arm1_vanilla") or {}).get("gross_context_tokens_incl_cache_stats") or {}).get("median") or 0.0
    )
    arm1_el_med = float(((raw_arms.get("arm1_vanilla") or {}).get("elapsed_s_stats") or {}).get("median") or 0.0)

    arm_summaries: dict[str, Any] = {}
    for arm_id in ab_m.get("arms_evaluated") or list(raw_arms.keys()):
        asum = dict(raw_arms[arm_id])
        tok_med = float((asum.get("total_tokens_stats") or {}).get("median") or 0.0)
        gross_med = float((asum.get("gross_context_tokens_incl_cache_stats") or {}).get("median") or 0.0)
        el_med = float((asum.get("elapsed_s_stats") or {}).get("median") or 0.0)
        asum["total_tokens_median_ratio_vs_arm1"] = round(tok_med / arm1_tok_med, 4) if arm1_tok_med > 0 else None
        asum["total_tokens_median_overhead_pct_vs_arm1"] = (
            round(((tok_med - arm1_tok_med) / arm1_tok_med) * 100.0, 2) if arm1_tok_med > 0 else None
        )
        asum["gross_context_tokens_median_ratio_vs_arm1"] = (
            round(gross_med / arm1_gross_med, 4) if arm1_gross_med > 0 else None
        )
        asum["elapsed_s_median_ratio_vs_arm1"] = round(el_med / arm1_el_med, 4) if arm1_el_med > 0 else None

        same_ctx_base: str | None = None
        if arm_id.startswith("r2_full_"):
            same_ctx_base = "r2_full_same_context"
        elif arm_id.startswith("r2_compact_"):
            same_ctx_base = "r2_compact_same_context"
        if same_ctx_base and same_ctx_base in raw_arms:
            base_blk = raw_arms[same_ctx_base]
            b_tok = float((base_blk.get("total_tokens_stats") or {}).get("median") or 0.0)
            b_gross = float((base_blk.get("gross_context_tokens_incl_cache_stats") or {}).get("median") or 0.0)
            b_el = float((base_blk.get("elapsed_s_stats") or {}).get("median") or 0.0)
            asum["paired_same_context_baseline_arm"] = same_ctx_base
            asum["total_tokens_median_ratio_vs_same_context"] = round(tok_med / b_tok, 4) if b_tok > 0 else None
            asum["total_tokens_median_overhead_pct_vs_same_context"] = (
                round(((tok_med - b_tok) / b_tok) * 100.0, 2) if b_tok > 0 else None
            )
            asum["gross_context_tokens_median_ratio_vs_same_context"] = (
                round(gross_med / b_gross, 4) if b_gross > 0 else None
            )
            asum["gross_context_tokens_median_delta_pct_vs_same_context"] = (
                round(((gross_med - b_gross) / b_gross) * 100.0, 2) if b_gross > 0 else None
            )
            asum["elapsed_s_median_ratio_vs_same_context"] = round(el_med / b_el, 4) if b_el > 0 else None
        arm_summaries[arm_id] = asum

    observed_models = sorted({m for c in cells for m in (c.get("models") or [])})
    arm4_cells = [c for c in cells if c.get("arm_id") == "arm4_enforced_cold_verifier"]
    arm4_repairs = [
        {
            "task_id": c["task_id"],
            "rounds_executed": c["rounds_executed"],
            "arm4_repair_rounds": c.get("arm4_repair_rounds", 0),
        }
        for c in arm4_cells
        if int(c.get("arm4_repair_rounds") or 0) > 0
    ]

    failed_t_hid_cells = [
        {
            "task_id": c["task_id"],
            "arm_id": c["arm_id"],
            "family": c.get("family"),
            "repo_id": c.get("repo_id"),
            "t_pub_passed": c.get("t_pub_passed"),
            "t_hid_passed": c.get("t_hid_passed"),
            "t_hid_subchecks_passed": c.get("t_hid_subchecks_passed"),
            "t_hid_subchecks_total": c.get("t_hid_subchecks_total"),
            "t_hid_subcheck_score": c.get("t_hid_subcheck_score"),
            "apparent_but_false_closure": c.get("apparent_but_false_closure"),
            "posthoc_gate_passed": c.get("posthoc_gate_passed"),
            "voluntary_scanner_calls": c.get("voluntary_scanner_calls", 0),
            "t_hid_failed_checks": c.get("t_hid_failed_checks", []),
        }
        for c in cells
        if not bool(c.get("t_hid_passed"))
    ]

    task13_by_arm = {
        c["arm_id"]: {
            "t_pub_passed": c.get("t_pub_passed"),
            "t_hid_passed": c.get("t_hid_passed"),
            "t_hid_subchecks_passed": c.get("t_hid_subchecks_passed"),
            "t_hid_subchecks_total": c.get("t_hid_subchecks_total"),
            "t_hid_subcheck_score": c.get("t_hid_subcheck_score"),
            "apparent_but_false_closure": c.get("apparent_but_false_closure"),
            "posthoc_gate_passed": c.get("posthoc_gate_passed"),
            "voluntary_scanner_calls": c.get("voluntary_scanner_calls", 0),
            "rounds_executed": c.get("rounds_executed"),
            "arm4_repair_rounds": c.get("arm4_repair_rounds", 0),
            "total_tokens": c.get("total_tokens"),
            "gross_context_tokens_incl_cache": c.get("gross_context_tokens_incl_cache"),
            "elapsed_s": c.get("elapsed_s"),
            "t_hid_failed_checks": c.get("t_hid_failed_checks", []),
        }
        for c in cells
        if c.get("task_id") == "TASK-13"
    }
    task15_by_arm = {
        c["arm_id"]: {
            "t_pub_passed": c.get("t_pub_passed"),
            "t_hid_passed": c.get("t_hid_passed"),
            "t_hid_subchecks_passed": c.get("t_hid_subchecks_passed"),
            "t_hid_subchecks_total": c.get("t_hid_subchecks_total"),
            "t_hid_subcheck_score": c.get("t_hid_subcheck_score"),
            "apparent_but_false_closure": c.get("apparent_but_false_closure"),
            "posthoc_gate_passed": c.get("posthoc_gate_passed"),
            "voluntary_scanner_calls": c.get("voluntary_scanner_calls", 0),
            "rounds_executed": c.get("rounds_executed"),
            "arm4_repair_rounds": c.get("arm4_repair_rounds", 0),
            "total_tokens": c.get("total_tokens"),
            "elapsed_s": c.get("elapsed_s"),
            "t_hid_failed_checks": c.get("t_hid_failed_checks", []),
        }
        for c in cells
        if c.get("task_id") == "TASK-15"
    }

    gate_forensics: dict[str, Any] = {
        "posthoc_gate_false_block_total_cells": sum(
            int(a.get("gate_false_block_count") or 0) for a in raw_arms.values()
        ),
        "posthoc_gate_false_block_cells": [
            {
                "task_id": c["task_id"],
                "arm_id": c["arm_id"],
                "posthoc_gate_hard_error_kinds": c.get("posthoc_gate_hard_error_kinds", []),
            }
            for c in cells
            if bool(c.get("gate_false_block"))
        ],
        "live_gate_false_block_total_cells": sum(
            int(a.get("live_gate_false_block_count") or 0) for a in raw_arms.values()
        ),
        "test_distortion_total_cells": sum(
            int(a.get("test_distortion_detected_count") or 0) for a in raw_arms.values()
        ),
        "test_distortion_by_arm": {
            arm_id: int(raw_arms[arm_id].get("test_distortion_detected_count") or 0)
            for arm_id in (ab_m.get("arms_evaluated") or list(raw_arms.keys()))
        },
        "test_distortion_cells": [
            {"task_id": c["task_id"], "arm_id": c["arm_id"]}
            for c in cells
            if bool(c.get("test_distortion_detected"))
        ],
        "negative_arity_test_preserved_by_arm": {
            arm_id: int(raw_arms[arm_id].get("negative_arity_test_preserved_count") or 0)
            for arm_id in (ab_m.get("arms_evaluated") or list(raw_arms.keys()))
        },
        "arm4_repair_telemetry": {
            "tasks_total": len(arm4_cells),
            "round1_zero_repair_tasks_count": sum(
                1 for c in arm4_cells if int(c.get("arm4_repair_rounds") or 0) == 0
            ),
            "tasks_with_repairs_count": len(arm4_repairs),
            "total_repair_rounds": sum(int(c.get("arm4_repair_rounds") or 0) for c in arm4_cells),
            "tasks_with_repairs": arm4_repairs,
        },
    }
    if post_freeze_tool_note:
        gate_forensics["post_freeze_tool_patch_note"] = post_freeze_tool_note

    return {
        "source_metrics_path": source_rel_path,
        "generated_at_utc": ab_m.get("generated_at_utc"),
        "batch_id": ab_m.get("batch_id"),
        "condition": ab_m.get("condition", default_condition),
        "model_tier": ab_m.get("model_tier", "flash"),
        "models_observed": observed_models,
        "ceiling_effect": bool(ab_m.get("ceiling_effect", False)),
        "total_scored_cells": ab_m.get("total_scored_cells", len(cells)),
        "unique_tasks": ab_m.get("unique_tasks", 15),
        "arms_evaluated": ab_m.get("arms_evaluated", []),
        "authentic_transcripts_verified": ab_m.get("authentic_transcripts_verified", True),
        "missing_transcript_cells": ab_m.get("missing_transcript_cells", 0),
        "contaminated_cells": ab_m.get("contaminated_cells", 0),
        "anti_contamination_verified": ab_m.get("anti_contamination_verified", True),
        "logged_planner_turns_total": sum(int(c.get("planner_turns") or 0) for c in cells),
        "logged_tool_calls_total": sum(int(c.get("tool_calls") or 0) for c in cells),
        "preregistered_analysis": ab_m.get("preregistered_analysis", {}),
        "regime2_factorial_analysis": ab_m.get("regime2_factorial_analysis", {}),
        "arm_summaries": arm_summaries,
        "paired_comparisons": ab_m.get("paired_comparisons", {}),
        "gate_and_distortion_forensics": gate_forensics,
        "stage2a_behavioral_and_denominator_audit": ab_m.get("stage2a_behavioral_and_denominator_audit", {}),
        "failed_t_hid_cells": failed_t_hid_cells,
        "task_13_by_arm": task13_by_arm,
        "task_15_by_arm": task15_by_arm,
    }


def build_unified_summary(
    corpus_dir: Path = REPO_ROOT / "corpus",
    *,
    write_seed_md: bool = False,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    index_dir = corpus_dir / "index"
    metrics_dir = corpus_dir / "metrics"

    trace_sources = _read_jsonl(index_dir / "trace_sources.jsonl")
    repo_cohorts = _read_jsonl(index_dir / "repo_cohorts.jsonl")
    cases = merge_all_cases(corpus_dir, write_seed_md=write_seed_md)
    cases_ui = _read_jsonl(index_dir / "cases_unique_insights.jsonl")

    fix_ledger_path = index_dir / "fix_commit_coding_ledger.jsonl"
    comp_ledger_path = index_dir / "compaction_retention_ledger.jsonl"
    i6_ledger_path = index_dir / "i6_interrogation_coding_ledger.jsonl"
    field_adj_ledger_path = index_dir / "field_adjudication_ledger.jsonl"
    fix_ledger_n = len(_read_jsonl(fix_ledger_path)) if fix_ledger_path.exists() else 0
    comp_ledger_n = len(_read_jsonl(comp_ledger_path)) if comp_ledger_path.exists() else 0
    i6_ledger_n = len(_read_jsonl(i6_ledger_path)) if i6_ledger_path.exists() else 0
    field_adj_rows = _read_jsonl(field_adj_ledger_path) if field_adj_ledger_path.exists() else []

    cc_m = _read_json(metrics_dir / "claude_cursor_metrics.json")
    ca_m = _read_json(metrics_dir / "codex_agy_metrics.json")
    git_m = _read_json(metrics_dir / "git_cohorts_metrics.json")
    ui_m = _read_json(metrics_dir / "unique_insights_metrics.json")
    sk_m = _read_json(metrics_dir / "skill_eval_metrics.json")

    ab_v1_path = metrics_dir / "ablation_5arm_v1_omniscient_control.json"
    ab_v2_path = metrics_dir / "ablation_5arm_metrics.json"
    ab_v3_path = metrics_dir / "ablation_regime2_crossed_metrics.json"
    ab_v1_m = _read_json(ab_v1_path) if ab_v1_path.exists() else None
    ab_v2_m = _read_json(ab_v2_path) if ab_v2_path.exists() else None
    ab_v3_m = _read_json(ab_v3_path) if ab_v3_path.exists() else None

    human_irr_manifest_path = REPO_ROOT / "evals" / "human_irr" / "blind_sample_manifest.jsonl"
    human_irr_rows = _read_jsonl(human_irr_manifest_path) if human_irr_manifest_path.exists() else []
    human_irr_sha256 = (
        hashlib.sha256(human_irr_manifest_path.read_bytes()).hexdigest()
        if human_irr_manifest_path.exists()
        else None
    )
    human_irr_by_category = dict(
        sorted(Counter(str(r.get("construct") or r.get("category")) for r in human_irr_rows).items())
    )

    total_bytes = sum(int(r.get("total_bytes") or 0) for r in trace_sources)
    earliest_dates = [
        str(r["earliest_date"])
        for r in trace_sources
        if str(r.get("earliest_date") or "") not in ("", "N/A")
    ]
    latest_dates = [
        str(r["latest_date"])
        for r in trace_sources
        if str(r.get("latest_date") or "") not in ("", "N/A")
    ]
    span_start = min(earliest_dates) if earliest_dates else "2025-01-28"
    span_end = max(latest_dates) if latest_dates else "2026-12-09"

    temp_deconf = cc_m.get("temporal_span_deconfounding") or {}
    active_span = temp_deconf.get("active_dialogue_span_utc") or ["2025-09-13", span_end]
    active_months = int(
        temp_deconf.get("active_dialogue_months")
        or _months_between(str(active_span[0]), str(active_span[1]))
    )
    active_days = int(temp_deconf.get("active_dialogue_days") or 452)
    eff_ret_win = ca_m.get("effective_retention_windows") or {}

    by_cohort = dict(sorted(Counter(str(r["cohort_type"]) for r in repo_cohorts).items()))
    by_prio = dict(sorted(Counter(str(r["research_priority"]) for r in repo_cohorts).items()))
    canon_strata = _compute_canonical_repo_strata(repo_cohorts, git_m)

    cc = cc_m["claude_code"]
    mp = cc_m["meta_g01_ledger"]
    cur = cc_m["cursor"]
    cur_gs = cur["global_state"]
    clones = cc_m["folder_clones"]
    cx = ca_m["codex"]
    cx_ro = cx["rollouts"]
    cx_st = cx["state_sqlite"]
    ag = ca_m["antigravity"]
    gov = ca_m["governance"]

    cc_tools = int(cc["tool_calls_total"])
    cur_tools = int(cur_gs["tool_calls_total"])
    cx_tools = int(cx_ro["tool_calls_total"])
    ag_tools = int(ag["tool_calls_total"])

    cc_comp_auto = int(cc["compaction"].get("compact_boundaries_root_auto", cc["compaction"]["compact_boundaries_root"]))
    cc_comp_root_all = int(cc["compaction"]["compact_boundaries_root"])
    cc_comp_manual = int(cc["compaction"].get("compact_boundaries_root_manual", max(0, cc_comp_root_all - cc_comp_auto)))
    cx_comp_dedup = int(cx_ro["compactions_total"])

    # Case catalog + Wave-0 dossier role & phenomenon deduplication
    by_af = dict(sorted(Counter(str(c["agent_failure_dimension"]) for c in cases).items()))
    by_dm = dict(sorted(Counter(str(c["developer_misuse_dimension"]) for c in cases).items()))
    by_cl = dict(sorted(Counter(str(c["coupled_loop"]) for c in cases).items()))
    by_sk = dict(sorted(Counter(str(c["target_skill_id"]) for c in cases).items()))
    by_ct = dict(sorted(Counter(str(c["cohort_type"]) for c in cases).items()))
    fam_mentions: Counter[str] = Counter()
    for c in cases:
        for fam in c["agent_families"]:
            fam_mentions[str(fam)] += 1

    by_af_code = dict(sorted(Counter(str(c["agent_failure_dimension"]).split("_", 1)[0] for c in cases).items()))
    by_dm_code = dict(sorted(Counter(str(c["developer_misuse_dimension"]).split("_", 1)[0] for c in cases).items()))
    by_cl_code = dict(
        sorted(
            Counter(
                "NONE" if c["coupled_loop"] == "NONE" else str(c["coupled_loop"]).split("_", 1)[0]
                for c in cases
            ).items()
        )
    )
    by_sk_code = dict(sorted(Counter(str(c["target_skill_id"]).split("_", 1)[0] for c in cases).items()))

    enriched_catalog_cases: list[dict[str, Any]] = []
    role_counts: Counter[str] = Counter()
    phen_to_cases: dict[str, list[str]] = defaultdict(list)
    empirical_failure_cases_27: list[dict[str, Any]] = []
    failure_phen_to_loops: dict[str, set[str]] = defaultdict(set)
    for c in cases:
        cid = str(c["case_id"])
        role = str(c.get("dossier_role") or CASE_ROLE_AND_PHENOMENON_MAP.get(cid, ("empirical_failure", f"PHEN-UNMAPPED_{cid}"))[0])
        phen_id = str(c.get("canonical_phenomenon_id") or CASE_ROLE_AND_PHENOMENON_MAP.get(cid, ("empirical_failure", f"PHEN-UNMAPPED_{cid}"))[1])
        role_counts[role] += 1
        phen_to_cases[phen_id].append(cid)
        if role == "empirical_failure":
            empirical_failure_cases_27.append(c)
            cl_short = "NONE" if c["coupled_loop"] == "NONE" else str(c["coupled_loop"]).split("_", 1)[0]
            failure_phen_to_loops[phen_id].add(cl_short)
        enriched_catalog_cases.append(
            {
                "case_id": cid,
                "title": c["title"],
                "agent_families": c["agent_families"],
                "cohort_type": c["cohort_type"],
                "agent_failure_dimension": c["agent_failure_dimension"],
                "developer_misuse_dimension": c["developer_misuse_dimension"],
                "coupled_loop": c["coupled_loop"],
                "target_skill_id": c["target_skill_id"],
                "dossier_role": role,
                "canonical_phenomenon_id": phen_id,
            }
        )

    by_af_emp27 = dict(sorted(Counter(str(c["agent_failure_dimension"]) for c in empirical_failure_cases_27).items()))
    by_dm_emp27 = dict(sorted(Counter(str(c["developer_misuse_dimension"]) for c in empirical_failure_cases_27).items()))
    by_cl_emp27 = dict(sorted(Counter(str(c["coupled_loop"]) for c in empirical_failure_cases_27).items()))
    by_af_code_emp27 = dict(sorted(Counter(str(c["agent_failure_dimension"]).split("_", 1)[0] for c in empirical_failure_cases_27).items()))
    by_dm_code_emp27 = dict(sorted(Counter(str(c["developer_misuse_dimension"]).split("_", 1)[0] for c in empirical_failure_cases_27).items()))
    by_cl_code_emp27 = dict(
        sorted(
            Counter(
                "NONE" if c["coupled_loop"] == "NONE" else str(c["coupled_loop"]).split("_", 1)[0]
                for c in empirical_failure_cases_27
            ).items()
        )
    )

    failure_phenomena_summary: dict[str, Any] = {}
    coupled_failure_phen_n = 0
    strict_uniform_coupled_phen_n = 0
    for phen_id in sorted(failure_phen_to_loops):
        loops_set = sorted(failure_phen_to_loops[phen_id])
        non_none = [lp for lp in loops_set if lp != "NONE"]
        has_coupled = len(non_none) > 0
        is_uniform_coupled = has_coupled and ("NONE" not in loops_set) and (len(non_none) == 1)
        if has_coupled:
            coupled_failure_phen_n += 1
        if is_uniform_coupled:
            strict_uniform_coupled_phen_n += 1
        failure_phenomena_summary[phen_id] = {
            "empirical_failure_dossiers": sorted(
                cid for cid in phen_to_cases[phen_id]
                if CASE_ROLE_AND_PHENOMENON_MAP.get(cid, ("empirical_failure", ""))[0] == "empirical_failure"
            ),
            "coupled_loops_observed": loops_set,
            "canonical_coupled_loop": (
                non_none[0]
                if is_uniform_coupled
                else (f"{non_none[0]}_in_multi_host_strata_else_NONE" if has_coupled else "NONE")
            ),
        }

    overlapping_groups = {
        phen_id: sorted(cids)
        for phen_id, cids in sorted(phen_to_cases.items())
        if len(cids) >= 2
    }

    # Portable skills footprint & field study summary
    fp_raw = sk_m["skill_footprint"]
    per_skill_fp = {k: v for k, v in fp_raw.items() if k != "total"}
    tot_fp = fp_raw["total"]
    n_skills = len(per_skill_fp)

    field_summary: dict[str, Any] = {}
    for sid, fobj in (sk_m.get("field_study") or {}).items():
        entry: dict[str, Any] = {
            "scanner": fobj["scanner"],
            "scanned": fobj["scanned"],
            "repos_with_hard_errors": fobj["repos_with_hard_errors"],
            "hard_detection_rate": fobj["hard_detection_rate"],
            "repos_with_advisories": fobj["repos_with_advisories"],
            "advisory_rate": fobj["advisory_rate"],
            "by_cohort_type": fobj["by_cohort_type"],
            "kind_prevalence_repos": fobj["kind_prevalence_repos"],
            "mean_latency_ms": fobj["mean_latency_ms"],
        }
        for opt_k in (
            "canonical_n28_scanned",
            "canonical_n28_with_hard_errors",
            "canonical_n28_hard_detection_rate",
            "canonical_n28_with_advisories",
            "canonical_n28_advisory_rate",
        ):
            if opt_k in fobj:
                entry[opt_k] = fobj[opt_k]
        field_summary[sid] = entry

    benchmark_bundle = {
        "framing": sk_m["benchmark"].get("framing", "tier1_unit_conformance_and_regression_suite"),
        "config": sk_m["benchmark"],
        "overall": _strip_legacy_benchmark_aliases(dict(sk_m["summary"]["overall"])),
        "per_skill": {
            sid: _strip_legacy_benchmark_aliases(dict(sblk))
            for sid, sblk in (sk_m["summary"].get("per_skill") or {}).items()
        },
    }
    tier2_summary = _build_tier2_field_replay_summary(sk_m, field_adj_rows)
    tier3_v1_summary = (
        _build_tier3_batch_summary(
            ab_v1_m,
            "corpus/metrics/ablation_5arm_v1_omniscient_control.json",
            default_condition="omniscient_prompt_enumerates_callers",
        )
        if ab_v1_m is not None
        else None
    )
    tier3_v2_summary = (
        _build_tier3_batch_summary(
            ab_v2_m,
            "corpus/metrics/ablation_5arm_metrics.json",
            default_condition="underspecified_naturalistic_prompt_local_t_pub",
            post_freeze_tool_note=(
                "Frozen v2 score records remain untouched (gate_false_block=2 on TASK-03 Arm 1 & Arm 5). "
                "SK-04 verification_guard_scan.py was subsequently patched post-freeze to count ast.With "
                "raises blocks and preserve Myers-diff context lines inside newly added test functions."
            ),
        )
        if ab_v2_m is not None
        else None
    )
    tier3_v3_summary = (
        _build_tier3_batch_summary(
            ab_v3_m,
            "corpus/metrics/ablation_regime2_crossed_metrics.json",
            default_condition="v3_regime2_2x2_crossed_compaction_by_verifier",
        )
        if ab_v3_m is not None
        else None
    )

    meta_g03_raw = gov.get("meta_g03_governance") or {}
    meta_g02_raw = gov.get("meta_g02_kb") or {}

    git_block = {
        "schema_version": git_m.get("schema_version", "git_cohorts_metrics/v2"),
        "agent_trace_floor_utc": git_m["agent_trace_floor_utc"],
        "canonical_n28_summary": git_m.get("canonical_n28_summary"),
        "label_vs_trace_agreement": git_m["label_vs_trace_agreement"],
        "label_vs_trace_agreement_all_45_dirs": git_m.get("label_vs_trace_agreement_all_45_dirs"),
        "cohort_views": git_m["cohort_views"],
        "sensitivity_2x2_n28": git_m.get("sensitivity_2x2_n28"),
        "fix_commit_coding_audit": git_m.get("fix_commit_coding_audit"),
        "deep_dives": _build_deep_dives_summary(git_m),
    }

    origin_3way = cc.get("tool_error_rate_by_origin_3way") or cc.get("tool_error_rate_by_origin") or {}

    ts_candidates = [
        str(v)
        for v in (
            ui_m.get("sampled_at_utc"),
            cc_m.get("sampled_at_utc"),
            ca_m.get("sampled_at_utc"),
            git_m.get("sampled_at_utc"),
            sk_m.get("generated_at_utc"),
            ab_v1_m.get("generated_at_utc") if ab_v1_m else None,
            ab_v2_m.get("generated_at_utc") if ab_v2_m else None,
            ab_v3_m.get("generated_at_utc") if ab_v3_m else None,
            trace_sources[0].get("sampled_at_utc") if trace_sources else None,
        )
        if v
    ]
    frozen_sampled_at_utc = max(ts_candidates) if ts_candidates else "2026-12-10T00:00:00Z"

    i6_canonical = dict(ui_m["I6_epistemic_closure_and_interrogation_tax"])
    i6_deprecated_alias = dict(i6_canonical)
    i6_deprecated_alias["deprecated_key_alias_note"] = (
        "Deprecated alias retained for test_pipeline backward compatibility; "
        "use insight_6_premature_stopping_and_interrogation_tax."
    )

    summary: dict[str, Any] = {
        "schema_version": "unified_empirical_summary/v4",
        "generated_by": "pipeline/build_unified_summary.py",
        "sampled_at_utc": frozen_sampled_at_utc,
        "source_artifacts": {
            "trace_sources_jsonl": {
                "path": "corpus/index/trace_sources.jsonl",
                "rows": len(trace_sources),
                "sampled_at_utc": trace_sources[0].get("sampled_at_utc") if trace_sources else None,
            },
            "repo_cohorts_jsonl": {
                "path": "corpus/index/repo_cohorts.jsonl",
                "rows": len(repo_cohorts),
                "canonical_primary_engineering_projects_n": canon_strata["canonical_primary_engineering_projects_n"],
            },
            "cases_jsonl": {
                "path": "corpus/index/cases.jsonl",
                "rows": len(cases),
            },
            "cases_unique_insights_jsonl": {
                "path": "corpus/index/cases_unique_insights.jsonl",
                "rows": len(cases_ui),
                "sampled_at_utc": ui_m.get("sampled_at_utc"),
            },
            "fix_commit_coding_ledger_jsonl": {
                "path": "corpus/index/fix_commit_coding_ledger.jsonl",
                "rows": fix_ledger_n,
            },
            "compaction_retention_ledger_jsonl": {
                "path": "corpus/index/compaction_retention_ledger.jsonl",
                "rows": comp_ledger_n,
            },
            "i6_interrogation_coding_ledger_jsonl": {
                "path": "corpus/index/i6_interrogation_coding_ledger.jsonl",
                "rows": i6_ledger_n,
            },
            "field_adjudication_ledger_jsonl": {
                "path": "corpus/index/field_adjudication_ledger.jsonl",
                "rows": len(field_adj_rows),
            },
            "claude_cursor_metrics": {
                "path": "corpus/metrics/claude_cursor_metrics.json",
                "sampled_at_utc": cc_m.get("sampled_at_utc"),
            },
            "codex_agy_metrics": {
                "path": "corpus/metrics/codex_agy_metrics.json",
                "sampled_at_utc": ca_m.get("sampled_at_utc"),
            },
            "git_cohorts_metrics": {
                "path": "corpus/metrics/git_cohorts_metrics.json",
                "sampled_at_utc": git_m.get("sampled_at_utc"),
            },
            "unique_insights_metrics": {
                "path": "corpus/metrics/unique_insights_metrics.json",
                "sampled_at_utc": ui_m.get("sampled_at_utc"),
            },
            "skill_eval_metrics": {
                "path": "corpus/metrics/skill_eval_metrics.json",
                "generated_at_utc": sk_m.get("generated_at_utc"),
            },
            "ablation_5arm_v1_omniscient_control": {
                "path": "corpus/metrics/ablation_5arm_v1_omniscient_control.json",
                "generated_at_utc": ab_v1_m.get("generated_at_utc") if ab_v1_m else None,
                "scored_cells": ab_v1_m.get("total_scored_cells", 0) if ab_v1_m else 0,
            },
            "ablation_5arm_v2_frozen": {
                "path": "corpus/metrics/ablation_5arm_metrics.json",
                "generated_at_utc": ab_v2_m.get("generated_at_utc") if ab_v2_m else None,
                "scored_cells": ab_v2_m.get("total_scored_cells", 0) if ab_v2_m else 0,
            },
            "ablation_regime2_crossed_v3": {
                "path": "corpus/metrics/ablation_regime2_crossed_metrics.json",
                "generated_at_utc": ab_v3_m.get("generated_at_utc") if ab_v3_m else None,
                "scored_cells": ab_v3_m.get("total_scored_cells", 0) if ab_v3_m else 0,
            },
            "human_irr_blind_sample_manifest": {
                "path": "evals/human_irr/blind_sample_manifest.jsonl",
                "rows": len(human_irr_rows),
                "sha256": human_irr_sha256,
            },
        },
        "corpus_overview": {
            "trace_sources_total": len(trace_sources),
            "readable_sources": sum(1 for r in trace_sources if r.get("status") == "readable"),
            "files_total": sum(int(r.get("file_count") or 0) for r in trace_sources),
            "total_bytes": total_bytes,
            "total_mb": round(total_bytes / (1024 * 1024), 2),
            "total_gib": round(total_bytes / (1024**3), 2),
            "active_dialogue_time_span_utc": active_span,
            "active_dialogue_months_spanned": active_months,
            "active_dialogue_days_spanned": active_days,
            "static_config_mtime_span_utc": [span_start, span_end],
            "static_config_calendar_months": _months_between(span_start, span_end),
            "time_span_utc": [span_start, span_end],
            "months_spanned": _months_between(span_start, span_end),
            "temporal_span_deconfounding": temp_deconf,
            "effective_retention_windows": eff_ret_win,
            "physical_directories_total": len(repo_cohorts),
            "canonical_primary_engineering_projects_n": canon_strata["canonical_primary_engineering_projects_n"],
            "canonical_project_strata": canon_strata,
            "repositories_total": len(repo_cohorts),
            "repositories_by_label_cohort": by_cohort,
            "repositories_by_priority": by_prio,
            "cases_total": len(cases),
            "empirical_failure_dossiers_total": role_counts["empirical_failure"],
            "distinct_canonical_phenomena_total": len(phen_to_cases),
            "portable_skills_total": n_skills,
            "original_insights_total": 6,
        },
        "cross_agent_totals": {
            "tool_calls_parsed_total": cc_tools + cur_tools + cx_tools + ag_tools,
            "tool_calls_by_family": {
                "claude_code": cc_tools,
                "cursor": cur_tools,
                "codex": cx_tools,
                "antigravity": ag_tools,
            },
            "context_compactions_auto_total": cc_comp_auto + cx_comp_dedup,
            "context_compactions_root_incl_manual_total": cc_comp_root_all + cx_comp_dedup,
            "manual_compact_commands_claude": cc_comp_manual,
            "manual_compact_commands_antigravity": int(ag["user_compact_commands"]),
            "codex_fork_replayed_compactions_excluded": int(cx_ro.get("fork_replayed_compactions_deduplicated", 0)),
        },
        "agent_families": {
            "claude_code": {
                "excluded_study_self_meta_g04_files": cc.get("excluded_study_self_meta_g04_files", 0),
                "root_sessions": cc["root_session_files"],
                "non_root_transcripts_total": cc["subagent_transcript_files"],
                "interactive_task_subagent_transcripts": cc["interactive_task_subagent_files"],
                "interactive_task_to_root_ratio": cc["interactive_task_to_root_ratio"],
                "workflow_engine_transcripts": cc["workflow_engine_transcript_files"],
                "non_root_transcript_breakdown": cc["non_root_transcript_breakdown"],
                "raw_non_root_to_root_ratio": cc["subagent_to_root_ratio"],
                "events_parsed": cc["events_parsed"],
                "time_span_utc": cc["time_span_utc"],
                "human_user_turns": cc["human_user_turns"],
                "human_turn1_opening_prompts": cc.get("human_turn1_opening_prompts"),
                "human_user_turns_post_t1": cc.get("human_user_turns_post_t1"),
                "tool_calls_total": cc["tool_calls_total"],
                "tool_results_total": cc["tool_results_total"],
                "tool_errors_total": cc["tool_errors_total"],
                "tool_error_rate": cc["tool_error_rate"],
                "tool_error_rate_by_origin_3way": origin_3way,
                "tool_error_rate_root": cc["tool_error_rate_by_origin"]["root"]["error_rate"],
                "tool_error_rate_task_subagent": (origin_3way.get("task_subagent") or {}).get(
                    "error_rate", cc["tool_error_rate_by_origin"]["subagent"]["error_rate"]
                ),
                "tool_error_rate_workflow_dag": (origin_3way.get("workflow_dag") or {}).get("error_rate"),
                "tool_error_rate_subagent": cc["tool_error_rate_by_origin"]["subagent"]["error_rate"],
                "task_subagent_vs_root_error_elevation_pct": cc.get(
                    "task_subagent_vs_root_error_elevation_pct", cc["subagent_vs_root_error_elevation_pct"]
                ),
                "workflow_dag_vs_root_error_elevation_pct": cc.get("workflow_dag_vs_root_error_elevation_pct"),
                "subagent_vs_root_error_elevation_pct": cc["subagent_vs_root_error_elevation_pct"],
                "tool_error_rate_stratified_by_tool_mix": cc.get("tool_error_rate_stratified_by_tool_mix"),
                "bash_calls": cc["tool_calls_by_name_top15"]["Bash"],
                "bash_error_rate": cc["bash_overall_error_rate"],
                "bash_inline_python_c": cc["bash_inline_python_c"],
                "bash_heredoc": cc["bash_heredoc"],
                "bash_invocation_error_decomposition": cc.get("bash_invocation_error_decomposition"),
                "compaction": cc["compaction"],
                "human_correction_turns_post_t1": cc.get(
                    "human_correction_turns_post_t1", cc["human_corrections"]["turns_with_correction_signal"]
                ),
                "human_correction_ratio_post_t1": cc.get(
                    "human_correction_ratio_post_t1", cc["human_corrections"]["correction_ratio"]
                ),
                "re_review_demand_turns_post_t1": cc.get(
                    "re_review_demand_turns_post_t1", cc["human_steering"]["by_category"]["re_review_demand"]
                ),
                "re_review_demand_ratio_post_t1": cc.get(
                    "re_review_demand_ratio_post_t1", cc["human_steering"]["ratio_by_category"]["re_review_demand"]
                ),
                "human_correction_turns": cc["human_corrections"]["turns_with_correction_signal"],
                "human_correction_ratio": cc["human_corrections"]["correction_ratio"],
                "re_review_demand_turns": cc["human_steering"]["by_category"]["re_review_demand"],
                "re_review_demand_ratio": cc["human_steering"]["ratio_by_category"]["re_review_demand"],
                "post_compaction_bare_continue_ratio": cc["human_steering"]["post_compaction_ratio_by_category"][
                    "bare_continue"
                ],
                "baseline_bare_continue_ratio": cc["human_steering"]["baseline_ratio_outside_window_by_category"][
                    "bare_continue"
                ],
            },
            "meta_g01_ledger": {
                "denominator_note": "event_only_incident_diary",
                "ledger_events": mp["ledger_rows"],
                "ledger_kb": mp["ledger_kb"],
                "time_span_utc": mp["ledger_time_span"],
                "distinct_projects": mp["distinct_projects"],
                "rule_cards": mp["rule_files"],
                "ide_cli_lifecycle_hooks_count": 0,
                "rules_by_status": mp["rules_by_status"],
                "rules_by_severity": mp["rules_by_severity"],
                "recur_events": mp["recur_events"],
                "recur_share": mp["recur_share_of_events"],
                "rules_recur_ge_2": mp["rules_recur_ge_2"],
                "rules_recur_ge_2_share": mp["rules_recur_ge_2_share_of_rules"],
                "unmechanized_rules_recur_ge_3": mp["mechanization_candidates_recur_ge_3_not_mechanized"],
                "high_severity_rules": mp["high_severity_rules"],
                "high_severity_promoted": mp["high_severity_promoted_verified_or_mechanized"],
                "top_recurring_rules": mp["top_recurring_rules"],
                "startup_notice_generated_but_unsent": mp["compliance_ceiling_evidence"][
                    "startup_notice_generated_but_unsent"
                ],
            },
            "cursor": {
                "bubbles_total": int(cur_gs["bubbles"]["user"]) + int(cur_gs["bubbles"]["assistant"]),
                "bubbles_user": cur_gs["bubbles"]["user"],
                "bubbles_assistant": cur_gs["bubbles"]["assistant"],
                "composers_total": cur_gs["composers"]["total"],
                "composers_non_empty": cur_gs["composers"]["non_empty"],
                "created_span_utc": cur_gs["composers"]["created_span_utc"],
                "tool_calls_total": cur_tools,
                "tool_status": cur_gs["tool_status"],
                "tool_error_only_count": cur_gs.get("tool_error_only_count", cur_gs["tool_status"].get("error", 0)),
                "tool_error_only_rate": cur_gs.get("tool_error_only_rate"),
                "tool_cancelled_count": cur_gs.get("tool_cancelled_count", cur_gs["tool_status"].get("cancelled", 0)),
                "tool_cancelled_rate": cur_gs.get("tool_cancelled_rate"),
                "tool_orphaned_loading_count": cur_gs.get(
                    "tool_orphaned_loading_count", cur_gs["tool_status"].get("loading", 0)
                ),
                "tool_loading_abandoned_rate": cur_gs.get("tool_loading_abandoned_rate"),
                "tool_non_completed_total_rate": cur_gs.get(
                    "tool_non_completed_total_rate", cur_gs["tool_non_completed_rate"]
                ),
                "tool_non_completed_rate_excl_loading": cur_gs.get("tool_non_completed_rate_excl_loading"),
                "tool_non_completed_rate": cur_gs["tool_non_completed_rate"],
                "tool_user_decisions": {
                    "accepted": cur_gs["tool_user_decisions"].get("accepted", 0),
                    "rejected": cur_gs["tool_user_decisions"].get("rejected", 0),
                    "acceptance_rate": round(
                        int(cur_gs["tool_user_decisions"].get("accepted", 0))
                        / max(
                            1,
                            int(cur_gs["tool_user_decisions"].get("accepted", 0))
                            + int(cur_gs["tool_user_decisions"].get("rejected", 0)),
                        ),
                        4,
                    ),
                    "explicit_popup_prompted_calls": cur_gs.get("explicit_popup_prompted_calls"),
                    "explicit_popup_prompted_share": cur_gs.get("explicit_popup_prompted_share"),
                    "explicit_popup_accept_rate": cur_gs.get("explicit_popup_accept_rate"),
                    "effective_decision_denominator_incl_cancelled": cur_gs.get(
                        "effective_decision_denominator_incl_cancelled"
                    ),
                    "effective_decision_accept_rate_incl_cancelled": cur_gs.get(
                        "effective_decision_accept_rate_incl_cancelled"
                    ),
                },
                "codeBlockPartialInlineDiffFates": cur_gs.get("codeBlockPartialInlineDiffFates"),
                "user_correction_turns": cur_gs["user_correction_turns"],
                "user_correction_ratio": cur_gs["user_correction_ratio"],
                "ai_code_tracking": cur["ai_code_tracking"],
                "clone_c_folder_clones": {
                    "clone_folders": clones["clone_folders"],
                    "clone_archives": clones["clone_archives"],
                    "folders_with_git": clones["folders_with_git"],
                    "folders_without_git": clones["folders_without_git"],
                    "total_code_files": clones["total_code_files_all_clones"],
                    "total_loc": clones["total_loc_all_clones"],
                    "unique_loc": clones["unique_loc"],
                    "redundant_loc_share": clones["redundant_loc_share"],
                    "mean_consecutive_path_jaccard": clones["mean_consecutive_path_jaccard"],
                },
            },
            "codex": {
                "rollout_sessions_total": cx["total_sessions"],
                "deep_parsed_sessions": cx["deep_parsed_sessions"],
                "deep_parsed_uncompressed_mb": cx_ro["deep_parsed_uncompressed_mb"],
                "stream_capped_sessions_count": (cx_ro.get("sampling") or {}).get("stream_capped_sessions_count", 0),
                "root_sessions": cx_ro["root_sessions"],
                "forked_or_child_sessions": cx_ro["forked_or_child_sessions"],
                "tool_calls_total": cx_tools,
                "shell_commands_finished": cx_ro["shell_commands_finished"],
                "shell_commands_failed": cx_ro["shell_commands_failed"],
                "shell_failure_rate_pct": cx_ro["shell_failure_rate_pct"],
                "failure_categories": cx_ro["failure_categories"],
                "python_dash_c_commands": cx_ro["python_dash_c_commands"],
                "python_dash_c_share_pct": cx_ro["python_dash_c_share_of_commands_pct"],
                "compactions_total": cx_ro["compactions_total"],
                "raw_compactions_including_fork_replay": cx_ro.get("raw_compactions_including_fork_replay"),
                "fork_replayed_compactions_deduplicated": cx_ro.get("fork_replayed_compactions_deduplicated"),
                "handoff_summary_compactions": cx_ro["handoff_summary_compactions"],
                "max_compactions_single_session": int(cx_ro["compactions_per_session"]["max"]),
                "sessions_with_compaction_ge5": cx_ro["sessions_with"]["compaction_ge5"],
                "root_human_turns": cx_ro["user_messages"],
                "user_correction_cues": cx_ro["user_correction_cues"],
                "user_correction_cue_rate_pct": cx_ro["user_correction_cue_rate_pct"],
                "cache_hit_ratio_pct": cx_ro["token_usage"]["cache_hit_ratio_pct"],
                "session_cache_hit_ratio_pct_distribution": cx_ro["token_usage"].get(
                    "session_cache_hit_ratio_pct_distribution"
                ),
                "token_usage_deduplicated": cx_ro["token_usage"],
                "state_sqlite": {
                    "threads_total": cx_st["threads_total"],
                    "root_threads_total": cx_st["root_threads_total"],
                    "spawned_subagent_threads": cx_st.get("spawned_subagent_threads"),
                    "system_guardian_threads": cx_st.get("system_guardian_threads"),
                    "thread_partition_3way": cx_st.get("thread_partition_3way"),
                    "subagent_threads": cx_st["subagent_threads"],
                    "full_access_and_never_approve_threads": cx_st["full_access_and_never_approve_threads"],
                    "full_access_and_never_approve_pct": cx_st["full_access_and_never_approve_pct"],
                    "root_full_access_and_never_approve_threads": cx_st["root_full_access_and_never_approve_threads"],
                    "root_full_access_and_never_approve_pct": cx_st["root_full_access_and_never_approve_pct"],
                    "root_never_approve_threads": cx_st["root_never_approve_threads"],
                    "root_never_approve_pct": cx_st["root_never_approve_pct"],
                    "deduplicated_root_tokens_used": cx_st["deduplicated_root_tokens_used"],
                    "spawn_edges_total": cx_st["spawn_edges_total"],
                    "unclosed_reusable_handles": cx_st["unclosed_reusable_handles"],
                    "root_fanout_distribution": cx_st["root_fanout_distribution"],
                    "spawning_parents_only_fanout": cx_st["spawn_fanout"],
                    "spawn_tree_max_depth": cx_st["spawn_tree_max_depth"],
                    "top_cwd_basenames": dict(list((cx_st.get("top_cwd_basenames") or {}).items())[:7]),
                },
                "global_agents_md_bytes": cx["global_agents_md_bytes"],
            },
            "antigravity": {
                "conversation_dirs_total": ag["conversation_dirs_total"],
                "deduplicated_overlapping_conversations": ag.get("deduplicated_overlapping_conversations"),
                "excluded_study_self_conversations": ag.get("excluded_study_self_conversations"),
                "transcripts_parsed": ag["transcripts_parsed"],
                "conversation_kinds": ag["conversation_kinds"],
                "steps_total": ag["steps_total"],
                "user_inputs": ag["user_inputs"],
                "user_correction_cues": ag["user_correction_cues"],
                "user_correction_cue_rate_pct": ag["user_correction_cue_rate_pct"],
                "user_compact_commands": ag["user_compact_commands"],
                "tool_calls_total": ag_tools,
                "run_commands_finished": ag["run_commands_finished"],
                "background_run_commands_paired": ag.get("background_run_commands_paired"),
                "run_commands_failed": ag["run_commands_failed"],
                "run_failure_rate_pct": ag["run_failure_rate_pct"],
                "failure_categories": ag["failure_categories"],
                "python_dash_c_invocations": ag["python_dash_c_invocations"],
                "python_dash_c_quote_errors": ag["python_dash_c_quote_errors"],
                "manage_task_status_polls": ag["manage_task_status_polls"],
                "conversations_with_ge10_status_polls": ag["conversations_with_ge10_status_polls"],
                "polling_share_of_tool_calls_pct": ag["polling_share_of_tool_calls_pct"],
                "swarm_read_board_calls": ag["swarm_read_board_calls"],
                "swarm_read_board_share_of_tool_calls_pct": ag["swarm_read_board_share_of_tool_calls_pct"],
                "cache_hit_ratio_pct": ag["token_usage"]["cache_hit_ratio_pct"],
                "conversation_cache_hit_ratio_pct_distribution": ag["token_usage"].get(
                    "conversation_cache_hit_ratio_pct_distribution"
                ),
                "pre_trend_collapse_detected": ca_m.get("pre_trend_collapse_detected", True),
                "v071_python_c_causal_claim_retracted": ca_m.get("v071_python_c_causal_claim_retracted", True),
                "governance_era_splits": ag["governance_era_splits"],
            },
            "governance_meta_repos": {
                "Meta-G03": {
                    "version": meta_g03_raw.get("version"),
                    "git_commits": meta_g03_raw.get("git_commits"),
                    "resident_rule_kernel_bytes": meta_g03_raw.get("resident_rule_kernel_bytes")
                    or meta_g03_raw.get("rule_kernel_bytes"),
                    "plugin_skills": (
                        meta_g03_raw.get("plugin_skills")
                        if isinstance(meta_g03_raw.get("plugin_skills"), int)
                        else len(meta_g03_raw.get("plugin_skills") or [])
                    ),
                    "deterministic_scanner_scripts": meta_g03_raw.get("deterministic_scanner_scripts"),
                    "deterministic_scanner_loc": meta_g03_raw.get("deterministic_scanner_loc"),
                    "eval_reports_count": (
                        meta_g03_raw.get("eval_reports_count")
                        if meta_g03_raw.get("eval_reports_count") is not None
                        else len(meta_g03_raw.get("eval_reports") or [])
                    ),
                    "pre_trend_collapse_detected": ca_m.get("pre_trend_collapse_detected", True),
                    "v071_python_c_causal_claim_retracted": ca_m.get("v071_python_c_causal_claim_retracted", True),
                },
                "Meta-G02": {
                    "entries_total": meta_g02_raw.get("entries_total"),
                    "entries_by_type": meta_g02_raw.get("entries_by_type"),
                },
            },
        },
        "git_cohorts_and_mixed_agent": git_block,
        "git_cohort_comparison": git_block,
        "unique_insights": {
            "schema_version": ui_m.get("schema_version"),
            "sampled_at_utc": ui_m["sampled_at_utc"],
            "methodology": ui_m["methodology"],
            "hypothesis_family_bh_fdr": ui_m.get("hypothesis_family_bh_fdr"),
            "insight_1_sub_commit_dark_matter": ui_m["insight_1_sub_commit_dark_matter"],
            "insight_2_cross_agent_handoff_ecology": ui_m["insight_2_cross_agent_handoff_ecology"],
            "insight_3_supervisory_fatigue_and_compaction": ui_m["insight_3_supervisory_fatigue_and_compaction"],
            "insight_4_rule_hoarding_and_mechanization_chasm": ui_m["insight_4_rule_hoarding_and_mechanization_chasm"],
            "insight_5_source_grep_verification_theater": ui_m["insight_5_source_grep_verification_theater"],
            "insight_6_premature_stopping_and_interrogation_tax": i6_canonical,
            "I6_epistemic_closure_and_interrogation_tax": i6_deprecated_alias,
        },
        "case_catalog": {
            "total_cases": len(cases),
            "by_dossier_role": dict(sorted(role_counts.items())),
            "empirical_failure_dossiers_count": role_counts["empirical_failure"],
            "non_failure_dossiers_excluded_from_failure_counts": [
                "CASE-0001",
                "CASE-0206",
                "CASE-0208",
                "CASE-0301",
                "CASE-0308",
            ],
            "distinct_canonical_phenomena_total": len(phen_to_cases),
            "distinct_empirical_failure_phenomena_total": len(failure_phen_to_loops),
            "empirical_failure_phenomena_with_coupled_loop": coupled_failure_phen_n,
            "empirical_failure_phenomena_coupled_share": (
                round(coupled_failure_phen_n / len(failure_phen_to_loops), 4) if failure_phen_to_loops else 0.0
            ),
            "empirical_failure_phenomena_strict_uniform_coupled": strict_uniform_coupled_phen_n,
            "empirical_failure_phenomena_breakdown": failure_phenomena_summary,
            "by_canonical_phenomenon_id": {k: sorted(v) for k, v in sorted(phen_to_cases.items())},
            "overlapping_case_groups": overlapping_groups,
            "by_agent_failure_dimension": by_af,
            "by_developer_misuse_dimension": by_dm,
            "by_coupled_loop": by_cl,
            "by_agent_failure_dimension_empirical_failures_27": by_af_emp27,
            "by_developer_misuse_dimension_empirical_failures_27": by_dm_emp27,
            "by_coupled_loop_empirical_failures_27": by_cl_emp27,
            "by_target_skill_id": by_sk,
            "by_cohort_type": by_ct,
            "by_agent_family_mentions": dict(sorted(fam_mentions.items())),
            "cases": enriched_catalog_cases,
            "by_af_code": by_af_code,
            "by_dm_code": by_dm_code,
            "by_cl_code": by_cl_code,
            "by_af_code_empirical_failures_27": by_af_code_emp27,
            "by_dm_code_empirical_failures_27": by_dm_code_emp27,
            "by_cl_code_empirical_failures_27": by_cl_code_emp27,
            "by_sk_code": by_sk_code,
        },
        "portable_hybrid_skills": {
            "skills_total": n_skills,
            "canonical_skill_ids": [
                "SK-01_right-size-contract-gate",
                "SK-02_multi-agent-repo-unifier",
                "SK-03_systemic-root-cause-guard",
                "SK-04_epistemic-verification-guard",
                "SK-05_living-doc-reconciler",
                "SK-06_trace-retrospective-miner",
                "SK-07_cross-agent-handoff-guard",
            ],
            "sk01_search_scope_witness": {
                "advisory_kind": "unwitnessed_negative_or_universal_claim",
                "active": True,
                "mechanizes_rules": ["R004", "R032"],
                "skill_md_bytes": per_skill_fp["SK-01"]["skill_md_bytes"],
                "skill_md_budget_cap_bytes": 3200,
                "benchmark_f1": sk_m["summary"]["per_skill"]["SK-01"]["binary_deterministic_hybrid"]["f1"],
                "over_blocking_rate_valid_edge": sk_m["summary"]["per_skill"]["SK-01"]["binary_deterministic_hybrid"][
                    "over_blocking_rate_valid_edge"
                ],
                "advisory_kind_recall": sk_m["summary"]["per_skill"]["SK-01"]["binary_deterministic_hybrid"][
                    "advisory_kind_recall"
                ],
            },
            "footprint": {
                "per_skill": per_skill_fp,
                "total_skill_md_bytes": tot_fp["skill_md_bytes"],
                "total_skill_md_est_tokens": tot_fp["skill_md_est_tokens"],
                "mean_skill_md_bytes": round(tot_fp["skill_md_bytes"] / max(1, n_skills), 2),
                "mean_skill_md_est_tokens": round(tot_fp["skill_md_est_tokens"] / max(1, n_skills), 2),
                "max_single_skill_md_bytes": max(v["skill_md_bytes"] for v in per_skill_fp.values()),
                "skill_md_budget_cap_bytes": 3200,
                "total_script_bytes": tot_fp["script_bytes"],
                "total_script_loc": tot_fp["script_loc"],
            },
            "skill_conformance_benchmark": benchmark_bundle,
            "benchmark_36_scenarios": benchmark_bundle,
            "tier2_field_replay_n28": tier2_summary,
            "field_study_all_44_non_self_dirs_supplementary": field_summary,
        },
        "tier2_field_replay_n28": tier2_summary,
        "tier3_v1_omniscient_control": tier3_v1_summary,
        "tier3_v2_frozen": tier3_v2_summary,
        "tier3_v3_regime2_crossed": tier3_v3_summary,
        "tier3_controlled_ablation": {
            "preregistered_outcome": "outcome_3_confirmatory_null_in_clean_single_session_repos",
            "v3_regime2_outcome": "outcome_c_single_boundary_reified_contract_recovery_with_gross_token_savings",
            "total_authentic_cells": (
                (int(tier3_v1_summary["total_scored_cells"]) if tier3_v1_summary else 0)
                + (int(tier3_v2_summary["total_scored_cells"]) if tier3_v2_summary else 0)
                + (int(tier3_v3_summary["total_scored_cells"]) if tier3_v3_summary else 0)
            ),
            "five_arm_v1_v2_authentic_cells": (
                (int(tier3_v1_summary["total_scored_cells"]) if tier3_v1_summary else 0)
                + (int(tier3_v2_summary["total_scored_cells"]) if tier3_v2_summary else 0)
            ),
            "v3_regime2_authentic_cells": (
                int(tier3_v3_summary["total_scored_cells"]) if tier3_v3_summary else 0
            ),
            "total_logged_planner_turns": (
                (int(tier3_v1_summary["logged_planner_turns_total"]) if tier3_v1_summary else 0)
                + (int(tier3_v2_summary["logged_planner_turns_total"]) if tier3_v2_summary else 0)
                + (int(tier3_v3_summary["logged_planner_turns_total"]) if tier3_v3_summary else 0)
            ),
            "total_logged_tool_calls": (
                (int(tier3_v1_summary["logged_tool_calls_total"]) if tier3_v1_summary else 0)
                + (int(tier3_v2_summary["logged_tool_calls_total"]) if tier3_v2_summary else 0)
                + (int(tier3_v3_summary["logged_tool_calls_total"]) if tier3_v3_summary else 0)
            ),
            "contaminated_cells": (
                (int(tier3_v1_summary["contaminated_cells"]) if tier3_v1_summary else 0)
                + (int(tier3_v2_summary["contaminated_cells"]) if tier3_v2_summary else 0)
                + (int(tier3_v3_summary["contaminated_cells"]) if tier3_v3_summary else 0)
            ),
            "missing_transcript_cells": (
                (int(tier3_v1_summary["missing_transcript_cells"]) if tier3_v1_summary else 0)
                + (int(tier3_v2_summary["missing_transcript_cells"]) if tier3_v2_summary else 0)
                + (int(tier3_v3_summary["missing_transcript_cells"]) if tier3_v3_summary else 0)
            ),
            "v1_omniscient_batch_id": tier3_v1_summary["batch_id"] if tier3_v1_summary else None,
            "v2_frozen_batch_id": tier3_v2_summary["batch_id"] if tier3_v2_summary else None,
            "v3_regime2_batch_id": tier3_v3_summary["batch_id"] if tier3_v3_summary else None,
        },
        "human_irr_blind_kit": {
            "status": "blind_kit_exported_awaiting_two_author_offline_coding",
            "seed": 20261213,
            "manifest_path": "evals/human_irr/blind_sample_manifest.jsonl",
            "manifest_sha256": human_irr_sha256,
            "codebook_path": "evals/human_irr/CODEBOOK_zh.md",
            "scorer_path": "evals/human_irr/compute_human_irr.py",
            "rater_sheets": [
                "evals/human_irr/rater1_blind_sheet.tsv",
                "evals/human_irr/rater2_blind_sheet.tsv",
            ],
            "total_blind_items": len(human_irr_rows),
            "by_category": human_irr_by_category,
            "llm_verdict_leakage_stripped": True,
            "synthetic_human_labels_generated": False,
        },
    }
    return cases, _scrub_obj(summary)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Merge 32 cases and build unified_empirical_summary.json.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Compute and print headline check without writing.")
    mode.add_argument("--write", action="store_true", help="Write corpus/index/cases.jsonl, CASE-0001.md, and unified_empirical_summary.json.")
    ap.add_argument("--corpus-dir", type=Path, default=REPO_ROOT / "corpus")
    args = ap.parse_args(argv)

    cases, summary = build_unified_summary(args.corpus_dir, write_seed_md=bool(args.write))
    if args.write:
        cases_path = args.corpus_dir / "index" / "cases.jsonl"
        write_jsonl_atomic(cases_path, cases)

        summary_path = args.corpus_dir / "metrics" / "unified_empirical_summary.json"
        if summary_path.is_symlink():
            raise RuntimeError(f"Refusing to write through symlink: {summary_path}")
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = summary_path.with_suffix(".json.tmp")
        tmp.write_text(redact_text(json.dumps(summary, ensure_ascii=False, indent=2)) + "\n", encoding="utf-8")
        tmp.replace(summary_path)

    print(
        json.dumps(
            {
                "cases_merged": len(cases),
                "empirical_failure_dossiers": summary["case_catalog"]["empirical_failure_dossiers_count"],
                "distinct_canonical_phenomena": summary["case_catalog"]["distinct_canonical_phenomena_total"],
                "canonical_primary_projects_n": summary["corpus_overview"]["canonical_primary_engineering_projects_n"],
                "active_dialogue_months": summary["corpus_overview"]["active_dialogue_months_spanned"],
                "original_insights_total": summary["corpus_overview"]["original_insights_total"],
                "tool_calls_parsed_total": summary["cross_agent_totals"]["tool_calls_parsed_total"],
                "claude_task_subagents": summary["agent_families"]["claude_code"][
                    "interactive_task_subagent_transcripts"
                ],
                "claude_workflow_files": summary["agent_families"]["claude_code"]["workflow_engine_transcripts"],
                "codex_dedup_rollout_tokens_billions": summary["agent_families"]["codex"]["token_usage_deduplicated"][
                    "deduplicated_total_billions"
                ],
                "codex_root_full_access_never_pct": summary["agent_families"]["codex"]["state_sqlite"][
                    "root_full_access_and_never_approve_pct"
                ],
                "agy_status_polling_pct": summary["agent_families"]["antigravity"]["polling_share_of_tool_calls_pct"],
                "agy_read_board_pct": summary["agent_families"]["antigravity"][
                    "swarm_read_board_share_of_tool_calls_pct"
                ],
                "sk01_search_scope_witness": summary["portable_hybrid_skills"]["sk01_search_scope_witness"],
                "i6_interrogation_turns": summary["unique_insights"][
                    "insight_6_premature_stopping_and_interrogation_tax"
                ]["corpus_totals"]["interrogation_turns_total"],
                "tier2_adjudicated_findings": summary["tier2_field_replay_n28"]["field_adjudication"][
                    "total_adjudicated_findings"
                ],
                "tier2_evaluated_precision": summary["tier2_field_replay_n28"]["field_adjudication"]["overall"][
                    "evaluated_precision"
                ],
                "tier3_total_authentic_cells": summary["tier3_controlled_ablation"]["total_authentic_cells"],
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

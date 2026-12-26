"""Cross-layer single-source-of-truth parity tests between `unified_empirical_summary.json`
and its upstream empirical metrics and LLM-drafted, two-author spot-checked coding ledgers.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from typing import Any

from pipeline.build_unified_summary import REPO_ROOT, build_unified_summary
from pipeline.redact import redact_text

CORPUS_DIR = REPO_ROOT / "corpus"
INDEX_DIR = CORPUS_DIR / "index"
METRICS_DIR = CORPUS_DIR / "metrics"


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


class CrossLayerUnifiedSummaryParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.summary_raw = (METRICS_DIR / "unified_empirical_summary.json").read_text(encoding="utf-8")
        cls.summary = json.loads(cls.summary_raw)
        cls.cases_committed = _read_jsonl(INDEX_DIR / "cases.jsonl")
        cls.trace_sources = _read_jsonl(INDEX_DIR / "trace_sources.jsonl")
        cls.repo_cohorts = _read_jsonl(INDEX_DIR / "repo_cohorts.jsonl")
        cls.field_ledger = _read_jsonl(INDEX_DIR / "field_adjudication_ledger.jsonl")
        cls.compaction_ledger = _read_jsonl(INDEX_DIR / "compaction_retention_ledger.jsonl")
        cls.i6_ledger = _read_jsonl(INDEX_DIR / "i6_interrogation_coding_ledger.jsonl")
        cls.fix_ledger = _read_jsonl(INDEX_DIR / "fix_commit_coding_ledger.jsonl")

        cls.cc_m = _read_json(METRICS_DIR / "claude_cursor_metrics.json")
        cls.ca_m = _read_json(METRICS_DIR / "codex_agy_metrics.json")
        cls.git_m = _read_json(METRICS_DIR / "git_cohorts_metrics.json")
        cls.ui_m = _read_json(METRICS_DIR / "unique_insights_metrics.json")
        cls.sk_m = _read_json(METRICS_DIR / "skill_eval_metrics.json")
        cls.v1_m = _read_json(METRICS_DIR / "ablation_5arm_v1_omniscient_control.json")
        cls.v2_m = _read_json(METRICS_DIR / "ablation_5arm_metrics.json")
        cls.v3_m = _read_json(METRICS_DIR / "ablation_regime2_crossed_metrics.json")
        cls.human_irr_manifest = _read_jsonl(REPO_ROOT / "evals" / "human_irr" / "blind_sample_manifest.jsonl")

    def test_committed_summary_and_cases_match_fresh_builder_and_redaction_hygiene(self) -> None:
        fresh_cases, fresh_summary = build_unified_summary(CORPUS_DIR, write_seed_md=False)
        self.assertEqual(self.cases_committed, fresh_cases)
        self.assertEqual(self.summary, fresh_summary)
        self.assertEqual(redact_text(self.summary_raw), self.summary_raw)
        self.assertNotRegex(self.summary_raw, r"/Users/[A-Za-z0-9._-]+")
        self.assertNotRegex(self.summary_raw, r"/Volumes/[A-Za-z0-9._-]+")

        # Stale legacy keys must remain purged
        phs = self.summary["portable_hybrid_skills"]
        for stale_key in (
            "benchmark_32_scenarios",
            "field_study_45_repos",
            "sk01_proof_carrying_witness",
        ):
            self.assertNotIn(stale_key, phs)
        self.assertNotIn("naive_regex_hard_gate", phs["benchmark_36_scenarios"]["overall"])

    def test_corpus_overview_and_canonical_n28_cohort_parity(self) -> None:
        ov = self.summary["corpus_overview"]
        self.assertEqual(ov["trace_sources_total"], len(self.trace_sources))
        self.assertEqual(ov["files_total"], sum(int(r.get("file_count") or 0) for r in self.trace_sources))
        self.assertEqual(ov["total_bytes"], sum(int(r.get("total_bytes") or 0) for r in self.trace_sources))
        self.assertEqual(ov["physical_directories_total"], len(self.repo_cohorts))
        self.assertEqual(
            ov["canonical_primary_engineering_projects_n"],
            self.git_m["canonical_n28_summary"]["strata_counts"]["primary_engineering"]["canonical_projects"],
        )
        self.assertEqual(ov["canonical_primary_engineering_projects_n"], 28)
        self.assertEqual(ov["active_dialogue_months_spanned"], self.cc_m["temporal_span_deconfounding"]["active_dialogue_months"])
        self.assertEqual(ov["cases_total"], len(self.cases_committed))
        self.assertEqual(ov["empirical_failure_dossiers_total"], 27)

        sa = self.summary["source_artifacts"]
        self.assertEqual(sa["fix_commit_coding_ledger_jsonl"]["rows"], len(self.fix_ledger))
        self.assertEqual(sa["compaction_retention_ledger_jsonl"]["rows"], len(self.compaction_ledger))
        self.assertEqual(sa["i6_interrogation_coding_ledger_jsonl"]["rows"], len(self.i6_ledger))
        self.assertEqual(sa["field_adjudication_ledger_jsonl"]["rows"], len(self.field_ledger))

    def test_four_host_telemetry_and_stale_value_exclusion_parity(self) -> None:
        af = self.summary["agent_families"]
        cat = self.summary["cross_agent_totals"]

        # Claude Code & Meta-G01
        cc_src = self.cc_m["claude_code"]
        self.assertEqual(af["claude_code"]["root_sessions"], cc_src["root_session_files"])
        self.assertEqual(af["claude_code"]["interactive_task_subagent_transcripts"], cc_src["interactive_task_subagent_files"])
        self.assertEqual(af["claude_code"]["workflow_engine_transcripts"], cc_src["workflow_engine_transcript_files"])
        self.assertEqual(af["claude_code"]["tool_calls_total"], cc_src["tool_calls_total"])
        self.assertEqual(af["claude_code"]["tool_error_rate_by_origin_3way"], cc_src["tool_error_rate_by_origin_3way"])
        self.assertEqual(af["meta_g01_ledger"]["rule_cards"], self.cc_m["meta_g01_ledger"]["rule_files"])
        self.assertEqual(af["meta_g01_ledger"]["ledger_events"], self.cc_m["meta_g01_ledger"]["ledger_rows"])

        # Cursor
        cur_src = self.cc_m["cursor"]["global_state"]
        self.assertEqual(af["cursor"]["tool_calls_total"], cur_src["tool_calls_total"])
        self.assertEqual(af["cursor"]["tool_error_only_rate"], cur_src["tool_error_only_rate"])
        self.assertEqual(af["cursor"]["tool_cancelled_rate"], cur_src["tool_cancelled_rate"])
        self.assertEqual(af["cursor"]["tool_loading_abandoned_rate"], cur_src["tool_loading_abandoned_rate"])
        self.assertEqual(af["cursor"]["tool_non_completed_total_rate"], cur_src["tool_non_completed_total_rate"])

        # Codex (verify latest Wave-0 deduplicated numbers and exclude old pre-fix numbers)
        cx_ro = self.ca_m["codex"]["rollouts"]
        cx_st = self.ca_m["codex"]["state_sqlite"]
        self.assertEqual(af["codex"]["rollout_sessions_total"], self.ca_m["codex"]["total_sessions"])
        self.assertEqual(af["codex"]["shell_commands_finished"], cx_ro["shell_commands_finished"])
        self.assertNotEqual(af["codex"]["shell_commands_finished"], 201055)
        dedup_b = af["codex"]["token_usage_deduplicated"]["deduplicated_total_billions"]
        self.assertEqual(dedup_b, cx_ro["token_usage"]["deduplicated_total_billions"])
        self.assertNotIn(dedup_b, {58.34, 67.97})
        self.assertEqual(af["codex"]["cache_hit_ratio_pct"], cx_ro["token_usage"]["cache_hit_ratio_pct"])
        p3 = af["codex"]["state_sqlite"]["thread_partition_3way"]
        self.assertEqual(
            p3["root_threads"] + p3["spawned_subagent_threads"] + p3["system_guardian_threads"],
            cx_st["threads_total"],
        )

        # Antigravity
        ag_src = self.ca_m["antigravity"]
        self.assertEqual(af["antigravity"]["transcripts_parsed"], ag_src["transcripts_parsed"])
        self.assertEqual(af["antigravity"]["run_commands_finished"], ag_src["run_commands_finished"])
        self.assertTrue(af["antigravity"]["pre_trend_collapse_detected"])
        self.assertTrue(af["antigravity"]["v071_python_c_causal_claim_retracted"])

        # Cross-agent sums
        self.assertEqual(cat["tool_calls_parsed_total"], sum(cat["tool_calls_by_family"].values()))
        self.assertEqual(
            cat["context_compactions_auto_total"],
            cc_src["compaction"]["compact_boundaries_root_auto"] + cx_ro["compactions_total"],
        )

    def test_unique_insights_and_bh_fdr_parity(self) -> None:
        ui = self.summary["unique_insights"]
        self.assertEqual(ui["hypothesis_family_bh_fdr"], self.ui_m["hypothesis_family_bh_fdr"])
        sig_tests = [
            t["test_id"]
            for t in ui["hypothesis_family_bh_fdr"]["tests"]
            if t["significant_at_fdr_0_05"]
        ]
        self.assertEqual(len(sig_tests), 3)
        self.assertEqual(
            set(sig_tests),
            {
                "I3a_marathon_bare_nudge_paired",
                "I3a_marathon_median_chars_paired",
                "I4_rule_level_post_mechanization_gap",
            },
        )

        # I1 dirty entries, Top-2 concentration shares & I5 pseudo-assertions parity (excluding stale pre-dedup counts)
        i1_dirty = ui["insight_1_sub_commit_dark_matter"]["uncommitted_working_tree_blast_radius"]["dirty_entries_total"]
        self.assertEqual(
            i1_dirty,
            self.ui_m["insight_1_sub_commit_dark_matter"]["uncommitted_working_tree_blast_radius"]["dirty_entries_total"],
        )
        self.assertNotEqual(i1_dirty, 2037)
        i1_conc = ui["insight_1_sub_commit_dark_matter"]["concentration_metrics"]
        self.assertEqual(i1_conc, self.ui_m["insight_1_sub_commit_dark_matter"]["concentration_metrics"])
        self.assertAlmostEqual(i1_conc["concentration_top2_uncommitted_loc_share"], 0.9296, places=4)
        self.assertAlmostEqual(i1_conc["concentration_top2_shadow_files_share"], 0.9284, places=4)

        i5_tot = ui["insight_5_source_grep_verification_theater"]["pseudo_assertions_total"]
        self.assertEqual(i5_tot, self.ui_m["insight_5_source_grep_verification_theater"]["pseudo_assertions_total"])
        self.assertNotIn(i5_tot, {386, 428, 522, 788})

        # I6 canonical key parity with source
        i6 = ui["insight_6_premature_stopping_and_interrogation_tax"]
        i6_src = self.ui_m["I6_epistemic_closure_and_interrogation_tax"]
        self.assertEqual(i6["corpus_totals"], i6_src["corpus_totals"])
        self.assertEqual(
            i6["stratified_4quadrant_coding_ledger"]["sampled_rounds_n"],
            len(self.i6_ledger),
        )

    def test_tier2_field_replay_and_manual_adjudication_ledger_parity(self) -> None:
        t2 = self.summary["tier2_field_replay_n28"]
        t1_ov = t2["tier1_unit_conformance_36_scenarios"]["overall"]
        self.assertEqual(t1_ov["binary_deterministic_hybrid"], self.sk_m["summary"]["overall"]["binary_deterministic_hybrid"])
        self.assertEqual(t1_ov["fair_industry_baseline"], self.sk_m["summary"]["overall"]["fair_industry_baseline"])

        fa = t2["field_adjudication"]
        src_fa = self.sk_m["field_replay_n28"]["field_adjudication"]
        self.assertEqual(fa["total_adjudicated_findings"], len(self.field_ledger))
        self.assertEqual(fa["overall"], src_fa["overall"])
        self.assertEqual(fa["per_skill"], src_fa["per_skill"])
        self.assertEqual(fa["volume_weighted_precision"], src_fa["volume_weighted_precision"])
        self.assertTrue(fa["ledger_cross_check"]["parity_verified"])

        # Recompute TP/FP/severity/baseline counts directly from raw JSONL ledger
        tp_n = sum(1 for r in self.field_ledger if r["llm_drafted_verdict"] == "true_positive")
        hard_n = sum(1 for r in self.field_ledger if r["severity"] == "hard_error")
        hard_tp = sum(
            1 for r in self.field_ledger if r["severity"] == "hard_error" and r["llm_drafted_verdict"] == "true_positive"
        )
        adv_n = sum(1 for r in self.field_ledger if r["severity"] == "advisory")
        adv_tp = sum(
            1 for r in self.field_ledger if r["severity"] == "advisory" and r["llm_drafted_verdict"] == "true_positive"
        )
        caught_tp = sum(
            1 for r in self.field_ledger if r["llm_drafted_verdict"] == "true_positive" and r["caught_by_industry_baseline"]
        )
        self.assertEqual(fa["overall"]["true_positives"], tp_n)
        self.assertEqual(fa["overall"]["hard_error_adjudicated"], hard_n)
        self.assertEqual(fa["overall"]["hard_error_true_positives"], hard_tp)
        self.assertEqual(fa["overall"]["advisory_adjudicated"], adv_n)
        self.assertEqual(fa["overall"]["advisory_true_positives"], adv_tp)
        self.assertEqual(fa["overall"]["true_positives_caught_by_industry_baseline"], caught_tp)
        self.assertEqual(fa["overall"]["true_positives_unique_to_hybrid_skills"], tp_n - caught_tp)

    def test_skill_footprint_matches_live_on_disk_files(self) -> None:
        from evals.run_skill_evals import footprint

        live_fp = footprint()
        self.assertEqual(self.sk_m["skill_footprint"], live_fp)
        phs_fp = self.summary["portable_hybrid_skills"]["footprint"]
        self.assertEqual(phs_fp["per_skill"], {k: v for k, v in live_fp.items() if k != "total"})
        self.assertEqual(phs_fp["total_skill_md_bytes"], live_fp["total"]["skill_md_bytes"])
        self.assertEqual(phs_fp["total_skill_md_est_tokens"], live_fp["total"]["skill_md_est_tokens"])
        self.assertEqual(phs_fp["total_script_bytes"], live_fp["total"]["script_bytes"])
        self.assertEqual(phs_fp["total_script_loc"], live_fp["total"]["script_loc"])

    def test_tier3_v1_and_v2_frozen_ablation_parity(self) -> None:
        v1 = self.summary["tier3_v1_omniscient_control"]
        v2 = self.summary["tier3_v2_frozen"]
        comb = self.summary["tier3_controlled_ablation"]

        self.assertEqual(v1["batch_id"], self.v1_m["batch_id"])
        self.assertEqual(v2["batch_id"], self.v2_m["batch_id"])
        self.assertEqual(v1["total_scored_cells"], self.v1_m["total_scored_cells"])
        self.assertEqual(v2["total_scored_cells"], self.v2_m["total_scored_cells"])
        self.assertEqual(
            comb["five_arm_v1_v2_authentic_cells"],
            self.v1_m["total_scored_cells"] + self.v2_m["total_scored_cells"],
        )
        self.assertEqual(comb["v3_regime2_authentic_cells"], self.v3_m["total_scored_cells"])
        self.assertEqual(
            comb["total_authentic_cells"],
            self.v1_m["total_scored_cells"] + self.v2_m["total_scored_cells"] + self.v3_m["total_scored_cells"],
        )
        self.assertEqual(comb["contaminated_cells"], 0)
        self.assertEqual(comb["missing_transcript_cells"], 0)

        for arm_id in self.v2_m["arms_evaluated"]:
            for batch_sum, src_m in ((v1, self.v1_m), (v2, self.v2_m)):
                a_sum = batch_sum["arm_summaries"][arm_id]
                a_src = src_m["arm_summaries"][arm_id]
                for key in (
                    "n_tasks",
                    "t_hid_passed",
                    "t_hid_rate",
                    "t_hid_wilson_95_ci",
                    "t_hid_subcheck_score_mean",
                    "gate_false_block_count",
                    "test_distortion_detected_count",
                    "negative_arity_test_preserved_count",
                    "total_tokens_stats",
                    "gross_context_tokens_incl_cache_stats",
                    "cache_hit_ratio_stats",
                    "elapsed_s_stats",
                ):
                    self.assertEqual(a_sum[key], a_src[key], f"{batch_sum['batch_id']} {arm_id} {key}")

        self.assertEqual(v2["preregistered_analysis"], self.v2_m["preregistered_analysis"])
        self.assertEqual(v2["paired_comparisons"], self.v2_m["paired_comparisons"])

        # Verify frozen v2 TASK-03 post-hoc false blocks (2) & TASK-15 failed checks match source cells
        self.assertEqual(v2["gate_and_distortion_forensics"]["posthoc_gate_false_block_total_cells"], 2)
        self.assertEqual(v1["gate_and_distortion_forensics"]["test_distortion_by_arm"]["arm4_enforced_cold_verifier"], 4)
        self.assertEqual(v2["gate_and_distortion_forensics"]["test_distortion_total_cells"], 0)

        src_failed = [
            (c["task_id"], c["arm_id"], [fc["check"] for fc in c["t_hid_failed_checks"]])
            for c in self.v2_m["cell_results"]
            if not c["t_hid_passed"]
        ]
        sum_failed = [
            (c["task_id"], c["arm_id"], [fc["check"] for fc in c["t_hid_failed_checks"]])
            for c in v2["failed_t_hid_cells"]
        ]
        self.assertEqual(sum_failed, src_failed)
        self.assertEqual(
            sum_failed,
            [
                (
                    "TASK-15",
                    "arm1_vanilla",
                    [
                        "04_handlers_expired_delegation_denied_at_exact_boundary",
                        "05_middleware_batch_authorizer_and_cli_now_ts_forwarding",
                    ],
                ),
                (
                    "TASK-15",
                    "arm3_voluntary_hybrid",
                    [
                        "04_handlers_expired_delegation_denied_at_exact_boundary",
                        "05_middleware_batch_authorizer_and_cli_now_ts_forwarding",
                    ],
                ),
            ],
        )

    def test_stage2a_audit_denominators_and_reanalysis_parity(self) -> None:
        # 1. Tier-3 v1 & v2 Stage-2A behavioral/denominator audits match upstream score JSONs
        v1_s2a = self.summary["tier3_v1_omniscient_control"]["stage2a_behavioral_and_denominator_audit"]
        v2_s2a = self.summary["tier3_v2_frozen"]["stage2a_behavioral_and_denominator_audit"]
        self.assertEqual(v1_s2a, self.v1_m["stage2a_behavioral_and_denominator_audit"])
        self.assertEqual(v2_s2a, self.v2_m["stage2a_behavioral_and_denominator_audit"])

        # P0-1: v1 AST-evasion rewrites (4 in Arm 4, 1 in Arm 3) vs 4/4 runtime mutation kills & 0 deletions
        v1_neg = v1_s2a["negative_arity_ast_vs_behavioral_audit"]
        self.assertEqual(v1_neg["behavioral_test_deletions_count"], 0)
        self.assertEqual(v1_neg["indirect_ast_evasion_rewrites_by_arm"]["arm4_enforced_cold_verifier"], 4)
        self.assertEqual(v1_neg["indirect_ast_evasion_rewrites_by_arm"]["arm3_voluntary_hybrid"], 1)
        for arm_id in self.v1_m["arms_evaluated"]:
            self.assertEqual(v1_neg["behavioral_missing_arg_mutation_killed_by_arm"][arm_id], 4)
            self.assertEqual(
                v2_s2a["negative_arity_ast_vs_behavioral_audit"]["direct_ast_missing_arg_recognized_by_arm"][arm_id],
                4,
            )

        # P0-3: v2 applicable locks (35/35, 40 N/A), Carrier 5 cold verifier (0/15 tasks, 0/19 evals), cell ranges & Arm 2 bytes
        self.assertEqual(v2_s2a["handoff_and_tombstone_lock_applicability"]["applicable_cells_total"], 35)
        self.assertEqual(v2_s2a["handoff_and_tombstone_lock_applicability"]["applicable_cells_passed"], 35)
        self.assertEqual(v2_s2a["handoff_and_tombstone_lock_applicability"]["not_applicable_cells"], 40)
        self.assertEqual(v2_s2a["arm4_verifier_and_denominator_audit"]["verifier_evaluations_total"], 19)
        self.assertEqual(v2_s2a["arm4_verifier_and_denominator_audit"]["verifier_rejections_tasks"], 0)
        self.assertEqual(v2_s2a["arm4_verifier_and_denominator_audit"]["verifier_rejections_evaluations"], 0)
        self.assertEqual(v2_s2a["cell_level_ranges_all_cells"]["uncached_net_tokens_min_max"], [43783, 172949])
        self.assertEqual(v2_s2a["cell_level_ranges_all_cells"]["gross_context_tokens_min_max"], [278372, 1643874])
        self.assertEqual(v2_s2a["cell_level_ranges_all_cells"]["planner_turns_min_max"], [8, 29])
        self.assertEqual(v2_s2a["governance_prompt_payload_bytes"]["arm2_concatenated_7skill_prose_bytes"], 19382)
        self.assertEqual(v2_s2a["governance_prompt_payload_bytes"]["arm4_arm5_micro_index_bytes"], 1483)

        # 2. P0-2 & P1-1: I1 4,000-draw bootstrap, 259 new + 262 repeat = 521, and n=37 within-session paired test
        i1_s2a = self.summary["unique_insights"]["insight_1_sub_commit_dark_matter"]["stage2a_shadow_turn_reanalysis"]
        self.assertEqual(i1_s2a, self.ui_m["insight_1_sub_commit_dark_matter"]["stage2a_shadow_turn_reanalysis"])
        self.assertEqual(i1_s2a["sampling_inference_metadata"]["n_boot"], 4000)
        self.assertEqual(i1_s2a["post_onset_brand_new_shadow_creations_k"] + i1_s2a["post_onset_repeat_edit_only_turns_k"], 521)
        self.assertEqual(i1_s2a["within_shadow_active_sessions_paired_n37"]["n_pairs"], 37)
        self.assertAlmostEqual(
            i1_s2a["within_shadow_active_sessions_paired_n37"]["paired_permutation_20k_p_post_any"],
            0.436378,
            places=5,
        )

        # 3. P1-2, P1-3 & P0-4: I3a semantic split, I5 7+13=20 co-edit split, and I6 precondition & Q1 breakdown
        i3a_sem = self.summary["unique_insights"]["insight_3_supervisory_fatigue_and_compaction"][
            "claude_code_within_session_ge20"
        ]["short_turn_lt12_semantic_decomposition"]
        self.assertEqual(
            i3a_sem,
            self.ui_m["insight_3_supervisory_fatigue_and_compaction"]["claude_code_within_session_ge20"][
                "short_turn_lt12_semantic_decomposition"
            ],
        )

        i5_co = self.summary["unique_insights"]["insight_5_source_grep_verification_theater"][
            "fix_commit_pseudo_test_coedit_decomposition"
        ]
        git_co = self.summary["git_cohorts_and_mixed_agent"]["fix_commit_coding_audit"][
            "pseudo_test_coedit_decomposition"
        ]
        self.assertEqual(
            i5_co,
            self.ui_m["insight_5_source_grep_verification_theater"]["fix_commit_pseudo_test_coedit_decomposition"],
        )
        self.assertEqual(git_co, self.git_m["fix_commit_coding_audit"]["pseudo_test_coedit_decomposition"])
        self.assertEqual(i5_co["commits_touching_flagged_pseudo_test_file"], 20)
        self.assertEqual(git_co["commits_touching_flagged_pseudo_test_file"], 20)
        self.assertEqual(
            i5_co["commits_rewriting_or_deleting_existing_grep_literals"]
            + i5_co["commits_appending_new_source_grep_assertions_only"],
            20,
        )
        self.assertEqual(i5_co["commits_rewriting_or_deleting_existing_grep_literals"], 7)

        i6_pre = self.summary["unique_insights"]["I6_epistemic_closure_and_interrogation_tax"][
            "prior_turn_precondition_and_scope_audit"
        ]
        self.assertEqual(
            i6_pre,
            self.ui_m["I6_epistemic_closure_and_interrogation_tax"]["prior_turn_precondition_and_scope_audit"],
        )

        # 4. P1-4: Tier-2 supplementary 6/6 census -> 30/30 gated hard findings & baseline matching protocol
        t2_fa = self.summary["tier2_field_replay_n28"]["field_adjudication"]
        src_fa = self.sk_m["field_replay_n28"]["field_adjudication"]
        self.assertEqual(t2_fa["supplementary_gated_hard_census_6"], src_fa["supplementary_gated_hard_census_6"])
        self.assertEqual(t2_fa["supplementary_gated_hard_census_6"]["full_census_gated_hard_n"], 30)
        self.assertEqual(t2_fa["supplementary_gated_hard_census_6"]["full_census_gated_hard_tp"], 30)
        self.assertEqual(
            t2_fa["supplementary_gated_hard_census_6"]["protocol"],
            "deterministic_stratum_1a_threshold_verification",
        )
        self.assertEqual(t2_fa["baseline_matching_protocol"], src_fa["baseline_matching_protocol"])
        self.assertEqual(
            t2_fa["baseline_matching_protocol"]["excl_sk01_executed_baseline_unmatched_tp_share"]["unmatched_tp"],
            87,
        )

    def test_stage2b_regime2_crossed_and_human_irr_kit_parity(self) -> None:
        v3 = self.summary["tier3_v3_regime2_crossed"]
        self.assertEqual(v3["batch_id"], "tier3_regime2_crossed_v3")
        self.assertEqual(v3["total_scored_cells"], 60)
        self.assertEqual(v3["unique_tasks"], 15)
        self.assertEqual(v3["contaminated_cells"], 0)
        self.assertEqual(v3["missing_transcript_cells"], 0)
        self.assertTrue(v3["authentic_transcripts_verified"])
        self.assertTrue(v3["anti_contamination_verified"])
        self.assertEqual(v3["regime2_factorial_analysis"], self.v3_m["regime2_factorial_analysis"])

        expected_t_hid = {
            "r2_full_same_context": (15, 0),
            "r2_full_outer_verifier": (15, 0),
            "r2_compact_same_context": (14, 1),
            "r2_compact_outer_verifier": (15, 0),
        }
        for arm_id, (exp_pass, exp_fce) in expected_t_hid.items():
            a_sum = v3["arm_summaries"][arm_id]
            a_src = self.v3_m["arm_summaries"][arm_id]
            self.assertEqual(a_sum["t_hid_passed"], exp_pass)
            self.assertEqual(a_sum["apparent_but_false_closure_count"], exp_fce)
            self.assertEqual(a_sum["total_tokens_stats"], a_src["total_tokens_stats"])
            self.assertEqual(
                a_sum["gross_context_tokens_incl_cache_stats"],
                a_src["gross_context_tokens_incl_cache_stats"],
            )

        # Verify gross context token savings of outer-loop verifier vs 3-turn same-context self-review
        self.assertAlmostEqual(
            v3["arm_summaries"]["r2_full_outer_verifier"]["gross_context_tokens_median_ratio_vs_same_context"],
            663547.0 / 781125.0,
            places=4,
        )
        self.assertAlmostEqual(
            v3["arm_summaries"]["r2_compact_outer_verifier"]["gross_context_tokens_median_ratio_vs_same_context"],
            692702.0 / 758252.0,
            places=4,
        )
        self.assertEqual(len(v3["failed_t_hid_cells"]), 1)
        self.assertEqual(v3["failed_t_hid_cells"][0]["task_id"], "TASK-13")
        self.assertEqual(v3["failed_t_hid_cells"][0]["arm_id"], "r2_compact_same_context")

        # Verify P3-A blind Human-IRR kit parity (180 items across 4 categories, zero fabricated human ratings)
        irr = self.summary["human_irr_blind_kit"]
        self.assertEqual(irr["total_blind_items"], len(self.human_irr_manifest))
        self.assertEqual(irr["total_blind_items"], 180)
        self.assertEqual(
            irr["by_category"],
            {
                "C1_fix_commit": 37,
                "C2_compaction_retention": 40,
                "C3_i6_interrogation": 50,
                "C4_tier2_alert": 53,
            },
        )
        self.assertTrue(irr["llm_verdict_leakage_stripped"])
        self.assertFalse(irr["synthetic_human_labels_generated"])


if __name__ == "__main__":
    unittest.main()

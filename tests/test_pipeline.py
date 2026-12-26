import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pipeline.redact as redact_mod
from pipeline.build_unified_summary import (
    CASE_KEYS,
    CASE_ROLE_AND_PHENOMENON_MAP,
    MERGED_CASE_KEYS,
    REPO_ROOT,
    build_unified_summary,
    main as unified_summary_main,
    merge_all_cases,
)
from pipeline.collect_inventory import (
    EXIT_SANDBOX_BLOCKED,
    SandboxBlockedError,
    build_seed_case_0001,
    main,
    scan_repo_cohorts,
)
from pipeline.redact import (
    dynamic_code_fence,
    is_probably_binary,
    redact_text,
    slice_with_omission,
)


class RedactAndEnvelopeTests(unittest.TestCase):
    def test_redacts_home_secrets_and_preserves_stack_frames(self) -> None:
        raw = (
            "Path /Users/alice/workspace/proj key=sk-1234567890abcdefghijklmnop "
            "mail dev@example.com see #412 but frame #3 0x7ffd1234abcd stayed intact"
        )
        scrubbed = redact_text(raw, scrub_issue_refs=True)
        self.assertIn("$HOME/workspace/proj", scrubbed)
        self.assertNotIn("alice", scrubbed)
        self.assertNotIn("sk-1234567890", scrubbed)
        self.assertNotIn("dev@example.com", scrubbed)
        self.assertIn("see #<ISSUE_ID>", scrubbed)
        self.assertIn("#3 0x7ffd1234abcd", scrubbed)

    def test_redacts_git_commit_shas_while_preserving_sha256_css_stack_frames_and_uuids(self) -> None:
        raw = (
            "commit 945ddd2e8f10a4b2 fixed regression; git show a1b2c3d4; "
            "standalone hash deadbeef42; frame #2 0x7fff5fbff8c0; "
            "digest sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855; "
            "color #2b5c8f; id 550e8400-e29b-41d4-a716-446655440000"
        )
        scrubbed = redact_text(raw)
        self.assertNotIn("945ddd2e8f10a4b2", scrubbed)
        self.assertNotIn("a1b2c3d4", scrubbed)
        self.assertNotIn("deadbeef42", scrubbed)
        self.assertIn("commit <GIT_SHA>", scrubbed)
        self.assertIn("git show <GIT_SHA>", scrubbed)
        self.assertIn("#2 0x7fff5fbff8c0", scrubbed)
        self.assertIn("sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", scrubbed)
        self.assertIn("#2b5c8f", scrubbed)
        self.assertIn("550e8400-e29b-41d4-a716-446655440000", scrubbed)
        self.assertNotIn("<GIT_SHA>-", scrubbed)

    def test_dynamic_code_fence_escapes_inner_backticks(self) -> None:
        inner = "Here is nested markdown:\n```python\nprint(1)\n```\nand ````text\nx\n````"
        fenced = dynamic_code_fence(inner, lang="markdown")
        lines = fenced.splitlines()
        self.assertEqual(lines[0], "`````markdown")
        self.assertEqual(lines[-1], "`````")

    def test_slice_with_omission_syncs_actual_end_line(self) -> None:
        src_lines = [f"line {i}" for i in range(1, 11)]
        text, start, end = slice_with_omission(
            src_lines, start_line=2, max_lines=3, source_ref="/Users/bob/trace.jsonl"
        )
        self.assertEqual((start, end), (2, 4))
        self.assertIn("line 2\nline 3\nline 4", text)
        self.assertIn("... [6 lines omitted -> see $HOME/trace.jsonl] ...", text)

    def test_binary_detection_guards_null_bytes(self) -> None:
        self.assertTrue(is_probably_binary(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))
        self.assertFalse(is_probably_binary("正常的 UTF-8 日志文本 line 1\n".encode("utf-8")))

    def test_dual_layer_case_frontmatter_matches_record_keys(self) -> None:
        rec, md = build_seed_case_0001("2026-12-09T04:00:00Z")
        self.assertTrue(md.startswith("---\n"))
        fm_block = md.split("---\n", 2)[1]
        fm_keys = [ln.split(":", 1)[0].strip() for ln in fm_block.strip().splitlines()]
        self.assertEqual(fm_keys, list(rec.keys()))
        self.assertLessEqual(len(md.encode("utf-8")), 36 * 1024)
        self.assertNotIn("Macro Law", md)
        self.assertNotIn("proof-carrying witness", md.lower())
        self.assertIn("Design Proposition", md)
        self.assertIn("search-scope witness", md.lower())


class InventoryPipelineTests(unittest.TestCase):
    def test_disambiguates_same_repo_name_across_buckets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            ws_a = base / "ws_a"
            ws_b = base / "ws_b"
            (ws_a / "Mix-Synth").mkdir(parents=True)
            (ws_b / "Mix-Synth").mkdir(parents=True)
            (ws_a / "Mix-Synth" / "CLAUDE.md").write_text("# claude\n", encoding="utf-8")
            (ws_b / "Mix-Synth" / "AGENTS.md").write_text("# agents\n", encoding="utf-8")
            (ws_b / "Mix-Synth" / ".codex").mkdir()

            rows = scan_repo_cohorts(
                [("bucket_a", ws_a), ("bucket_b", ws_b)], include_git=False
            )
            ids = [r["repo_id"] for r in rows]
            self.assertEqual(
                sorted(ids),
                ["repo:bucket_a:Mix-Synth", "repo:bucket_b:Mix-Synth"],
            )

            # Verify cross-bucket symlink alias is NOT double-counted
            (ws_a / "Single-Synth").symlink_to(ws_b / "Mix-Synth")
            rows_with_link = scan_repo_cohorts(
                [("bucket_a", ws_a), ("bucket_b", ws_b)], include_git=False
            )
            self.assertEqual(len(rows_with_link), 2)

    def test_fail_closed_on_required_source_eperm_preserves_watermark(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corpus_dir = Path(tmp) / "corpus"
            index_dir = corpus_dir / "index"
            index_dir.mkdir(parents=True)
            wm_path = index_dir / ".watermark.json"
            original_wm = {"last_sampled_at_utc": "2026-12-08T00:00:00Z"}
            wm_path.write_text(json.dumps(original_wm), encoding="utf-8")

            with patch(
                "pipeline.collect_inventory.collect_all",
                side_effect=SandboxBlockedError("Permission denied on ~/.gemini"),
            ):
                rc = main(["--write", "--output-dir", str(corpus_dir)])

            self.assertEqual(rc, EXIT_SANDBOX_BLOCKED)
            self.assertEqual(json.loads(wm_path.read_text(encoding="utf-8")), original_wm)
            self.assertFalse((index_dir / "trace_sources.jsonl").exists())


class UnifiedSummaryAndCorpusInvariantsTests(unittest.TestCase):
    def test_hermetic_build_unified_summary_dry_run_is_readonly_and_write_enforces_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            corpus_copy = base / "corpus"
            (corpus_copy / "index").mkdir(parents=True)
            (corpus_copy / "metrics").mkdir(parents=True)
            (corpus_copy / "cases").mkdir(parents=True)

            live_corpus = REPO_ROOT / "corpus"
            for fn in (
                "trace_sources.jsonl",
                "repo_cohorts.jsonl",
                "cases_claude_cursor.jsonl",
                "cases_codex_agy.jsonl",
                "cases_mixed_git.jsonl",
                "cases_unique_insights.jsonl",
            ):
                shutil.copy2(live_corpus / "index" / fn, corpus_copy / "index" / fn)
            for opt_ledger in (
                "fix_commit_coding_ledger.jsonl",
                "compaction_retention_ledger.jsonl",
                "i6_interrogation_coding_ledger.jsonl",
                "field_adjudication_ledger.jsonl",
            ):
                src_l = live_corpus / "index" / opt_ledger
                if src_l.exists():
                    shutil.copy2(src_l, corpus_copy / "index" / opt_ledger)
            for fn in (
                "claude_cursor_metrics.json",
                "codex_agy_metrics.json",
                "git_cohorts_metrics.json",
                "unique_insights_metrics.json",
                "skill_eval_metrics.json",
                "ablation_5arm_v1_omniscient_control.json",
                "ablation_5arm_metrics.json",
                "ablation_regime2_crossed_metrics.json",
            ):
                src_m = live_corpus / "metrics" / fn
                if src_m.exists():
                    shutil.copy2(src_m, corpus_copy / "metrics" / fn)

            case_0001_copy = corpus_copy / "cases" / "CASE-0001.md"
            sentinel_md = "---\ncase_id: CASE-0001\n---\nSENTINEL_DRY_RUN_READONLY\n"
            case_0001_copy.write_text(sentinel_md, encoding="utf-8")

            missing_map = base / "no_local_env_map.json"
            old_cache = redact_mod._ENV_MAP_CACHE
            try:
                redact_mod._ENV_MAP_CACHE = None
                with patch.object(redact_mod, "DEFAULT_ENV_MAP_PATH", missing_map):
                    # 1. --dry-run must NEVER mutate CASE-0001.md or create cases.jsonl / unified_empirical_summary.json
                    rc_dry = unified_summary_main(["--dry-run", "--corpus-dir", str(corpus_copy)])
                    self.assertEqual(rc_dry, 0)
                    self.assertEqual(case_0001_copy.read_text(encoding="utf-8"), sentinel_md)
                    self.assertFalse((corpus_copy / "index" / "cases.jsonl").exists())
                    self.assertFalse((corpus_copy / "metrics" / "unified_empirical_summary.json").exists())

                    # 2. --write must synchronize CASE-0001.md, cases.jsonl, and unified_empirical_summary.json
                    rc = unified_summary_main(["--write", "--corpus-dir", str(corpus_copy)])
                    self.assertEqual(rc, 0)
                    self.assertNotEqual(case_0001_copy.read_text(encoding="utf-8"), sentinel_md)

                    cases, summary = build_unified_summary(corpus_copy)
                    self.assertEqual(len(cases), 32)
                    self.assertEqual(summary["corpus_overview"]["cases_total"], 32)
                    self.assertEqual(summary["corpus_overview"]["canonical_primary_engineering_projects_n"], 28)
                    self.assertEqual(summary["corpus_overview"]["active_dialogue_months_spanned"], 15)
                    self.assertEqual(summary["corpus_overview"]["original_insights_total"], 6)
                    self.assertIn("I6_epistemic_closure_and_interrogation_tax", summary["unique_insights"])
                    self.assertIn("insight_6_premature_stopping_and_interrogation_tax", summary["unique_insights"])
                    self.assertIn("hypothesis_family_bh_fdr", summary["unique_insights"])
                    self.assertIn("skill_conformance_benchmark", summary["portable_hybrid_skills"])
                    self.assertNotIn("benchmark_32_scenarios", summary["portable_hybrid_skills"])
                    self.assertNotIn("field_study_45_repos", summary["portable_hybrid_skills"])
                    self.assertNotIn("sk01_proof_carrying_witness", summary["portable_hybrid_skills"])
                    self.assertIn("tier2_field_replay_n28", summary)
                    self.assertEqual(
                        summary["tier2_field_replay_n28"]["field_adjudication"]["total_adjudicated_findings"],
                        168,
                    )
                    self.assertTrue(
                        summary["tier2_field_replay_n28"]["field_adjudication"]["ledger_cross_check"]["parity_verified"]
                    )
                    self.assertEqual(summary["tier3_v1_omniscient_control"]["total_scored_cells"], 75)
                    self.assertEqual(summary["tier3_v2_frozen"]["total_scored_cells"], 75)
                    self.assertEqual(summary["tier3_v3_regime2_crossed"]["total_scored_cells"], 60)
                    self.assertEqual(summary["tier3_controlled_ablation"]["five_arm_v1_v2_authentic_cells"], 150)
                    self.assertEqual(summary["tier3_controlled_ablation"]["v3_regime2_authentic_cells"], 60)
                    self.assertEqual(summary["tier3_controlled_ablation"]["total_authentic_cells"], 210)
                    self.assertEqual(summary["human_irr_blind_kit"]["total_blind_items"], 180)
                    self.assertEqual(len(CASE_ROLE_AND_PHENOMENON_MAP), 32)
                    self.assertEqual(summary["case_catalog"]["distinct_canonical_phenomena_total"], 18)
                    self.assertEqual(summary["case_catalog"]["distinct_empirical_failure_phenomena_total"], 14)
                    self.assertEqual(summary["case_catalog"]["empirical_failure_phenomena_with_coupled_loop"], 9)
                    self.assertEqual(summary["case_catalog"]["by_dossier_role"]["null_falsification"], 1)
                    self.assertEqual(sum(summary["case_catalog"]["by_af_code_empirical_failures_27"].values()), 27)
                    self.assertEqual(sum(summary["case_catalog"]["by_dm_code_empirical_failures_27"].values()), 27)
                    self.assertEqual(sum(summary["case_catalog"]["by_cl_code_empirical_failures_27"].values()), 27)

                    # Deterministic frozen sampled_at_utc across repeated calls
                    _, summary2 = build_unified_summary(corpus_copy)
                    self.assertEqual(summary["sampled_at_utc"], summary2["sampled_at_utc"])

                    # Dropping CASE-0407 (31 cases) must fail-closed rather than silently emitting 31
                    ui_cases_path = corpus_copy / "index" / "cases_unique_insights.jsonl"
                    ui_lines = [ln for ln in ui_cases_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
                    self.assertEqual(len(ui_lines), 7)
                    ui_cases_path.write_text("\n".join(ui_lines[:6]) + "\n", encoding="utf-8")
                    with self.assertRaisesRegex(RuntimeError, "Expected 32 merged cases"):
                        merge_all_cases(corpus_copy)
            finally:
                redact_mod._ENV_MAP_CACHE = old_cache

    def test_tracked_corpus_32_cases_ledgers_and_wave0_summary_parity(self) -> None:
        live_corpus = REPO_ROOT / "corpus"
        cases_rows = [
            json.loads(ln)
            for ln in (live_corpus / "index" / "cases.jsonl").read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertEqual(len(cases_rows), 32)
        self.assertEqual(cases_rows[-1]["case_id"], "CASE-0407")
        self.assertEqual(
            cases_rows[-1]["agent_failure_dimension"],
            "AF-4_Verification_Theater_and_Hollow_Green_CI",
        )
        self.assertEqual(
            cases_rows[-1]["developer_misuse_dimension"],
            "DM-6_Co_Source_Verification_Blindness",
        )
        self.assertEqual(cases_rows[-1]["coupled_loop"], "CL-3_False_Green_Trust_Trap")
        self.assertEqual(cases_rows[-1]["target_skill_id"], "SK-04_epistemic-verification-guard")

        md_files = sorted((live_corpus / "cases").glob("CASE-*.md"))
        self.assertEqual(len(md_files), 32)
        for row in cases_rows:
            self.assertEqual(tuple(row.keys()), MERGED_CASE_KEYS)
            self.assertIn(
                row["dossier_role"],
                {"empirical_failure", "null_falsification", "governance_note", "methodology_calibration"},
            )
            self.assertTrue(str(row["canonical_phenomenon_id"]).startswith("PHEN-"))
            md_path = live_corpus / "cases" / f"{row['case_id']}.md"
            self.assertTrue(md_path.is_file())
            self.assertFalse(md_path.is_symlink())
            raw_md = md_path.read_text(encoding="utf-8")
            self.assertLessEqual(len(raw_md.encode("utf-8")), 36 * 1024)
            self.assertEqual(redact_text(raw_md), raw_md)
            if row["case_id"] == "CASE-0001" or row["case_id"].startswith("CASE-040"):
                self.assertNotIn("Macro Law", raw_md)
                self.assertNotIn("proof-carrying witness", raw_md.lower())
            fm_block = raw_md.split("---\n", 2)[1]
            fm_keys = [ln.split(":", 1)[0].strip() for ln in fm_block.strip().splitlines()]
            self.assertEqual(fm_keys, list(CASE_KEYS))

        summary = json.loads(
            (live_corpus / "metrics" / "unified_empirical_summary.json").read_text(encoding="utf-8")
        )
        self.assertEqual(summary["corpus_overview"]["cases_total"], 32)
        self.assertEqual(summary["corpus_overview"]["canonical_primary_engineering_projects_n"], 28)
        self.assertEqual(summary["corpus_overview"]["original_insights_total"], 6)
        self.assertTrue(summary["agent_families"]["antigravity"]["pre_trend_collapse_detected"])
        self.assertTrue(summary["agent_families"]["antigravity"]["v071_python_c_causal_claim_retracted"])
        i6 = summary["unique_insights"]["I6_epistemic_closure_and_interrogation_tax"]
        for required_key in (
            "corpus_totals",
            "by_host",
            "per_round_curves",
            "stratified_4quadrant_coding_ledger",
            "deconfounding_distributions",
            "exploration_collapse_test",
            "root_cause_falsification_forget_vs_satisfice",
            "prompt_phrasing_sensitivity",
            "engineering_tax_and_escaped_severity",
            "review_topology_convergence",
        ):
            self.assertIn(required_key, i6)


if __name__ == "__main__":
    unittest.main()

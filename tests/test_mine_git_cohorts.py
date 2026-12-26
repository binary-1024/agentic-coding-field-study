"""Unit tests for `pipeline/mine_git_cohorts.py` (stdlib only, hermetic temp repos + output audit)."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pipeline.mine_git_cohorts import (
    CASE_KEYS,
    EXIT_SANDBOX_BLOCKED,
    FIX_CATEGORIES,
    SandboxBlockedError,
    Scrubber,
    TraceIndex,
    activity_bursts,
    agent_trailers,
    analyze_config_pairs,
    attribute_commits,
    automated_shas,
    bh_fdr_adjust,
    cap_long_windows,
    classify_commit,
    classify_fix_commit,
    classify_path,
    cliffs_delta_with_ci95,
    compute_cohens_kappa,
    compute_repo_git_metrics,
    fix_chain_commits,
    main,
    mention_audit,
    mine_commits,
    permutation_test,
    rapid_rework_episodes,
    resolve_display_path,
    run_git,
    scan_instruction_files,
    source_text_assertions,
)
from pipeline.redact import format_yaml_scalar, redact_text

REPO_ROOT = Path(__file__).resolve().parent.parent
T0 = 1_780_000_000  # fixed epoch for deterministic fixtures


def _commit(sha: str, ts: int, subject: str, files: list[tuple[int, int, str]], body: str = "", parents: int = 1) -> dict:
    return {
        "sha": sha,
        "ts": ts,
        "n_parents": parents,
        "author_name": "Jane Roe",
        "author_email": "jane.roe@corp.example",
        "subject": subject,
        "body": body,
        "files": files,
    }


def _git(repo: Path, *args: str, ts: int | None = None) -> None:
    env = dict(
        os.environ,
        GIT_AUTHOR_NAME="Jane Roe",
        GIT_AUTHOR_EMAIL="jane.roe@corp.example",
        GIT_COMMITTER_NAME="Jane Roe",
        GIT_COMMITTER_EMAIL="jane.roe@corp.example",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_NOSYSTEM="1",
    )
    if ts is not None:
        env["GIT_AUTHOR_DATE"] = env["GIT_COMMITTER_DATE"] = f"@{ts} +0000"
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env=env)


class ClassificationTests(unittest.TestCase):
    def test_commit_classes(self) -> None:
        self.assertTrue(classify_commit("fix(core): handle x")["is_fix"])
        self.assertTrue(classify_commit("Fix tdm mapping")["is_fix"])
        self.assertTrue(classify_commit("修复空指针")["is_fix"])
        self.assertFalse(classify_commit("feat: prefix fixture loader")["is_fix"])
        self.assertTrue(classify_commit('Revert "Fix tdm mapping"')["is_revert"])
        self.assertTrue(classify_commit("hotfix: patch prod")["is_hotfix"])
        self.assertEqual(classify_commit("refactory parser")["ctype"], "nonconventional")
        self.assertEqual(classify_commit("docs(api): x")["ctype"], "docs")

    def test_path_classes(self) -> None:
        self.assertEqual(classify_path("tests/test_a.py"), "test")
        self.assertEqual(classify_path("packages/x/src/a.test.ts"), "test")
        self.assertEqual(classify_path("src/main/java/FooTest.java"), "test")
        self.assertEqual(classify_path("src/a.py"), "prod")
        self.assertEqual(classify_path("README.md"), "doc")
        self.assertEqual(classify_path("pnpm-lock.yaml"), "lock")
        self.assertEqual(classify_path("tsconfig.json"), "config")

    def test_agent_trailers(self) -> None:
        body = "msg\n\nCo-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>\nCo-authored-by: Jane Roe <j@x.io>"
        self.assertEqual(agent_trailers(body), {"claude_code"})
        self.assertEqual(agent_trailers("plain body mentioning claude"), set())

    def test_automated_commits_detected_by_template_dominance(self) -> None:
        commits = [_commit(f"a{i}", T0 + i, f"snapshot_2026{i:04d}", []) for i in range(25)]
        commits += [_commit(f"f{i}", T0 + 100 + i, "feat: real work", []) for i in range(5)]
        commits.append(_commit("ad", T0, "autodump_20260613", []))
        autos = automated_shas(commits)
        self.assertEqual(len(autos), 26)
        self.assertNotIn("f0", autos)


class ReworkMetricTests(unittest.TestCase):
    def test_rapid_rework_requires_fix_in_window(self) -> None:
        feats = [_commit(f"c{i}", T0 + i * 3600, "feat: x", [(1, 0, "src/a.py")]) for i in range(3)]
        self.assertEqual(rapid_rework_episodes(feats)["episodes"], 0)
        with_fix = feats[:2] + [_commit("fx", T0 + 7200, "fix: y", [(1, 1, "src/a.py")])]
        rr = rapid_rework_episodes(with_fix)
        self.assertEqual((rr["episodes"], rr["fix_only_episodes"]), (1, 0))
        spread = [_commit(f"s{i}", T0 + i * 90000, "fix: z", [(1, 0, "src/a.py")]) for i in range(3)]
        self.assertEqual(rapid_rework_episodes(spread)["episodes"], 0)

    def test_fix_chain_counts_retouch_after_two_prior_touches(self) -> None:
        commits = [
            _commit("a", T0, "feat: a", [(5, 0, "src/a.py")]),
            _commit("b", T0 + 600, "fix: a1", [(1, 1, "src/a.py")]),
            _commit("c", T0 + 1200, "fix: a2", [(1, 1, "src/a.py")]),
            _commit("d", T0 + 1800, "fix: other", [(1, 1, "src/b.py")]),
        ]
        self.assertEqual(fix_chain_commits(commits), 1)

    def test_repo_metrics_ratios(self) -> None:
        commits = [
            _commit("m", T0 + 50, "Merge branch x", [], parents=2),
            _commit("a", T0, "feat: a", [(100, 0, "src/a.py"), (50, 0, "tests/test_a.py")]),
            _commit("b", T0 + 10, "fix: a", [(10, 20, "src/a.py")], body="Co-Authored-By: Claude <x@y.z>"),
            _commit("c", T0 + 20, 'Revert "fix: a"', [(20, 10, "src/a.py")]),
        ]
        g = compute_repo_git_metrics(commits)
        self.assertEqual(g["commits_non_merge"], 3)
        self.assertEqual(g["merge_commits"], 1)
        self.assertEqual(g["fix_commits"], 1)
        self.assertEqual(g["revert_commits"], 1)
        self.assertAlmostEqual(g["rework_ratio_del_over_add"], round(30 / 180, 4))
        self.assertAlmostEqual(g["test_to_prod_churn_ratio"], round(50 / 160, 4))
        self.assertEqual(g["agent_trailer_commits"], {"claude_code": 1})


class FixClassifierTests(unittest.TestCase):
    def test_consumer_side_alias_patch(self) -> None:
        res = classify_fix_commit(
            "fix: tolerate known model permission field typo",
            [(7, 2, "pkg/assessment.py"), (7, 0, "tests/test_assessment.py")],
            ['validation_alias=AliasChoices("grants_permission", "grantrs_permission"),'],
        )
        self.assertEqual(res["label"], "consumer_symptom_patch")
        self.assertIn("regression_test_touched", res["info_signals"])

    def test_structural_producer_fix(self) -> None:
        res = classify_fix_commit(
            "fix(contracts): separate input validation from freezing",
            [(10, 3, "pkg/a/schema.py"), (4, 1, "pkg/b/runtime.py"), (2, 1, "svc/c/store.py")],
            ["def validate(self) -> None:"],
        )
        self.assertEqual(res["label"], "structural_root_cause")

    def test_presentation_only_feature_fix_is_not_penalized_as_symptom_patch(self) -> None:
        res = classify_fix_commit(
            "fix: show messages sent to model",
            [(80, 2, "gw/static/index.html")],
            ["<div>", "const el = document.createElement('section');"],
        )
        self.assertEqual(res["label"], "ui_feature_defect_fix")

    def test_presentation_bandaid_still_detected_as_consumer_symptom_patch(self) -> None:
        res = classify_fix_commit(
            "fix: distinguish pending handoffs from legacy runs",
            [(12, 4, "gw/static/index.html")],
            ["if (card.dataset.status === 'RUNNING') return 'pending';"],
        )
        self.assertEqual(res["label"], "consumer_symptom_patch")


class AttributionTests(unittest.TestCase):
    def test_windows_trailers_and_handoffs(self) -> None:
        commits = [
            _commit("a1", T0 + 100, "feat: a", []),
            _commit("a2", T0 + 200, "fix: b", [], body="Co-Authored-By: Claude <c@d.e>"),
            _commit("a3", T0 + 5000, "feat: c", []),
            _commit("a4", T0 + 99999, "feat: d", []),
        ]
        windows = {"codex": [(T0, T0 + 300), (T0 + 4900, T0 + 5100)], "claude_code": [(T0 + 4950, T0 + 5050)]}
        res = attribute_commits(commits, windows, slack_s=0)
        self.assertEqual(res["label_counts"], {"claude_code:trailer": 1, "codex:window": 1, "concurrent": 1, "unattributed": 1})
        self.assertEqual(res["handoff_count"], 1)
        self.assertEqual(res["handoffs"][0]["to"], "claude_code")
        self.assertEqual(res["post_handoff_fix_commits"], 1)

    def test_bursts_and_long_thread_capping(self) -> None:
        self.assertEqual(activity_bursts([0, 60, 120, 20000, 20030], gap_s=7200), [(0, 120), (20000, 20030)])
        capped = cap_long_windows([(0, 3600), (0, 10 * 86400)], max_len_s=43200, edge_s=7200)
        self.assertEqual(capped, [(0, 3600), (0, 7200), (10 * 86400 - 7200, 10 * 86400)])

    def test_mention_audit_separates_substring_from_trailer(self) -> None:
        commits = [_commit("x", T0, "feat(session): commit receipts and cursors", [])]
        audit = mention_audit(commits)
        self.assertEqual(audit["cursor"], {"substring_hits": 1, "whole_word_hits": 0, "trailer_hits": 0})


class StatisticsTests(unittest.TestCase):
    def test_exact_permutation_and_cliffs_delta(self) -> None:
        res = permutation_test([1.0, 2.0], [3.0, 4.0, 5.0])
        self.assertEqual(res["permutations"], 10)
        self.assertAlmostEqual(res["p_value"], 0.2)
        self.assertEqual(res["cliffs_delta"], -1.0)
        self.assertIsNotNone(res["cliffs_delta_ci95"])
        lo, hi = res["cliffs_delta_ci95"]
        self.assertEqual(lo, -1.0)
        self.assertLess(hi, 1.0)
        self.assertGreater(hi, -1.0)
        self.assertIsNone(permutation_test([1.0], [2.0, 3.0])["p_value"])

    def test_bh_fdr_and_cohens_kappa(self) -> None:
        adj = bh_fdr_adjust({"a": 0.01, "b": 0.04, "c": 0.20, "d": None})
        self.assertIsNone(adj["d"])
        self.assertLessEqual(adj["a"], adj["b"])
        self.assertLessEqual(adj["b"], adj["c"])
        self.assertAlmostEqual(adj["a"], 0.03)
        irr = compute_cohens_kappa(
            list(
                zip(
                    ["structural_root_cause", "consumer_symptom_patch", "ui_feature_defect_fix", "indeterminate"],
                    ["structural_root_cause", "consumer_symptom_patch", "ui_feature_defect_fix", "indeterminate"],
                )
            )
        )
        self.assertEqual(irr["kappa"], 1.0)
        self.assertEqual(irr["agreed_count"], 4)


class FilesystemTests(unittest.TestCase):
    def test_instruction_census_bfs_skips_nested_checkouts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            (r / "CLAUDE.md").write_text("@AGENTS.md\n", encoding="utf-8")
            (r / "AGENTS.md").write_text("x" * 5000, encoding="utf-8")
            (r / ".cursor/rules").mkdir(parents=True)
            (r / ".cursor/rules/a.mdc").write_text("rule", encoding="utf-8")
            (r / "vendored/.git").mkdir(parents=True)
            (r / "vendored/AGENTS.md").write_text("third party", encoding="utf-8")
            (r / "node_modules/pkg").mkdir(parents=True)
            (r / "node_modules/pkg/SKILL.md").write_text("ignored", encoding="utf-8")
            (r / "zzz").mkdir()
            for i in range(20):
                (r / "zzz" / f"f{i}.txt").write_text("", encoding="utf-8")
            res = scan_instruction_files(r, max_entries=8)
            self.assertEqual(res["instruction_files_by_name"].get("CLAUDE.md"), 1)
            self.assertEqual(res["instruction_files_by_name"].get("AGENTS.md"), 1)
            self.assertEqual(res["nested_git_checkouts_skipped"], 1)
            self.assertTrue(res["root_claude_agents_coexist"])
            self.assertTrue(res["root_claude_agents_single_sourced"])
            self.assertEqual(res["instruction_files_over_4096b"], 1)
            self.assertTrue(res["scan_truncated"])

    def test_source_text_assertions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            (r / "tests").mkdir()
            (r / "tests/test_ui.py").write_text(
                "def test_page(self):\n"
                "    page = self.client.get('/').text\n"
                "    self.assertIn(\"setCurrent(card, '.stage', data.stage)\", page)\n"
                "    self.assertNotIn(\"data.pass_run?.execution\", page)\n"
                "    self.assertIn(\"Welcome\", page)\n"
                "def test_logic(self):\n"
                "    self.assertEqual(1 + 1, 2)\n",
                encoding="utf-8",
            )
            (r / "packages/subpkg/tests").mkdir(parents=True)
            (r / "packages/subpkg/tests/test_extra.py").write_text(
                "def test_sub():\n    assert 2 + 2 == 4\n",
                encoding="utf-8",
            )
            res = source_text_assertions(r)
            self.assertEqual(res["python_test_files"], 2)
            self.assertEqual(res["test_functions"], 3)
            self.assertEqual(res["source_text_assertions"], 2)
            self.assertEqual(res["positive_source_text_assertions"], 1)
            self.assertEqual(res["negative_source_text_assertions"], 1)
            self.assertEqual(res["tests_with_source_text_assertions"], 1)
            self.assertTrue(res["samples"][0].endswith(")"))

    def test_real_git_repo_mining_and_config_pairs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp) / "repo"
            r.mkdir()
            _git(r, "init", "-q")
            (r / "src").mkdir()
            (r / "src/a.py").write_text("x = 1\n", encoding="utf-8")
            (r / "tsconfig.codex.json").write_text('{"include": ["packages/adapter-codex/**"]}\n', encoding="utf-8")
            (r / "package.json").write_text('{"scripts": {"t": "tsc -p tsconfig.codex.json"}}\n', encoding="utf-8")
            _git(r, "add", ".")
            _git(r, "commit", "-q", "-m", "feat(codex): adapter", ts=T0)
            (r / "tsconfig.claude.json").write_text('{\n  "include": ["packages/adapter-claude-code/**"]\n}\n', encoding="utf-8")
            _git(r, "add", ".")
            _git(r, "commit", "-q", "-m", "feat(claude): adapter", ts=T0 + 1800)
            for i in range(3):
                (r / "src/a.py").write_text(f"x = {i + 2}\n", encoding="utf-8")
                _git(r, "commit", "-qam", f"fix: patch {i}", ts=T0 + 3600 + i * 60)
            commits = mine_commits(r)
            self.assertEqual(len(commits), 5)
            g = compute_repo_git_metrics(commits)
            self.assertEqual(g["fix_commits"], 3)
            self.assertEqual(g["rapid_rework_episodes"], 1)
            # The 24 h window opens at the initial feat commit, so the episode is not fix-only.
            self.assertEqual(g["rapid_rework_fix_only_episodes"], 0)
            # fix 1 and fix 2 each re-touch src/a.py after >= 2 prior touches within 24 h.
            self.assertEqual(g["fix_chain_commits"], 2)
            pr = analyze_config_pairs(r, [("tsconfig.claude.json", "tsconfig.codex.json")])[0]
            self.assertTrue(pr["normalized_identical"])
            self.assertTrue(pr["formatting_divergent"])
            self.assertEqual(pr["birth_gap_minutes"], 30.0)
            self.assertTrue(pr["tsconfig.codex.json"]["wired_in_package_scripts"])
            self.assertFalse(pr["tsconfig.claude.json"]["wired_in_package_scripts"])

    def test_trace_index_full_path_deconfounds_shared_basenames(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            home = base / "home"
            vol_proj = base / "ext_vol" / "shared_proj"
            ws_proj = home / "workspace" / "shared_proj"
            (vol_proj / ".git/worktrees/wt1").mkdir(parents=True)
            ws_proj.mkdir(parents=True)
            wt_dir = home / ".codex/worktrees/abcd/shared_proj"
            wt_dir.mkdir(parents=True)
            (wt_dir / ".git").write_text(f"gitdir: {vol_proj}/.git/worktrees/wt1\n", encoding="utf-8")

            cdir = home / ".claude/projects/-ext-vol-shared-proj"
            cdir.mkdir(parents=True)
            (cdir / "s1.jsonl").write_text(
                json.dumps({"cwd": str(vol_proj), "timestamp": "2026-09-04T06:34:22.388Z", "gitBranch": "codex/x"}) + "\n",
                encoding="utf-8",
            )
            (home / ".codex").mkdir(exist_ok=True)
            con = sqlite3.connect(home / ".codex/state_5.sqlite")
            con.execute("CREATE TABLE threads (cwd TEXT, created_at INTEGER, updated_at INTEGER)")
            con.executemany(
                "INSERT INTO threads VALUES (?, ?, ?)",
                [(str(vol_proj), 1, 2), (str(wt_dir), 3, 4), (str(ws_proj), 5, 6)],
            )
            con.commit()
            con.close()
            ws = home / "Library/Application Support/Cursor/User/workspaceStorage/abc"
            ws.mkdir(parents=True)
            (ws / "workspace.json").write_text(json.dumps({"folder": f"file://{vol_proj}"}), encoding="utf-8")

            cohorts = [
                {"repo_id": "repo:ext_vol:Mix-M03", "repo_name": "Mix-M03", "display_path": str(vol_proj)},
                {"repo_id": "repo:ws_root:Single-S23", "repo_name": "Single-S23", "display_path": str(ws_proj)},
            ]
            ti = TraceIndex(home, set(), cohorts=cohorts)
            # Mix-M03 owns vol_proj + its git worktree; Single-S23 owns ONLY ws_proj despite identical basename!
            self.assertEqual(len(ti.claude_sessions("repo:ext_vol:Mix-M03")), 1)
            self.assertEqual(ti.codex_windows("repo:ext_vol:Mix-M03"), [(1, 2), (3, 4)])
            self.assertEqual(ti.cursor_workspaces("repo:ext_vol:Mix-M03"), 1)
            self.assertEqual(len(ti.claude_sessions("repo:ws_root:Single-S23")), 0)
            self.assertEqual(ti.codex_windows("repo:ws_root:Single-S23"), [(5, 6)])
            self.assertEqual(ti.cursor_workspaces("repo:ws_root:Single-S23"), 0)
            self.assertEqual(ti.status, {"claude_code": "readable", "codex": "readable", "cursor": "readable"})


class PrivacyAndFailClosedTests(unittest.TestCase):
    def test_scrubber_word_boundaries_and_redaction(self) -> None:
        s = Scrubber(["mbpr-x9"])
        s.add(["Jane Roe", "jane.roe@corp.example", "ms"])
        out = s("claims by Jane Roe <jane.roe@corp.example> in /Users/alice/x for mbpr-x9; Roe said ms")
        self.assertNotIn("Jane", out)
        self.assertNotIn("corp.example", out)
        self.assertNotIn("alice", out)
        self.assertNotIn("mbpr-x9", out)
        self.assertIn("claims", out)
        self.assertIn("$HOME/x", out)

    def test_resolve_display_path(self) -> None:
        self.assertEqual(resolve_display_path("$HOME/workspace/x", Path("/h/u")), Path("/h/u/workspace/x"))
        self.assertEqual(resolve_display_path("/tmp/v/x", Path("/h/u")), Path("/tmp/v/x"))

    def test_run_git_eperm_raises_without_retry(self) -> None:
        with patch("pipeline.mine_git_cohorts.subprocess.run", side_effect=PermissionError("EPERM")) as m:
            with self.assertRaises(SandboxBlockedError):
                run_git(Path("/nonexistent"), ["log"])
            self.assertEqual(m.call_count, 1)

    def test_main_fail_closed_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            with patch("pipeline.mine_git_cohorts.collect", side_effect=SandboxBlockedError("Permission denied")):
                rc = main(["--write", "--corpus-dir", str(corpus)])
            self.assertEqual(rc, EXIT_SANDBOX_BLOCKED)
            self.assertFalse(corpus.exists())

    @unittest.skipIf(os.geteuid() == 0, "chmod 000 does not block root")
    def test_unreadable_subfile_raises_sandbox_blocked_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            r = Path(tmp)
            sub = r / "tests"
            sub.mkdir()
            secret_test = sub / "test_locked.py"
            secret_test.write_text("def test_x(): pass\n", encoding="utf-8")
            secret_test.chmod(0o000)
            try:
                with self.assertRaises(SandboxBlockedError):
                    source_text_assertions(r)
            finally:
                secret_test.chmod(0o644)

    def test_git_commands_are_read_only_with_no_optional_locks(self) -> None:
        with patch("pipeline.mine_git_cohorts.subprocess.run") as m:
            m.return_value = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            run_git(Path("/r"), ["log", "HEAD"])
            cmd = m.call_args.args[0]
            self.assertEqual(cmd[:2], ["git", "--no-optional-locks"])
            self.assertEqual(m.call_args.kwargs["env"]["GIT_OPTIONAL_LOCKS"], "0")


class GeneratedOutputAuditTests(unittest.TestCase):
    """Audit the committed outputs of `--write`."""

    index = REPO_ROOT / "corpus/index/cases_mixed_git.jsonl"
    cohorts_index = REPO_ROOT / "corpus/index/cases_git_cohorts.jsonl"
    fix_ledger = REPO_ROOT / "corpus/index/fix_commit_coding_ledger.jsonl"
    repo_cohorts = REPO_ROOT / "corpus/index/repo_cohorts.jsonl"
    metrics = REPO_ROOT / "corpus/metrics/git_cohorts_metrics.json"

    def setUp(self) -> None:
        if not self.index.exists() or not self.metrics.exists():
            self.skipTest("run `python3 pipeline/mine_git_cohorts.py --write` first")

    def test_ten_key_schema_taxonomy_and_frontmatter_parity(self) -> None:
        rows = [json.loads(ln) for ln in self.index.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertFalse(self.cohorts_index.exists(), "Redundant untracked cases_git_cohorts.jsonl must not be recreated")
        self.assertEqual([r["case_id"] for r in rows], [f"CASE-030{i}" for i in range(1, 9)])
        by_id = {r["case_id"]: r for r in rows}
        self.assertEqual(by_id["CASE-0306"]["agent_failure_dimension"], "AF-1_Append_Only_Bloat_and_Stale_Doc_Poisoning")
        self.assertEqual(by_id["CASE-0306"]["target_skill_id"], "SK-05_living-doc-reconciler")
        self.assertEqual(by_id["CASE-0307"]["developer_misuse_dimension"], "DM-1_Under_Specified_Delegation")
        for row in rows:
            self.assertEqual(tuple(row), CASE_KEYS)
            self.assertEqual(row["evidence_status"], "verified_trace")
            self.assertRegex(row["agent_failure_dimension"], r"^AF-[1-7]_")
            self.assertRegex(row["developer_misuse_dimension"], r"^DM-[1-6]_")
            self.assertRegex(row["coupled_loop"], r"^(CL-[1-4]_\w+|NONE)$")
            self.assertRegex(row["target_skill_id"], r"^SK-0[1-7]_")
            self.assertRegex(row["recorded_at_utc"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertIsInstance(row["agent_families"], list)
            md_path = REPO_ROOT / "corpus/cases" / f"{row['case_id']}.md"
            self.assertFalse(md_path.is_symlink())
            md = md_path.read_text(encoding="utf-8")
            fm = md.split("---\n", 2)[1]
            body = md.split("---\n", 2)[2]
            expected = [f"{k}: {format_yaml_scalar(v)}" for k, v in row.items()]
            self.assertEqual(fm.strip().splitlines(), expected)
            self.assertLessEqual(len(md.encode("utf-8")), 36 * 1024)
            # Dossier body prose must not leak second-level ISO timestamps (`ICSE-D6-01`) or retracted phrases (`W0-GATE-05`)
            self.assertNotRegex(body, r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", msg=row["case_id"])
            self.assertNotIn("Macro Law", md, msg=row["case_id"])
            self.assertNotIn("proof-carrying witness", md, msg=row["case_id"])
        case_0303 = (REPO_ROOT / "corpus/cases/CASE-0303.md").read_text(encoding="utf-8")
        self.assertIn("`<Mix-M03>/<subpath_3e8602>.html`", case_0303)
        self.assertNotIn("static/index.html", case_0303)

    def test_outputs_contain_no_pii_or_raw_git_hashes_and_are_redact_idempotent(self) -> None:
        home_name = Path.home().name
        email_re = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
        token_re = re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})")
        raw_git_sha_re = re.compile(r"(?<![#A-Za-z0-9_-])(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}(?![A-Za-z0-9_-])")
        paths = [
            p
            for p in (
                self.index,
                self.cohorts_index,
                self.fix_ledger,
                self.repo_cohorts,
                self.metrics,
            )
            if p.exists()
        ] + sorted((REPO_ROOT / "corpus/cases").glob("CASE-030*.md"))
        for p in paths:
            text = p.read_text(encoding="utf-8")
            self.assertEqual(redact_text(text), text, msg=f"redact_text not idempotent on {p}")
            self.assertNotRegex(text, r"/Users/[A-Za-z0-9._-]+", msg=str(p))
            self.assertNotIn(home_name, text, msg=str(p))
            self.assertIsNone(email_re.search(text), msg=str(p))
            self.assertIsNone(token_re.search(text), msg=str(p))
            self.assertIsNone(raw_git_sha_re.search(text), msg=f"Raw Git SHA leaked in {p}")
            self.assertNotIn("author_name", text)
            self.assertNotIn("author_email", text)

    def test_canonical_n28_2x2_fdr_and_dual_coded_fix_ledger(self) -> None:
        cohort_rows = [json.loads(ln) for ln in self.repo_cohorts.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(cohort_rows), 45)
        prim_rows = [r for r in cohort_rows if r["is_primary_engineering_project"]]
        self.assertEqual(len(prim_rows), 35)
        self.assertEqual(sum(1 for r in prim_rows if r["is_canonical_representative"]), 28)
        canon_by_ct = {r["canonical_project_id"]: r["cohort_type"] for r in prim_rows if r["is_canonical_representative"]}
        self.assertEqual(len(canon_by_ct), 28)
        self.assertEqual(sum(1 for ct in canon_by_ct.values() if ct == "mixed_agent"), 4)
        self.assertEqual(sum(1 for ct in canon_by_ct.values() if ct == "single_agent"), 24)

        m = json.loads(self.metrics.read_text(encoding="utf-8"))
        self.assertEqual(m["schema_version"], "git_cohorts_metrics/v2")
        self.assertEqual(len(m["repos"]), 45)
        n28 = m["canonical_n28_summary"]["strata_counts"]["primary_engineering"]
        self.assertEqual(n28["canonical_projects"], 28)
        self.assertEqual(n28["projects_with_dot_git_on_disk"], 19)
        self.assertEqual(n28["projects_with_valid_git_head"], 18)

        # Verify Single-S23 full-path de-confounding (never inherits Mix-M03 sessions)
        s23 = next(r for r in m["repos"] if r["repo_name"] == "Single-S23")
        self.assertEqual(s23["provenance"]["claude_sessions"], 0)
        self.assertEqual(s23["provenance"]["trace_verified_cohort"], "single_agent")

        # Verify 2x2 sensitivity four-tuple + BH-FDR on N=28
        sens = m["sensitivity_2x2_n28"]["views"]
        self.assertEqual(
            set(sens),
            {"V1_label_full_history", "V2_label_agent_era", "V3_trace_verified_full_history", "V4_trace_verified_agent_era"},
        )
        for vcode, vdict in sens.items():
            for mk in ("fix_ratio", "rework_ratio", "fix_chain_share", "test_to_prod_churn"):
                cell = vdict[mk]
                for req_k in ("n_mix", "n_single", "permutation_p", "q_bh_fdr", "cliffs_delta", "cliffs_delta_ci95"):
                    self.assertIn(req_k, cell, msg=f"{vcode}.{mk}")
                    self.assertIsNotNone(cell[req_k], msg=f"{vcode}.{mk}.{req_k}")

        # Verify 37-row manually adjudicated & dual-heuristic cross-checked fix ledger
        ledger_txt = self.fix_ledger.read_text(encoding="utf-8")
        for forbidden_irr_key in ("coder_a", "coder_b", "overall_irr", "dual_coding_irr"):
            self.assertNotIn(forbidden_irr_key, ledger_txt)
            self.assertNotIn(forbidden_irr_key, self.metrics.read_text(encoding="utf-8"))
            self.assertNotIn(forbidden_irr_key, (REPO_ROOT / "corpus/cases/CASE-0303.md").read_text(encoding="utf-8"))
        ledger = [json.loads(ln) for ln in ledger_txt.splitlines() if ln.strip()]
        self.assertEqual(len(ledger), 37)
        self.assertEqual(sum(1 for r in ledger if r["canonical_project_id"] == "Mix-M03"), 27)
        self.assertEqual(sum(1 for r in ledger if r["canonical_project_id"] == "Single-S04"), 10)
        for r in ledger:
            self.assertRegex(r["commit_code"], r"^<commit-(?:M03|S04)-fix-\d{2}>$")
            self.assertEqual(r["coding_protocol"], "llm_drafted_with_two_author_nonsystematic_spot_check")
            self.assertIn(r["rule_view_diff"], FIX_CATEGORIES)
            self.assertIn(r["rule_view_rationale"], FIX_CATEGORIES)
            self.assertIn(r["llm_drafted_adjudication"], FIX_CATEGORIES)
            self.assertEqual(r["consensus"], r["llm_drafted_adjudication"])
        audit = m["fix_commit_coding_audit"]
        self.assertEqual(audit["coding_protocol"], "llm_drafted_with_two_author_nonsystematic_spot_check")
        self.assertGreater(audit["cross_heuristic_agreement_kappa"], 0.75)
        self.assertGreater(audit["heuristic_vs_llm_adjudication_kappa"], 0.75)


if __name__ == "__main__":
    unittest.main()

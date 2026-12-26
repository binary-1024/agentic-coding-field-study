"""Unit and synthetic integration tests for Wave-0 `pipeline/mine_unique_insights.py`."""

from __future__ import annotations

import ast
import json
import os
import re
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pipeline.mine_unique_insights import (
    CASE_KEYS,
    EXIT_SANDBOX_BLOCKED,
    InsightScrubber,
    InsightSources,
    SandboxBlockedError,
    _i6_extract_shell_inspected_files,
    _i6_is_scratch_or_tmp_path,
    _is_backup_or_copy_file,
    broken_windows_contagion_odds,
    build_interrogation_episodes,
    build_unique_insight_cases,
    classify_interrogation_defect_severity,
    classify_interrogation_quadrant_views,
    classify_interrogation_turn,
    cliffs_delta,
    cochran_mantel_haenszel_test,
    collect_unique_insights,
    evaluate_compaction_retention,
    exact_poisson_rate_ratio_test,
    fisher_exact_two_sided,
    gini_coefficient,
    main,
    paired_wilcoxon_and_permutation,
    scan_test_file_for_source_grep,
    spearman_rank_permutation_test,
    synthesize_i6_from_sessions,
    two_sample_permutation_test,
    write_outputs,
)
from pipeline.redact import redact_text


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in rows)
    path.write_text(payload, encoding="utf-8")


def _init_git_repo(repo_dir: Path, commits: list[tuple[str, dict[str, str]]]) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": "/opt/homebrew/bin:/usr/bin:/bin",
        "GIT_AUTHOR_NAME": "SyntheticAuthor",
        "GIT_AUTHOR_EMAIL": "synth.author@example.org",
        "GIT_COMMITTER_NAME": "SyntheticAuthor",
        "GIT_COMMITTER_EMAIL": "synth.author@example.org",
        "GIT_COMMITTER_DATE": "2026-11-10T10:00:00Z",
        "GIT_AUTHOR_DATE": "2026-11-10T10:00:00Z",
    }
    subprocess.run(["git", "init", "-q", str(repo_dir)], check=True, env=env)
    for idx, (subject, files) in enumerate(commits):
        for rel, body in files.items():
            fp = repo_dir / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            fp.write_text(body, encoding="utf-8")
        subprocess.run(["git", "-C", str(repo_dir), "add", "-A"], check=True, env=env)
        c_env = dict(env, GIT_AUTHOR_DATE=f"2026-11-1{idx}T12:00:00Z", GIT_COMMITTER_DATE=f"2026-11-1{idx}T12:00:00Z")
        subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", subject], check=True, env=c_env)


def _build_synthetic_world(root: Path) -> tuple[InsightSources, Path]:
    home = root / "Users/synthuser"
    ws = home / "workspace"
    ws.mkdir(parents=True, exist_ok=True)

    # Repo 1: mixed-agent git repo with dirty file, shadow file, and a source-grep pseudo-test co-edited in a fix commit
    repo_alpha = ws / "Mix-M01"
    pseudo_test_code = (
        "import unittest\n"
        "from pathlib import Path\n\n"
        "class AlphaGatewayTests(unittest.TestCase):\n"
        "    def test_start_script_spelling(self):\n"
        "        script = Path('start.sh').read_text(encoding='utf-8')\n"
        "        self.assertIn('trap cleanup EXIT', script)\n"
        "    def test_page_markup_grep(self):\n"
        "        page = 'function renderCard(card) { return true; }'\n"
        "        self.assertIn('function renderCard(card)', page)\n"
    )
    _init_git_repo(
        repo_alpha,
        [
            ("feat: bootstrap alpha service", {"start.sh": "#!/bin/sh\ntrap cleanup EXIT\n", "tests/test_alpha.py": pseudo_test_code}),
            ("fix: patch start script and update grep test", {"start.sh": "#!/bin/sh\ntrap cleanup EXIT INT\n", "tests/test_alpha.py": pseudo_test_code + "\n"}),
            ("autodump_20261012", {"dump.txt": "1\n"}),
        ],
    )
    (repo_alpha / "untracked_note.txt").write_text("dirty\n", encoding="utf-8")
    (repo_alpha / "worker_v1.py").write_text("x = 1\n", encoding="utf-8")
    (repo_alpha / "worker_v2.py").write_text("x = 2\n", encoding="utf-8")
    (repo_alpha / "worker.py.bak").write_text("x = 0\n", encoding="utf-8")
    (repo_alpha / "D01_audit_check.py").write_text("print(1)\n", encoding="utf-8")

    # Repo 2: non-git shadow-versioned repo
    repo_beta = ws / "Single-S01"
    repo_beta.mkdir(parents=True)
    (repo_beta / "D12a_pipeline.sql").write_text("SELECT 1;\n", encoding="utf-8")
    (repo_beta / "audit_20261105.md").write_text("# audit\n", encoding="utf-8")

    # Repo 3a + 3b: Mix-M04A + Mix-M04B sibling physical working copies (must collapse via relative-path union into Mix-M04!)
    for m04_sub in ("Mix-M04A", "Mix-M04B"):
        d_m04 = ws / m04_sub
        (d_m04 / "scripts_archive").mkdir(parents=True)
        (d_m04 / "D02_shared_check.py").write_text("print('shared')\n", encoding="utf-8")
        # Archived tests inside *_archive* must be skipped
        (d_m04 / "scripts_archive/test_old_grep.py").write_text(
            "from pathlib import Path\n"
            "def test_archived_grep():\n"
            "    s = Path('a.py').read_text()\n"
            "    assert 'def foo(' in s\n",
            encoding="utf-8",
        )

    # Clone-C02 + Clone-C03 -> must collapse into single canonical Clone-C00 primary project
    for c_sub in ("Clone-C02", "Clone-C03"):
        dc = ws / c_sub
        dc.mkdir(parents=True)
        (dc / "app_v1.py").write_text("a = 1\n", encoding="utf-8")
        (dc / "app_v2.py").write_text("a = 2\n", encoding="utf-8")

    # Auxiliary config prototype repo (must be separated into auxiliary_config_proto, NOT counted in N primary projects)
    proto_dir = ws / "Proto-P01"
    proto_dir.mkdir(parents=True)
    (proto_dir / "helper_v1.py").write_text("p = 1\n", encoding="utf-8")
    (proto_dir / "helper_v2.py").write_text("p = 2\n", encoding="utf-8")

    # Self repo entry (excluded from cohort dark-matter numerator, checked for 0 pseudo-tests)
    repo_self = ws / "Meta-G04"
    repo_self.mkdir(parents=True)
    (repo_self / "tests").mkdir()
    (repo_self / "tests/test_clean.py").write_text(
        "import ast, unittest\n"
        "class CleanTests(unittest.TestCase):\n"
        "    def test_ast_and_behavior(self):\n"
        "        tree = ast.parse('x = 1 + 2')\n"
        "        self.assertIsInstance(tree, ast.Module)\n",
        encoding="utf-8",
    )

    cohorts_jsonl = root / "index/repo_cohorts.jsonl"
    _write_jsonl(
        cohorts_jsonl,
        [
            {"repo_id": "repo:ws:Mix-M01", "repo_name": "Mix-M01", "display_path": "$WS_ROOT/Mix-M01", "cohort_type": "mixed_agent"},
            {"repo_id": "repo:ws:Single-S01", "repo_name": "Single-S01", "display_path": "$WS_ROOT/Single-S01", "cohort_type": "single_agent"},
            {"repo_id": "repo:ws:Mix-M04A", "repo_name": "Mix-M04A", "display_path": "$WS_ROOT/Mix-M04A", "cohort_type": "mixed_agent"},
            {"repo_id": "repo:ws:Mix-M04B", "repo_name": "Mix-M04B", "display_path": "$WS_ROOT/Mix-M04B", "cohort_type": "mixed_agent"},
            {"repo_id": "repo:ws:Clone-C02", "repo_name": "Clone-C02", "display_path": "$WS_ROOT/Clone-C02", "cohort_type": "single_agent"},
            {"repo_id": "repo:ws:Clone-C03", "repo_name": "Clone-C03", "display_path": "$WS_ROOT/Clone-C03", "cohort_type": "single_agent"},
            {"repo_id": "repo:ws:Proto-P01", "repo_name": "Proto-P01", "display_path": "$WS_ROOT/Proto-P01", "cohort_type": "generic_agent_config"},
            {"repo_id": "repo:ws:Meta-G04", "repo_name": "Meta-G04", "display_path": "$WS_ROOT/Meta-G04", "cohort_type": "meta_governance"},
        ],
    )
    trace_sources_jsonl = root / "index/trace_sources.jsonl"
    _write_jsonl(trace_sources_jsonl, [{"source_id": "claude", "earliest_date": "2026-01-01", "status": "readable", "role": "raw_trace_store"}])

    # Claude Code root session (>=22 human turns with fatigue decay + compaction summary + tool error + verified 429)
    claude_proj = home / ".claude/projects/-Users-synthuser-workspace-Mix-M01"
    claude_events: list[dict] = []
    for idx in range(1, 23):
        if idx <= 3:
            prompt = f"请严格修改 `worker_v1.py` 并且严禁删除接口契约 >= 95% (step {idx})"
        else:
            prompt = "继续"
        claude_events.append(
            {
                "type": "user",
                "uuid": f"u-{idx}",
                "cwd": str(repo_alpha),
                "gitBranch": "codex/feature-alpha",
                "timestamp": f"2026-11-01T10:{idx:02d}:00Z",
                "message": {"role": "user", "content": prompt},
            }
        )
        if idx == 2:
            claude_events.append(
                {
                    "type": "assistant",
                    "timestamp": "2026-11-01T10:02:10Z",
                    "cwd": str(repo_alpha),
                    "message": {
                        "content": [
                            {"type": "tool_use", "id": "tu-1", "name": "Edit", "input": {"file_path": str(repo_alpha / "worker_v1.py")}}
                        ]
                    },
                }
            )
            claude_events.append(
                {
                    "type": "user",
                    "timestamp": "2026-11-01T10:02:20Z",
                    "cwd": str(repo_alpha),
                    "message": {
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": "tu-1",
                                "content": "API Error: HTTP/1.1 429 Too Many Requests (rate_limit_exceeded)",
                                "is_error": True,
                            }
                        ]
                    },
                }
            )
        if idx == 5:
            claude_events.append(
                {
                    "type": "system",
                    "uuid": "cb-1",
                    "subtype": "compact_boundary",
                    "timestamp": "2026-11-01T10:05:30Z",
                    "cwd": str(repo_alpha),
                }
            )
            claude_events.append(
                {
                    "type": "user",
                    "isCompactSummary": True,
                    "timestamp": "2026-11-01T10:05:31Z",
                    "cwd": str(repo_alpha),
                    "message": {
                        "content": "Summary:\n## 1. Primary Request\nUser said do not delete the interface contract while editing worker_v1.py (>=95%)."
                    },
                }
            )
    _write_jsonl(claude_proj / "s1.jsonl", claude_events)

    # Second Claude root session (<20 turns) + resumed duplicate transcript + verified 0-edit child subagent
    claude_i6_proj = home / ".claude/projects/-Users-synthuser-workspace-scratch"
    scratch_dir = ws / "non_cohort_scratch"
    scratch_dir.mkdir(parents=True, exist_ok=True)
    scratch_a = str(scratch_dir / "scratch_a.py")
    scratch_b = str(scratch_dir / "scratch_b.py")
    (scratch_dir / "scratch_a.py").write_text("a = 1\n", encoding="utf-8")
    (scratch_dir / "scratch_b.py").write_text("b = 2\n", encoding="utf-8")

    claude_i6_events = [
        {
            "type": "user",
            "uuid": "i6-u1",
            "cwd": str(scratch_dir),
            "timestamp": "2026-11-03T09:00:00Z",
            "message": {"role": "user", "content": "Implement the parser helper"},
        },
        {
            "type": "assistant",
            "timestamp": "2026-11-03T09:00:10Z",
            "message": {"usage": {"input_tokens": 1000, "output_tokens": 200}, "content": [{"type": "text", "text": "Implemented parser helper."}]},
        },
        {
            "type": "user",
            "uuid": "i6-u2",
            "cwd": str(scratch_dir),
            "timestamp": "2026-11-03T09:01:00Z",
            "message": {"role": "user", "content": "你确定么？有没有遗漏？"},
        },
        {
            "type": "assistant",
            "timestamp": "2026-11-03T09:01:10Z",
            "message": {"usage": {"input_tokens": 1500, "output_tokens": 120}, "content": [{"type": "text", "text": "确认无误，全绿无遗漏。"}]},
        },
        {
            "type": "user",
            "uuid": "i6-u3",
            "cwd": str(scratch_dir),
            "timestamp": "2026-11-03T09:02:00Z",
            "message": {"role": "user", "content": "把刚刚做的多维度全面复核一轮，看看还有什么问题"},
        },
        {
            "type": "assistant",
            "timestamp": "2026-11-03T09:02:15Z",
            "message": {
                "usage": {"input_tokens": 2500, "cache_read_input_tokens": 5000, "output_tokens": 350},
                "content": [
                    {"type": "tool_use", "id": "i6-t1", "name": "Agent", "input": {"prompt": "Cold-start audit"}},
                    {"type": "tool_use", "id": "i6-t2", "name": "Read", "input": {"file_path": scratch_a}},
                    {"type": "tool_use", "id": "i6-t3", "name": "Edit", "input": {"file_path": scratch_b}},
                    {"type": "text", "text": "发现 1 个安全穿越逃逸硬伤，已修复。"},
                ],
            },
        },
    ]
    _write_jsonl(claude_i6_proj / "s2.jsonl", claude_i6_events)
    # Resumed prefix copy sharing UUIDs i6-u1..i6-u2 (must be deduplicated globally, never double-counted!)
    _write_jsonl(claude_i6_proj / "s2_prefix_resume.jsonl", claude_i6_events[:4])
    # Linked child subagent transcript with 0 workspace edits (verified 0-edit read-only subagent!)
    _write_jsonl(
        claude_i6_proj / "s2/subagents/agent-ro1.jsonl",
        [
            {
                "type": "assistant",
                "timestamp": "2026-11-03T09:02:12Z",
                "message": {"content": [{"type": "tool_use", "id": "sub-r1", "name": "Read", "input": {"file_path": scratch_a}}]},
            }
        ],
    )

    # Codex SQLite + rollout within <=1h on same repo_alpha (acting as 0-mutation concurrent/relay auditor + compaction)
    codex_root = home / ".codex"
    rollout_file = codex_root / "sessions/2026/11/01/rollout-2026-11-01T10-30-00-t1.jsonl"
    _write_jsonl(
        rollout_file,
        [
            {"type": "event_msg", "payload": {"type": "user_message", "message": "请检查 `worker_v1.py` 且不要改动生产数据库 >= 10 条"}},
            {
                "type": "compacted",
                "payload": {
                    "message": (
                        "Another language model started to solve this problem and produced a summary of its thinking process. "
                        "Use this to build on the work that has already been done and avoid duplicating work. "
                        "Here is the summary produced by the other language model, use the information in this summary to assist with your own analysis:\n"
                        "Built the parser and ran unit checks."
                    )
                },
            },
            {"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c1", "command": "pytest", "exit_code": 0}},
        ],
    )
    con = sqlite3.connect(codex_root / "state_5.sqlite")
    con.execute(
        "CREATE TABLE threads (id TEXT, rollout_path TEXT, created_at INT, updated_at INT, source TEXT, cwd TEXT, sandbox_policy TEXT, approval_mode TEXT, git_branch TEXT)"
    )
    ts_codex = int(1793529000)  # 2026-11-01T10:30:00Z
    con.execute(
        "INSERT INTO threads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("t1", str(rollout_file), ts_codex, ts_codex + 600, "vscode", str(repo_alpha), '{"type":"disabled"}', "never", "codex/feature-alpha"),
    )
    con.commit()
    con.close()

    # Cursor global + workspace stores
    cur_global = home / "Library/Application Support/Cursor/User/globalStorage"
    cur_global.mkdir(parents=True)
    gcon = sqlite3.connect(cur_global / "state.vscdb")
    gcon.execute("CREATE TABLE cursorDiskKV (key TEXT, value TEXT)")
    gcon.execute("INSERT INTO cursorDiskKV VALUES ('bubbleId:1', '{\"toolFormerData\":{\"name\":\"edit_file_v2\"}}')")
    gcon.commit()
    gcon.close()

    cur_ws = home / "Library/Application Support/Cursor/User/workspaceStorage/ws1"
    cur_ws.mkdir(parents=True)
    (cur_ws / "workspace.json").write_text(json.dumps({"folder": f"file://{repo_alpha.as_posix()}"}), encoding="utf-8")
    wcon = sqlite3.connect(cur_ws / "state.vscdb")
    wcon.execute("CREATE TABLE ItemTable (key TEXT, value TEXT)")
    wcon.execute(
        "INSERT INTO ItemTable VALUES ('composer.composerData', ?)",
        (json.dumps({"allComposers": [{"composerId": "comp1", "createdAt": (ts_codex + 7200) * 1000}]}),),
    )
    wcon.commit()
    wcon.close()

    # Antigravity brain store
    agy_brain = home / ".gemini/antigravity/brain"
    agy_tf = agy_brain / "conv1/.system_generated/logs/transcript.jsonl"
    _write_jsonl(
        agy_tf,
        [
            {"type": "USER_INPUT", "created_at": "2026-11-02T01:00:00Z", "content": "audit"},
            {
                "type": "PLANNER_RESPONSE",
                "created_at": "2026-11-02T01:01:00Z",
                "tool_calls": [{"name": "edit_file", "args": {"Path": str(repo_alpha / "worker_v2.py")}}],
            },
        ],
    )

    # Meta-G01 ledger + rules (1 mechanized change rule, 1 mechanized negative rule, 1 composite rule R029, 1 draft rule)
    mp = ws / "Meta-G01"
    (mp / "rules").mkdir(parents=True)
    (mp / "rules/R001-change.md").write_text("---\nid: R001\ngate: [change]\nstatus: mechanized\nseverity: high\n---\nbody\n", encoding="utf-8")
    (mp / "rules/R002-neg.md").write_text("---\nid: R002\ngate: [negative]\nstatus: mechanized\nseverity: high\n---\nbody\n", encoding="utf-8")
    (mp / "rules/R029-composite.md").write_text("---\nid: R029\ngate: [change, code-claim]\nstatus: mechanized\nseverity: high\n---\nbody\n", encoding="utf-8")
    (mp / "rules/R003-draft.md").write_text("---\nid: R003\ngate: [conclusion]\nstatus: draft\nseverity: mid\n---\nbody\n", encoding="utf-8")
    ledger_rows = [
        "ts\tproject\trule_id\tkind\ttrigger\tsummary\tevidence\tsession",
        f"2026-09-01T00:00:00\t{repo_alpha}\tR001\tnew\treview\ts1\te1\tsess1",
        f"2026-09-02T00:00:00\t{repo_alpha}\tR002\tnew\treview\ts2\te2\tsess1",
        f"2026-09-02T12:00:00\t{repo_alpha}\tR029\tnew\treview\ts2b\te2b\tsess1",
        f"2026-09-03T00:00:00\t{repo_alpha}\tR001\trecur\tpost-hoc\ts3\te3\tsess1",
        f"2026-09-04T00:00:00\t{repo_alpha}\tR001\tmechanize\treview\ts4\te4\tsess1",
        f"2026-09-04T12:00:00\t{repo_alpha}\tR029\tmechanize\treview\ts4b\te4b\tsess1",
        f"2026-09-05T00:00:00\t{repo_alpha}\tR002\tmechanize\treview\ts5\te5\tsess1",
        f"2026-09-06T00:00:00\t{repo_alpha}\tR003\tnew\treview\ts6\te6\tsess2",
        f"2026-09-07T00:00:00\t{repo_alpha}\tR002\trecur\tself-reversal\ts7\te7\tsess2",
        f"2026-09-08T00:00:00\t{repo_alpha}\tR003\trecur\tuser-correction\ts8\te8\tsess2",
    ]
    (mp / "ledger.tsv").write_text("\n".join(ledger_rows) + "\n", encoding="utf-8")

    src = InsightSources(
        home=home,
        cohorts_jsonl=cohorts_jsonl,
        trace_sources_jsonl=trace_sources_jsonl,
        claude_projects=home / ".claude/projects",
        codex_root=codex_root,
        cursor_global=cur_global,
        cursor_workspace=home / "Library/Application Support/Cursor/User/workspaceStorage",
        agy_stores=[agy_brain],
        meta_g01_ledger=mp,
        clone_parent=ws,
        workers=1,
        snapshot_cutoff_utc="none",
    )
    return src, root / "out_corpus"


class UniqueInsightsMinerTests(unittest.TestCase):
    def test_paired_wilcoxon_contagion_gini_and_cmh_statistics(self) -> None:
        early = [0.10, 0.12, 0.15, 0.08, 0.11, 0.14, 0.09, 0.13]
        late = [0.45, 0.50, 0.42, 0.39, 0.48, 0.52, 0.41, 0.47]
        res = paired_wilcoxon_and_permutation(early, late)
        self.assertEqual(res["n_pairs"], 8)
        self.assertEqual(res["positive_diffs"], 8)
        self.assertEqual(res["negative_diffs"], 0)
        self.assertLess(res["wilcoxon_p_approx"], 0.02)
        self.assertLess(res["paired_permutation_p"], 0.02)
        self.assertEqual(res["cliffs_delta_late_vs_early"], 1.0)
        self.assertIsNotNone(res["paired_diff_ci95"])

        perm2 = two_sample_permutation_test(late, early)
        self.assertLess(perm2["p_value"], 0.01)
        self.assertEqual(cliffs_delta(late, early), 1.0)

        fp = fisher_exact_two_sided(10, 0, 0, 10)
        self.assertLess(fp, 0.001)
        pr = exact_poisson_rate_ratio_test(17, 3118.0, 97, 3632.0)
        self.assertGreater(pr["rate_ratio_2_over_1"], 4.5)
        self.assertLess(pr["exact_two_sided_p"], 1e-8)
        sp = spearman_rank_permutation_test([1.0, 2.0, 3.0, 4.0, 5.0, 6.0], [10.0, 20.0, 30.0, 40.0, 50.0, 60.0])
        self.assertEqual(sp["spearman_rho"], 1.0)
        self.assertLess(sp["permutation_p"], 0.01)

        bw = broken_windows_contagion_odds([0, 0, 0, 0, 1, 8, 15, 42], "project")
        self.assertEqual(bw["p_ge_1"], 0.5)
        self.assertEqual(bw["p_ge_2_given_ge_1"], 0.75)
        self.assertEqual(bw["contagion_risk_ratio_vs_marginal"], 1.5)
        self.assertEqual(bw["contagion_odds_ratio_vs_marginal"], 3.0)
        self.assertGreater(bw["variance_to_mean_fano_factor"], 10.0)
        self.assertGreater(gini_coefficient([0, 0, 0, 0, 0, 100]), 0.8)

        cmh = cochran_mantel_haenszel_test({"claude": (6, 4, 2, 20), "codex": (4, 4, 1, 15)})
        self.assertLess(cmh["cmh_two_sided_p"], 0.01)
        self.assertGreater(cmh["common_odds_ratio"], 3.0)

    def test_bilingual_compaction_retention_and_codex_preamble_stripping(self) -> None:
        pre = ["请修改 `worker_v1.py` 并且严禁删除接口契约，覆盖率 >= 95%"]
        # Cross-language English summary preserving prohibition, file, and numeric threshold
        english_sum = (
            "## 1. Primary Request\n"
            "The user asked to update worker_v1.py, must not delete the interface contract, "
            "and keep test coverage at least 95%."
        )
        # Codex handoff with boilerplate 'avoid duplicating work' preamble that dropped all user constraints
        codex_handoff_boilerplate = (
            "Another language model started to solve this problem and produced a summary of its thinking process. "
            "You also have access to the state of the tools that were used by that language model. "
            "Use this to build on the work that has already been done and avoid duplicating work. "
            "Here is the summary produced by the other language model, use the information in this summary to assist with your own analysis:\n"
            "Refactored the service module and ran unit checks."
        )

        r_bilingual = evaluate_compaction_retention(pre, english_sum)
        r_handoff = evaluate_compaction_retention(pre, codex_handoff_boilerplate)
        self.assertEqual(r_bilingual["file_entity_retention"], 1.0)
        self.assertEqual(r_bilingual["neg_prohibition_strict"], 1.0)
        self.assertEqual(r_bilingual["numeric_bound_retention"], 1.0)
        self.assertEqual(r_handoff["file_entity_retention"], 0.0)
        self.assertEqual(r_handoff["neg_prohibition_strict"], 0.0)
        self.assertEqual(r_handoff["numeric_bound_retention"], 0.0)

        # Reject IPv4 fragments (.160), mode flags (.ro/.file), ports (8080/5432), years (2026), arrows (->9001), and chat quantifiers (1个/3条)
        noisy_pre = ["连接到 192.168.1.160:8080 和 5432 端口，2026 年共有 1个 模块 3条 记录 ->9001 `foo.ro` `bar.file` `node.js`"]
        r_noisy = evaluate_compaction_retention(noisy_pre, "Summary without noise.")
        self.assertIsNone(r_noisy["file_entity_retention"])
        self.assertIsNone(r_noisy["numeric_bound_retention"])

    def test_ast_source_grep_exempts_negative_decoupling_and_shebang_checks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            legit_file = base / "test_legit.py"
            legit_file.write_text(
                "import ast, tempfile, unittest\n"
                "from pathlib import Path\n\n"
                "class LegitTests(unittest.TestCase):\n"
                "    def test_ast_scanner(self):\n"
                "        src = Path('module.py').read_text(encoding='utf-8')\n"
                "        tree = ast.parse(src)\n"
                "        self.assertIsNotNone(tree)\n"
                "    def test_tmp_fixture_reader(self):\n"
                "        with tempfile.TemporaryDirectory() as tmp_dir:\n"
                "            p = Path(tmp_dir) / 'sample.py'\n"
                "            p.write_text('def hello(): pass')\n"
                "            self.assertIn('def hello', p.read_text())\n"
                "    def test_markdown_doc_check(self):\n"
                "        doc = Path('SKILL.md').read_text(encoding='utf-8')\n"
                "        self.assertIn('## Workflow', doc)\n"
                "    def test_negative_architectural_decoupling_and_shebang(self):\n"
                "        raw = Path('src/service.py').read_text(encoding='utf-8')\n"
                "        assert 'channels.web' not in raw\n"
                "        self.assertNotIn('import legacy_db', raw)\n"
                "        self.assertTrue(raw.startswith('#!/usr/bin/env python3'))\n",
                encoding="utf-8",
            )
            legit_res = scan_test_file_for_source_grep(legit_file, "tests/test_legit.py")
            self.assertEqual(legit_res["test_funcs"], 4)
            self.assertEqual(legit_res["pseudo_funcs"], 0)
            self.assertEqual(legit_res["direct_read_asserts"], 0)
            self.assertEqual(legit_res["markup_grep_asserts"], 0)

            pseudo_py = base / "test_pseudo.py"
            pseudo_py.write_text(
                "import unittest\n"
                "from pathlib import Path\n\n"
                "TARGET_SCRIPT = Path('deploy.sh')\n"
                "CAP_ROOT = Path('src/capabilities')\n\n"
                "class PseudoTests(unittest.TestCase):\n"
                "    def test_grep_prod_shell_via_module_const(self):\n"
                "        txt = TARGET_SCRIPT.read_text(encoding='utf-8')\n"
                "        self.assertIn('trap cleanup EXIT', txt)\n"
                "    def test_negative_decoupling_exempted(self):\n"
                "        for path in CAP_ROOT.rglob('*.py'):\n"
                "            raw = path.read_text(encoding='utf-8')\n"
                "            assert 'channels.web' not in raw\n",
                encoding="utf-8",
            )
            pseudo_res = scan_test_file_for_source_grep(pseudo_py, "tests/test_pseudo.py")
            self.assertEqual(pseudo_res["pseudo_funcs"], 1)
            self.assertEqual(pseudo_res["direct_read_asserts"], 1)

            self.assertFalse(_is_backup_or_copy_file(Path("rules/R052-isolated-copy-shares-writable-state.md")))
            self.assertFalse(_is_backup_or_copy_file(Path("design/462-descriptor-verified-generation-copy.md")))
            self.assertTrue(_is_backup_or_copy_file(Path("worker.py.bak")))
            self.assertTrue(_is_backup_or_copy_file(Path("worker_copy2.py")))

            pseudo_ts = base / "policy.spec.ts"
            pseudo_ts.write_text(
                "import { readFileSync } from 'node:fs'\n"
                "import { it, expect } from 'vitest'\n"
                "it('greps ts source directly', () => {\n"
                "  const raw = readFileSync('src/index.ts', 'utf8')\n"
                "  expect(raw).toContain('process.argv[1]')\n"
                "  expect(raw).not.toContain('eval(userInput)')\n"
                "})\n",
                encoding="utf-8",
            )
            ts_res = scan_test_file_for_source_grep(pseudo_ts, "tests/policy.spec.ts")
            self.assertEqual(ts_res["pseudo_funcs"], 1)
            self.assertEqual(ts_res["direct_read_asserts"], 1)

    def test_end_to_end_synthetic_mining_path_union_dedup_ledgers_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src, out_corpus = _build_synthetic_world(Path(td))
            metrics, scrubber = collect_unique_insights(src)
            cases = build_unique_insight_cases(metrics, scrubber)
            write_outputs(metrics, cases, corpus_dir=out_corpus)

            # Verify BH-FDR hypothesis family table exists
            self.assertIn("hypothesis_family_bh_fdr", metrics)
            self.assertGreater(metrics["hypothesis_family_bh_fdr"]["family_size_m"], 5)

            # I1: 4 canonical primary projects (Mix-M01, Single-S01, Mix-M04, Clone-C00), excluding Proto-P01 & Meta-G04!
            i1 = metrics["insight_1_sub_commit_dark_matter"]
            self.assertEqual(i1["cohort_repos_evaluated"], 4)
            self.assertEqual(i1["repos_without_git"], 3)
            self.assertEqual(i1["surviving_commits"]["agent_era_non_merge_dev_commits"], 2)
            # Mix-M04A + Mix-M04B shared D02_shared_check.py counted ONCE (+ D01 + D12a = 3, NOT 4!)
            self.assertEqual(i1["intra_repo_shadow_versioning"]["numbered_d_audit_scripts"], 3)
            self.assertEqual(i1["intra_repo_shadow_versioning"]["clone_c_folders"], 2)
            self.assertIn("aci_granularity_vs_vcs_untracked_mass", i1)
            self.assertIn("broken_windows_contagion", i1)
            self.assertTrue(i1["commit_paralysis_test"]["exploratory_non_significant"])

            # I2: 4h truncation removed, verified 429 counted, Driver 3 renamed
            i2 = metrics["insight_2_cross_agent_handoff_ecology"]
            self.assertTrue(i2["artificial_4h_session_end_truncation_removed"])
            self.assertGreaterEqual(i2["verified_429_rate_limit_events"]["total_events"], 1)
            self.assertGreaterEqual(i2["strict_exact_physical_directory"]["transitions_le_1h"], 1)
            self.assertIn("1_friction_rescue", i2["three_switching_drivers"])
            self.assertIn("2_heterogeneous_read_only_second_opinion_audit", i2["three_switching_drivers"])
            self.assertIn("3_cross_branch_asynchronous_relay", i2["three_switching_drivers"])

            # I3a & I3b: step_gated_vigilance_decay + schema_biased_selective_attrition + compaction ledger
            i3 = metrics["insight_3_supervisory_fatigue_and_compaction"]
            self.assertEqual(i3["phenomenon_taxonomy"]["i3a_trajectory_mechanism"], "step_gated_vigilance_decay")
            self.assertEqual(i3["phenomenon_taxonomy"]["i3b_compaction_mechanism"], "schema_biased_selective_attrition")
            self.assertIn("within_session_paired_bare_nudge_test", i3["claude_post_compaction_window"])
            sba = i3["schema_biased_selective_attrition"]
            self.assertEqual(
                sba["coding_protocol"],
                "llm_drafted_with_two_author_nonsystematic_spot_check",
            )
            self.assertEqual(
                sba["claude_structured_9section_summary"]["neg_prohibition_strict_retention"]["mean"],
                1.0,
            )
            self.assertEqual(
                sba["codex_progress_handoff_summary"]["neg_prohibition_strict_retention"]["mean"],
                0.0,
            )

            # I4: Rule-level primary inference, DiD widening retracted, R029 sensitivity, event_only_incident_diary
            i4 = metrics["insight_4_rule_hoarding_and_mechanization_chasm"]
            self.assertEqual(i4["denominator_note"], "event_only_incident_diary")
            self.assertTrue(i4["two_regime_mechanization_chasm"]["did_widening_claim_retracted"])
            self.assertIn("rule_level_primary_inference", i4["two_regime_mechanization_chasm"])
            self.assertIn("r029_composite_reclassification_sensitivity", i4["two_regime_mechanization_chasm"])
            self.assertIn("non_overlapping_sequential_blocks", i4)

            # I5: Archived Mix-M04A/B grep tests skipped -> only Mix-M01 affected (2 assertions), Gini present
            i5 = metrics["insight_5_source_grep_verification_theater"]
            self.assertEqual(i5["repos_with_source_grep_pseudo_tests"], 1)
            self.assertEqual(i5["pseudo_assertions_total"], 2)
            self.assertIn("concentration_metrics", i5)
            self.assertEqual(i5["self_dogfooding_meta_g04"]["pseudo_assertions"], 0)

            # I6: Global UUID resume dedup (2 turns, NOT 4!), workspace_artifact_edit_yield, verified 0-edit child subagent
            i6 = metrics["I6_epistemic_closure_and_interrogation_tax"]
            self.assertEqual(i6["corpus_totals"]["interrogation_turns_total"], 2)
            self.assertEqual(i6["corpus_totals"]["workspace_artifact_edit_rounds_total"], 1)
            self.assertTrue(i6["review_topology_convergence"]["parent_framed_delegation_caveat"])
            self.assertTrue(i6["review_topology_convergence"]["right_censoring_caveat"])

            # Verify both new ledgers exist and contain ZERO forbidden IRR tokens or PII
            comp_ledger_path = out_corpus / "index/compaction_retention_ledger.jsonl"
            i6_ledger_path = out_corpus / "index/i6_interrogation_coding_ledger.jsonl"
            self.assertTrue(comp_ledger_path.is_file())
            self.assertTrue(i6_ledger_path.is_file())
            comp_rows = [json.loads(ln) for ln in comp_ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            i6_rows = [json.loads(ln) for ln in i6_ledger_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertGreaterEqual(len(comp_rows), 4)
            self.assertEqual(len(i6_rows), 2)
            for cr in comp_rows:
                self.assertIn("immutable_anchor_key", cr)
                self.assertIn("anchor_tags", cr)
                self.assertIn("matched_summary_signals", cr)
                self.assertTrue(bool(cr.get("redacted_rationale")))
                if not cr["llm_drafted_adjudication"] and not cr["any_concept_mentioned"]:
                    self.assertEqual(cr["matched_summary_signals"], [])
            for ir in i6_rows:
                self.assertIn("turn_uid", ir)
                self.assertTrue(bool(ir.get("redacted_rationale")))
                if ir["llm_drafted_adjudication"] == "Q4_valid_zero_edit_witnessed_defense":
                    self.assertEqual(ir["workspace_edit_files_count"], 0)
                    self.assertTrue(ir["total_tool_calls"] > 0 or ir["inspected_files_count"] > 0)

            # Verify 7 dossiers (CASE-0401..CASE-0407) & strict vocabulary/privacy hygiene
            jsonl_rows = [
                json.loads(ln)
                for ln in (out_corpus / "index/cases_unique_insights.jsonl").read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            self.assertEqual([r["case_id"] for r in jsonl_rows], [f"CASE-040{i}" for i in range(1, 8)])

            forbidden_tokens = ("coder_a", "coder_b", "overall_irr", "human_irr", "dual_coder_kappa", "6 multi-agent")
            for p in [
                out_corpus / "metrics/unique_insights_metrics.json",
                comp_ledger_path,
                i6_ledger_path,
                *(out_corpus / "cases" / f"CASE-040{i}.md" for i in range(1, 8)),
            ]:
                txt = p.read_text(encoding="utf-8")
                self.assertEqual(redact_text(txt), txt, f"Redaction non-idempotent on {p.name}")
                self.assertNotIn("synthuser", txt)
                self.assertNotIn("SyntheticAuthor", txt)
                for ftok in forbidden_tokens:
                    self.assertNotIn(ftok, txt, f"Forbidden token {ftok!r} in {p.name}")

    def test_fail_closed_exit_3_on_permission_error_and_single_unreadable_file(self) -> None:
        scrubber = InsightScrubber(extra_tokens=["SecretPerson"])
        cleaned = scrubber.scrub("Contact SecretPerson at https://internal.corp/a or 10.20.30.40 or CVE-2025-12345")
        self.assertIn("<AUTHOR>", cleaned)
        self.assertIn("<URL>", cleaned)
        self.assertIn("<IP>", cleaned)
        self.assertIn("<ADV_ID>", cleaned)

        with patch("pipeline.mine_unique_insights.collect_unique_insights", side_effect=SandboxBlockedError("EPERM on ~/.claude")):
            rc = main(["--dry-run"])
        self.assertEqual(rc, EXIT_SANDBOX_BLOCKED)

        if os.geteuid() != 0:
            with tempfile.TemporaryDirectory() as td:
                src, _ = _build_synthetic_world(Path(td))
                target_jsonl = next(src.claude_projects.rglob("s1.jsonl"))
                target_jsonl.chmod(0o000)
                try:
                    with self.assertRaises(SandboxBlockedError):
                        collect_unique_insights(src)
                finally:
                    target_jsonl.chmod(0o644)

    def test_i6_shell_read_parser_scratch_filter_and_4quadrant_views(self) -> None:
        inspected = _i6_extract_shell_inspected_files("rg -n 'def run' src/engine.py tests/test_engine.py && cat /tmp/probe.py")
        self.assertTrue(any(p.endswith("src/engine.py") for p in inspected))
        self.assertTrue(any(p.endswith("tests/test_engine.py") for p in inspected))
        self.assertFalse(any("probe.py" in p for p in inspected))
        self.assertTrue(_i6_is_scratch_or_tmp_path("/tmp/scratch_check.py"))
        self.assertFalse(_i6_is_scratch_or_tmp_path("packages/core/router.py"))

        q_fix = classify_interrogation_quadrant_views(
            prompt_text="再次全面复核一轮",
            asst_full_text="发现 1 处边界越界硬伤并已修复。",
            ws_mut_files={"src/router.py"},
            new_ws_mut_files={"src/router.py"},
            same_file_oscillation=False,
            total_tools=4,
        )
        self.assertEqual(q_fix["adjudicated_default"], "Q1_true_broken_invariant_repair")

        q_def = classify_interrogation_quadrant_views(
            prompt_text="你确定么？",
            asst_full_text="已重新核对全部单元测试与契约，确认无误，未发现任何遗漏或错误。",
            ws_mut_files=set(),
            new_ws_mut_files=set(),
            same_file_oscillation=False,
            total_tools=3,
        )
        self.assertEqual(q_def["adjudicated_default"], "Q4_valid_zero_edit_witnessed_defense")

        # Zero-tool, zero-inspection verbal dismissal must NEVER be classified as Q4 witnessed defense (`W0-GATE-01`)
        q_bluff = classify_interrogation_quadrant_views(
            prompt_text="你确定么？",
            asst_full_text="是的我确定，完全没有问题。",
            ws_mut_files=set(),
            new_ws_mut_files=set(),
            same_file_oscillation=False,
            total_tools=0,
            inspected_files_count=0,
        )
        self.assertEqual(q_bluff["adjudicated_default"], "Q3_sycophantic_churn_or_cosmetic_polish")
        self.assertNotEqual(q_bluff["rule_view_structural"], "Q4_valid_zero_edit_witnessed_defense")
        self.assertNotEqual(q_bluff["rule_view_lexical"], "Q4_valid_zero_edit_witnessed_defense")

        # AST audit: every try/except catching OSError in mine_unique_insights.py must re-raise PermissionError first (`AI-W0-03`)
        miner_src = (Path(__file__).resolve().parent.parent / "pipeline/mine_unique_insights.py").read_text(encoding="utf-8")
        tree = ast.parse(miner_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Try):
                htypes = [ast.unparse(h.type) if h.type else "bare" for h in node.handlers]
                if any("OSError" in t or "Exception" in t or t == "bare" for t in htypes):
                    self.assertIn("PermissionError", htypes, f"Unguarded OSError at line {node.lineno}: {htypes}")

        # Live tracked ledgers integrity audit (`W0-GATE-01` & `W0-GATE-02`)
        repo_root = Path(__file__).resolve().parent.parent
        live_i6_ledger = repo_root / "corpus/index/i6_interrogation_coding_ledger.jsonl"
        live_comp_ledger = repo_root / "corpus/index/compaction_retention_ledger.jsonl"
        if live_i6_ledger.is_file():
            live_i6 = [json.loads(ln) for ln in live_i6_ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(live_i6), 120)
            self.assertEqual(len({r["turn_uid"] for r in live_i6}), 120)
            for r in live_i6:
                self.assertEqual(r["adjudication_basis"], "llm_drafted_turn_adjudication")
                self.assertTrue(len(str(r.get("redacted_rationale") or "")) >= 12)
                if r["llm_drafted_adjudication"] == "Q4_valid_zero_edit_witnessed_defense":
                    self.assertEqual(r["workspace_edit_files_count"], 0, f"Q4 has ws_edits>0 on {r['turn_uid']}")
                    self.assertTrue(
                        r["total_tool_calls"] > 0 or r["inspected_files_count"] > 0,
                        f"Q4 has 0 tools & 0 inspected files on {r['turn_uid']}",
                    )
            live_metrics = json.loads(
                (repo_root / "corpus/metrics/unique_insights_metrics.json").read_text(encoding="utf-8")
            )
            q_dist = live_metrics["I6_epistemic_closure_and_interrogation_tax"][
                "stratified_4quadrant_coding_ledger"
            ]["quadrant_distribution_sample"]
            for qk, qv in q_dist.items():
                self.assertEqual(
                    qv["artifact_mutating_count"] + qv["readonly_audit_or_deferred_count"],
                    qv["count"],
                    f"Mutating + readonly count conservation failed on {qk}: {qv}",
                )
                self.assertEqual(
                    qv["code_script_sql_edits_count"] + qv["doc_only_edits_count"],
                    qv["artifact_mutating_count"],
                    f"Code + doc submode count conservation failed on {qk}: {qv}",
                )
        if live_comp_ledger.is_file():
            live_comp = [json.loads(ln) for ln in live_comp_ledger.read_text(encoding="utf-8").splitlines() if ln.strip()]
            audited_n = sum(1 for r in live_comp if r.get("adjudication_basis") == "llm_drafted_semantic_audit")
            self.assertGreaterEqual(audited_n, 175)
            for r in live_comp:
                self.assertTrue(bool(r.get("redacted_rationale")))
                if not r["llm_drafted_adjudication"] and not r["any_concept_mentioned"]:
                    self.assertEqual(r["matched_summary_signals"], [], f"Non-empty signals on dropped row {r['row_id']}")

        # Turn 1 must never be classified as post-claim interrogation
        self.assertFalse(classify_interrogation_turn("请全面复核并检查所有模块", 1)["is_interrogation"])
        doubt = classify_interrogation_turn("你确定么？", 2)
        self.assertTrue(doubt["is_interrogation"])
        self.assertTrue(doubt["zero_clue"])

        turns = [
            {"info": classify_interrogation_turn("Init task", 1)},
            {"info": classify_interrogation_turn("再次复核一遍", 2)},
            {"info": classify_interrogation_turn("继续", 3)},
            {"info": classify_interrogation_turn("考虑完备了么？再检查一遍", 4)},
            {"info": classify_interrogation_turn("Add new feature X", 5)},
            {"info": classify_interrogation_turn("你确定么？", 6)},
        ]
        strict_chains, bridged_chains = build_interrogation_episodes(turns)
        self.assertEqual([len(c) for c in strict_chains], [1, 1, 1])
        self.assertEqual([len(c) for c in bridged_chains], [2, 1])
        self.assertEqual(
            classify_interrogation_defect_severity("修复目录穿越安全漏洞", True, True),
            "Q1_true_broken_invariant_repair",
        )

    def test_i6_conditional_stickiness_cmh_and_round1_readonly_subagent(self) -> None:
        def _mk_turn(
            text: str,
            *,
            compactions_before: int = 0,
            total_tools: int = 2,
            inspect_calls: int = 1,
            mutate_calls: int = 1,
            subagent_calls: int = 0,
            readonly_subagent: bool = False,
            inspected: set[str] | None = None,
            mutated: set[str] | None = None,
            asst: str = "发现 1 个真遗漏并已修复",
        ) -> dict:
            return {
                "text": text,
                "ts": "2026-11-10T10:00:00Z",
                "compactions_before": compactions_before,
                "inspect_calls": inspect_calls,
                "mutate_calls": mutate_calls,
                "bash_calls": 0,
                "subagent_calls": subagent_calls,
                "child_subagent_workspace_edit_calls": 0 if readonly_subagent else (1 if subagent_calls > 0 else 0),
                "verified_zero_edit_readonly_subagent": readonly_subagent,
                "write_delegating_subagent": bool(subagent_calls > 0 and not readonly_subagent),
                "total_tools": total_tools,
                "inspected_files": set(inspected or ()),
                "mutated_files": set(mutated or ()),
                "assistant_chars": len(asst),
                "assistant_blocks": [asst] if asst else [],
                "input_tokens": 10_000,
                "output_tokens": 500,
            }

        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td) / "Users/synthuser/workspace/m04"
            repo_dir.mkdir(parents=True)
            # Create 10 real sibling files on disk so unread sibling files remain on Rounds 3..4!
            disk_files = [str(repo_dir / f"mod_{i}.py") for i in range(10)]
            for fp in disk_files:
                Path(fp).write_text("x = 1\n", encoding="utf-8")

            sessions: list[dict] = []
            for idx in range(8):
                f1, f2, f3 = disk_files[0], disk_files[1], disk_files[2]
                comp = 0 if idx < 4 else 2
                sessions.append(
                    {
                        "host": "claude_code",
                        "repo_bucket": "Mix-M04",
                        "phys_root": str(repo_dir),
                        "turns": [
                            _mk_turn("Initial task", compactions_before=comp, inspected={f1}, mutated={f1}, asst="Done"),
                            _mk_turn("全面复核一轮", compactions_before=comp, inspected={f2}, mutated={f2}),
                            _mk_turn("再次复核看看还有什么遗漏", compactions_before=comp, inspected={f3}, mutated={f1}),
                            _mk_turn("继续复核", compactions_before=comp, inspected={f1}, mutated={f1}, asst="修掉版本号没同步"),
                            _mk_turn("再检查一遍", compactions_before=comp, inspected={f1}, mutated={f1}, asst="术语精确化微调"),
                        ],
                    }
                )

            for idx in range(8):
                fa, fb = disk_files[3], disk_files[4]
                sessions.append(
                    {
                        "host": "claude_code",
                        "repo_bucket": "Mix-M01",
                        "phys_root": str(repo_dir),
                        "turns": [
                            _mk_turn("Build feature", inspected={fa}, mutated={fa}, asst="Ready"),
                            _mk_turn(
                                "全面复核一轮",
                                subagent_calls=1,
                                readonly_subagent=True,
                                inspected={fb},
                                mutated={fb},
                            ),
                        ],
                    }
                )

            for host_name in ("codex", "antigravity", "cursor"):
                sessions.append(
                    {
                        "host": host_name,
                        "repo_bucket": f"{host_name}:other",
                        "turns": [
                            _mk_turn("Patch handler", mutated={disk_files[5]}, asst="Patched"),
                            _mk_turn("你确定么？", total_tools=0, inspect_calls=0, mutate_calls=0, asst="确认无误，全绿。"),
                            _mk_turn("再次复核一遍", mutated={disk_files[6]}, asst="已修复 1 处遗漏"),
                        ],
                    }
                )

            res = synthesize_i6_from_sessions(sessions)
            self.assertEqual(res["corpus_totals"]["multi_turn_root_sessions"], 19)
            cond = res["exploration_collapse_test"]["within_chain_ge3_conditional_stickiness"]["all_chains_ge3"]
            self.assertEqual(cond["r1_to_2_conditional_new_inspect_pct"], 100.0)
            self.assertEqual(cond["r3_plus_conditional_new_inspect_pct"], 0.0)

            ps = res["prompt_phrasing_sensitivity"]
            self.assertEqual(ps["bare_certainty_doubt_zero_clue"]["verbal_only_pct"], 100.0)
            self.assertIn("host_stratified_cmh_verbal_bluffing", ps)

            r1_cmp = res["review_topology_convergence"]["round_1_primary_comparison"]
            self.assertEqual(r1_cmp["verified_zero_edit_readonly_subagent"]["n"], 8)
            self.assertEqual(
                r1_cmp["verified_zero_edit_readonly_subagent"]["post_round1_non_recurrence_rate_pct"],
                100.0,
            )


if __name__ == "__main__":
    unittest.main()

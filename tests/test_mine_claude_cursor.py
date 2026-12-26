import json
import re
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pipeline import mine_claude_cursor as mcc
from pipeline.mine_claude_cursor import (
    CASE_KEYS,
    EXIT_SANDBOX_BLOCKED,
    SandboxBlockedError,
    Sources,
    build_cases,
    classify_correction,
    classify_tool_error,
    collect_metrics,
    main,
    mine_claude,
    mine_cursor_global_state,
    mine_folder_clones,
    mine_meta_g01_ledger,
    scrub,
)


def _jl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def _user(uuid: str, text: str, **extra) -> dict:
    return {"type": "user", "uuid": uuid, "sessionId": "s1", "timestamp": "2026-11-01T00:00:00Z",
            "message": {"role": "user", "content": text}, **extra}


def _tool_use(tid: str, name: str, command: str = "") -> dict:
    return {"type": "assistant", "uuid": "a-" + tid, "sessionId": "s1", "timestamp": "2026-11-01T00:00:01Z",
            "message": {"content": [{"type": "tool_use", "id": tid, "name": name, "input": {"command": command}}]}}


def _tool_result(tid: str, text: str, is_error: bool) -> dict:
    return {"type": "user", "uuid": "r-" + tid, "sessionId": "s1", "timestamp": "2026-11-01T00:00:02Z",
            "message": {"content": [{"type": "tool_result", "tool_use_id": tid, "content": text, "is_error": is_error}]}}


def build_fixture(base: Path) -> Sources:
    proj = base / "claude" / "projects" / "-Users-alice-workspace-demo"
    root_rows = [
        _user("u1", "请帮我实现解析器"),
        _tool_use("t1", "Bash", "python3 -c \"print('x)\""),
        _tool_result("t1", "Exit code 1\n  File \"<string>\", line 1\nSyntaxError: unterminated string literal", True),
        _tool_use("t2", "Bash", "foo --version"),
        _tool_result("t2", "Exit code 127\nzsh: command not found: foo", True),
        _tool_use("t3", "Read"),
        _tool_result("t3", "file body", False),
        {"type": "system", "subtype": "compact_boundary", "sessionId": "s1"},
        {"type": "user", "uuid": "cs", "isCompactSummary": True, "message": {"content": "summary"}},
        _user("u2", "还是报错，你确定跑过测试了吗？"),
        _user("u3", "<task-notification>done</task-notification>"),
        _user("u4", "谁让你删这个文件的"),
        _user("u5", "<ide_opened_file>The user opened /Users/alice/a.py</ide_opened_file>"),
        _user("u6", "先复核一轮"),
        _user("u7", "Review this change for security vulnerabilities.", entrypoint="sdk-py"),
        _user("u8", "<task-notification>x</task-notification>", promptSource="system"),
        _user("u9", "进展如何了"),
        _tool_use("t4", "Edit"),
        _tool_result("t4", "String to replace not found in file.", True),
        {"type": "system", "subtype": "api_error", "sessionId": "s1"},
    ]
    _jl(proj / "s1.jsonl", root_rows)
    # Resumed copy duplicating t1/u1 must not double-count.
    _jl(proj / "s1-resume.jsonl", root_rows[:3])
    _jl(proj / "s1" / "subagents" / "agent-1.jsonl", [
        _user("sub-u", "subagent prompt from parent, not a human turn", isSidechain=True),
        _tool_use("t9", "Bash", "ls /nope"),
        _tool_result("t9", "ls: /nope: Operation not permitted", True),
    ])
    _jl(proj / "s1" / "subagents" / "workflows" / "wf_01" / "journal.jsonl", [
        {"type": "system", "subtype": "workflow_init", "sessionId": "s1"},
    ])
    _jl(proj / "s1" / "subagents" / "workflows" / "wf_01" / "agent-step1.jsonl", [
        _user("wf-u", "workflow step prompt", isSidechain=True),
    ])
    hist = base / "claude" / "history.jsonl"
    _jl(hist, [
        {"display": "/compact", "sessionId": "s1", "project": "/Users/alice/workspace/demo"},
        {"display": "不对，重新做", "sessionId": "s1", "project": "/Users/alice/workspace/demo"},
        {"display": "加个功能", "sessionId": "s2", "project": "/Users/alice/workspace/demo", "pastedContents": {"1": "x"}},
    ])

    mp = base / "Meta-G01"
    (mp / "rules").mkdir(parents=True)
    (mp / "rules" / "R001-a.md").write_text(
        "---\nid: R001\ntitle: t\ngate: [conclusion, count]\nscope: global\nstatus: draft\nseverity: high\n---\n\n## body\nexample in /Users/alice/x\n",
        encoding="utf-8")
    (mp / "rules" / "R002-b.md").write_text(
        "---\nid: R002\ntitle: t\ngate: [code-claim]\nscope: global\nstatus: mechanized\nseverity: high\n---\nbody\n",
        encoding="utf-8")
    header = "ts\tproject\trule_id\tkind\ttrigger\tsummary\tevidence\tsession\n"
    lines = [
        "2026-09-05T10:00:00\t/Users/alice/workspace/demo\tR001\tnew\treview\ts\te\tx",
        "2026-09-06T10:00:00\t/Users/alice/workspace/demo\tR001\trecur\tself-reversal\ts\te\tx",
        "2026-10-06T10:00:00\t/Users/alice/workspace/demo\tR001\trecur\tuser-correction\ts\te\tx",
        "2026-10-07T10:00:00\t/Users/alice/workspace/demo\tR001\trecur\tpost-hoc\ts\te\tx",
        "2026-10-08T10:00:00\t/Users/alice/workspace/other\tR002\tnew\treview\ts\te\tx",
        "2026-10-09T10:00:00\t/Users/alice/workspace/other\t-\tfact\tcheckpoint\ts\te\tx",
    ]
    (mp / "ledger.tsv").write_text(header + "\n".join(lines) + "\n", encoding="utf-8")
    (mp / "checkpoints.md").write_text("通知文案（未发送）: 开工检查\n", encoding="utf-8")

    cursor_dot = base / "cursor_dot"
    tr = cursor_dot / "projects" / "Users-alice-workspace-demo" / "agent-transcripts" / "c1" / "c1.jsonl"
    _jl(tr, [
        {"role": "user", "message": {"content": [{"type": "text", "text": "<user_query>\n不对，不是我要的\n</user_query>"}]}},
        {"role": "assistant", "message": {"content": [{"type": "text", "text": "ok"}]}},
    ])
    (cursor_dot / "plans").mkdir(parents=True)
    (cursor_dot / "plans" / "p.plan.md").write_text("# plan\n", encoding="utf-8")
    ai_dir = cursor_dot / "ai-tracking"
    ai_dir.mkdir(parents=True)
    con = sqlite3.connect(ai_dir / "ai-code-tracking.db")
    con.execute("CREATE TABLE scored_commits (commitHash TEXT, linesAdded INT, linesDeleted INT, composerLinesAdded INT,"
                " tabLinesAdded INT, humanLinesAdded INT, v2AiPercentage REAL)")
    con.execute("INSERT INTO scored_commits VALUES ('a', 100, 10, 80, 5, 15, 85.0)")
    con.commit()
    con.close()

    gdir = base / "cursor_global"
    gdir.mkdir()
    con = sqlite3.connect(gdir / "state.vscdb")
    con.execute("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value BLOB)")
    con.execute("CREATE TABLE composerHeaders (composerId TEXT, isSubagent INT, isArchived INT, value TEXT)")
    kv = [
        ("bubbleId:c1:b1", {"type": 1, "text": "你确定吗？没跑过吧"}),
        ("bubbleId:c1:b2", {"type": 2, "text": "", "toolFormerData": {"name": "run_terminal_cmd", "status": "error"}}),
        ("bubbleId:c1:b3", {"type": 2, "text": "", "toolFormerData": {"name": "read_file", "status": "completed"}}),
        ("bubbleId:c1:b4", {"type": 2, "text": "", "toolFormerData": {"name": "write", "status": "cancelled"}}),
        ("composerData:c1", {"unifiedMode": "agent", "isAgentic": True, "createdAt": 1788272599953,
                             "fullConversationHeadersOnly": [{"bubbleId": "b1"}, {"bubbleId": "b2"}]}),
    ]
    con.executemany("INSERT INTO cursorDiskKV VALUES (?, ?)", [(k, json.dumps(v, ensure_ascii=False)) for k, v in kv])
    con.execute("INSERT INTO composerHeaders VALUES ('c1', 1, 0, ?)", (json.dumps({"totalLinesAdded": 7, "totalLinesRemoved": 2}),))
    con.commit()
    con.close()

    wsroot = base / "cursor_ws"
    (wsroot / "w1").mkdir(parents=True)
    (wsroot / "w1" / "workspace.json").write_text(json.dumps({"folder": "file:///Users/alice/workspace/Clone-C02"}), encoding="utf-8")

    clones = base / "ws"
    for cname, extra in (("Clone-C01", ""), ("Clone-C02", "print('new')\n"), ("Clone-C09", "print('newer')\n")):
        d = clones / cname
        d.mkdir(parents=True)
        (d / "shared.py").write_text("a = 1\nb = 2\n", encoding="utf-8")
        if extra:
            (d / "main.py").write_text(extra, encoding="utf-8")
    (clones / "Clone-C11.zip").write_bytes(b"PK")

    return Sources(
        claude_projects=base / "claude" / "projects",
        claude_history=hist,
        meta_g01_ledger=mp,
        cursor_dot=cursor_dot,
        cursor_global=gdir,
        cursor_workspace=wsroot,
        clone_parent=clones,
        workers=1,
        snapshot_cutoff_utc="none",
    )


class LexiconTests(unittest.TestCase):
    def test_correction_categories(self) -> None:
        self.assertIn("repeat_failure", classify_correction("还是报错"))
        self.assertIn("verification_challenge", classify_correction("你确定跑过吗"))
        self.assertIn("scope_violation", classify_correction("谁让你改这个"))
        self.assertIn("direct_rejection", classify_correction("不对，重新做"))
        self.assertEqual(classify_correction("请帮我实现解析器"), [])
        # Neutral Chinese disjunctive ('还是...？') questions and domain nouns must not trigger false positives
        self.assertEqual(classify_correction("好的，然后那对方给我们的审计结果呢？都是正确的么？还是也有错误的？"), [])
        self.assertEqual(classify_correction("再次检查和复核 还是否有问题？"), [])
        self.assertEqual(classify_correction("他这个到底是失败了，还是没扫出组件？你从结果里能看到么"), [])
        self.assertEqual(classify_correction("3. 我选择事务外断言，红了要提醒人来审计，再决定是否回滚"), [])
        self.assertEqual(classify_correction("还有那个假的文件大小要不要填成真实值"), [])

    def test_tool_error_categories(self) -> None:
        self.assertEqual(classify_tool_error("Exit code 127\ncommand not found: x"), "exit_127_command_not_found")
        self.assertEqual(classify_tool_error("SyntaxError: unterminated string literal"), "inline_quote_syntax_error")
        self.assertEqual(classify_tool_error("Operation not permitted"), "permission_eperm")
        self.assertEqual(classify_tool_error("Exit code 2"), "nonzero_exit_other")
        # Calibrated ordering: ordinary Python SyntaxError, timeout= stack lines, and pytest 'key not found'
        self.assertEqual(
            classify_tool_error('Traceback (most recent call last):\n  File "a.py", line 2\nSyntaxError: invalid syntax'),
            "python_traceback",
        )
        self.assertEqual(
            classify_tool_error(
                'Traceback (most recent call last):\n  File "c.py", line 9\n    resp = s.get(url, timeout=10)\nValueError: bad'
            ),
            "python_traceback",
        )
        self.assertEqual(classify_tool_error("Exit code 1\nAssertionError: key not found in payload"), "nonzero_exit_other")
        self.assertEqual(classify_tool_error("Command timed out after 120s"), "timeout")
        self.assertEqual(classify_tool_error("FileNotFoundError: [Errno 2] No such file or directory: 'x.py'"), "file_not_found")

    def test_scrub_removes_home_urls_and_account(self) -> None:
        name = mcc._LOCAL_NAMES[0] if mcc._LOCAL_NAMES else "nobody"
        out = scrub(
            f"/Users/alice/x https://internal.corp/a 10.0.0.1 dev@example.com Users-{name}-workspace "
            f"commit a1b2c3d4 /private/tmp/scratch_job/run.py frame #3 0x7ffd1234"
        )
        self.assertNotIn("alice", out)
        self.assertNotIn("internal.corp", out)
        self.assertNotIn("10.0.0.1", out)
        self.assertNotIn("dev@example.com", out)
        self.assertNotIn(name, out)
        self.assertNotIn("a1b2c3d4", out)
        self.assertNotIn("scratch_job", out)
        self.assertIn("0x7ffd1234", out)


class MinerFixtureTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.base = Path(self._tmp.name)
        self.src = build_fixture(self.base)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_claude_metrics_computed_from_traces(self) -> None:
        c = mine_claude(self.src.claude_projects, self.src.claude_history, workers=1)
        self.assertEqual(c["root_session_files"], 2)
        self.assertEqual(c["subagent_transcript_files"], 3)
        self.assertEqual(c["interactive_task_subagent_files"], 1)
        self.assertEqual(c["workflow_engine_transcript_files"], 2)
        nrb = c["non_root_transcript_breakdown"]
        self.assertEqual(nrb["workflow_controller_files"], 1)
        self.assertEqual(nrb["workflow_step_node_files"], 1)
        self.assertEqual(nrb["workflow_parent_sessions"], 1)
        self.assertEqual(c["tool_calls_total"], 5)  # t1 de-duplicated across resumed file
        self.assertEqual(c["tool_errors_total"], 4)
        self.assertEqual(c["tool_errors_by_category"]["inline_quote_syntax_error"], 1)
        self.assertEqual(c["tool_errors_by_category"]["exit_127_command_not_found"], 1)
        self.assertEqual(c["tool_errors_by_category"]["permission_eperm"], 1)
        self.assertEqual(c["tool_errors_by_category"]["edit_string_mismatch"], 1)
        self.assertEqual(c["bash_inline_python_c"], {"calls": 1, "errors": 1, "error_rate": 1.0})
        # Human turns: u1, u2, u4, u6, u9 (notifications, compact summary, sidechain, IDE-only, sdk excluded)
        self.assertEqual(c["human_user_turns"], 5)
        self.assertEqual(c["excluded_sdk_automation_prompts"], 1)
        hc = c["human_corrections"]
        self.assertEqual(hc["turns_with_correction_signal"], 2)
        self.assertEqual(hc["post_compaction_window_turns"], 3)
        self.assertEqual(hc["post_compaction_correction_ratio"], round(2 / 3, 4))
        self.assertEqual(hc["baseline_correction_ratio_outside_window"], 0.0)
        hs = c["human_steering"]
        self.assertEqual(hs["by_category"].get("re_review_demand"), 1)
        self.assertEqual(hs["by_category"].get("progress_query"), 1)
        self.assertEqual(hs["post_compaction_ratio_by_category"]["progress_query"], 0.0)
        self.assertEqual(hs["baseline_ratio_outside_window_by_category"]["progress_query"], 0.5)
        self.assertEqual(c["compaction"]["compact_boundaries_root"], 1)
        self.assertEqual(c["api_errors"], 1)
        self.assertEqual(c["history"]["slash_commands_top10"], {"/compact": 1})
        self.assertEqual(c["history"]["correction_prompts"], 1)

    def test_meta_g01_gates_and_recurrence(self) -> None:
        mp = mine_meta_g01_ledger(self.src.meta_g01_ledger)
        self.assertEqual(mp["ledger_rows"], 6)
        self.assertEqual(mp["recur_events"], 3)
        self.assertEqual(mp["rules_recur_ge_2"], 1)
        self.assertEqual(mp["mechanization_candidates_recur_ge_3_not_mechanized"], 1)
        self.assertEqual(mp["events_by_gate"]["conclusion"], 4)
        self.assertEqual(mp["events_by_gate"]["count"], 4)
        self.assertEqual(mp["events_by_gate"]["code-claim"], 1)
        self.assertEqual(mp["events_unmapped_to_rule"], 1)
        self.assertEqual(mp["draft_vs_promoted"], {"draft": 1, "verified": 0, "mechanized": 1, "retired": 0})
        self.assertTrue(mp["compliance_ceiling_evidence"]["startup_notice_generated_but_unsent"])
        self.assertEqual(set(mp["rules_by_gate"]), set(mcc.MP_GATES))

    def test_cursor_global_state_read_only(self) -> None:
        db = self.src.cursor_global / "state.vscdb"
        before = db.read_bytes()
        gs = mine_cursor_global_state(db)
        self.assertEqual(db.read_bytes(), before)
        self.assertEqual(gs["bubbles"], {"user": 1, "assistant": 3})
        self.assertEqual(gs["tool_calls_total"], 3)
        self.assertAlmostEqual(gs["tool_non_completed_rate"], round(2 / 3, 4))
        self.assertEqual(gs["user_correction_turns"], 1)
        self.assertEqual(gs["composer_headers"]["lines_added"], 7)
        self.assertEqual(gs["composers"]["by_unified_mode"], {"agent": 1})

    def test_folder_clone_overlap(self) -> None:
        fc = mine_folder_clones(self.src.clone_parent)
        self.assertEqual(fc["clone_folders"], 3)
        self.assertEqual([v["folder"] for v in fc["per_version"]], ["Clone-C01", "Clone-C02", "Clone-C09"])
        self.assertEqual(fc["clone_archives"], 1)
        self.assertEqual(fc["folders_with_git"], 0)
        t0 = fc["consecutive_transitions"][0]
        self.assertEqual((t0["added_files"], t0["identical_files"], t0["modified_files"]), (1, 1, 0))
        t1 = fc["consecutive_transitions"][1]
        self.assertEqual((t1["modified_files"], t1["identical_files"]), (1, 1))
        self.assertEqual(fc["total_loc_all_clones"], 8)
        self.assertEqual(fc["unique_loc"], 4)
        self.assertEqual(fc["redundant_loc_share"], 0.5)

    def test_write_produces_aligned_redacted_outputs(self) -> None:
        out = self.base / "corpus"
        with patch.object(mcc, "_LOCAL_NAMES", ["alice"] + mcc._LOCAL_NAMES):
            rc = main(["--write", "--output-dir", str(out)], sources=self.src)
        self.assertEqual(rc, 0)
        rows = [json.loads(l) for l in (out / "index" / "cases_claude_cursor.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual([r["case_id"] for r in rows], [f"CASE-01{i:02d}" for i in range(1, 9)])
        for r in rows:
            self.assertEqual(list(r), CASE_KEYS)
            self.assertEqual(r["evidence_status"], "verified_trace")
            self.assertRegex(r["agent_failure_dimension"], r"^AF-[1-7]_")
            self.assertRegex(r["developer_misuse_dimension"], r"^DM-[1-6]_")
            self.assertRegex(r["coupled_loop"], r"^(CL-[1-4]_|NONE$)")
            self.assertRegex(r["target_skill_id"], r"^SK-0[1-7]_")
            self.assertIsInstance(r["agent_families"], list)
            md = (out / "cases" / f"{r['case_id']}.md").read_text(encoding="utf-8")
            fm = md.split("---\n", 2)[1]
            keys = [ln.split(":", 1)[0] for ln in fm.strip().splitlines()]
            self.assertEqual(keys, CASE_KEYS)
            self.assertIn(f"case_id: {r['case_id']}", fm)
            self.assertLessEqual(len(md.encode("utf-8")), 36 * 1024)
        blob = "".join(p.read_text(encoding="utf-8") for p in out.rglob("*") if p.is_file())
        self.assertNotIn("alice", blob)
        self.assertIsNone(re.search(r"/Users/[A-Za-z0-9._-]+", blob))
        metrics = json.loads((out / "metrics" / "claude_cursor_metrics.json").read_text(encoding="utf-8"))
        self.assertNotIn("_samples", json.dumps(metrics))
        self.assertEqual(metrics["claude_code"]["tool_calls_total"], 5)
        self.assertFalse(any(p.is_symlink() for p in out.rglob("*")))

    def test_metrics_change_with_data_not_hardcoded(self) -> None:
        m1 = collect_metrics(self.src)
        extra = self.src.claude_projects / "-Users-alice-workspace-demo" / "s2.jsonl"
        _jl(extra, [_user("z1", "不对"), _tool_use("z2", "Bash", "x"), _tool_result("z2", "ok", False)])
        m2 = collect_metrics(self.src)
        self.assertEqual(m2["claude_code"]["human_user_turns"], m1["claude_code"]["human_user_turns"] + 1)
        self.assertEqual(m2["claude_code"]["tool_calls_total"], m1["claude_code"]["tool_calls_total"] + 1)
        self.assertEqual(len(build_cases(m2)), 8)

    def test_fail_closed_on_eperm_writes_nothing(self) -> None:
        out = self.base / "corpus_blocked"
        with patch.object(mcc, "mine_claude", side_effect=SandboxBlockedError("Permission denied")):
            rc = main(["--write", "--output-dir", str(out)], sources=self.src)
        self.assertEqual(rc, EXIT_SANDBOX_BLOCKED)
        self.assertFalse(out.exists())

    def test_required_root_permission_error_raises(self) -> None:
        real_scandir = mcc.os.scandir

        def deny(path, *a, **k):
            if Path(path) == self.src.claude_projects:
                raise PermissionError(1, "Operation not permitted")
            return real_scandir(path, *a, **k)

        with patch.object(mcc.os, "scandir", side_effect=deny):
            with self.assertRaises(SandboxBlockedError):
                mine_claude(self.src.claude_projects, self.src.claude_history, workers=1)

    def test_single_unreadable_subfile_fails_closed_exit_3(self) -> None:
        blocked_sub = (
            self.src.claude_projects
            / "-Users-alice-workspace-demo"
            / "s1"
            / "subagents"
            / "agent-1.jsonl"
        )
        out = self.base / "corpus_subfile_blocked"
        real_open = Path.open

        def deny_one(p_self: Path, *a, **k):
            if p_self == blocked_sub:
                raise PermissionError(13, "Permission denied on single transcript")
            return real_open(p_self, *a, **k)

        with patch.object(Path, "open", deny_one):
            rc = main(["--write", "--output-dir", str(out)], sources=self.src)
        self.assertEqual(rc, EXIT_SANDBOX_BLOCKED)
        self.assertFalse(out.exists())

    def test_claude_3way_origin_turn1_exclusion_compaction_dedup_and_self_exclusion(self) -> None:
        proj = self.src.claude_projects / "-Users-alice-workspace-demo"
        # Add a workflow step tool error (Bash rg exit-1 zero match) + Read success,
        # plus duplicated compact_boundary UUID across resumed files, manual compact, and Turn-1 domain phrase '账实核对'.
        _jl(
            proj / "s_domain.jsonl",
            [
                _user("dom-u1", "请设计多源数据的账实核对流水线", sessionId="s_dom"),
                {"type": "system", "subtype": "compact_boundary", "uuid": "cb-dup-1", "sessionId": "s_dom",
                 "compactMetadata": {"trigger": "auto"}},
                {"type": "system", "subtype": "compact_boundary", "uuid": "cb-man-1", "sessionId": "s_dom",
                 "compactMetadata": {"trigger": "manual"}},
                _user("dom-cmd", "<command-name>/compact</command-name>", sessionId="s_dom"),
                _user("dom-u2", "请再次全面复核一轮", sessionId="s_dom"),
            ],
        )
        _jl(
            proj / "s_domain_resume.jsonl",
            [
                _user("dom-u1", "请设计多源数据的账实核对流水线", sessionId="s_dom"),
                {"type": "system", "subtype": "compact_boundary", "uuid": "cb-dup-1", "sessionId": "s_dom",
                 "compactMetadata": {"trigger": "auto"}},
            ],
        )
        _jl(
            proj / "s1" / "subagents" / "workflows" / "wf_01" / "agent-step1.jsonl",
            [
                _user("wf-u", "workflow step prompt", isSidechain=True),
                _tool_use("wf-t1", "Bash", "rg needle src/"),
                _tool_result("wf-t1", "Exit code 1", True),
                _tool_use("wf-t2", "Read"),
                _tool_result("wf-t2", "contents", False),
            ],
        )
        # Self-study Meta-G04 / agentic-paper directory must be excluded automatically.
        _jl(
            self.src.claude_projects / "-Users-alice-WorkSpace-agentic-paper" / "self.jsonl",
            [_user("self-u1", "不对，重写本论文脚本", sessionId="s_self")],
        )

        c = mine_claude(self.src.claude_projects, self.src.claude_history, workers=1)
        self.assertEqual(c["excluded_study_self_meta_g04_files"], 1)
        o3 = c["tool_error_rate_by_origin_3way"]
        self.assertEqual(set(o3.keys()), {"root", "task_subagent", "workflow_dag"})
        self.assertEqual(o3["root"]["results"], 4)
        self.assertEqual(o3["task_subagent"]["results"], 1)
        self.assertEqual(o3["workflow_dag"]["results"], 2)
        self.assertEqual(o3["workflow_dag"]["errors"], 1)
        tm = c["tool_error_rate_stratified_by_tool_mix"]
        self.assertEqual(tm["workflow_dag"]["bash_only"]["rg_grep_bare_zero_match_exit1"], 1)
        self.assertEqual(tm["workflow_dag"]["bash_only"]["error_rate_excl_rg_grep_exit1"], 0.0)
        self.assertEqual(tm["workflow_dag"]["read_edit_grep"]["errors"], 0)
        # Compaction UUID deduplication + auto vs manual trigger split:
        # s1 has 1 unknown trigger; s_dom has 1 auto (deduped across resume!) + 1 manual = 3 total.
        comp = c["compaction"]
        self.assertEqual(comp["compact_boundaries_root"], 3)
        self.assertEqual(comp["compact_boundaries_root_auto"], 1)
        self.assertEqual(comp["compact_boundaries_root_manual"], 1)
        self.assertEqual(comp["slash_compact_commands_in_root_transcripts"], 1)
        # Turn-1 '账实核对' opening prompt excluded from post-Turn-1 re_review_demand:
        hs = c["human_steering"]
        self.assertEqual(hs["turn1_re_review_opening_prompt_hits_excluded"], 1)
        self.assertEqual(hs["by_category"]["re_review_demand"], 3)
        self.assertEqual(hs["re_review_demand_turns_post_t1"], 2)

    def test_cursor_deconfounding_cutoffs_diff_fates_and_line_weighted_ai_share(self) -> None:
        # Verify timezone.utc independence on Meta-G01 cutoff filtering
        mp_cut = mine_meta_g01_ledger(self.src.meta_g01_ledger, cutoff_utc="2026-10-06T12:00:00Z")
        self.assertEqual(mp_cut["ledger_rows"], 3)

        # Populate Cursor state.vscdb with loading, userDecision, post-cutoff rows, and codeBlockPartialInlineDiffFates
        db = self.src.cursor_global / "state.vscdb"
        con = sqlite3.connect(db)
        extra_kv = [
            ("bubbleId:c1:b5", {"type": 2, "text": "", "createdAt": "2026-05-01T00:00:00Z",
                                "toolFormerData": {"name": "edit_file_v2", "status": "loading"}}),
            ("bubbleId:c1:b6", {"type": 2, "text": "", "createdAt": "2026-05-01T00:01:00Z",
                                "toolFormerData": {"name": "edit_file_v2", "status": "completed", "userDecision": "accepted"}}),
            ("bubbleId:c1:b7", {"type": 2, "text": "", "createdAt": "2026-05-01T00:02:00Z",
                                "toolFormerData": {"name": "edit_file_v2", "status": "error", "userDecision": "rejected"}}),
            ("bubbleId:c_future:bf", {"type": 2, "text": "", "createdAt": "2027-02-01T00:00:00Z",
                                      "toolFormerData": {"name": "write", "status": "error"}}),
            ("composerData:c_future", {"unifiedMode": "agent", "isAgentic": True, "createdAt": 1801526400000,
                                       "fullConversationHeadersOnly": [{"bubbleId": "bf"}]}),
            ("codeBlockPartialInlineDiffFates:c1:f1", {
                "fates": [
                    {"fate": "accepted", "addedLines": ["x = 1", "y = 2"], "removedLines": []},
                    {"fate": "rejected", "addedLines": ["bad = 1"], "removedLines": ["old = 1"]},
                ]
            }),
            ("codeBlockPartialInlineDiffFates:c_future:f2", {
                "fates": [{"fate": "rejected", "addedLines": ["future"], "removedLines": []}]
            }),
        ]
        con.executemany("INSERT INTO cursorDiskKV VALUES (?, ?)", [(k, json.dumps(v)) for k, v in extra_kv])
        con.commit()
        con.close()

        cutoff_ts = mcc._parse_iso_ts("2026-12-09T05:41:49Z")
        gs = mine_cursor_global_state(db, cutoff_ts=cutoff_ts)
        # c_future excluded by cutoff_ts! Remaining tool calls in c1: b2(error), b3(completed), b4(cancelled), b5(loading), b6(completed, accepted), b7(error, rejected) -> 6 calls
        self.assertEqual(gs["composers"]["total"], 1)
        self.assertEqual(gs["tool_calls_total"], 6)
        self.assertEqual(gs["tool_non_completed_count"], 4)  # 2 error + 1 cancelled + 1 loading
        self.assertAlmostEqual(gs["tool_error_only_rate"], round(2 / 6, 4))
        self.assertAlmostEqual(gs["tool_cancelled_rate"], round(1 / 6, 4))
        self.assertAlmostEqual(gs["tool_loading_abandoned_rate"], round(1 / 6, 4))
        self.assertAlmostEqual(gs["tool_non_completed_total_rate"], round(4 / 6, 4))
        self.assertAlmostEqual(gs["tool_non_completed_rate_excl_loading"], round(3 / 6, 4))
        self.assertAlmostEqual(gs["explicit_popup_accept_rate"], 0.5)  # 1 / (1 + 1)
        self.assertAlmostEqual(gs["effective_decision_accept_rate_incl_cancelled"], round(1 / 3, 4))  # 1 / (1 + 1 + 1)
        idf = gs["codeBlockPartialInlineDiffFates"]
        self.assertEqual(idf["records_total"], 1)  # c_future excluded!
        self.assertEqual(idf["records_by_outcome"]["mixed_partial"], 1)
        self.assertEqual(idf["hunks_by_fate"], {"accepted": 1, "rejected": 1})

        # Add an unattributed large commit to ai-code-tracking.db
        ai_db = self.src.cursor_dot / "ai-tracking" / "ai-code-tracking.db"
        con = sqlite3.connect(ai_db)
        con.execute("INSERT INTO scored_commits VALUES ('b', 900, 0, 0, 0, 0, NULL)")
        con.commit()
        con.close()
        ai = mcc.mine_cursor_ai_tracking(ai_db, cutoff_ts=cutoff_ts)
        self.assertEqual(ai["scored_commits"], 2)
        self.assertEqual(ai["commits_with_v2_ai_percentage"], 1)
        self.assertEqual(ai["unweighted_commit_mean_v2_ai_percentage"], 85.0)
        self.assertEqual(ai["lines_added"], 1000)
        self.assertEqual(ai["ai_lines_added_total"], 85)
        self.assertEqual(ai["unattributed_lines_added"], 900)
        self.assertEqual(ai["line_weighted_ai_share_pct"], 8.5)
        self.assertEqual(ai["unattributed_share_pct"], 90.0)

    def test_dossier_labels_case_0104_0106_0107(self) -> None:
        m = collect_metrics(self.src)
        cases = {rec["case_id"]: (rec, mcc.render_case_markdown(rec, secs)) for rec, secs in build_cases(m)}
        r104, md104 = cases["CASE-0104"]
        self.assertNotIn("Pasted-Error", r104["title"])
        self.assertNotIn("Pasted-Traceback", r104["title"])
        r106, md106 = cases["CASE-0106"]
        self.assertEqual(r106["coupled_loop"], "NONE")
        self.assertNotIn("CL-4_Multi_Host_Schizophrenia_Loop", md106)
        r107, _ = cases["CASE-0107"]
        self.assertEqual(r107["developer_misuse_dimension"], "DM-1_Under_Specified_Delegation")


class RealCorpusOutputTests(unittest.TestCase):
    """Validate the committed corpus outputs (skipped when not yet generated)."""

    REPO = Path(__file__).resolve().parent.parent

    def test_committed_outputs_are_aligned_and_clean(self) -> None:
        idx = self.REPO / "corpus" / "index" / "cases_claude_cursor.jsonl"
        if not idx.exists():
            self.skipTest("corpus outputs not generated yet")
        rows = [json.loads(l) for l in idx.read_text(encoding="utf-8").splitlines() if l.strip()]
        self.assertEqual(len(rows), 8)
        for r in rows:
            self.assertEqual(list(r), CASE_KEYS)
            md_path = self.REPO / "corpus" / "cases" / f"{r['case_id']}.md"
            self.assertFalse(md_path.is_symlink())
            md = md_path.read_text(encoding="utf-8")
            fm_keys = [ln.split(":", 1)[0] for ln in md.split("---\n", 2)[1].strip().splitlines()]
            self.assertEqual(fm_keys, CASE_KEYS)
            self.assertIsNone(re.search(r"/Users/[A-Za-z0-9._-]+", md))
            self.assertEqual(mcc.redact_text(md), md)
            self.assertEqual(scrub(md), md)
            self.assertNotIn("proof-carrying", md.lower())
            self.assertNotIn("macro law", md.lower())
            for name in mcc._LOCAL_NAMES:
                self.assertNotIn(name.lower(), md.lower())
        by_id = {r["case_id"]: r for r in rows}
        self.assertEqual(by_id["CASE-0106"]["coupled_loop"], "NONE")
        self.assertNotIn("Pasted-Error", by_id["CASE-0104"]["title"])
        metrics = (self.REPO / "corpus" / "metrics" / "claude_cursor_metrics.json").read_text(encoding="utf-8")
        self.assertEqual(mcc.redact_text(metrics), metrics)
        self.assertEqual(scrub(metrics), metrics)
        self.assertIsNone(re.search(r"/Users/[A-Za-z0-9._-]+", metrics))
        self.assertIsNone(re.search(r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,})", metrics))


if __name__ == "__main__":
    unittest.main()

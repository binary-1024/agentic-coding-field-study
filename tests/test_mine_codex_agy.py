import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pipeline import mine_codex_agy as m
from pipeline.mine_codex_agy import (
    CASE_KEYS,
    EXIT_SANDBOX_BLOCKED,
    SandboxBlockedError,
    analyze_agy_transcript,
    analyze_codex_rollout,
    build_cases,
    classify_agy_conversation,
    classify_command_failure,
    collect_metrics,
    era_split,
    has_correction_cue,
    main,
    mine_codex_state,
    mine_meta_g02,
    privacy_violations,
    scrub,
    stratified_sample,
    write_outputs,
)
from pipeline.redact import redact_text

REPO_ROOT = Path(__file__).resolve().parent.parent
ZSTD = shutil.which("zstd") or ("/opt/homebrew/bin/zstd" if os.path.exists("/opt/homebrew/bin/zstd") else None)


def _jl(rows: list[dict]) -> str:
    return "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows)


LEGACY_ROLLOUT = [
    {"type": "session_meta", "payload": {"id": "t1"}},
    {"type": "event_msg", "payload": {"type": "user_message", "message": "不对的地方请帮我检查一下项目能否部署\n"}},
    {"type": "event_msg", "payload": {"type": "user_message", "message": "不对，你没有按我说的做\n"}},
    {"type": "event_msg", "payload": {"type": "user_message", "message": "# AGENTS.md instructions for x\n不对"}},
    {"type": "response_item", "payload": {"type": "function_call", "name": "exec_command", "arguments": "{}"}},
    {"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c1", "command": ["/bin/zsh", "-lc", "rg foo"],
                                       "stderr": "zsh:1: command not found: rg", "aggregated_output": "", "exit_code": 127}},
    {"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c1", "command": ["/bin/zsh", "-lc", "rg foo"],
                                       "stderr": "dup", "exit_code": 127}},
    {"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c2",
                                       "command": ["/bin/zsh", "-lc", "python3 -c \"print('a)\""],
                                       "stderr": "  File \"<string>\", line 1\nSyntaxError: unterminated string literal",
                                       "exit_code": 1}},
    {"type": "event_msg", "payload": {"type": "patch_apply_end", "success": False}},
    {"type": "compacted", "payload": {"message": "# Handoff Summary\nstate"}},
    {"type": "event_msg", "payload": {"type": "turn_aborted", "reason": "interrupted"}},
    {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {
        "input_tokens": 1000, "cached_input_tokens": 900, "output_tokens": 10}}}},
]

MODERN_ROLLOUT = [
    {"type": "session_meta", "payload": {"id": "t2", "forked_from_id": "t1"}},
    {"type": "event_msg", "payload": {"type": "item_completed", "item": {
        "type": "UserMessage", "content": [{"type": "text", "text": "# Context from my IDE setup:\n## My request:\n截图你截图的不对"}]}}},
    {"type": "event_msg", "payload": {"type": "item_completed", "item": {
        "type": "CommandExecution", "id": "e1", "command": ["/bin/zsh", "-lc", "rg -n \"a|M2\": 6|b\" docs"],
        "stderr": "", "aggregated_output": "zsh:1: command not found: M2: 6|b", "exit_code": 127}}},
    {"type": "event_msg", "payload": {"type": "item_completed", "item": {
        "type": "CommandExecution", "id": "e2", "command": ["/bin/zsh", "-lc", "find /Users/alice -maxdepth 2"],
        "aggregated_output": "find: /Users/alice/Library/Sharing: Operation not permitted", "exit_code": 1}}},
    {"type": "event_msg", "payload": {"type": "item_completed", "item": {
        "type": "CommandExecution", "id": "boot", "source": "unified_exec_startup", "command": ["/bin/sh", "-c", "/bin/pwd"],
        "exit_code": 0}}},
    {"type": "compacted", "payload": {"message": "Another language model started to solve this problem"}},
    {"type": "event_msg", "payload": {"type": "item_completed", "item": {"type": "ContextCompaction", "id": "i9"}}},
    {"type": "response_item", "payload": {"type": "function_call", "name": "spawn_agent", "arguments": "{}"}},
]


def _agy_transcript(first_kind: str) -> list[dict]:
    first = (
        {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
         "created_at": "2026-12-01T00:00:00Z", "content": "<USER_REQUEST>\n/compact\n</USER_REQUEST>"}
        if first_kind == "root"
        else {"step_index": 0, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "status": "DONE",
              "created_at": "2026-12-01T00:00:00Z", "content": "[Message] sender=abc content=do X"}
    )
    return [
        first,
        {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
         "created_at": "2026-12-01T00:00:01Z", "model": "m1", "input_tokens": 100, "cache_read_tokens": 900,
         "output_tokens": 5, "tool_calls": [
             {"name": "run_command", "args": {"CommandLine": "\"python3 -c \\\"print('x)\\\"\""}},
             {"name": "manage_task", "args": {"Action": "\"status\""}},
             {"name": "read_file", "args": {"Path": "\"/x\""}},
         ]},
        {"step_index": 2, "source": "MODEL", "type": "GENERIC", "status": "DONE", "created_at": "2026-12-01T00:00:02Z",
         "content": "Command exited with code 1.\n\nCommand output:\n  File \"<string>\", line 1\nSyntaxError: unterminated string literal"},
        {"step_index": 3, "source": "MODEL", "type": "GENERIC", "status": "DONE", "created_at": "2026-12-01T00:00:03Z",
         "content": "{\"status\":\"running\"}"},
        {"step_index": 4, "source": "MODEL", "type": "GENERIC", "status": "ERROR", "created_at": "2026-12-01T00:00:04Z",
         "error": "file does not exist", "content": "Encountered error"},
        {"step_index": 5, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
         "created_at": "2026-12-08T00:00:00Z", "input_tokens": 50, "cache_read_tokens": 50, "output_tokens": 1,
         "tool_calls": [{"name": "run_command", "args": {"CommandLine": "\"ls /Users/alice/Library\""}}]},
        {"step_index": 6, "source": "MODEL", "type": "GENERIC", "status": "DONE", "created_at": "2026-12-08T00:00:01Z",
         "content": "Command exited with code 1.\n\nCommand output:\nls: /Users/alice/Library: Operation not permitted"},
        {"step_index": 7, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
         "created_at": "2026-12-08T00:00:02Z", "content": "<USER_REQUEST>不对，回滚这个修改</USER_REQUEST>"},
    ]


class ClassifierTests(unittest.TestCase):
    def test_failure_categories_are_deterministic(self) -> None:
        self.assertEqual(classify_command_failure(0, "ls", "ok"), [])
        self.assertEqual(classify_command_failure(127, "rg x", "zsh:1: command not found: rg"),
                         ["exit_127_command_not_found"])
        self.assertIn("quote_collapse_127",
                      classify_command_failure(127, 'rg "a|M2": 6|b"', "zsh:1: command not found: M2: 6|b"))
        self.assertIn("python_dash_c_quote_error",
                      classify_command_failure(1, "python3 -c \"x\"", "SyntaxError: unterminated string literal"))
        self.assertIn("syntax_or_quote_error", classify_command_failure(1, "rg \"x", 'zsh:1: unmatched "'))
        self.assertIn("eperm_sandbox", classify_command_failure(1, "ls", "ls: x: Operation not permitted"))
        self.assertIn("auth_denied", classify_command_failure(255, "ssh h", "u@h: Permission denied (publickey)."))
        self.assertNotIn("eperm_sandbox", classify_command_failure(255, "ssh h", "Permission denied (publickey)."))
        self.assertEqual(classify_command_failure(2, "pytest", "E   assert 1 == 2"), ["nonzero_other"])
        # a runtime traceback from `python -c` is not a quote error; rule text echoed with exit=0 is not EPERM
        self.assertEqual(classify_command_failure(1, "python3 -c 'x'", 'Traceback:\n  File "<string>", line 1\nKeyError: 1'),
                         ["nonzero_other"])
        self.assertEqual(classify_command_failure(0, "git show x", "- Sandbox `Operation not permitted`: 0 retries"), [])
        self.assertIn("eperm_sandbox", classify_command_failure(127, ".venv/bin/python", "zsh:1: operation not permitted: .venv/bin/python"))
        self.assertEqual(m.pick_evidence_line("> build\nerr: Operation not permitted\n", "eperm_sandbox"),
                         "err: Operation not permitted")
        # pytest output that merely mentions SyntaxError mid-line must not count as a quote error
        self.assertNotIn("syntax_or_quote_error",
                         classify_command_failure(1, "pytest", "E   test expects SyntaxError here"))

    def test_fstring_backslash_403_line_number_and_venv_eperm_deconfounding(self) -> None:
        # PEP-701 f-string backslash SyntaxError is separated from shell quote error
        cats_f = classify_command_failure(
            1, "python3 -c 'print(f\"{\\\"a\\\"}\")'", "SyntaxError: f-string expression part cannot include a backslash"
        )
        self.assertEqual(cats_f, ["python_fstring_backslash_syntax_error"])
        # Pytest line number :403: must never trigger auth_denied
        self.assertEqual(classify_command_failure(1, "pytest", "tests/test_api.py:403: AssertionError"), ["nonzero_other"])
        self.assertIn("auth_denied", classify_command_failure(1, "curl x", "HTTP/1.1 403 Forbidden"))
        # Sandbox-blocked .venv binary (exit=127 + operation not permitted) is ONLY eperm_sandbox
        self.assertEqual(
            classify_command_failure(127, ".venv/bin/python -m pytest", "zsh:1: operation not permitted: .venv/bin/python"),
            ["eperm_sandbox"],
        )

    def test_correction_cue_ignores_injected_context(self) -> None:
        self.assertTrue(has_correction_cue("不对，重新来"))
        self.assertTrue(has_correction_cue("<USER_REQUEST>that's not what I asked</USER_REQUEST>"))
        self.assertFalse(has_correction_cue("# AGENTS.md instructions for repo\n不对"))
        self.assertFalse(has_correction_cue("请帮我实现登录功能"))
        self.assertFalse(has_correction_cue("我理解了，那整体效果到底是啥样啊，好了还是不好了？"))

    def test_scrub_removes_pii_urls_ips_user_at_host_and_git_shas(self) -> None:
        raw = (
            "cd /Users/alice/x && curl https://internal.corp/api?k=1 ; ssh devuser@10.1.2.3 ; "
            "mail a.b@example.com; key sk-abcdefghijklmnopqrstu; /home/devuser/workspace; "
            "不对，是 fd9d这个 commit; git diff 945ddd2e; Touchstone v0.7.2-multi-dimension-analysis.md:L21 "
            "doc_truth_scan.py --sync-toc"
        )
        out = scrub(raw, 600)
        for bad in (
            "alice", "internal.corp", "10.1.2.3", "devuser", "example.com", "sk-abcdefghij",
            "fd9d", "945ddd2e", "Touchstone", "v0.7.2-multi-dimension-analysis.md", "doc_truth_scan", "--sync-toc",
        ):
            self.assertNotIn(bad, out)
        self.assertEqual(privacy_violations(out), [])
        self.assertTrue(privacy_violations("see /Users/bob/file"))

    def test_era_split_partitions_on_cutover(self) -> None:
        daily = {"2026-12-01": {"x": 3, "n": 10}, "2026-12-07": {"x": 0, "n": 10}, "2026-12-08": {"x": 1, "n": 10}}
        res = era_split(daily, "2026-12-07", "x", "n")
        self.assertEqual(res["pre"], {"numer": 3, "denom": 10, "rate_pct": 30.0})
        self.assertEqual(res["post"], {"numer": 1, "denom": 20, "rate_pct": 5.0})


class CodexTests(unittest.TestCase):
    def test_legacy_and_modern_rollouts_normalise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "rollout-2026-04-27T21-00-00-a.jsonl"
            p1.write_text(_jl(LEGACY_ROLLOUT), encoding="utf-8")
            s = analyze_codex_rollout(p1, 10**9, ZSTD)
            self.assertEqual(s["commands"], 2)  # duplicate call_id c1 deduplicated
            self.assertEqual(s["failure_categories"]["exit_127_command_not_found"], 1)
            self.assertEqual(s["failure_categories"]["python_dash_c_quote_error"], 1)
            self.assertEqual(s["python_dash_c_commands"], 1)
            self.assertEqual(s["user_messages"], 2)  # injected AGENTS.md turn excluded
            self.assertEqual(s["correction_cues"], 1)  # opening prompt never counts as a correction
            self.assertEqual((s["compactions"], s["handoff_summary_compactions"]), (1, 1))
            self.assertEqual(s["turn_aborted"]["interrupted"], 1)
            self.assertEqual((s["patch_apply"], s["patch_apply_failed"]), (1, 1))
            self.assertEqual((s["input_tokens"], s["cached_input_tokens"]), (1000, 900))

            p2 = Path(tmp) / "rollout-2026-12-01T00-00-00-b.jsonl"
            p2.write_text(_jl(MODERN_ROLLOUT), encoding="utf-8")
            s2 = analyze_codex_rollout(p2, 10**9, ZSTD)
            self.assertEqual(s2["commands"], 2)  # startup /bin/pwd probe skipped
            self.assertEqual(s2["failure_categories"]["quote_collapse_127"], 1)
            self.assertEqual(s2["failure_categories"]["eperm_sandbox"], 1)
            self.assertEqual(s2["correction_cues"], 0)  # forked thread: parent-agent authored
            self.assertEqual(s2["agent_authored_user_messages"], 1)
            self.assertEqual(s2["compactions"], 1)  # `compacted` + `ContextCompaction` pair counted once
            self.assertEqual(s2["handoff_summary_compactions"], 1)
            self.assertEqual(s2["spawn_agent_calls"], 1)
            self.assertTrue(s2["is_forked_or_child"])
            for ex in s2["exemplars"]["eperm_sandbox"]:
                self.assertNotIn("alice", ex)

    @unittest.skipUnless(ZSTD, "zstd CLI not installed")
    def test_zst_rollout_streams_without_temp_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / "rollout-2026-05-01T00-00-00-c.jsonl"
            raw.write_text(_jl(LEGACY_ROLLOUT), encoding="utf-8")
            subprocess.run([ZSTD, "-q", "--rm", str(raw)], check=True)
            zst = raw.with_suffix(".jsonl.zst")
            before = sorted(os.listdir(tmp))
            s = analyze_codex_rollout(zst, 10**9, ZSTD)
            self.assertEqual(s["commands"], 2)
            self.assertEqual(sorted(os.listdir(tmp)), before)

    def test_stratified_sample_is_deterministic_and_keeps_all_plain(self) -> None:
        files = [{"path": Path(f"rollout-2026-0{mo}-01T00-00-0{i}-x.jsonl.zst"), "store": "sessions",
                  "month": f"2026-0{mo}", "compressed": True, "bytes": 1} for mo in (5, 6) for i in range(6)]
        files.append({"path": Path("rollout-2026-05-01T00-00-00-p.jsonl"), "store": "sessions",
                      "month": "2026-05", "compressed": False, "bytes": 1})
        a = stratified_sample(files, 2)
        b = stratified_sample(list(reversed(files)), 2)
        self.assertEqual([f["path"] for f in a], [f["path"] for f in b])
        self.assertEqual(len(a), 1 + 2 * 2)
        self.assertFalse(a[0]["compressed"])

    def test_state_sqlite_opened_read_only_and_aggregated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state_5.sqlite"
            conn = sqlite3.connect(db)
            conn.executescript(
                """
                CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, created_at INTEGER, updated_at INTEGER,
                  source TEXT, model_provider TEXT, cwd TEXT, title TEXT, sandbox_policy TEXT, approval_mode TEXT,
                  tokens_used INTEGER, has_user_event INTEGER, archived INTEGER, cli_version TEXT, model TEXT,
                  reasoning_effort TEXT);
                CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT PRIMARY KEY, status TEXT);
                """
            )
            conn.executemany(
                "INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    ("p", "", 1777296146, 0, "vscode", "custom", "/Users/alice/workspace/Single-S01", "t",
                     '{"type":"disabled"}', "never", 100, 0, 0, "1", "gpt", "xhigh"),
                    ("c1", "", 1777296146, 0, '{"subagent":{"thread_spawn":{"parent_thread_id":"p"}}}', "custom",
                     "/x", "t", '{"type":"read-only"}', "on-request", 10, 0, 1, "1", "gpt", "high"),
                    ("c2", "", 1777296146, 0, '{"subagent":{"thread_spawn":{"parent_thread_id":"c1"}}}', "custom",
                     "/x", "t", '{"type":"danger-full-access"}', "never", 10, 0, 0, "2", "gpt", "high"),
                ],
            )
            conn.executemany("INSERT INTO thread_spawn_edges VALUES (?,?,?)",
                             [("p", "c1", "open"), ("c1", "c2", "closed")])
            conn.commit()
            conn.close()
            mtime = db.stat().st_mtime_ns
            res = mine_codex_state(db)
            self.assertEqual(db.stat().st_mtime_ns, mtime)
            self.assertEqual(res["threads_total"], 3)
            self.assertEqual(res["root_threads_total"], 1)
            self.assertEqual(res["subagent_threads"], 2)
            self.assertEqual(res["full_access_and_never_approve_threads"], 2)
            self.assertEqual(res["root_full_access_and_never_approve_threads"], 1)
            self.assertEqual(res["deduplicated_root_tokens_used"]["sum"], 100)
            self.assertEqual(res["deduplicated_root_tokens_used"]["raw_all_rows_sum"], 120)
            self.assertEqual(res["spawn_edge_status"], {"open": 1, "closed": 1})
            self.assertEqual(res["unclosed_reusable_handles"]["unclosed_handles"], 1)
            self.assertEqual(res["spawn_tree_max_depth"], 2)
            self.assertTrue(res["thread_partition_3way"]["mutually_exclusive_and_exhaustive"])
            self.assertNotIn("alice", json.dumps(res))

    def test_full_line_json_parsing_when_type_is_beyond_400_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rollout-2026-06-01T00-00-00-long.jsonl"
            # Put long fields ahead of `type` so `raw[:400]` would completely miss `"type": "event_msg"`
            long_line = (
                '{"aaa_padding":"' + ("X" * 900) + '","payload":{"command":["/bin/zsh","-lc","missing_tool"],'
                '"call_id":"long1","exit_code":127,"stderr":"zsh:1: command not found: missing_tool",'
                '"type":"exec_command_end"},"type":"event_msg"}\n'
            )
            p.write_text(long_line, encoding="utf-8")
            s = analyze_codex_rollout(p, 10**8, ZSTD)
            self.assertEqual(s["commands"], 1)
            self.assertEqual(s["failure_categories"]["exit_127_command_not_found"], 1)

    def test_forked_child_rollout_strips_parent_replay_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "rollout-2026-05-01T00-10-00-child.jsonl"
            # 2026-05-01T00:10:00Z == epoch 1777594200
            rows = [
                {"timestamp": "2026-05-01T00:10:00.100Z", "type": "session_meta",
                 "payload": {"id": "child1", "forked_from_id": "parent1", "timestamp": "2026-05-01T00:10:00.050Z"}},
                {"type": "event_msg", "payload": {"type": "task_started", "started_at": 1777590000}},
                {"type": "compacted", "payload": {"message": "Handoff Summary from parent"}},
                {"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "p_cmd",
                                                  "command": "ls", "exit_code": 0}},
                # Modern & 2026-07 pre-fork `response_item` shell calls + outputs must be counted once per call_id (`W0-GATE-04`)
                {"type": "response_item", "payload": {"type": "custom_tool_call", "name": "exec", "call_id": "p_js1",
                                                      "input": 'tools.exec_command({cmd: "pwd"}); tools.exec_command({cmd: "ls"})'}},
                {"type": "response_item", "payload": {"type": "custom_tool_call_output", "call_id": "p_js1",
                                                      "output": "Process exited with code 0\nProcess exited with code 0"}},
                {"type": "response_item", "payload": {"type": "function_call", "name": "exec_command", "call_id": "p_fc1",
                                                      "arguments": '{"cmd":"git status"}'}},
                {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "p_fc1",
                                                      "output": "Process exited with code 0"}},
                {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {
                    "input_tokens": 100000, "cached_input_tokens": 90000, "output_tokens": 5000}}}},
                {"type": "event_msg", "payload": {"type": "task_complete"}},
                # Child's own post-fork turn starts here (started_at >= 1777594200)
                {"type": "event_msg", "payload": {"type": "task_started", "started_at": 1777594201}},
                {"type": "event_msg", "payload": {"type": "exec_command_end", "call_id": "c_cmd",
                                                  "command": "rg x", "stderr": "command not found: rg", "exit_code": 127}},
                {"type": "event_msg", "payload": {"type": "token_count", "info": {"total_token_usage": {
                    "input_tokens": 115000, "cached_input_tokens": 102000, "output_tokens": 6200}}}},
                {"type": "event_msg", "payload": {"type": "task_complete"}},
            ]
            p.write_text(_jl(rows), encoding="utf-8")
            s = analyze_codex_rollout(p, 0, ZSTD)
            self.assertFalse(s["truncated"])
            self.assertEqual(s["input_tokens"], 15000)
            self.assertEqual(s["cached_input_tokens"], 12000)
            self.assertEqual(s["output_tokens"], 1200)
            self.assertEqual(s["compactions"], 0)
            self.assertEqual(s["raw_compactions_including_fork_replay"], 1)
            self.assertEqual(s["commands"], 1)
            # 1 (`p_cmd`) + 2 (`p_js1` two JS exec_command calls) + 1 (`p_fc1`) = 4 pre-fork commands skipped without output double-counting
            self.assertEqual(s["fork_replayed_commands_skipped"], 4)
            self.assertEqual(s["last_post_fork_terminal_event"], "task_complete")

    def test_2026_07_function_call_output_commands_and_no_command_execution_double_count(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1) 2026-07 rollout: exec_command + function_call_output (no exec_command_end / CommandExecution)
            p07 = Path(tmp) / "rollout-2026-07-04T00-00-00-july.jsonl"
            rows_07 = [
                {"type": "session_meta", "payload": {"id": "j1"}},
                {"type": "response_item", "payload": {"type": "function_call", "name": "exec_command",
                                                      "call_id": "call_j1", "arguments": '{"cmd":"rg --files"}'}},
                {"type": "response_item", "payload": {"type": "function_call_output", "call_id": "call_j1",
                                                      "output": "Chunk ID: 1a\nProcess exited with code 127\nOutput:\nzsh:1: command not found: rg\n"}},
                {"type": "event_msg", "payload": {"type": "token_count", "info": {
                    "total_token_usage": {"input_tokens": 7000100, "cached_input_tokens": 6900050, "output_tokens": 520},
                    "last_token_usage": {"input_tokens": 100, "cached_input_tokens": 50, "output_tokens": 20},
                }}},
            ]
            p07.write_text(_jl(rows_07), encoding="utf-8")
            s07 = analyze_codex_rollout(p07, 10**8, ZSTD)
            self.assertEqual(s07["commands"], 1)
            self.assertEqual(s07["failure_categories"]["exit_127_command_not_found"], 1)
            self.assertEqual(sum(s07["tool_calls"].values()), 1)
            # Inherited parent counter (7,000,100 - 100 = 7,000,000) subtracted cleanly!
            self.assertEqual(s07["inherited_parent_input_tokens_subtracted"], 7000000)
            self.assertEqual(s07["input_tokens"], 100)
            self.assertEqual(s07["cached_input_tokens"], 50)
            self.assertEqual(s07["output_tokens"], 20)

            # 2) Modern 2026-11 rollout: response_item:function_call (`exec`) + item_completed:CommandExecution
            # must NOT double-count tool_calls when item.id != call_id!
            p11 = Path(tmp) / "rollout-2026-11-03T00-00-00-nov.jsonl"
            rows_11 = [
                {"type": "session_meta", "payload": {"id": "n1"}},
                {"type": "response_item", "payload": {"type": "function_call", "name": "exec",
                                                      "call_id": "call_n1", "arguments": 'tools.exec_command({cmd: "pwd"})'}},
                {"type": "event_msg", "payload": {"type": "item_completed", "item": {
                    "type": "CommandExecution", "id": "exec-item-1", "command": ["/bin/zsh", "-lc", "pwd"], "exit_code": 0}}},
            ]
            p11.write_text(_jl(rows_11), encoding="utf-8")
            s11 = analyze_codex_rollout(p11, 10**8, ZSTD)
            self.assertEqual(s11["commands"], 1)
            self.assertEqual(dict(s11["tool_calls"]), {"exec": 1})

    def test_state_sqlite_3way_partition_with_guardian_and_cutoff(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "state_5.sqlite"
            conn = sqlite3.connect(db)
            conn.executescript(
                """
                CREATE TABLE threads (id TEXT PRIMARY KEY, rollout_path TEXT, created_at INTEGER, updated_at INTEGER,
                  source TEXT, model_provider TEXT, cwd TEXT, title TEXT, sandbox_policy TEXT, approval_mode TEXT,
                  tokens_used INTEGER, has_user_event INTEGER, archived INTEGER, cli_version TEXT, model TEXT,
                  reasoning_effort TEXT);
                CREATE TABLE thread_spawn_edges (parent_thread_id TEXT, child_thread_id TEXT PRIMARY KEY, status TEXT);
                """
            )
            conn.executemany(
                "INSERT INTO threads VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [
                    ("r1", "", 100, 0, "cli", "openai", "/w", "t", '{"type":"disabled"}', "never", 50, 1, 0, "1", "g", "high"),
                    ("c1", "", 110, 0, '{"subagent":{"thread_spawn":{"parent_thread_id":"r1"}}}', "openai", "/w", "t", '{"type":"disabled"}', "never", 60, 0, 0, "1", "g", "high"),
                    ("g1", "", 120, 0, '{"subagent":"guardian"}', "openai", "/w", "t", '{"type":"read-only"}', "never", 5, 0, 0, "1", "g", "low"),
                    ("c_after", "", 999, 0, '{"subagent":{"thread_spawn":{"parent_thread_id":"r1"}}}', "openai", "/w", "t", '{"type":"disabled"}', "never", 70, 0, 0, "1", "g", "high"),
                ],
            )
            conn.executemany("INSERT INTO thread_spawn_edges VALUES (?,?,?)", [("r1", "c1", "open"), ("r1", "c_after", "open")])
            conn.commit()
            conn.close()
            res = mine_codex_state(db, cutoff_ts=500.0)
            self.assertEqual(res["threads_total"], 3)
            self.assertEqual(res["root_threads_total"], 1)
            self.assertEqual(res["spawned_subagent_threads"], 1)
            self.assertEqual(res["system_guardian_threads"], 1)
            self.assertEqual(res["spawn_edges_total"], 1)
            self.assertTrue(res["thread_partition_3way"]["mutually_exclusive_and_exhaustive"])


class AntigravityAndGovernanceTests(unittest.TestCase):
    def test_transcript_pairs_tool_results_and_classifies_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp) / "transcript.jsonl"
            tp.write_text(_jl(_agy_transcript("root")), encoding="utf-8")
            s = analyze_agy_transcript(tp)
            self.assertEqual(s["kind"], "root")
            self.assertEqual(s["user_compact"], 1)
            self.assertEqual((s["user_inputs"], s["correction_cues"]), (2, 1))
            self.assertEqual(s["run_commands"], 2)
            self.assertEqual(s["python_dash_c"], 1)
            self.assertEqual(s["python_dash_c_quote_errors"], 1)
            self.assertEqual(s["failure_categories"]["eperm_sandbox"], 1)
            self.assertEqual(s["manage_task_status_polls"], 1)
            self.assertEqual(s["step_errors"]["file does not exist"], 1)
            self.assertEqual((s["input_tokens"], s["cache_read_tokens"]), (150, 950))
            self.assertEqual(s["daily"]["2026-12-01"]["python_dash_c"], 1)
        self.assertEqual(classify_agy_conversation(_agy_transcript("sub")[0]), "subagent")
        self.assertEqual(classify_agy_conversation({"type": "SYSTEM_MESSAGE", "content": "[swarm] new board message"}),
                         "swarm_worker")
        self.assertEqual(classify_agy_conversation(None), "empty")

    def test_meta_g02_frontmatter_parsed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "02-field-notes" / "pitfalls"
            d.mkdir(parents=True)
            (d / "PIT-009-x.md").write_text(
                '---\nid: "PIT-009"\ntype: "PITFALL"\ntitle: "Leak at /Users/alice/x"\nstatus: "Verified"\n'
                'related: ["ADR-001"]\n---\n# body\n', encoding="utf-8")
            (d / "README.md").write_text("# no frontmatter\n", encoding="utf-8")
            res = mine_meta_g02(Path(tmp))
            self.assertEqual(res["entries_total"], 1)
            self.assertEqual(res["entries"][0]["related"], ["ADR-001"])
            self.assertNotIn("alice", res["entries"][0]["title"])

    def test_background_run_command_pairing_and_non_run_command_eperm_immunity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp) / "transcript.jsonl"
            rows = [
                {"step_index": 0, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                 "created_at": "2026-12-02T00:00:00Z", "content": "<USER_REQUEST>check</USER_REQUEST>"},
                {"step_index": 1, "source": "MODEL", "type": "PLANNER_RESPONSE", "status": "DONE",
                 "created_at": "2026-12-02T00:00:01Z", "input_tokens": 100, "cache_creation_input_tokens": 50,
                 "cache_read_tokens": 850, "output_tokens": 10, "tool_calls": [
                     {"name": "read_file", "args": {"Path": "\"/doc.md\""}},
                     {"name": "run_command", "args": {"CommandLine": "\"ls /locked\""}},
                 ]},
                # Queued mid-turn user input must NOT drop pending tool results
                {"step_index": 2, "source": "USER_EXPLICIT", "type": "USER_INPUT", "status": "DONE",
                 "created_at": "2026-12-02T00:00:02Z", "content": "<USER_REQUEST>ok</USER_REQUEST>"},
                # read_file returning text mentioning Operation not permitted must NOT count as eperm_sandbox
                {"step_index": 3, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                 "created_at": "2026-12-02T00:00:03Z", "content": "Doc note: Operation not permitted on macOS"},
                # run_command launched in background
                {"step_index": 4, "source": "MODEL", "type": "GENERIC", "status": "DONE",
                 "created_at": "2026-12-02T00:00:04Z",
                 "content": "Tool is running as a background task with task id: conv1/task-9\n"},
                # Background completion delivered via SYSTEM_MESSAGE
                {"step_index": 5, "source": "SYSTEM", "type": "SYSTEM_MESSAGE", "status": "DONE",
                 "created_at": "2026-12-02T00:00:10Z",
                 "content": 'Task id "conv1/task-9" finished with result:\nCommand exited with code 1.\n\nCommand output:\nls: /locked: Operation not permitted'},
            ]
            tp.write_text(_jl(rows), encoding="utf-8")
            s = analyze_agy_transcript(tp)
            self.assertEqual(s["run_commands"], 1)
            self.assertEqual(s["background_run_commands_paired"], 1)
            self.assertEqual(s["failure_categories"]["eperm_sandbox"], 1)
            self.assertEqual(s["cache_creation_input_tokens"], 50)


def _fixture_world(tmp: Path) -> dict:
    codex = tmp / "codex"
    (codex / "sessions" / "2026" / "05" / "01").mkdir(parents=True)
    (codex / "archived_sessions").mkdir()
    (codex / "sessions/2026/05/01/rollout-2026-05-01T00-00-00-a.jsonl").write_text(_jl(LEGACY_ROLLOUT), encoding="utf-8")
    (codex / "sessions/2026/05/01/rollout-2026-05-01T00-00-01-b.jsonl").write_text(_jl(MODERN_ROLLOUT), encoding="utf-8")
    (codex / "session_index.jsonl").write_text(_jl([{"id": "a", "thread_name": "x", "updated_at": "2026-05-01T00:00:00Z"}]),
                                               encoding="utf-8")
    (codex / "history.jsonl").write_text(_jl([{"session_id": "a", "ts": 1777822515, "text": "不对"}]), encoding="utf-8")
    (codex / "AGENTS.md").write_text("", encoding="utf-8")
    brain = tmp / "brain"
    for i, kind in enumerate(("root", "sub")):
        logs = brain / f"conv{i}" / ".system_generated" / "logs"
        logs.mkdir(parents=True)
        (logs / "transcript.jsonl").write_text(_jl(_agy_transcript(kind)), encoding="utf-8")
    return {"codex_root": codex, "agy_stores": [("antigravity:brain", brain, True)],
            "meta_g03": tmp / "missing-g03", "meta_g02": tmp / "missing-g02",
            "snapshot_cutoff_utc": "none"}


class EndToEndTests(unittest.TestCase):
    def test_write_outputs_schema_frontmatter_and_privacy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            world = _fixture_world(Path(tmp))
            metrics = collect_metrics(**world, per_stratum=5, zstd_bin=ZSTD or "")
            self.assertEqual(metrics["codex"]["total_sessions"], 2)
            self.assertEqual(metrics["codex"]["deep_parsed_sessions"], 2)
            self.assertEqual(metrics["antigravity"]["conversation_kinds"], {"root": 1, "subagent": 1})
            corpus = Path(tmp) / "corpus"
            written = write_outputs(metrics, corpus)
            self.assertEqual(len(written), 10)
            rows = [json.loads(ln) for ln in (corpus / "index/cases_codex_agy.jsonl").read_text().splitlines()]
            self.assertEqual([r["case_id"] for r in rows], [f"CASE-020{i}" for i in range(1, 9)])
            for row in rows:
                self.assertEqual(list(row.keys()), CASE_KEYS)
                self.assertEqual(row["evidence_status"], "verified_trace")
                self.assertRegex(row["agent_failure_dimension"], r"^AF-[1-7]_")
                self.assertRegex(row["developer_misuse_dimension"], r"^DM-[1-6]_")
                self.assertRegex(row["coupled_loop"], r"^(CL-[1-4]_|NONE$)")
                self.assertRegex(row["target_skill_id"], r"^SK-0[1-7]_")
                self.assertIsInstance(row["agent_families"], list)
                md = (corpus / "cases" / f"{row['case_id']}.md").read_text(encoding="utf-8")
                fm = md.split("---\n", 2)[1]
                fm_keys = [ln.split(":", 1)[0] for ln in fm.strip().splitlines()]
                self.assertEqual(fm_keys, CASE_KEYS)
                self.assertIn(f"case_id: {row['case_id']}", fm)
                self.assertLessEqual(len(md.encode("utf-8")), 36 * 1024)
            blob = "".join(p.read_text(encoding="utf-8") for p in written)
            self.assertEqual(privacy_violations(blob), [])
            self.assertNotIn("alice", blob)
            self.assertFalse(any(p.is_symlink() for p in corpus.rglob("*")))

    def test_numbers_in_cases_come_from_metrics(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            metrics = collect_metrics(**_fixture_world(Path(tmp)), per_stratum=5, zstd_bin=ZSTD or "")
            metrics["codex"]["rollouts"]["compactions_total"] = 424242
            md = "\n".join(body for _, secs in build_cases(metrics) for _, body in secs)
            self.assertIn("424,242", md)

    def test_fail_closed_on_required_eperm_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corpus = Path(tmp) / "corpus"
            with patch("pipeline.mine_codex_agy.collect_metrics",
                       side_effect=SandboxBlockedError("Permission denied on ~/.codex")):
                rc = main(["--write", "--output-dir", str(corpus)])
            self.assertEqual(rc, EXIT_SANDBOX_BLOCKED)
            self.assertFalse(corpus.exists())

    def test_probe_raises_on_required_eperm_with_zero_retries(self) -> None:
        calls = {"n": 0}

        def deny(*_a, **_k):
            calls["n"] += 1
            raise PermissionError(1, "Operation not permitted")

        with tempfile.TemporaryDirectory() as tmp:
            with patch("pipeline.mine_codex_agy.os.stat", side_effect=deny):
                with self.assertRaises(SandboxBlockedError):
                    collect_metrics(**_fixture_world(Path(tmp)), zstd_bin="")
        self.assertEqual(calls["n"], 1)

    def test_optional_store_eperm_is_recorded_not_fatal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            world = _fixture_world(Path(tmp))
            blocked = Path(tmp) / "ide_brain"
            blocked.mkdir()
            world["agy_stores"].append(("antigravity:ide_brain", blocked, False))
            real_listdir = os.listdir

            def fake_listdir(path):
                if Path(path) == blocked:
                    raise PermissionError(1, "Operation not permitted")
                return real_listdir(path)

            with patch("pipeline.mine_codex_agy.os.listdir", side_effect=fake_listdir):
                metrics = collect_metrics(**world, per_stratum=5, zstd_bin=ZSTD or "")
            self.assertEqual(metrics["antigravity"]["stores"]["antigravity:ide_brain"]["status"], "blocked_eperm")

    def test_agy_store_dedup_and_study_self_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            world = _fixture_world(Path(tmp))
            ide_brain = Path(tmp) / "ide_brain"
            # Duplicate conv0 in ide_brain -> must be deduplicated
            dup_logs = ide_brain / "conv0" / ".system_generated" / "logs"
            dup_logs.mkdir(parents=True)
            dup_logs.joinpath("transcript.jsonl").write_text(_jl(_agy_transcript("root")), encoding="utf-8")
            # Self-study conversation referencing WorkSpace/agentic-paper -> must be excluded
            self_logs = world["agy_stores"][0][1] / "conv_self" / ".system_generated" / "logs"
            self_logs.mkdir(parents=True)
            self_rows = _agy_transcript("root")
            self_rows[0]["content"] = "<USER_REQUEST>check /Users/u/WorkSpace/agentic-paper/STATUS.md</USER_REQUEST>"
            self_logs.joinpath("transcript.jsonl").write_text(_jl(self_rows), encoding="utf-8")
            world["agy_stores"].append(("antigravity:ide_brain", ide_brain, False))
            metrics = collect_metrics(**world, per_stratum=5, zstd_bin=ZSTD or "")
            self.assertEqual(metrics["antigravity"]["deduplicated_overlapping_conversations"], 1)
            self.assertEqual(metrics["antigravity"]["excluded_study_self_conversations"], 1)
            self.assertEqual(metrics["antigravity"]["transcripts_parsed"], 2)

    @unittest.skipIf(os.geteuid() == 0, "chmod 000 does not block root")
    def test_unreadable_subfile_fails_closed_exit_3(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            world = _fixture_world(Path(tmp))
            locked = world["codex_root"] / "sessions/2026/05/01/rollout-2026-05-01T00-00-01-b.jsonl"
            locked.chmod(0o000)
            try:
                with self.assertRaises(SandboxBlockedError):
                    collect_metrics(**world, per_stratum=5, zstd_bin=ZSTD or "")
            finally:
                locked.chmod(0o644)
            locked_agy = world["agy_stores"][0][1] / "conv0/.system_generated/logs/transcript.jsonl"
            locked_agy.chmod(0o000)
            try:
                with self.assertRaises(SandboxBlockedError):
                    collect_metrics(**world, per_stratum=5, zstd_bin=ZSTD or "")
            finally:
                locked_agy.chmod(0o644)


class CommittedArtifactTests(unittest.TestCase):
    """Validate the generated corpus files when present."""

    def test_committed_outputs_match_schema_pretrend_and_privacy(self) -> None:
        idx = REPO_ROOT / "corpus/index/cases_codex_agy.jsonl"
        if not idx.exists():
            self.skipTest("corpus outputs not generated yet")
        rows = [json.loads(ln) for ln in idx.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(rows), 8)
        metrics_text = (REPO_ROOT / "corpus/metrics/codex_agy_metrics.json").read_text(encoding="utf-8")
        self.assertEqual(redact_text(metrics_text), metrics_text)
        metrics = json.loads(metrics_text)
        self.assertTrue(metrics["pre_trend_collapse_detected"])
        self.assertTrue(metrics["v071_python_c_causal_claim_retracted"])
        rw = metrics["effective_retention_windows"]
        for req_k in ("cursor_days", "codex_days", "claude_code_days", "antigravity_days", "meta_g01_days", "meta_g03_days"):
            self.assertGreater(rw[req_k], 0, msg=req_k)
        st = metrics["codex"]["state_sqlite"]
        if st.get("status") == "readable":
            self.assertTrue(st["thread_partition_3way"]["mutually_exclusive_and_exhaustive"])
            self.assertEqual(
                st["root_threads_total"] + st["spawned_subagent_threads"] + st["system_guardian_threads"],
                st["threads_total"],
            )
        self.assertGreater(metrics["codex"]["total_sessions"], 0)
        self.assertLessEqual(metrics["codex"]["deep_parsed_sessions"], metrics["codex"]["total_sessions"])
        by_mo = metrics["codex"]["rollouts"].get("by_month", {})
        if "2026-07" in by_mo and by_mo["2026-07"].get("sessions", 0) > 0:
            self.assertGreater(by_mo["2026-07"]["commands"], 0, "2026-07 finished commands must not be zero")
        ro = metrics["codex"]["rollouts"]
        self.assertEqual(ro["truncated_sessions"], 0, "Full-EOF streaming must leave 0 truncated root sessions (AI-W0-05.1)")
        self.assertGreater(ro["fork_replayed_commands_deduplicated"], 0, "Pre-fork replayed commands must be counted (W0-GATE-04)")
        if st.get("status") == "readable":
            rec_tok = ro["token_usage"]["sqlite_vs_rollout_reconciliation"]
            self.assertLessEqual(
                rec_tok["non_forked_root_discrepancy_billions"],
                0.05,
                "Non-forked rollout root net tokens must reconcile within 0.05B of non-forked SQLite root tokens",
            )
            self.assertLessEqual(
                abs(
                    (rec_tok["user_cli_forked_roots_inherited_parent_billions"] + rec_tok["user_cli_forked_roots_post_fork_net_billions"])
                    - rec_tok["user_cli_forked_roots_sqlite_raw_billions"]
                ),
                0.10,
                "User-fork SQLite root raw tokens must equal inherited parent + post-fork net within 0.10B",
            )
        raw_git_sha_re = re.compile(
            r"(?<![#A-Za-z0-9_-])(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}(?![A-Za-z0-9_-])"
        )
        blobs = [metrics_text, idx.read_text(encoding="utf-8")]
        for row in rows:
            self.assertEqual(list(row.keys()), CASE_KEYS)
            path = REPO_ROOT / "corpus/cases" / f"{row['case_id']}.md"
            self.assertFalse(path.is_symlink())
            md = path.read_text(encoding="utf-8")
            self.assertEqual(redact_text(md), md, msg=row["case_id"])
            fm_lines = md.split("---\n", 2)[1].strip().splitlines()
            self.assertEqual([ln.split(":", 1)[0] for ln in fm_lines], CASE_KEYS)
            blobs.append(md)
        full_blob = "".join(blobs)
        self.assertEqual(privacy_violations(full_blob), [])
        self.assertIsNone(raw_git_sha_re.search(full_blob))
        for forbidden_tok in ("Touchstone", "doc_truth_scan", "--sync-toc", "fd9d这个", "好了还是不好了", "Macro Law", "proof-carrying witness"):
            self.assertNotIn(forbidden_tok, full_blob)


if __name__ == "__main__":
    unittest.main()

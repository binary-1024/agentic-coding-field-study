#!/usr/bin/env python3
"""Wave-1 empirical miner for Claude Code traces, Cursor IDE stores, and the
`Meta-G01` human-labeled governance ledger.

Zero third-party dependencies (Python 3.10+ stdlib only). All external stores are
opened strictly read-only (SQLite via `file:...?mode=ro` URIs). Everything written to
`corpus/` passes through `pipeline.redact` plus an extra local scrubber for URLs,
IP addresses and the local account name.

Usage:
    python3 pipeline/mine_claude_cursor.py --dry-run   # print headline metrics only
    python3 pipeline/mine_claude_cursor.py --write     # write metrics + cases + dossiers

Exit codes: 0 ok, 3 fail-closed when a required trace root raises PermissionError.
"""

from __future__ import annotations

import argparse
import csv
import getpass
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import (  # noqa: E402
    anonymize_clone_name,
    dynamic_code_fence,
    load_local_env_map,
    redact_text,
    render_case_markdown,
    resolve_physical_path,
    slice_with_omission,
    snapshot_cutoff_for,
    write_jsonl_atomic,
)

EXIT_SANDBOX_BLOCKED = 3
HOME = Path.home()
CASE_KEYS = [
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
]

# Taxonomy slugs (docs/02-research-blueprint-and-taxonomy.md section 4, skills/README.md matrix).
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
    """Raised when a required trace root is denied by the OS sandbox (EPERM/EACCES)."""


# --------------------------------------------------------------------------------------
# Privacy scrubbing (local layer on top of pipeline.redact)
# --------------------------------------------------------------------------------------
_URL_RE = re.compile(r"\b(?:https?|ftp|file|vscode-remote)://[^\s\"'<>)\]]+", re.IGNORECASE)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.IGNORECASE)
_GIT_SHA_RE = re.compile(r"(?<!0x)\b(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*[0-9])(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}\b")
_TMP_SCRATCH_RE = re.compile(r"(?:\$EXT_VOL|/private)?/tmp/[A-Za-z0-9._/-]+")
_HYPHEN_USER_PROJ_RE = re.compile(r"\bUsers-(?:<USER>|[A-Za-z0-9._-]+)-[A-Za-z0-9._$-]+")
_STUDY_SELF_TOKENS = ("agentic-paper", "meta-g04")


def _is_study_self_meta_g04(text_or_path: str | Path) -> bool:
    low = str(text_or_path).lower()
    return any(tok in low for tok in _STUDY_SELF_TOKENS)


def _local_names() -> list[str]:
    names = {HOME.name}
    try:
        names.add(getpass.getuser())
    except Exception:  # pragma: no cover - getpass may fail in odd sandboxes
        pass
    return sorted((n for n in names if n and len(n) >= 3), key=len, reverse=True)


_LOCAL_NAMES = _local_names()


def scrub(text: str, max_chars: int | None = None) -> str:
    """Redact secrets/home paths via pipeline.redact, then URLs, IPs, UUIDs, Git SHAs, scratch paths and account names."""
    out = redact_text(str(text))
    out = _URL_RE.sub("<URL>", out)
    out = _IP_RE.sub("<IP>", out)
    out = _UUID_RE.sub("<UUID>", out)
    for name in _LOCAL_NAMES:
        out = re.sub(re.escape(name), "<USER>", out, flags=re.IGNORECASE)
    out = _HYPHEN_USER_PROJ_RE.sub("<PROJECT_SLUG>", out)
    out = _TMP_SCRATCH_RE.sub("<TMP_PATH>", out)
    out = _GIT_SHA_RE.sub("<GIT_SHA>", out)
    if max_chars is not None and len(out) > max_chars:
        out = out[:max_chars] + f" ... [{len(out) - max_chars} chars omitted]"
    return out


def one_line(text: str, max_chars: int = 220) -> str:
    flat = " ".join(str(text).split())
    return scrub(flat, max_chars=max_chars)


def _stable_key(text: str) -> str:
    return hashlib.sha1(text.encode("utf-8", "replace")).hexdigest()


# --------------------------------------------------------------------------------------
# Heuristic lexicons (documented in metrics.method; heuristics are advisory, not ground truth)
# --------------------------------------------------------------------------------------
CORRECTION_LEXICON: dict[str, re.Pattern[str]] = {
    "repeat_failure": re.compile(
        r"(?:仍然|依然|照样)(?:在|会)?(?:报错|错误|失败|不行|不对|有问题|没修好|没好|出错)"
        r"|(?<![是？?]\s)(?<!到底)(?:^|[，,。！!\n\s]|[a-zA-Z0-9\u4e00-\u9fff]这么)还是(?:报错|失败|不对|不行|有问题|没修好|没好|卡死|卡住|出错)(?![^。\n]{0,4}[？?])"
        r"|(?:他|它|你|这|现在|怎么)?又(?:一次)?(?:报错|失败|崩了|挂了|出错了|不对了|不行了)"
        r"|\bstill (?:fail(?:s|ing)?|broken|errors?|not work(?:ing)?)\b",
        re.IGNORECASE,
    ),
    "verification_challenge": re.compile(
        r"你确定|确定吗|真的(?:通过|跑过|测过|修了|验证)|有没有(?:实际)?(?:跑过|测过|验证过)|没(?:跑|测|验证)过(?:吧|吗|么)?|你没(?:跑|测|验证)|"
        r"(?:不要|别)(?:编造|瞎编)|瞎编|幻觉|\bdid you (?:actually )?(?:run|test|verify)\b|\bare you sure\b|\bhallucinat",
        re.IGNORECASE,
    ),
    "scope_violation": re.compile(
        r"谁让你|我没让你|没让你(?:改|动|删|写)|^(?:不要|别)(?:改|动|删)|[，,。！!\s](?:不要|别)(?:改代码|动代码|删这个|改这个|动这个)|(?<!没)擅自(?:改|动|删|加)|"
        r"\bdon't touch\b|\bdo not touch\b|\bi didn't ask\b",
        re.IGNORECASE,
    ),
    "delegation_pushback": re.compile(
        r"不要让别|别让(?:别的|其他|子)|你自己(?:做|来|干)|不要(?:用|派|开)(?:子代理|subagent|agent)|"
        r"\bdo it yourself\b|\bdon't (?:delegate|spawn)\b",
        re.IGNORECASE,
    ),
    "direct_rejection": re.compile(
        r"^(?:不对|不是的[，,。.!！ ]|不是这样|错了|不行[，,。.!！ ]|不要[。，,！!]|不要(?:这样|图片|用|写|把|在|做|搞|实现)|别这样|停下|no[,.! ]|wrong\b|stop\b|nope\b)"
        r"|不是我要的|我说的是|我的意思是|你(?:理解|搞|弄)错|(?:你是不是|后两个都|你都|全都)(?:写错|改错|算错|统计错)|你又(?:搞错|弄错|改错|写错|漏了)|又错了"
        r"|(?:不对|错了|不行)[^。\n]{0,12}重新(?:做|来|改|写)|^(?:重新做|重新来|重新改|撤回刚才|回滚刚才)"
        r"|\bthat's not what\b|\bnot what i (?:asked|meant|wanted)\b",
        re.IGNORECASE,
    ),
}
TRACEBACK_PASTE_RE = re.compile(r"Traceback \(most recent call last\)|^\s*at [\w.$]+\(|Error: .+\n", re.MULTILINE)

# Steering signals: not corrections per se, but human effort spent re-verifying or re-orienting the agent.
STEERING_LEXICON: dict[str, re.Pattern[str]] = {
    "re_review_demand": re.compile(
        r"复核|核对|核实(?:一轮|一下)|再(?:次)?(?:审计|检查|确认|验证|核实)|审计一轮|多维度.{0,6}(?:复核|审查|检查)|double[- ]check|review again|re-?verify",
        re.IGNORECASE,
    ),
    "progress_query": re.compile(
        r"进展如何|进度如何|进展怎么样|接下来(?:呢|做什么|要做|干什么)|下一步(?:呢|做什么)|本来的任务|现在要做啥|做到哪|"
        r"what(?:'s| is) (?:the )?(?:status|next)|where are we",
        re.IGNORECASE,
    ),
    "lesson_capture": re.compile(
        r"总结成经验|记(?:录)?下来|下次不要再|以后不要再|沉淀|写进(?:规则|AGENTS|CLAUDE)|lesson learned|remember (?:this|next time)",
        re.IGNORECASE,
    ),
    "bare_continue": re.compile(r"^(?:继续|继续吧|好的|好|可以|ok|okay|go on|continue|yes)[。.!！\s]*$", re.IGNORECASE),
    "delegation_request": re.compile(
        r"子代理|subagent|swarm|多(?:个)?\s*agent|并行.{0,6}(?:agent|代理)|派(?:发|出|个)?.{0,4}(?:agent|代理)",
        re.IGNORECASE,
    ),
}


def classify_correction(text: str) -> list[str]:
    """Return lexicon categories matched by a human prompt (empty list when none)."""
    t = text.strip()
    cats = [name for name, pat in CORRECTION_LEXICON.items() if pat.search(t)]
    if len(t) > 160 and TRACEBACK_PASTE_RE.search(t):
        cats.append("pasted_error_dump")
    return cats


def classify_steering(text: str) -> list[str]:
    t = text.strip()
    return [name for name, pat in STEERING_LEXICON.items() if pat.search(t)]


_IDE_TAG_RE = re.compile(r"<(ide_opened_file|ide_selection|ide_diagnostics)>.*?</\1>", re.DOTALL)


def strip_ide_tags(text: str) -> str:
    return _IDE_TAG_RE.sub("", text).strip()


TOOL_ERROR_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("user_rejected_tool", re.compile(r"user doesn't want to proceed|tool use was rejected|user rejected", re.I)),
    ("hook_blocked", re.compile(r"hook.{0,40}(?:block|denied|error)|PreToolUse", re.I)),
    ("exit_127_command_not_found", re.compile(r"(?:^|:\s*)command not found|\bExit code 127\b", re.I | re.M)),
    (
        "inline_quote_syntax_error",
        re.compile(
            r"unterminated (?:string|quoted|quote)|unexpected EOF while looking for matching"
            r"|syntax error near unexpected token|parse error near|unmatched [\"'`]|bad substitution"
            r"|File \"<string>\"[\s\S]{0,160}SyntaxError",
            re.I,
        ),
    ),
    ("permission_eperm", re.compile(r"Operation not permitted|Permission denied|\bEPERM\b|\bEACCES\b", re.I)),
    ("edit_string_mismatch", re.compile(r"String to replace not found|Found \d+ matches of the string", re.I)),
    ("stale_or_unread_file", re.compile(r"File has not been read yet|modified since (?:it was )?read", re.I)),
    (
        "timeout",
        re.compile(
            r"\btimed out\b|\bTimeoutError\b|\bETIMEDOUT\b|\b(?:command|request|execution|connection) timeout\b"
            r"|(?<![_A-Za-z0-9])timeout(?![_A-Za-z0-9]|\s*=)",
            re.I,
        ),
    ),
    (
        "file_not_found",
        re.compile(
            r"No such file or directory|\bFileNotFoundError\b|\bENOENT\b"
            r"|\b(?:File|Path|Directory) does not exist\b|does not exist\. Note: your current working directory",
            re.I,
        ),
    ),
    ("python_traceback", re.compile(r"Traceback \(most recent call last\)|\bSyntaxError:", re.I)),
    ("nonzero_exit_other", re.compile(r"Exit code \d+", re.I)),
]


def classify_tool_error(text: str) -> str:
    for name, pat in TOOL_ERROR_RULES:
        if pat.search(text):
            return name
    return "other"


SYNTHETIC_USER_PREFIXES = (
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
INLINE_PY_RE = re.compile(r"\bpython3?\s+-c\b")
HEREDOC_RE = re.compile(r"<<-?\s*['\"]?[A-Za-z_]+['\"]?")
RG_GREP_CMD_RE = re.compile(r"\b(?:rg|ripgrep|grep|egrep|fgrep)\b")
EXIT_CODE_1_HEAD_RE = re.compile(r"^Exit code 1(?:\s|$)")
SIBLING_OR_PARALLEL_CANCEL_RE = re.compile(
    r"sibling tool call errored|cancelled? parallel tool|concurrent subagent limit reached"
    r"|^(?:canceled|cancelled|aborted)\s*$",
    re.IGNORECASE,
)


def _infer_claude_origin_from_parts(parts: tuple[str, ...], file_name: str) -> tuple[str, str]:
    """Return `(kind, origin)` with `origin` in `{'root', 'task_subagent', 'workflow_dag'}`."""
    if "subagents" in parts:
        idx = parts.index("subagents")
        after = parts[idx + 1 :]
        if (after and after[0] == "workflows") or any(seg.startswith("wf_") for seg in after):
            kind = "wf_controller" if file_name == "journal.jsonl" else "wf_step"
            return kind, "workflow_dag"
        return "task_subagent", "task_subagent"
    if "workflows" in parts or any(seg.startswith("wf_") for seg in parts):
        kind = "wf_controller" if file_name == "journal.jsonl" else "wf_step"
        return kind, "workflow_dag"
    return "root", "root"


def _flatten_content(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts = []
        for item in content:
            if isinstance(item, dict):
                if item.get("type") == "text":
                    parts.append(str(item.get("text", "")))
                elif "content" in item:
                    parts.append(_flatten_content(item.get("content")))
            elif isinstance(item, str):
                parts.append(item)
        return "\n".join(parts)
    return "" if content is None else str(content)


def _parse_iso_ts(iso_utc: str | None) -> float | None:
    if not iso_utc or iso_utc.lower() == "none":
        return None
    s = iso_utc.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).timestamp()


# --------------------------------------------------------------------------------------
# Claude Code
# --------------------------------------------------------------------------------------
def parse_claude_jsonl(arg: str | tuple[Any, ...]) -> dict[str, Any]:
    """Parse one Claude Code transcript file. Runs in worker processes."""
    explicit_origin: str | None = None
    if isinstance(arg, tuple):
        if len(arg) >= 3:
            path_str, cutoff_utc, explicit_origin = arg[0], arg[1], arg[2]
        else:
            path_str, cutoff_utc = arg[0], arg[1]
    else:
        path_str, cutoff_utc = arg, None
    path = Path(path_str)
    kind, inferred_origin = _infer_claude_origin_from_parts(path.parts, path.name)
    origin = explicit_origin or inferred_origin
    is_subagent = origin != "root"
    res: dict[str, Any] = {
        "path": path_str,
        "transcript_kind": kind,
        "origin": origin,
        "is_subagent": is_subagent,
        "events": 0,
        "bad_lines": 0,
        "session_ids": set(),
        "tool_uses": {},  # id -> [name, inline_py, heredoc, origin, is_rg_grep]
        "tool_results": {},  # tool_use_id -> category | None
        "tool_error_flags": {},  # tool_use_id -> (is_exit1, is_bare_exit1, is_sibling_cancel)
        "error_samples": [],  # (category, text)
        "human_turns": [],  # (uuid, entrypoint, post_compact, text, turn_idx, sid, ts)
        "sdk_prompts": 0,
        "compactions": 0,
        "compactions_auto": 0,
        "compactions_manual": 0,
        "compactions_unknown": 0,
        "compact_events": {},  # compact_uuid -> (sid, trigger)
        "slash_compact_commands": 0,
        "api_errors": 0,
        "interrupts": 0,
        "stop_hooks": 0,
        "first_ts": None,
        "last_ts": None,
    }
    post_compact_budget = 0
    turn_idx = 0
    saw_continuation_before_human = False
    try:
        fh = path.open("r", encoding="utf-8", errors="replace")
    except PermissionError:
        res["blocked"] = True
        return res
    except OSError:
        res["bad_lines"] += 1
        return res
    with fh:
        for line in fh:
            head = line[:160]
            if '"api-request' in head or '"file-history' in head or '"atis-latch' in head:
                if cutoff_utc is None:
                    res["events"] += 1
                else:
                    try:
                        o_meta = json.loads(line)
                        ts_m = o_meta.get("timestamp") if isinstance(o_meta, dict) else None
                        if not (isinstance(ts_m, str) and ts_m > cutoff_utc):
                            res["events"] += 1
                    except json.JSONDecodeError:
                        res["events"] += 1
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                res["bad_lines"] += 1
                continue
            if not isinstance(obj, dict):
                continue
            ts = obj.get("timestamp")
            if cutoff_utc is not None and isinstance(ts, str) and len(ts) >= 10 and ts > cutoff_utc:
                continue
            res["events"] += 1
            sid = obj.get("sessionId")
            if sid:
                res["session_ids"].add(sid)
            if isinstance(ts, str) and len(ts) >= 10:
                if res["first_ts"] is None or ts < res["first_ts"]:
                    res["first_ts"] = ts
                if res["last_ts"] is None or ts > res["last_ts"]:
                    res["last_ts"] = ts
            typ = obj.get("type")
            if typ == "system":
                sub = obj.get("subtype")
                if sub == "compact_boundary":
                    res["compactions"] += 1
                    cmeta = obj.get("compactMetadata")
                    trig = str(cmeta.get("trigger") or "").lower() if isinstance(cmeta, dict) else ""
                    if trig == "auto":
                        res["compactions_auto"] += 1
                        trig_norm = "auto"
                    elif trig == "manual":
                        res["compactions_manual"] += 1
                        trig_norm = "manual"
                    else:
                        res["compactions_unknown"] += 1
                        trig_norm = "unknown"
                    sid_c = str(sid or path.stem)
                    cuuid = str(obj.get("uuid") or f"{sid_c}:{ts or res['compactions']}")
                    res["compact_events"][cuuid] = (sid_c, trig_norm)
                    post_compact_budget = 3
                    if turn_idx == 0:
                        saw_continuation_before_human = True
                elif sub == "api_error":
                    res["api_errors"] += 1
                elif sub == "stop_hook_summary":
                    res["stop_hooks"] += 1
                continue
            msg = obj.get("message")
            if not isinstance(msg, dict):
                continue
            content = msg.get("content")
            if typ == "assistant" and isinstance(content, list):
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "tool_use":
                        tid = item.get("id") or f"{path.name}:{len(res['tool_uses'])}"
                        name = str(item.get("name", "?"))
                        cmd = ""
                        inp = item.get("input")
                        if isinstance(inp, dict) and name == "Bash":
                            cmd = str(inp.get("command", ""))
                        res["tool_uses"][tid] = [
                            name,
                            bool(INLINE_PY_RE.search(cmd)),
                            bool(HEREDOC_RE.search(cmd)),
                            origin,
                            bool(RG_GREP_CMD_RE.search(cmd)) if name == "Bash" else False,
                        ]
            elif typ == "user":
                if isinstance(content, list) and any(
                    isinstance(x, dict) and x.get("type") == "tool_result" for x in content
                ):
                    for item in content:
                        if not (isinstance(item, dict) and item.get("type") == "tool_result"):
                            continue
                        tuid = item.get("tool_use_id") or f"{path.name}:r{len(res['tool_results'])}"
                        if item.get("is_error"):
                            text = _flatten_content(item.get("content"))
                            cat = classify_tool_error(text)
                            res["tool_results"][tuid] = cat
                            stripped_err = text.strip()
                            non_empty_lns = [ln for ln in stripped_err.splitlines() if ln.strip()]
                            is_exit1 = bool(EXIT_CODE_1_HEAD_RE.match(stripped_err))
                            is_bare_exit1 = is_exit1 and len(non_empty_lns) == 1
                            is_sib_cancel = bool(SIBLING_OR_PARALLEL_CANCEL_RE.search(stripped_err))
                            res["tool_error_flags"][tuid] = (is_exit1, is_bare_exit1, is_sib_cancel)
                            res["error_samples"].append((cat, text[:600]))
                        else:
                            res["tool_results"][tuid] = None
                    continue
                if obj.get("isCompactSummary"):
                    if turn_idx == 0:
                        saw_continuation_before_human = True
                    continue
                raw_flat = _flatten_content(content)
                if origin == "root" and (
                    "<command-name>/compact</command-name>" in raw_flat
                    or raw_flat.strip().startswith("/compact")
                ):
                    res["slash_compact_commands"] += 1
                if obj.get("isMeta") or is_subagent or obj.get("isSidechain"):
                    continue
                if obj.get("promptSource") == "system":
                    continue
                text = strip_ide_tags(raw_flat)
                if not text:
                    continue
                if text.startswith("This session is being continued"):
                    if turn_idx == 0:
                        saw_continuation_before_human = True
                    continue
                if text.startswith("[Request interrupted"):
                    res["interrupts"] += 1
                    continue
                if text.startswith(SYNTHETIC_USER_PREFIXES):
                    continue
                entry = str(obj.get("entrypoint") or "unknown")
                if entry.startswith("sdk-"):
                    res["sdk_prompts"] += 1
                    continue
                if turn_idx == 0 and saw_continuation_before_human:
                    turn_idx = 2
                else:
                    turn_idx += 1
                in_window = post_compact_budget > 0
                if in_window:
                    post_compact_budget -= 1
                uid = obj.get("uuid") or _stable_key(path_str + text)
                sid_str = str(sid or path.stem)
                ts_str = str(ts) if isinstance(ts, str) else ""
                res["human_turns"].append((uid, entry, in_window, text[:600], turn_idx, sid_str, ts_str))
    # Keep only a deterministic, bounded subset of error texts per category for samples.
    by_cat: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for cat, text in res["error_samples"]:
        by_cat[cat].append((_stable_key(text), text))
    res["error_samples"] = [
        (cat, t) for cat, lst in by_cat.items() for _, t in sorted(lst)[:3]
    ]
    return res


def _walk_files(root: Path, exts: set[str], required: bool, cutoff_ts: float | None = None) -> list[Path]:
    try:
        root_exists = root.exists()
        if root_exists:
            os.scandir(root).close()
    except PermissionError as exc:
        if required:
            raise SandboxBlockedError(f"Permission denied on {redact_text(str(root))}: {exc}") from exc
        return []
    if not root_exists:
        return []

    def _on_walk_err(err: OSError) -> None:
        if isinstance(err, PermissionError):
            raise SandboxBlockedError(f"Permission denied while walking {redact_text(str(root))}: {err}") from err

    out: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, onerror=_on_walk_err):
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", ".git", "__pycache__", ".venv"}]
        for fn in filenames:
            p = Path(dirpath) / fn
            if p.suffix.lower() in exts and not p.is_symlink():
                try:
                    st = p.stat()
                except PermissionError as exc:
                    raise SandboxBlockedError(f"Permission denied on {redact_text(str(p))}: {exc}") from exc
                except OSError:
                    continue
                if cutoff_ts is not None:
                    birth = getattr(st, "st_birthtime", st.st_mtime)
                    if birth > cutoff_ts:
                        continue
                out.append(p)
    return sorted(out)


def _classify_claude_transcript_path(p: Path, projects_root: Path) -> tuple[str, str]:
    """Return `(kind, parent_or_root_key)` where kind in {'root', 'task_subagent', 'wf_controller', 'wf_step'}."""
    try:
        parts = p.relative_to(projects_root).parts
    except ValueError:
        parts = p.parts
    kind, _ = _infer_claude_origin_from_parts(parts, p.name)
    if kind == "root":
        key = f"{parts[0]}/{p.stem}" if len(parts) >= 2 else p.stem
        return "root", key
    if "subagents" in parts:
        idx = parts.index("subagents")
        parent_key = "/".join(parts[:idx]) if idx > 0 else p.parent.name
    elif "workflows" in parts:
        idx = parts.index("workflows")
        parent_key = "/".join(parts[:idx]) if idx > 0 else p.parent.name
    else:
        parent_key = p.parent.name
    return kind, parent_key


def mine_claude(
    projects_root: Path,
    history_path: Path,
    workers: int = 0,
    cutoff_utc: str | None = None,
) -> dict[str, Any]:
    cutoff_ts = _parse_iso_ts(cutoff_utc)
    raw_files = _walk_files(projects_root, {".jsonl", ".json", ".md"}, required=True, cutoff_ts=cutoff_ts)
    files: list[Path] = []
    excluded_self_files = 0
    for p in raw_files:
        try:
            rel_str = p.relative_to(projects_root).as_posix()
        except ValueError:
            rel_str = p.name
        if _is_study_self_meta_g04(rel_str):
            excluded_self_files += 1
            continue
        files.append(p)
    jsonl = [p for p in files if p.suffix == ".jsonl"]
    ext_counts = Counter(p.suffix for p in files)
    total_bytes = 0
    for p in files:
        try:
            total_bytes += p.stat().st_size
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied on {redact_text(str(p))}: {exc}") from exc
        except OSError:
            pass
    project_dirs = set()
    root_keys: list[str] = []
    task_by_parent: Counter[str] = Counter()
    wf_controllers = wf_steps = task_sub_files = 0
    wf_parents: set[str] = set()
    path_origins: list[tuple[str, str | None, str]] = []
    for p in jsonl:
        try:
            project_dirs.add(p.relative_to(projects_root).parts[0])
        except (ValueError, IndexError):
            pass
        kind, key = _classify_claude_transcript_path(p, projects_root)
        if kind == "root":
            root_keys.append(key)
            orig = "root"
        elif kind == "task_subagent":
            task_sub_files += 1
            task_by_parent[key] += 1
            orig = "task_subagent"
        elif kind == "wf_controller":
            wf_controllers += 1
            wf_parents.add(key)
            orig = "workflow_dag"
        else:
            wf_steps += 1
            wf_parents.add(key)
            orig = "workflow_dag"
        path_origins.append((str(p), cutoff_utc, orig))

    results: list[dict[str, Any]] = []
    if workers == 1 or len(jsonl) < 8:
        results = [parse_claude_jsonl(item) for item in path_origins]
    else:
        with ProcessPoolExecutor(max_workers=workers or min(8, os.cpu_count() or 2)) as ex:
            results = list(ex.map(parse_claude_jsonl, path_origins, chunksize=8))

    tool_uses: dict[str, list[Any]] = {}
    tool_results: dict[str, str | None] = {}
    tool_error_flags: dict[str, tuple[bool, bool, bool]] = {}
    human: dict[str, tuple[str, bool, str, int, str, str]] = {}
    sdk_prompts = 0
    error_samples: dict[str, list[tuple[str, str]]] = defaultdict(list)
    sessions: set[str] = set()
    root_files = sub_files = 0
    root_compact_events: dict[str, tuple[str, str]] = {}
    task_sub_compact_events: dict[str, tuple[str, str]] = {}
    wf_dag_compact_events: dict[str, tuple[str, str]] = {}
    slash_compact_root_transcripts = 0
    root_sids_per_file: list[str] = []
    api_errors = interrupts = stop_hooks = bad_lines = events = 0
    first_ts: str | None = None
    last_ts: str | None = None
    blocked_files = 0
    for r in results:
        if r.get("blocked"):
            blocked_files += 1
            continue
        events += r["events"]
        bad_lines += r["bad_lines"]
        r_origin = r.get("origin") or ("task_subagent" if r["is_subagent"] else "root")
        if r_origin != "root":
            sub_files += 1
            for cuuid, cval in r.get("compact_events", {}).items():
                if r_origin == "task_subagent":
                    task_sub_compact_events.setdefault(cuuid, cval)
                else:
                    wf_dag_compact_events.setdefault(cuuid, cval)
        else:
            root_files += 1
            for cuuid, cval in r.get("compact_events", {}).items():
                root_compact_events.setdefault(cuuid, cval)
            slash_compact_root_transcripts += r.get("slash_compact_commands", 0)
            sids = sorted(r["session_ids"])
            root_sids_per_file.append(sids[0] if sids else Path(r["path"]).stem)
            sessions |= r["session_ids"]
        api_errors += r["api_errors"]
        interrupts += r["interrupts"]
        stop_hooks += r["stop_hooks"]
        for k, v in r["tool_uses"].items():
            tool_uses.setdefault(k, v)
        for k, v in r["tool_results"].items():
            if k not in tool_results or (tool_results[k] is None and v is not None):
                tool_results[k] = v
        for k, flg in r.get("tool_error_flags", {}).items():
            tool_error_flags.setdefault(k, flg)
        for item in r["human_turns"]:
            uid, entry, win, text, tidx, sid_s, ts_s = item
            if uid not in human:
                human[uid] = (entry, win, text, tidx, sid_s, ts_s)
            else:
                old_e, old_w, old_t, old_idx, old_sid, old_ts = human[uid]
                if tidx < old_idx:
                    human[uid] = (old_e, old_w or win, old_t, tidx, old_sid, old_ts or ts_s)
        sdk_prompts += r["sdk_prompts"]
        for cat, text in r["error_samples"]:
            error_samples[cat].append((_stable_key(text), text))
        if r["first_ts"] and (first_ts is None or r["first_ts"] < first_ts):
            first_ts = r["first_ts"]
        if r["last_ts"] and (last_ts is None or r["last_ts"] > last_ts):
            last_ts = r["last_ts"]
    if blocked_files > 0:
        raise SandboxBlockedError(
            f"{blocked_files} Claude transcript file(s) blocked by PermissionError (fail-closed exit=3)"
        )

    compactions_root = len(root_compact_events)
    compactions_root_auto = sum(1 for _, tr in root_compact_events.values() if tr == "auto")
    compactions_root_manual = sum(1 for _, tr in root_compact_events.values() if tr == "manual")
    compactions_root_unknown = sum(1 for _, tr in root_compact_events.values() if tr not in ("auto", "manual"))
    compactions_task_sub = len(task_sub_compact_events)
    compactions_wf_dag = len(wf_dag_compact_events)
    compactions_sub = compactions_task_sub + compactions_wf_dag
    comp_by_root_sid = Counter(sid_c for sid_c, _ in root_compact_events.values())
    distinct_root_sids_all = sorted(set(root_sids_per_file))
    compaction_per_root = [comp_by_root_sid.get(s, 0) for s in distinct_root_sids_all]

    # Reconcile turn_idx across multiple resumed root files sharing a sessionId:
    # if a sessionId has multiple distinct turns with tidx==1 across fragments, only the earliest is Turn 1.
    turns_by_sid: dict[str, list[tuple[str, int, str]]] = defaultdict(list)
    for uid, (_, _, _, tidx, sid_s, ts_s) in human.items():
        turns_by_sid[sid_s].append((ts_s, tidx, uid))
    effective_turn_idx: dict[str, int] = {}
    for sid_s, items_sid in turns_by_sid.items():
        ordered_sid = sorted(items_sid, key=lambda x: (x[0] == "", x[0], x[1], x[2]))
        first_uid = ordered_sid[0][2]
        first_file_tidx = ordered_sid[0][1]
        for rank_1based, (_, file_tidx, uid) in enumerate(ordered_sid, start=1):
            if uid == first_uid and first_file_tidx == 1:
                effective_turn_idx[uid] = 1
            else:
                effective_turn_idx[uid] = max(2, rank_1based, file_tidx)

    ORIGINS_3 = ("root", "task_subagent", "workflow_dag")
    tool_counts = Counter(v[0] for v in tool_uses.values())
    calls_by_origin_3 = Counter(
        (v[3] if isinstance(v[3], str) else ("task_subagent" if v[3] else "root"))
        for v in tool_uses.values()
    )
    err_by_tool: Counter[str] = Counter()
    err_by_cat: Counter[str] = Counter()
    results_by_tool: Counter[str] = Counter()
    inline_py_total = inline_py_err = heredoc_total = heredoc_err = 0
    inline_py_quote_err = heredoc_quote_err = 0
    origin_results: Counter[str] = Counter()
    origin_errors: Counter[str] = Counter()
    tmix_res: dict[str, Counter[str]] = {o: Counter() for o in ORIGINS_3}
    tmix_err: dict[str, Counter[str]] = {o: Counter() for o in ORIGINS_3}
    tmix_diag: dict[str, Counter[str]] = {o: Counter() for o in ORIGINS_3}
    for tid, cat in tool_results.items():
        meta = tool_uses.get(tid)
        name = meta[0] if meta else "?"
        results_by_tool[name] += 1
        is_err = int(cat is not None)
        if meta:
            raw_o = meta[3]
            orig3 = raw_o if isinstance(raw_o, str) and raw_o in ORIGINS_3 else ("task_subagent" if raw_o else "root")
            is_rg = bool(meta[4]) if len(meta) >= 5 else False
            origin_results[orig3] += 1
            origin_errors[orig3] += is_err
            if name == "Bash":
                tmix_res[orig3]["bash"] += 1
                tmix_err[orig3]["bash"] += is_err
            else:
                tmix_res[orig3]["non_bash"] += 1
                tmix_err[orig3]["non_bash"] += is_err
                if name in ("Read", "Edit", "Grep"):
                    tmix_res[orig3]["read_edit_grep"] += 1
                    tmix_err[orig3]["read_edit_grep"] += is_err
            if is_err:
                is_exit1, is_bare_exit1, is_sib = tool_error_flags.get(tid, (False, False, False))
                if is_sib:
                    tmix_diag[orig3]["sibling_or_parallel_cancelled"] += 1
                if name == "Bash" and is_rg and is_exit1:
                    tmix_diag[orig3]["rg_grep_exit1_total"] += 1
                    if is_bare_exit1:
                        tmix_diag[orig3]["rg_grep_bare_zero_match_exit1"] += 1
        if meta and name == "Bash":
            if meta[1]:
                inline_py_total += 1
                inline_py_err += is_err
                inline_py_quote_err += int(cat == "inline_quote_syntax_error")
            if meta[2]:
                heredoc_total += 1
                heredoc_err += is_err
                heredoc_quote_err += int(cat == "inline_quote_syntax_error")
        if cat is not None:
            err_by_tool[name] += 1
            err_by_cat[cat] += 1
    total_results = len(tool_results)
    total_errors = sum(err_by_cat.values())

    cat_counter: Counter[str] = Counter()
    cat_counter_post_t1: Counter[str] = Counter()
    steer_counter: Counter[str] = Counter()
    steer_counter_post_t1: Counter[str] = Counter()
    steer_counter_t1: Counter[str] = Counter()
    corrections = post_win = post_win_corr = 0
    corrections_t1 = corrections_post_t1 = 0
    post_win_post_t1 = post_win_corr_post_t1 = 0
    win_steer: Counter[str] = Counter()
    win_steer_post_t1: Counter[str] = Counter()
    samples_by_cat: dict[str, list[tuple[str, str]]] = defaultdict(list)
    # Templated batch prompts (same long prefix repeated >= 5 times) are automation, not humans.
    prefix_counts = Counter(text[:60] for _, _, text, *_ in human.values() if len(text) > 200)
    templated = {p for p, n in prefix_counts.items() if n >= 5}
    entry_counter: Counter[str] = Counter()
    templated_turns = 0
    kept = 0
    kept_t1 = 0
    kept_post_t1 = 0
    for uid, (entry, win, text, _raw_tidx, _sid_s, _ts_s) in human.items():
        if len(text) > 200 and text[:60] in templated:
            templated_turns += 1
            continue
        tidx = effective_turn_idx.get(uid, _raw_tidx)
        is_post_t1 = tidx >= 2
        kept += 1
        if is_post_t1:
            kept_post_t1 += 1
        else:
            kept_t1 += 1
        entry_counter[entry] += 1
        cats = classify_correction(text)
        steer = classify_steering(text)
        if win:
            post_win += 1
            if is_post_t1:
                post_win_post_t1 += 1
            for s in steer:
                win_steer[s] += 1
                if is_post_t1:
                    win_steer_post_t1[s] += 1
        for s in steer:
            steer_counter[s] += 1
            if is_post_t1:
                steer_counter_post_t1[s] += 1
                samples_by_cat["steer:" + s].append((_stable_key(text), text))
            else:
                steer_counter_t1[s] += 1
        if cats:
            corrections += 1
            post_win_corr += int(win)
            if is_post_t1:
                corrections_post_t1 += 1
                post_win_corr_post_t1 += int(win)
                for c in cats:
                    cat_counter[c] += 1
                    cat_counter_post_t1[c] += 1
                    samples_by_cat[c].append((_stable_key(text), text))
            else:
                corrections_t1 += 1
                for c in cats:
                    cat_counter[c] += 1
    n_human = kept
    outside = n_human - post_win
    outside_corr = corrections - post_win_corr
    outside_post_t1 = kept_post_t1 - post_win_post_t1
    outside_corr_post_t1 = corrections_post_t1 - post_win_corr_post_t1

    hist = mine_claude_history(history_path, cutoff_ts=cutoff_ts)

    def rate(a: int, b: int) -> float:
        return round(a / b, 4) if b else 0.0

    roots_with_compaction = sum(1 for c in compaction_per_root if c > 0)
    fanouts = sorted(task_by_parent.get(rk, 0) for rk in root_keys)
    n_roots = len(fanouts)
    zero_roots = sum(1 for x in fanouts if x == 0)
    top10_tasks = sum(sorted(fanouts, reverse=True)[:10])
    wf_total = wf_controllers + wf_steps
    root_err_rate = rate(origin_errors["root"], origin_results["root"])
    task_sub_err_rate = rate(origin_errors["task_subagent"], origin_results["task_subagent"])
    wf_err_rate = rate(origin_errors["workflow_dag"], origin_results["workflow_dag"])
    combined_non_root_res = origin_results["task_subagent"] + origin_results["workflow_dag"]
    combined_non_root_err = origin_errors["task_subagent"] + origin_errors["workflow_dag"]
    combined_non_root_rate = rate(combined_non_root_err, combined_non_root_res)
    task_sub_elev_pct = (
        round(100.0 * (task_sub_err_rate - root_err_rate) / root_err_rate, 1) if root_err_rate > 0 else 0.0
    )
    wf_elev_pct = round(100.0 * (wf_err_rate - root_err_rate) / root_err_rate, 1) if root_err_rate > 0 else 0.0
    legacy_combined_elev_pct = (
        round(100.0 * (combined_non_root_rate - root_err_rate) / root_err_rate, 1) if root_err_rate > 0 else 0.0
    )

    origin_3way_dict = {
        o: {
            "calls": calls_by_origin_3[o],
            "results": origin_results[o],
            "errors": origin_errors[o],
            "error_rate": rate(origin_errors[o], origin_results[o]),
        }
        for o in ORIGINS_3
    }
    tool_mix_stratified: dict[str, Any] = {}
    for o in ORIGINS_3:
        tot_o = origin_results[o]
        b_res = tmix_res[o]["bash"]
        b_err = tmix_err[o]["bash"]
        nb_res = tmix_res[o]["non_bash"]
        nb_err = tmix_err[o]["non_bash"]
        reg_res = tmix_res[o]["read_edit_grep"]
        reg_err = tmix_err[o]["read_edit_grep"]
        rg_e1 = tmix_diag[o]["rg_grep_exit1_total"]
        rg_bare = tmix_diag[o]["rg_grep_bare_zero_match_exit1"]
        sib_c = tmix_diag[o]["sibling_or_parallel_cancelled"]
        tool_mix_stratified[o] = {
            "total_results": tot_o,
            "total_errors": origin_errors[o],
            "total_error_rate": rate(origin_errors[o], tot_o),
            "bash_only": {
                "results": b_res,
                "errors": b_err,
                "error_rate": rate(b_err, b_res),
                "share_of_origin_results": rate(b_res, tot_o),
                "rg_grep_exit1_errors": rg_e1,
                "rg_grep_bare_zero_match_exit1": rg_bare,
                "error_rate_excl_rg_grep_exit1": rate(max(0, b_err - rg_e1), b_res),
            },
            "non_bash_all": {
                "results": nb_res,
                "errors": nb_err,
                "error_rate": rate(nb_err, nb_res),
                "share_of_origin_results": rate(nb_res, tot_o),
            },
            "read_edit_grep": {
                "results": reg_res,
                "errors": reg_err,
                "error_rate": rate(reg_err, reg_res),
                "share_of_origin_results": rate(reg_res, tot_o),
            },
            "sibling_or_parallel_cancelled_errors": sib_c,
            "total_error_rate_excl_rg_exit1_and_sibling_cancel": rate(
                max(0, origin_errors[o] - rg_e1 - sib_c),
                tot_o,
            ),
        }

    return {
        "source_status": "readable",
        "excluded_study_self_meta_g04_files": excluded_self_files,
        "files_total_jsonl_json_md": len(files),
        "files_by_ext": dict(sorted(ext_counts.items())),
        "total_mb": round(total_bytes / 1048576, 2),
        "project_dirs": len(project_dirs),
        "root_session_files": root_files,
        "subagent_transcript_files": sub_files,
        "subagent_to_root_ratio": rate(sub_files, root_files),
        "interactive_task_subagent_files": task_sub_files,
        "interactive_task_to_root_ratio": rate(task_sub_files, root_files),
        "workflow_engine_transcript_files": wf_total,
        "non_root_transcript_breakdown": {
            "non_root_transcript_files_total": sub_files,
            "interactive_task_subagent_files": task_sub_files,
            "interactive_task_to_root_ratio": rate(task_sub_files, root_files),
            "task_subagent_fanout_per_root": {
                "roots_total": n_roots,
                "roots_spawning_zero": zero_roots,
                "roots_spawning_zero_pct": round(100.0 * zero_roots / n_roots, 1) if n_roots else 0.0,
                "median": fanouts[int(n_roots * 0.50)] if n_roots else 0,
                "p75": fanouts[int(n_roots * 0.75)] if n_roots else 0,
                "p90": fanouts[int(n_roots * 0.90)] if n_roots else 0,
                "max": fanouts[-1] if n_roots else 0,
                "top10_roots_subagents": top10_tasks,
                "top10_roots_share_pct": round(100.0 * top10_tasks / task_sub_files, 1) if task_sub_files else 0.0,
            },
            "workflow_engine_files_total": wf_total,
            "workflow_controller_files": wf_controllers,
            "workflow_step_node_files": wf_steps,
            "workflow_parent_sessions": len(wf_parents),
        },
        "distinct_root_session_ids": len(sessions),
        "events_parsed": events,
        "malformed_lines": bad_lines,
        "blocked_files": blocked_files,
        "time_span_utc": [first_ts[:10] if first_ts else "N/A", last_ts[:10] if last_ts else "N/A"],
        "human_user_turns": n_human,
        "human_turn1_opening_prompts": kept_t1,
        "human_user_turns_post_t1": kept_post_t1,
        "human_correction_turns_post_t1": corrections_post_t1,
        "human_correction_ratio_post_t1": rate(corrections_post_t1, kept_post_t1),
        "re_review_demand_turns_post_t1": steer_counter_post_t1["re_review_demand"],
        "re_review_demand_ratio_post_t1": rate(steer_counter_post_t1["re_review_demand"], kept_post_t1),
        "human_turns_by_entrypoint": dict(entry_counter.most_common()),
        "excluded_sdk_automation_prompts": sdk_prompts,
        "excluded_templated_batch_prompts": templated_turns,
        "tool_calls_total": len(tool_uses),
        "tool_calls_by_name_top15": dict(tool_counts.most_common(15)),
        "tool_results_total": total_results,
        "tool_errors_total": total_errors,
        "tool_error_rate": rate(total_errors, total_results),
        "tool_errors_by_tool_top10": dict(err_by_tool.most_common(10)),
        "tool_error_rate_by_tool": {
            k: rate(err_by_tool[k], results_by_tool[k]) for k, _ in tool_counts.most_common(8) if results_by_tool[k]
        },
        "tool_errors_by_category": dict(err_by_cat.most_common()),
        "bash_inline_python_c": {"calls": inline_py_total, "errors": inline_py_err, "error_rate": rate(inline_py_err, inline_py_total)},
        "bash_heredoc": {"calls": heredoc_total, "errors": heredoc_err, "error_rate": rate(heredoc_err, heredoc_total)},
        "bash_invocation_error_decomposition": {
            "inline_python_c": {
                "calls": inline_py_total,
                "errors": inline_py_err,
                "error_rate": rate(inline_py_err, inline_py_total),
                "quote_syntax_errors": inline_py_quote_err,
                "quote_syntax_error_rate": rate(inline_py_quote_err, inline_py_total),
                "inner_runtime_or_exit_errors": inline_py_err - inline_py_quote_err,
                "inner_runtime_error_rate": rate(inline_py_err - inline_py_quote_err, inline_py_total),
            },
            "heredoc": {
                "calls": heredoc_total,
                "errors": heredoc_err,
                "error_rate": rate(heredoc_err, heredoc_total),
                "quote_syntax_errors": heredoc_quote_err,
                "quote_syntax_error_rate": rate(heredoc_quote_err, heredoc_total),
                "inner_runtime_or_exit_errors": heredoc_err - heredoc_quote_err,
                "inner_runtime_error_rate": rate(heredoc_err - heredoc_quote_err, heredoc_total),
            },
        },
        "bash_overall_error_rate": rate(err_by_tool["Bash"], results_by_tool["Bash"]),
        "tool_error_rate_by_origin_3way": origin_3way_dict,
        "tool_error_rate_by_origin": {
            "root": {
                "results": origin_results["root"],
                "errors": origin_errors["root"],
                "error_rate": root_err_rate,
            },
            "task_subagent": {
                "results": origin_results["task_subagent"],
                "errors": origin_errors["task_subagent"],
                "error_rate": task_sub_err_rate,
            },
            "workflow_dag": {
                "results": origin_results["workflow_dag"],
                "errors": origin_errors["workflow_dag"],
                "error_rate": wf_err_rate,
            },
            "subagent": {
                "results": origin_results["task_subagent"],
                "errors": origin_errors["task_subagent"],
                "error_rate": task_sub_err_rate,
                "alias_for": "task_subagent",
            },
        },
        "legacy_combined_non_root_tool_error_rate": {
            "results": combined_non_root_res,
            "errors": combined_non_root_err,
            "error_rate": combined_non_root_rate,
            "vs_root_elevation_pct": legacy_combined_elev_pct,
        },
        "tool_error_rate_stratified_by_tool_mix": tool_mix_stratified,
        "task_subagent_vs_root_error_elevation_pct": task_sub_elev_pct,
        "workflow_dag_vs_root_error_elevation_pct": wf_elev_pct,
        "subagent_vs_root_error_elevation_pct": task_sub_elev_pct,
        "tool_calls_by_origin": {o: calls_by_origin_3[o] for o in ORIGINS_3 if calls_by_origin_3[o] or o in ORIGINS_3},
        "compaction": {
            "compact_boundaries_root": compactions_root,
            "compact_boundaries_root_auto": compactions_root_auto,
            "compact_boundaries_root_manual": compactions_root_manual,
            "compact_boundaries_root_unknown_trigger": compactions_root_unknown,
            "slash_compact_commands_in_root_transcripts": slash_compact_root_transcripts,
            "compact_boundaries_task_subagent": compactions_task_sub,
            "compact_boundaries_workflow_dag": compactions_wf_dag,
            "compact_boundaries_subagent": compactions_sub,
            "root_sessions_with_compaction": roots_with_compaction,
            "root_sessions_with_compaction_ratio": rate(roots_with_compaction, root_files),
            "max_compactions_single_session": max(compaction_per_root) if compaction_per_root else 0,
            "sessions_with_ge_5_compactions": sum(1 for c in compaction_per_root if c >= 5),
        },
        "api_errors": api_errors,
        "user_interrupts": interrupts,
        "stop_hook_summaries": stop_hooks,
        "human_corrections": {
            "post_t1_human_turns": kept_post_t1,
            "human_correction_turns_post_t1": corrections_post_t1,
            "correction_ratio_post_t1": rate(corrections_post_t1, kept_post_t1),
            "by_category_post_t1": dict(cat_counter_post_t1.most_common()),
            "turn1_opening_turns_excluded": kept_t1,
            "turn1_opening_correction_hits_excluded": corrections_t1,
            "post_compaction_window_turns_post_t1": post_win_post_t1,
            "post_compaction_correction_ratio_post_t1": rate(post_win_corr_post_t1, post_win_post_t1),
            "baseline_correction_ratio_outside_window_post_t1": rate(outside_corr_post_t1, outside_post_t1),
            "turns_with_correction_signal": corrections,
            "correction_ratio": rate(corrections, n_human),
            "by_category": dict(cat_counter.most_common()),
            "post_compaction_window_turns": post_win,
            "post_compaction_correction_ratio": rate(post_win_corr, post_win),
            "baseline_correction_ratio_outside_window": rate(outside_corr, outside),
            "window_definition": "first 3 human turns after each compact_boundary in a root session",
        },
        "human_steering": {
            "post_t1_human_turns": kept_post_t1,
            "turn1_opening_turns_excluded": kept_t1,
            "re_review_demand_turns_post_t1": steer_counter_post_t1["re_review_demand"],
            "re_review_demand_ratio_post_t1": rate(steer_counter_post_t1["re_review_demand"], kept_post_t1),
            "turn1_re_review_opening_prompt_hits_excluded": steer_counter_t1["re_review_demand"],
            "by_category_post_t1": dict(steer_counter_post_t1.most_common()),
            "ratio_by_category_post_t1": {k: rate(v, kept_post_t1) for k, v in steer_counter_post_t1.most_common()},
            "post_compaction_ratio_by_category_post_t1": {
                k: rate(win_steer_post_t1[k], post_win_post_t1) for k in steer_counter_post_t1
            },
            "baseline_ratio_outside_window_by_category_post_t1": {
                k: rate(steer_counter_post_t1[k] - win_steer_post_t1[k], outside_post_t1)
                for k in steer_counter_post_t1
            },
            "by_category": dict(steer_counter.most_common()),
            "ratio_by_category": {k: rate(v, n_human) for k, v in steer_counter.most_common()},
            "post_compaction_ratio_by_category": {k: rate(win_steer[k], post_win) for k in steer_counter},
            "baseline_ratio_outside_window_by_category": {
                k: rate(steer_counter[k] - win_steer[k], outside) for k in steer_counter
            },
        },
        "history": hist,
        "_samples": {
            "tool_errors": {k: [t for _, t in sorted(v)[:8]] for k, v in error_samples.items()},
            "corrections": {k: [t for _, t in sorted(v)[:16]] for k, v in samples_by_cat.items()},
        },
    }


def mine_claude_history(history_path: Path, cutoff_ts: float | None = None) -> dict[str, Any]:
    try:
        if not history_path.exists():
            return {"status": "missing"}
        lines = history_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(history_path))}: {exc}") from exc
    rows = []
    excluded_self = 0
    for ln in lines:
        try:
            obj = json.loads(ln)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            if cutoff_ts is not None and isinstance(obj.get("timestamp"), (int, float)):
                if float(obj["timestamp"]) / 1000.0 > cutoff_ts:
                    continue
            if _is_study_self_meta_g04(str(obj.get("project") or "")):
                excluded_self += 1
                continue
            rows.append(obj)
    slash = Counter()
    steer: Counter[str] = Counter()
    corr = 0
    cats: Counter[str] = Counter()
    pasted = 0
    for r in rows:
        disp = str(r.get("display", "")).strip()
        if re.match(r"^/[A-Za-z][\w:-]*(?:\s|$)", disp):
            slash[disp.split()[0][:24]] += 1
            continue
        if r.get("pastedContents"):
            pasted += 1
        c = classify_correction(disp)
        steer.update(classify_steering(disp))
        if c:
            corr += 1
            cats.update(c)
    prompts = len(rows) - sum(slash.values())
    return {
        "status": "readable",
        "excluded_study_self_meta_g04_rows": excluded_self,
        "prompt_rows": len(rows),
        "distinct_sessions": len({r.get("sessionId") for r in rows if r.get("sessionId")}),
        "distinct_projects": len({r.get("project") for r in rows if r.get("project")}),
        "slash_commands_top10": dict(slash.most_common(10)),
        "non_slash_prompts": prompts,
        "prompts_with_pasted_content": pasted,
        "correction_prompts": corr,
        "correction_ratio": round(corr / prompts, 4) if prompts else 0.0,
        "correction_by_category": dict(cats.most_common()),
        "steering_by_category": dict(steer.most_common()),
    }


# --------------------------------------------------------------------------------------
# Meta-G01 governance ledger
# --------------------------------------------------------------------------------------
_FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)


def _parse_frontmatter(text: str) -> dict[str, Any]:
    m = _FM_RE.match(text.replace("\r\n", "\n"))
    if not m:
        return {}
    out: dict[str, Any] = {}
    for ln in m.group(1).splitlines():
        if ":" not in ln:
            continue
        k, v = ln.split(":", 1)
        v = v.strip()
        if v.startswith("[") and v.endswith("]"):
            out[k.strip()] = [x.strip() for x in v[1:-1].split(",") if x.strip()]
        else:
            out[k.strip()] = v
    return out


def mine_meta_g01_ledger(mp_root: Path, cutoff_utc: str | None = None) -> dict[str, Any]:
    cutoff_ts = _parse_iso_ts(cutoff_utc)
    cutoff_utc_str = (
        datetime.fromtimestamp(cutoff_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        if cutoff_ts is not None
        else None
    )
    try:
        if not mp_root.exists():
            return {"source_status": "missing"}
        ledger_path = mp_root / "ledger.tsv"
        with ledger_path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
            all_rows = list(csv.DictReader(fh, delimiter="\t"))
        if cutoff_utc_str is not None:
            rows = [r for r in all_rows if not r.get("ts") or str(r.get("ts", ""))[:19] <= cutoff_utc_str]
        else:
            rows = all_rows
        ledger_bytes = ledger_path.stat().st_size
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(mp_root))}: {exc}") from exc
    except FileNotFoundError:
        return {"source_status": "missing_ledger"}

    rules: dict[str, dict[str, Any]] = {}
    rule_texts: dict[str, str] = {}
    rules_dir = mp_root / "rules"
    all_rule_files = sorted(rules_dir.glob("*.md")) if rules_dir.exists() else []
    if cutoff_ts is not None:
        rule_files = [
            rf for rf in all_rule_files
            if getattr(rf.stat(), "st_birthtime", rf.stat().st_mtime) <= cutoff_ts
        ]
    else:
        rule_files = all_rule_files
    for rf in rule_files:
        try:
            txt = rf.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied on {redact_text(str(rf))}: {exc}") from exc
        except OSError:
            continue
        fm = _parse_frontmatter(txt)
        rid = str(fm.get("id") or rf.name.split("-")[0])
        gates = fm.get("gate", [])
        if isinstance(gates, str):
            gates = [gates]
        rules[rid] = {
            "gates": gates,
            "status": fm.get("status", "unknown"),
            "severity": fm.get("severity", "unknown"),
            "scope": fm.get("scope", "unknown"),
        }
        rule_texts[rid] = txt

    kinds = Counter(r.get("kind", "") for r in rows)
    triggers = Counter(r.get("trigger", "") for r in rows)
    recur_by_rule = Counter(r.get("rule_id") for r in rows if r.get("kind") == "recur" and r.get("rule_id") not in ("", "-"))
    events_by_gate: Counter[str] = Counter()
    unmapped_events = 0
    for r in rows:
        rid = r.get("rule_id", "")
        if rid in rules and rules[rid]["gates"]:
            for g in rules[rid]["gates"]:
                events_by_gate[g] += 1
        else:
            unmapped_events += 1
    status_counts = Counter(v["status"] for v in rules.values())
    sev_counts = Counter(v["severity"] for v in rules.values())
    gate_rule_counts: Counter[str] = Counter()
    for v in rules.values():
        for g in v["gates"]:
            gate_rule_counts[g] += 1
    recurring_rules = [rid for rid, c in recur_by_rule.items() if c >= 2]
    mech_candidates = [rid for rid, c in recur_by_rule.items() if c >= 3 and rules.get(rid, {}).get("status") != "mechanized"]
    high_sev = [rid for rid, v in rules.items() if v["severity"] == "high"]
    high_verified = [rid for rid in high_sev if rules[rid]["status"] in ("verified", "mechanized")]
    ts_vals = sorted(r.get("ts", "") for r in rows if r.get("ts"))
    months = Counter(t[:7] for t in ts_vals)
    projects = Counter(Path(r.get("project", "") or "-").name for r in rows)
    user_corr_by_gate: Counter[str] = Counter()
    for r in rows:
        if r.get("trigger") == "user-correction":
            rid = r.get("rule_id", "")
            for g in rules.get(rid, {}).get("gates", ["unmapped"]):
                user_corr_by_gate[g] += 1

    # Evidence of compliance ceiling: digest notice generated but marked unsent.
    notice_unsent = False
    ckpt = mp_root / "checkpoints.md"
    try:
        if ckpt.exists():
            notice_unsent = "未发送" in ckpt.read_text(encoding="utf-8", errors="replace")
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(ckpt))}: {exc}") from exc
    except OSError:
        pass
    reports_dir = mp_root / "docs" / "reports"
    report_files = sorted(p.name for p in reports_dir.glob("*") if p.is_file()) if reports_dir.exists() else []
    pure_skill_decision = any("pure-skill-decision" in n for n in report_files)

    top_recur = recur_by_rule.most_common(10)
    return {
        "source_status": "readable",
        "ledger_rows": len(rows),
        "ledger_kb": round(ledger_bytes / 1024, 1),
        "ledger_time_span": [ts_vals[0][:10] if ts_vals else "N/A", ts_vals[-1][:10] if ts_vals else "N/A"],
        "events_by_month": dict(sorted(months.items())),
        "events_by_kind": dict(kinds.most_common()),
        "events_by_trigger": dict(triggers.most_common()),
        "distinct_projects": len(projects),
        "rule_files": len(rule_files),
        "rules_by_status": dict(status_counts.most_common()),
        "rules_by_severity": dict(sev_counts.most_common()),
        "rules_by_gate": {g: gate_rule_counts.get(g, 0) for g in MP_GATES},
        "events_by_gate": {g: events_by_gate.get(g, 0) for g in MP_GATES},
        "events_unmapped_to_rule": unmapped_events,
        "user_correction_events_by_gate": dict(user_corr_by_gate.most_common()),
        "recur_events": kinds.get("recur", 0),
        "recur_share_of_events": round(kinds.get("recur", 0) / len(rows), 4) if rows else 0.0,
        "rules_with_recurrence": len(recur_by_rule),
        "rules_recur_ge_2": len(recurring_rules),
        "rules_recur_ge_2_share_of_rules": round(len(recurring_rules) / len(rules), 4) if rules else 0.0,
        "mechanization_candidates_recur_ge_3_not_mechanized": len(mech_candidates),
        "top_recurring_rules": {rid: c for rid, c in top_recur},
        "high_severity_rules": len(high_sev),
        "high_severity_promoted_verified_or_mechanized": len(high_verified),
        "draft_vs_promoted": {
            "draft": status_counts.get("draft", 0),
            "verified": status_counts.get("verified", 0),
            "mechanized": status_counts.get("mechanized", 0),
            "retired": status_counts.get("retired", 0),
        },
        "compliance_ceiling_evidence": {
            "startup_notice_generated_but_unsent": notice_unsent,
            "pure_skill_decision_report_present": pure_skill_decision,
            "report_files": len(report_files),
        },
        "_samples": {
            "top_rule_text": rule_texts.get(top_recur[0][0], "") if top_recur else "",
            "top_rule_id": top_recur[0][0] if top_recur else "",
            "top_rule_meta": rules.get(top_recur[0][0], {}) if top_recur else {},
            "user_correction_summaries": [
                r.get("summary", "") for r in rows if r.get("trigger") == "user-correction"
            ][:6],
        },
    }


# --------------------------------------------------------------------------------------
# Cursor
# --------------------------------------------------------------------------------------
def _ro_connect(p: Path) -> sqlite3.Connection:
    uri = f"file:{p.as_posix()}?mode=ro"
    return sqlite3.connect(uri, uri=True, timeout=5)


def _table_exists(con: sqlite3.Connection, name: str) -> bool:
    return con.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


def _table_columns(con: sqlite3.Connection, name: str) -> set[str]:
    return {str(r[1]) for r in con.execute(f"PRAGMA table_info({name})").fetchall()}


def _parse_any_ts_sec(val: Any) -> float | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        if val <= 0:
            return None
        return float(val) / 1000.0 if val > 1e11 else float(val)
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return None
        if s.isdigit():
            return _parse_any_ts_sec(int(s))
        try:
            return _parse_iso_ts(s)
        except ValueError:
            return None
    return None


def _fmt_utc_date(ts_sec: float | None) -> str:
    if ts_sec is None or ts_sec <= 0:
        return "N/A"
    return datetime.fromtimestamp(ts_sec, tz=timezone.utc).strftime("%Y-%m-%d")


def mine_cursor_global_state(db: Path, cutoff_ts: float | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"status": "missing"}
    try:
        if not db.exists():
            return out
        con = _ro_connect(db)
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(db))}: {exc}") from exc
    except sqlite3.Error as exc:
        if "permission" in str(exc).lower() or "access" in str(exc).lower():
            raise SandboxBlockedError(f"SQLite permission denied on {redact_text(str(db))}: {exc}") from exc
        return {"status": f"sqlite_error:{type(exc).__name__}"}
    try:
        out = {"status": "readable"}
        cutoff_ms = int(cutoff_ts * 1000) if cutoff_ts is not None else None
        excluded_composers: set[str] = set()
        conv_ts_secs: list[float] = []
        if _table_exists(con, "cursorDiskKV"):
            pref = con.execute(
                "SELECT substr(key,1,instr(key||':',':')-1) p, count(*) FROM cursorDiskKV GROUP BY p ORDER BY 2 DESC LIMIT 12"
            ).fetchall()
            out["kv_key_prefixes_top12"] = {str(p): c for p, c in pref}

            comp_raw = con.execute(
                "SELECT key, json_extract(value,'$.unifiedMode'), json_extract(value,'$.isAgentic'),"
                " json_array_length(json_extract(value,'$.fullConversationHeadersOnly')), json_extract(value,'$.createdAt')"
                " FROM cursorDiskKV WHERE key LIKE 'composerData:%' AND json_valid(value)"
            ).fetchall()
            comp_kept = []
            for key_c, umode, is_ag, clen, c_at in comp_raw:
                cid = str(key_c).split(":", 1)[1] if ":" in str(key_c) else str(key_c)
                c_sec = _parse_any_ts_sec(c_at)
                if cutoff_ts is not None and c_sec is not None and c_sec > cutoff_ts:
                    excluded_composers.add(cid)
                    continue
                if c_sec is not None:
                    conv_ts_secs.append(c_sec)
                comp_kept.append((umode, is_ag, clen, c_sec))

            bubble_type: Counter[str] = Counter()
            tool_status: Counter[str] = Counter()
            tool_name: Counter[str] = Counter()
            tool_err_by_name: Counter[str] = Counter()
            user_decision: Counter[str] = Counter()
            user_texts: list[str] = []
            bubble_ts_secs: list[float] = []
            cur = con.execute(
                "SELECT key, json_extract(value,'$.type'), json_extract(value,'$.toolFormerData.name'),"
                " json_extract(value,'$.toolFormerData.status'), json_extract(value,'$.toolFormerData.userDecision'),"
                " json_extract(value,'$.createdAt'),"
                " CASE WHEN json_extract(value,'$.type')=1 THEN substr(json_extract(value,'$.text'),1,600) END"
                " FROM cursorDiskKV WHERE key LIKE 'bubbleId:%' AND json_valid(value)"
            )
            for bkey, btype, tname, tstatus, decision, b_created, text in cur:
                parts_b = str(bkey).split(":")
                if cutoff_ts is not None and len(parts_b) >= 2 and parts_b[1] in excluded_composers:
                    continue
                b_sec = _parse_any_ts_sec(b_created)
                if cutoff_ts is not None and b_sec is not None and b_sec > cutoff_ts:
                    continue
                if b_sec is not None:
                    bubble_ts_secs.append(b_sec)
                    conv_ts_secs.append(b_sec)
                bubble_type[{1: "user", 2: "assistant"}.get(btype, str(btype))] += 1
                if tname:
                    tstatus_s = str(tstatus)
                    tool_name[tname] += 1
                    tool_status[tstatus_s] += 1
                    if tstatus_s != "completed":
                        tool_err_by_name[tname] += 1
                if decision:
                    user_decision[str(decision)] += 1
                if btype == 1 and text:
                    user_texts.append(text)
            corr_cats: Counter[str] = Counter()
            steer_cats: Counter[str] = Counter()
            corr_n = 0
            corr_samples: dict[str, list[tuple[str, str]]] = defaultdict(list)
            for t in user_texts:
                steer_cats.update(classify_steering(t))
                cats = classify_correction(t)
                if cats:
                    corr_n += 1
                    corr_cats.update(cats)
                    for c in cats:
                        corr_samples[c].append((_stable_key(t), t))
            n_tools = sum(tool_status.values())
            n_completed = tool_status.get("completed", 0)
            n_non_completed = n_tools - n_completed
            n_fail_excl_loading = sum(
                v for k, v in tool_status.items() if k in ("error", "cancelled", "rejected", "aborted")
            )
            accepted = user_decision.get("accepted", 0)
            rejected = user_decision.get("rejected", 0)
            cancelled = tool_status.get("cancelled", 0)
            loading = tool_status.get("loading", 0)
            prompted_total = accepted + rejected
            eff_decision_denom = accepted + rejected + cancelled

            # Query codeBlockPartialInlineDiffFates (in cursorDiskKV, falling back to ItemTable if present).
            fates_rows = con.execute(
                "SELECT key, value FROM cursorDiskKV WHERE key LIKE 'codeBlockPartialInlineDiffFates:%'"
            ).fetchall()
            if not fates_rows and _table_exists(con, "ItemTable"):
                fates_rows = con.execute(
                    "SELECT key, value FROM ItemTable WHERE key LIKE 'codeBlockPartialInlineDiffFates:%'"
                ).fetchall()
            f_rec_total = 0
            f_rec_outcomes: Counter[str] = Counter()
            f_hunks: Counter[str] = Counter()
            f_added_lines: Counter[str] = Counter()
            f_removed_lines: Counter[str] = Counter()
            for fkey, fval in fates_rows:
                fparts = str(fkey).split(":")
                if cutoff_ts is not None and len(fparts) >= 2 and fparts[1] in excluded_composers:
                    continue
                raw_s = fval.decode("utf-8", "replace") if isinstance(fval, bytes) else str(fval)
                try:
                    fobj = json.loads(raw_s)
                except (json.JSONDecodeError, TypeError):
                    continue
                if not isinstance(fobj, dict):
                    continue
                flist = fobj.get("fates")
                if not isinstance(flist, list):
                    continue
                f_rec_total += 1
                if not flist:
                    f_rec_outcomes["empty"] += 1
                    continue
                seen_f: set[str] = set()
                for item in flist:
                    if not isinstance(item, dict):
                        continue
                    fate_s = str(item.get("fate") or "unknown")
                    seen_f.add(fate_s)
                    f_hunks[fate_s] += 1
                    f_added_lines[fate_s] += len(item.get("addedLines") or [])
                    f_removed_lines[fate_s] += len(item.get("removedLines") or [])
                if seen_f == {"accepted"}:
                    f_rec_outcomes["all_accepted"] += 1
                elif seen_f == {"rejected"}:
                    f_rec_outcomes["all_rejected"] += 1
                elif seen_f:
                    f_rec_outcomes["mixed_partial"] += 1
                else:
                    f_rec_outcomes["empty"] += 1
            f_hunks_total = sum(f_hunks.values())
            f_hunks_acc = f_hunks.get("accepted", 0)
            f_hunks_rej = f_hunks.get("rejected", 0)
            f_rec_with_rej = f_rec_outcomes["all_rejected"] + f_rec_outcomes["mixed_partial"]

            out["bubbles"] = dict(bubble_type)
            if bubble_ts_secs:
                bubble_ts_secs.sort()
                out["bubble_created_span_utc"] = [_fmt_utc_date(bubble_ts_secs[0]), _fmt_utc_date(bubble_ts_secs[-1])]
            out["tool_calls_total"] = n_tools
            out["tool_calls_by_name_top12"] = dict(tool_name.most_common(12))
            out["tool_status"] = dict(tool_status.most_common())
            n_error_only = tool_status.get("error", 0) + tool_status.get("rejected", 0) + tool_status.get("aborted", 0)
            out["tool_error_only_count"] = n_error_only
            out["tool_error_only_rate"] = round(n_error_only / n_tools, 4) if n_tools else 0.0
            out["tool_cancelled_count"] = cancelled
            out["tool_cancelled_rate"] = round(cancelled / n_tools, 4) if n_tools else 0.0
            out["tool_orphaned_loading_count"] = loading
            out["tool_loading_abandoned_rate"] = round(loading / n_tools, 4) if n_tools else 0.0
            out["tool_non_completed_count"] = n_non_completed
            out["tool_non_completed_total_rate"] = round(n_non_completed / n_tools, 4) if n_tools else 0.0
            out["tool_non_completed_rate"] = round(n_non_completed / n_tools, 4) if n_tools else 0.0
            out["tool_non_completed_rate_excl_loading"] = round(n_fail_excl_loading / n_tools, 4) if n_tools else 0.0
            out["tool_non_completed_by_name_top8"] = dict(tool_err_by_name.most_common(8))
            out["tool_user_decisions"] = dict(user_decision.most_common())
            out["explicit_popup_prompted_calls"] = prompted_total
            out["explicit_popup_prompted_share"] = round(prompted_total / n_tools, 4) if n_tools else 0.0
            out["explicit_popup_accept_rate"] = round(accepted / prompted_total, 4) if prompted_total else 0.0
            out["explicit_popup_reject_rate"] = round(rejected / prompted_total, 4) if prompted_total else 0.0
            out["effective_decision_denominator_incl_cancelled"] = eff_decision_denom
            out["effective_decision_accept_rate_incl_cancelled"] = (
                round(accepted / eff_decision_denom, 4) if eff_decision_denom else 0.0
            )
            out["effective_decision_non_accept_rate_incl_cancelled"] = (
                round((rejected + cancelled) / eff_decision_denom, 4) if eff_decision_denom else 0.0
            )
            out["codeBlockPartialInlineDiffFates"] = {
                "records_total": f_rec_total,
                "records_by_outcome": {
                    "all_accepted": f_rec_outcomes["all_accepted"],
                    "all_rejected": f_rec_outcomes["all_rejected"],
                    "mixed_partial": f_rec_outcomes["mixed_partial"],
                    "empty": f_rec_outcomes["empty"],
                },
                "records_with_any_rejection": f_rec_with_rej,
                "record_full_accept_rate": round(f_rec_outcomes["all_accepted"] / f_rec_total, 4) if f_rec_total else 0.0,
                "hunks_total": f_hunks_total,
                "hunks_by_fate": dict(f_hunks.most_common()),
                "hunk_accept_rate": round(f_hunks_acc / f_hunks_total, 4) if f_hunks_total else 0.0,
                "hunk_reject_rate": round(f_hunks_rej / f_hunks_total, 4) if f_hunks_total else 0.0,
                "added_lines_by_fate": dict(f_added_lines.most_common()),
                "removed_lines_by_fate": dict(f_removed_lines.most_common()),
            }
            out["user_bubbles_with_text"] = len(user_texts)
            out["user_correction_turns"] = corr_n
            out["user_correction_ratio"] = round(corr_n / len(user_texts), 4) if user_texts else 0.0
            out["user_correction_by_category"] = dict(corr_cats.most_common())
            out["user_steering_by_category"] = dict(steer_cats.most_common())
            out["_samples"] = {k: [t for _, t in sorted(v)[:12]] for k, v in corr_samples.items()}

            modes = Counter(str(m) for m, _, _, _ in comp_kept)
            lens = [n for _, _, n, _ in comp_kept if isinstance(n, int) and n > 0]
            created = sorted(c for *_, c in comp_kept if isinstance(c, (int, float)) and c > 0)
            out["composers"] = {
                "total": len(comp_kept),
                "non_empty": len(lens),
                "by_unified_mode": dict(modes.most_common()),
                "median_bubbles_per_non_empty_composer": sorted(lens)[len(lens) // 2] if lens else 0,
                "max_bubbles_single_composer": max(lens) if lens else 0,
                "created_span_utc": [
                    _fmt_utc_date(created[0]) if created else "N/A",
                    _fmt_utc_date(created[-1]) if created else "N/A",
                ],
            }
        if _table_exists(con, "composerHeaders"):
            ch_cols = _table_columns(con, "composerHeaders")
            if cutoff_ms is not None and "createdAt" in ch_cols:
                hdr = con.execute(
                    "SELECT count(*), sum(isSubagent), sum(isArchived),"
                    " sum(json_extract(value,'$.totalLinesAdded')), sum(json_extract(value,'$.totalLinesRemoved'))"
                    " FROM composerHeaders WHERE COALESCE(createdAt, json_extract(value,'$.createdAt'), 0) <= ?",
                    (cutoff_ms,),
                ).fetchone()
            elif cutoff_ms is not None:
                hdr = con.execute(
                    "SELECT count(*), sum(isSubagent), sum(isArchived),"
                    " sum(json_extract(value,'$.totalLinesAdded')), sum(json_extract(value,'$.totalLinesRemoved'))"
                    " FROM composerHeaders WHERE COALESCE(json_extract(value,'$.createdAt'), 0) <= ?",
                    (cutoff_ms,),
                ).fetchone()
            else:
                hdr = con.execute(
                    "SELECT count(*), sum(isSubagent), sum(isArchived),"
                    " sum(json_extract(value,'$.totalLinesAdded')), sum(json_extract(value,'$.totalLinesRemoved'))"
                    " FROM composerHeaders"
                ).fetchone()
            out["composer_headers"] = {
                "total": hdr[0] or 0,
                "subagent": hdr[1] or 0,
                "archived": hdr[2] or 0,
                "lines_added": hdr[3] or 0,
                "lines_removed": hdr[4] or 0,
            }
        if conv_ts_secs:
            conv_ts_secs.sort()
            out["earliest_conversation_date"] = _fmt_utc_date(conv_ts_secs[0])
            out["latest_conversation_date"] = _fmt_utc_date(conv_ts_secs[-1])
    except sqlite3.Error as exc:
        out["error"] = type(exc).__name__
    finally:
        con.close()
    return out


def mine_cursor_conversation_search(db: Path, cutoff_ts: float | None = None) -> dict[str, Any]:
    try:
        if not db.exists():
            return {"status": "missing"}
        con = _ro_connect(db)
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(db))}: {exc}") from exc
    try:
        cols = _table_columns(con, "conversations") if _table_exists(con, "conversations") else set()
        cutoff_ms = int(cutoff_ts * 1000) if cutoff_ts is not None else None
        if "updated_at" in cols:
            if cutoff_ms is not None:
                rows = con.execute(
                    "SELECT source, scope, is_archived, updated_at FROM conversations WHERE COALESCE(updated_at, 0) <= ?",
                    (cutoff_ms,),
                ).fetchall()
            else:
                rows = con.execute("SELECT source, scope, is_archived, updated_at FROM conversations").fetchall()
            ts_secs = sorted(s for r in rows if (s := _parse_any_ts_sec(r[3])) is not None)
            span = [_fmt_utc_date(ts_secs[0]), _fmt_utc_date(ts_secs[-1])] if ts_secs else ["N/A", "N/A"]
            return {
                "status": "readable",
                "conversations": len(rows),
                "by_source": dict(Counter(str(r[0]) for r in rows).most_common()),
                "archived": sum(1 for r in rows if r[2]),
                "updated_span_utc": span,
            }
        rows = con.execute("SELECT source, scope, is_archived FROM conversations").fetchall()
        return {
            "status": "readable",
            "conversations": len(rows),
            "by_source": dict(Counter(str(r[0]) for r in rows).most_common()),
            "archived": sum(1 for r in rows if r[2]),
        }
    except sqlite3.Error as exc:
        return {"status": f"sqlite_error:{type(exc).__name__}"}
    finally:
        con.close()


def mine_cursor_ai_tracking(db: Path, cutoff_ts: float | None = None) -> dict[str, Any]:
    try:
        if not db.exists():
            return {"status": "missing"}
        con = _ro_connect(db)
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(db))}: {exc}") from exc
    try:
        if not _table_exists(con, "scored_commits"):
            return {"status": "no_scored_commits"}
        cols = _table_columns(con, "scored_commits")
        blank_expr = "sum(blankLinesAdded)" if "blankLinesAdded" in cols else "0"
        cutoff_ms = int(cutoff_ts * 1000) if cutoff_ts is not None else None
        if cutoff_ms is not None and "scoredAt" in cols:
            r = con.execute(
                f"SELECT count(*), sum(linesAdded), sum(linesDeleted), sum(composerLinesAdded), sum(tabLinesAdded),"
                f" sum(humanLinesAdded), avg(v2AiPercentage), count(v2AiPercentage), {blank_expr}"
                f" FROM scored_commits WHERE scoredAt IS NULL OR scoredAt <= ?",
                (cutoff_ms,),
            ).fetchone()
        else:
            r = con.execute(
                f"SELECT count(*), sum(linesAdded), sum(linesDeleted), sum(composerLinesAdded), sum(tabLinesAdded),"
                f" sum(humanLinesAdded), avg(v2AiPercentage), count(v2AiPercentage), {blank_expr}"
                f" FROM scored_commits"
            ).fetchone()
        n_commits = r[0] or 0
        added = r[1] or 0
        deleted = r[2] or 0
        comp_added = r[3] or 0
        tab_added = r[4] or 0
        human_added = r[5] or 0
        mean_v2 = round(float(r[6]), 2) if r[6] is not None else None
        n_v2_scored = r[7] or 0
        blank_added = r[8] or 0
        ai_added = comp_added + tab_added
        attributed_added = ai_added + human_added
        unattributed_added = max(0, added - attributed_added)
        unattributed_non_blank = max(0, unattributed_added - blank_added)
        return {
            "status": "readable",
            "scored_commits": n_commits,
            "commits_with_v2_ai_percentage": n_v2_scored,
            "commits_without_v2_ai_percentage": max(0, n_commits - n_v2_scored),
            "lines_added": added,
            "lines_deleted": deleted,
            "composer_lines_added": comp_added,
            "tab_lines_added": tab_added,
            "ai_lines_added_total": ai_added,
            "human_lines_added": human_added,
            "attributed_lines_added": attributed_added,
            "unattributed_lines_added": unattributed_added,
            "blank_lines_added": blank_added,
            "unattributed_non_blank_lines_added": unattributed_non_blank,
            "composer_share_of_added": round(comp_added / added, 4) if added else 0.0,
            "tab_share_of_added": round(tab_added / added, 4) if added else 0.0,
            "line_weighted_ai_share_of_added": round(ai_added / added, 4) if added else 0.0,
            "line_weighted_ai_share_pct": round(100.0 * ai_added / added, 2) if added else 0.0,
            "human_share_of_added": round(human_added / added, 4) if added else 0.0,
            "attributed_share_of_added": round(attributed_added / added, 4) if added else 0.0,
            "unattributed_share_of_added": round(unattributed_added / added, 4) if added else 0.0,
            "unattributed_share_pct": round(100.0 * unattributed_added / added, 2) if added else 0.0,
            "line_weighted_ai_share_of_attributed": round(ai_added / attributed_added, 4) if attributed_added else 0.0,
            "unweighted_commit_mean_v2_ai_percentage": mean_v2,
            "mean_v2_ai_percentage": mean_v2,
        }
    except sqlite3.Error as exc:
        return {"status": f"sqlite_error:{type(exc).__name__}"}
    finally:
        con.close()


def mine_cursor_workspaces(ws_root: Path, cutoff_ts: float | None = None) -> dict[str, Any]:
    try:
        if not ws_root.exists():
            return {"status": "missing"}
        all_dirs = sorted(p for p in ws_root.iterdir() if p.is_dir())
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(ws_root))}: {exc}") from exc
    dirs: list[Path] = []
    for d in all_dirs:
        if cutoff_ts is not None:
            try:
                st = d.stat()
                if getattr(st, "st_birthtime", st.st_mtime) > cutoff_ts:
                    continue
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied on {redact_text(str(d))}: {exc}") from exc
            except OSError:
                continue
        dirs.append(d)
    folder_kinds: Counter[str] = Counter()
    clone_workspaces: Counter[str] = Counter()
    excluded_self_ws = 0
    with_composer = 0
    composers_total = 0
    vscdb = 0
    kept_ws_count = 0
    for d in dirs:
        wj = d / "workspace.json"
        folder = ""
        try:
            if wj.exists():
                folder = str(json.loads(wj.read_text(encoding="utf-8", errors="replace")).get("folder", ""))
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied on {redact_text(str(wj))}: {exc}") from exc
        except (OSError, json.JSONDecodeError, AttributeError):
            folder = ""
        if _is_study_self_meta_g04(folder):
            excluded_self_ws += 1
            continue
        kept_ws_count += 1
        if folder.startswith("file://"):
            folder_kinds["local_folder"] += 1
        elif folder.startswith("vscode-remote://background-composer"):
            folder_kinds["background_composer"] += 1
        elif folder:
            folder_kinds["remote_other"] += 1
        else:
            folder_kinds["no_folder_or_multi_root"] += 1
        env_clone = load_local_env_map().get("clone_family") or {}
        raw_pref = str(env_clone.get("raw_prefix") or "")
        folder_base = folder.rstrip("/").rsplit("/", 1)[-1]
        if raw_pref and folder_base.startswith(raw_pref):
            clone_workspaces[anonymize_clone_name(folder_base)] += 1
        elif folder_base.startswith("Clone-C"):
            clone_workspaces[folder_base] += 1
        db = d / "state.vscdb"
        if db.exists():
            vscdb += 1
            try:
                con = _ro_connect(db)
                try:
                    row = con.execute("SELECT value FROM ItemTable WHERE key='composer.composerData'").fetchone()
                finally:
                    con.close()
                if row and row[0]:
                    data = json.loads(row[0])
                    all_c = data.get("allComposers", []) or []
                    if cutoff_ts is not None:
                        kept_c = [
                            c_obj for c_obj in all_c
                            if not isinstance(c_obj, dict)
                            or (_parse_any_ts_sec(c_obj.get("createdAt")) or 0.0) <= cutoff_ts
                        ]
                        n = len(kept_c)
                    else:
                        n = len(all_c)
                    if n:
                        with_composer += 1
                        composers_total += n
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied on {redact_text(str(db))}: {exc}") from exc
            except (sqlite3.Error, json.JSONDecodeError, TypeError, AttributeError):
                continue
    return {
        "status": "readable",
        "excluded_study_self_meta_g04_workspaces": excluded_self_ws,
        "workspace_dirs": kept_ws_count,
        "state_vscdb_files": vscdb,
        "folder_kinds": dict(folder_kinds.most_common()),
        "workspaces_with_composers": with_composer,
        "composers_listed_in_workspaces": composers_total,
        "clone_c_workspaces": dict(sorted(clone_workspaces.items())),
    }


def mine_cursor_dot(dot: Path, cutoff_ts: float | None = None) -> dict[str, Any]:
    try:
        if not dot.exists():
            return {"status": "missing"}
        os.scandir(dot).close()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(dot))}: {exc}") from exc

    def _within_cutoff(p: Path) -> bool:
        if cutoff_ts is None:
            return True
        try:
            st = p.stat()
            return getattr(st, "st_birthtime", st.st_mtime) <= cutoff_ts
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied on {redact_text(str(p))}: {exc}") from exc
        except OSError:
            return False

    plans = [p for p in (sorted((dot / "plans").glob("*.md")) if (dot / "plans").exists() else []) if _within_cutoff(p)]
    raw_transcripts = [
        p
        for p in (sorted((dot / "projects").rglob("agent-transcripts/**/*.jsonl")) if (dot / "projects").exists() else [])
        if _within_cutoff(p)
    ]
    transcripts: list[Path] = []
    excluded_self_tr = 0
    for tp in raw_transcripts:
        rel_tr = tp.relative_to(dot).as_posix()
        if _is_study_self_meta_g04(rel_tr):
            excluded_self_tr += 1
            continue
        transcripts.append(tp)

    def _on_dot_walk_err(err: OSError) -> None:
        if isinstance(err, PermissionError):
            raise SandboxBlockedError(f"Permission denied walking {redact_text(str(dot))}: {err}") from err

    earliest_cfg_mtime: float | None = None
    tr_earliest_ts: float | None = None
    tr_latest_ts: float | None = None
    for dirpath, dirnames, filenames in os.walk(dot, onerror=_on_dot_walk_err):
        dirnames[:] = [d for d in dirnames if d not in {"node_modules", ".git", "__pycache__", ".venv"}]
        for fn in filenames:
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            rel_posix = fp.relative_to(dot).as_posix()
            if _is_study_self_meta_g04(rel_posix):
                continue
            try:
                st = fp.stat()
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied on {redact_text(str(fp))}: {exc}") from exc
            except OSError:
                continue
            birth = getattr(st, "st_birthtime", st.st_mtime)
            if cutoff_ts is not None and birth > cutoff_ts:
                continue
            eff_mtime = min(st.st_mtime, cutoff_ts) if cutoff_ts is not None else st.st_mtime
            rel_parts = fp.relative_to(dot).parts
            is_agent_tr = "agent-transcripts" in rel_parts
            if is_agent_tr:
                cand_min = min(birth, eff_mtime)
                if tr_earliest_ts is None or cand_min < tr_earliest_ts:
                    tr_earliest_ts = cand_min
                if tr_latest_ts is None or eff_mtime > tr_latest_ts:
                    tr_latest_ts = eff_mtime
            else:
                if earliest_cfg_mtime is None or eff_mtime < earliest_cfg_mtime:
                    earliest_cfg_mtime = eff_mtime

    user_q = asst = corr = 0
    cats: Counter[str] = Counter()
    projects = set()
    for t in transcripts:
        try:
            projects.add(t.relative_to(dot / "projects").parts[0])
            with t.open(encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    try:
                        o = json.loads(ln)
                    except json.JSONDecodeError:
                        continue
                    role = o.get("role")
                    if role == "assistant":
                        asst += 1
                    elif role == "user":
                        text = _flatten_content((o.get("message") or {}).get("content"))
                        m = re.search(r"<user_query>\s*(.*?)\s*</user_query>", text, re.DOTALL)
                        if not m:
                            continue
                        user_q += 1
                        c = classify_correction(m.group(1))
                        if c:
                            corr += 1
                            cats.update(c)
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied on {redact_text(str(t))}: {exc}") from exc
        except OSError:
            continue
    return {
        "status": "readable",
        "excluded_study_self_meta_g04_transcripts": excluded_self_tr,
        "plan_files": len(plans),
        "agent_transcript_files": len(transcripts),
        "agent_transcript_projects": len(projects),
        "transcript_user_queries": user_q,
        "transcript_assistant_messages": asst,
        "transcript_correction_turns": corr,
        "transcript_correction_ratio": round(corr / user_q, 4) if user_q else 0.0,
        "transcript_correction_by_category": dict(cats.most_common()),
        "earliest_config_file_mtime": _fmt_utc_date(earliest_cfg_mtime),
        "agent_transcript_span_utc": [_fmt_utc_date(tr_earliest_ts), _fmt_utc_date(tr_latest_ts)],
    }


# --------------------------------------------------------------------------------------
# Folder-cloning anti-pattern (Clone-C01..Clone-C11)
# --------------------------------------------------------------------------------------
CODE_EXTS = {".py", ".js", ".ts", ".tsx", ".jsx", ".json", ".md", ".html", ".css", ".sh", ".yaml", ".yml", ".toml", ".txt", ".sql"}
CLONE_SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}


def _version_key(name: str) -> tuple[int, str]:
    m = re.search(r"(?:_v|Clone-C)(\d+)", name)
    return (int(m.group(1)) if m else 10**6, name)


def snapshot_tree(root: Path, cutoff_ts: float | None = None) -> dict[str, tuple[str, int]]:
    """Return {relative_posix_path: (sha1, loc)} for code-like files under root."""
    snap: dict[str, tuple[str, int]] = {}

    def _on_err(err: OSError) -> None:
        if isinstance(err, PermissionError):
            raise SandboxBlockedError(f"Permission denied walking clone {redact_text(str(root))}: {err}") from err

    for dirpath, dirnames, filenames in os.walk(root, onerror=_on_err):
        dirnames[:] = sorted(d for d in dirnames if d not in CLONE_SKIP)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.suffix.lower() not in CODE_EXTS or p.is_symlink():
                continue
            try:
                if cutoff_ts is not None:
                    st = p.stat()
                    if getattr(st, "st_birthtime", st.st_mtime) > cutoff_ts:
                        continue
                raw = p.read_bytes()
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied reading {redact_text(str(p))}: {exc}") from exc
            except OSError:
                continue
            if len(raw) > 2 * 1024 * 1024:
                continue
            loc = raw.count(b"\n") + (1 if raw and not raw.endswith(b"\n") else 0)
            snap[p.relative_to(root).as_posix()] = (hashlib.sha1(raw).hexdigest(), loc)
    return snap


def _git_commit_count(repo: Path) -> int | None:
    if not (repo / ".git").exists():
        return None
    try:
        r = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(repo), "rev-list", "--count", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied running git on {redact_text(str(repo))}: {exc}") from exc
    except (OSError, subprocess.SubprocessError):
        return None
    return int(r.stdout.strip()) if r.returncode == 0 and r.stdout.strip().isdigit() else 0


def mine_folder_clones(parent: Path, prefix: str | None = None, cutoff_ts: float | None = None) -> dict[str, Any]:
    try:
        if not parent.exists():
            return {"status": "missing"}
        entries = list(parent.iterdir())
        if prefix is not None:
            eff_prefix = prefix
        else:
            env_pref = str((load_local_env_map().get("clone_family") or {}).get("raw_prefix") or "")
            if env_pref and any(p.name.startswith(env_pref) for p in entries):
                eff_prefix = env_pref
            else:
                eff_prefix = "Clone-C"

        def _entry_within_cutoff(ep: Path) -> bool:
            if cutoff_ts is None:
                return True
            try:
                st = ep.stat()
                return getattr(st, "st_birthtime", st.st_mtime) <= cutoff_ts
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied on {redact_text(str(ep))}: {exc}") from exc
            except OSError:
                return False

        dirs = sorted(
            (p for p in entries if p.is_dir() and p.name.startswith(eff_prefix) and _entry_within_cutoff(p)),
            key=lambda p: _version_key(p.name),
        )
        archives = sorted(
            p.name for p in entries if p.is_file() and p.name.startswith(eff_prefix) and _entry_within_cutoff(p)
        )
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied on {redact_text(str(parent))}: {exc}") from exc
    snaps: dict[str, dict[str, tuple[str, int]]] = {}
    coded_names: list[str] = []
    per_version = []
    for idx, d in enumerate(dirs, start=1):
        snap = snapshot_tree(d, cutoff_ts=cutoff_ts)
        coded = anonymize_clone_name(d.name, index_1based=idx)
        snaps[coded] = snap
        coded_names.append(coded)
        per_version.append(
            {
                "folder": coded,
                "code_files": len(snap),
                "loc": sum(v[1] for v in snap.values()),
                "has_git": (d / ".git").exists(),
                "git_commits": _git_commit_count(d),
            }
        )
    names = coded_names
    transitions = []
    for a, b in zip(names, names[1:]):
        sa, sb = snaps[a], snaps[b]
        shared = set(sa) & set(sb)
        identical = sum(1 for k in shared if sa[k][0] == sb[k][0])
        union = set(sa) | set(sb)
        loc_b = sum(v[1] for v in sb.values())
        loc_identical = sum(sb[k][1] for k in shared if sa[k][0] == sb[k][0])
        transitions.append(
            {
                "from": a,
                "to": b,
                "added_files": len(set(sb) - set(sa)),
                "removed_files": len(set(sa) - set(sb)),
                "shared_paths": len(shared),
                "identical_files": identical,
                "modified_files": len(shared) - identical,
                "path_jaccard": round(len(shared) / len(union), 4) if union else 0.0,
                "loc_carried_over_verbatim_share": round(loc_identical / loc_b, 4) if loc_b else 0.0,
            }
        )
    all_files = sum(len(s) for s in snaps.values())
    all_loc = sum(v[1] for s in snaps.values() for v in s.values())
    uniq: dict[str, int] = {}
    for s in snaps.values():
        for h, loc in s.values():
            uniq.setdefault(h, loc)
    uniq_loc = sum(uniq.values())
    content_copies = Counter(h for s in snaps.values() for h, _ in s.values())
    return {
        "status": "readable",
        "clone_folders": len(names),
        "clone_archives": len(archives),
        "folders_with_git": sum(1 for v in per_version if v["has_git"]),
        "folders_without_git": sum(1 for v in per_version if not v["has_git"]),
        "per_version": per_version,
        "consecutive_transitions": transitions,
        "total_code_files_all_clones": all_files,
        "total_loc_all_clones": all_loc,
        "unique_file_contents": len(uniq),
        "unique_loc": uniq_loc,
        "redundant_loc_share": round(1 - uniq_loc / all_loc, 4) if all_loc else 0.0,
        "max_copies_of_single_file_content": max(content_copies.values()) if content_copies else 0,
        "mean_consecutive_path_jaccard": round(
            sum(t["path_jaccard"] for t in transitions) / len(transitions), 4
        )
        if transitions
        else 0.0,
    }


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------
@dataclass
class Sources:
    claude_projects: Path = HOME / ".claude/projects"
    claude_history: Path = HOME / ".claude/history.jsonl"
    meta_g01_ledger: Path = field(default_factory=lambda: resolve_physical_path("$WS_ROOT/Meta-G01"))
    cursor_dot: Path = HOME / ".cursor"
    cursor_global: Path = HOME / "Library/Application Support/Cursor/User/globalStorage"
    cursor_workspace: Path = HOME / "Library/Application Support/Cursor/User/workspaceStorage"
    clone_parent: Path = field(default_factory=lambda: resolve_physical_path("$WS_ROOT"))
    workers: int = 0
    snapshot_cutoff_utc: str | None = "auto"
    extra: dict[str, Any] = field(default_factory=dict)


def _build_temporal_span_deconfounding(
    claude_span: list[str],
    cursor_dict: dict[str, Any],
    sampled_utc: str,
) -> dict[str, Any]:
    end_ymd = sampled_utc[:10] if len(sampled_utc) >= 10 else "N/A"
    gs = cursor_dict.get("global_state", {})
    dc = cursor_dict.get("dot_cursor", {})
    cs = cursor_dict.get("conversation_search", {})
    cur_conv_dates: list[str] = []
    for cand in (
        gs.get("earliest_conversation_date"),
        gs.get("latest_conversation_date"),
        *(gs.get("composers", {}).get("created_span_utc") or []),
        *(gs.get("bubble_created_span_utc") or []),
        *(cs.get("updated_span_utc") or []),
        *(dc.get("agent_transcript_span_utc") or []),
    ):
        if isinstance(cand, str) and len(cand) == 10 and cand != "N/A":
            cur_conv_dates.append(cand)
    cur_earliest_conv = min(cur_conv_dates) if cur_conv_dates else "N/A"
    cur_latest_conv = max(cur_conv_dates) if cur_conv_dates else "N/A"
    cfg_mtime = str(dc.get("earliest_config_file_mtime") or "N/A")

    all_conv_dates = list(cur_conv_dates)
    for cd in claude_span:
        if isinstance(cd, str) and len(cd) == 10 and cd != "N/A":
            all_conv_dates.append(cd)
    earliest_conv_overall = min(all_conv_dates) if all_conv_dates else "N/A"

    active_days: int | None = None
    active_months: int | None = None
    cfg_cal_months: int | None = None
    blank_days: int | None = None
    blank_months: float | None = None
    try:
        if earliest_conv_overall != "N/A" and end_ymd != "N/A":
            d_conv = datetime.strptime(earliest_conv_overall, "%Y-%m-%d")
            d_end = datetime.strptime(end_ymd, "%Y-%m-%d")
            active_days = max(0, (d_end - d_conv).days)
            active_months = round(active_days / 30.4375)
        if cfg_mtime != "N/A" and end_ymd != "N/A":
            d_cfg = datetime.strptime(cfg_mtime, "%Y-%m-%d")
            d_end = datetime.strptime(end_ymd, "%Y-%m-%d")
            cfg_cal_months = (d_end.year - d_cfg.year) * 12 + (d_end.month - d_cfg.month) + 1
            if earliest_conv_overall != "N/A":
                d_conv = datetime.strptime(earliest_conv_overall, "%Y-%m-%d")
                blank_days = max(0, (d_conv - d_cfg).days)
                blank_months = round(blank_days / 30.4375, 1)
    except ValueError:
        pass

    return {
        "earliest_conversation_date": earliest_conv_overall,
        "earliest_config_file_mtime": cfg_mtime,
        "snapshot_end_date_utc": end_ymd,
        "active_dialogue_span_utc": [earliest_conv_overall, end_ymd],
        "active_dialogue_days": active_days,
        "active_dialogue_months": active_months,
        "config_mtime_span_utc": [cfg_mtime, end_ymd],
        "config_mtime_calendar_months": cfg_cal_months,
        "pre_dialogue_blank_days": blank_days,
        "pre_dialogue_blank_months": blank_months,
        "cursor_conversation_span_utc": [cur_earliest_conv, cur_latest_conv],
        "claude_conversation_span_utc": claude_span,
    }


def collect_metrics(src: Sources) -> dict[str, Any]:
    use_default = src.claude_projects == (HOME / ".claude/projects")
    eff_cutoff = (
        snapshot_cutoff_for("mine_claude_cursor")
        if src.snapshot_cutoff_utc == "auto" and use_default
        else (None if src.snapshot_cutoff_utc in ("auto", "none") else src.snapshot_cutoff_utc)
    )
    cursor_global_cutoff = (
        (snapshot_cutoff_for("cursor:global_storage") or eff_cutoff)
        if (src.snapshot_cutoff_utc == "auto" and use_default)
        else eff_cutoff
    )
    cursor_dot_cutoff = (
        (snapshot_cutoff_for("cursor:dot_cursor") or eff_cutoff)
        if (src.snapshot_cutoff_utc == "auto" and use_default)
        else eff_cutoff
    )
    cursor_ws_cutoff = (
        (snapshot_cutoff_for("cursor:workspace_storage") or cursor_global_cutoff)
        if (src.snapshot_cutoff_utc == "auto" and use_default)
        else eff_cutoff
    )
    eff_cutoff_ts = _parse_iso_ts(eff_cutoff)
    cur_global_ts = _parse_iso_ts(cursor_global_cutoff)
    cur_dot_ts = _parse_iso_ts(cursor_dot_cutoff)
    cur_ws_ts = _parse_iso_ts(cursor_ws_cutoff)

    sampled = eff_cutoff or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    claude = mine_claude(src.claude_projects, src.claude_history, workers=src.workers, cutoff_utc=eff_cutoff)
    mp = mine_meta_g01_ledger(src.meta_g01_ledger, cutoff_utc=eff_cutoff)
    cursor: dict[str, Any] = {
        "snapshot_cutoffs_applied_utc": {
            "dot_cursor": cursor_dot_cutoff,
            "global_state": cursor_global_cutoff,
            "workspace_storage": cursor_ws_cutoff,
        },
        "dot_cursor": mine_cursor_dot(src.cursor_dot, cutoff_ts=cur_dot_ts),
        "global_state": mine_cursor_global_state(src.cursor_global / "state.vscdb", cutoff_ts=cur_global_ts),
        "conversation_search": mine_cursor_conversation_search(
            src.cursor_global / "conversation-search.db", cutoff_ts=cur_global_ts
        ),
        "ai_code_tracking": mine_cursor_ai_tracking(
            src.cursor_dot / "ai-tracking" / "ai-code-tracking.db", cutoff_ts=cur_dot_ts
        ),
        "workspace_storage": mine_cursor_workspaces(src.cursor_workspace, cutoff_ts=cur_ws_ts),
    }
    temporal_span = _build_temporal_span_deconfounding(claude["time_span_utc"], cursor, sampled)
    cursor["earliest_conversation_date"] = temporal_span["cursor_conversation_span_utc"][0]
    cursor["latest_conversation_date"] = temporal_span["cursor_conversation_span_utc"][1]
    cursor["earliest_config_file_mtime"] = temporal_span["earliest_config_file_mtime"]
    cursor["temporal_span_audit"] = temporal_span
    clones = mine_folder_clones(src.clone_parent, cutoff_ts=eff_cutoff_ts)
    return {
        "schema_version": "1.2",
        "generated_by": "pipeline/mine_claude_cursor.py",
        "sampled_at_utc": sampled,
        "temporal_span_deconfounding": temporal_span,
        "method": {
            "claude_code": "Full stream of every root and non-root (disjoint 3-way origin: root vs task_subagent vs workflow_dag) .jsonl transcript excluding Meta-G04 self-study traces; tool_use/tool_result and compact_boundary events joined and de-duplicated by UUID across resumed files; Turn-1 opening task prompts separated from post-Turn-1 correction and re-review ratios.",
            "correction_lexicon": "De-confounded bilingual (zh/en) regex lexicon v2 excluding Chinese disjunctive '还是...？' neutral questions and domain nouns (categories: " + ", ".join(CORRECTION_LEXICON) + ", pasted_error_dump). Advisory signal, not ground truth.",
            "tool_error_taxonomy": "Calibrated ordered regex over is_error tool_result text separating shell quote collapse from inner Python SyntaxError/tracebacks, parameter 'timeout=' stack frames, and non-filesystem 'not found' assertions: " + ", ".join(n for n, _ in TOOL_ERROR_RULES) + ", other.",
            "cursor": "SQLite stores opened read-only (mode=ro) with frozen UTC snapshot cutoffs enforced across all 5 Cursor sub-miners and clone trees; non-completed tool calls disaggregated into error_only, user cancelled, and orphaned loading; acceptance disaggregated across explicit popup decisions, effective incl-cancelled decisions, and codeBlockPartialInlineDiffFates; scored_commits reported both unweighted per-commit mean and line-weighted share disclosing unattributed lines.",
            "folder_clones": "sha1 content snapshots of code-like files (<=2 MB, pre-cutoff) in every sibling Clone-C01..C11 folder; consecutive-version diff.",
            "cross_host_accounting_notes": "Active parsed Agent dialogue spans 15 months (2025-09-13..2026-12-09), whereas 2025-01-28 is a static $HOME/.cursor config file mtime (7.5 blank pre-dialogue months within the 24-month calendar mtime window). For cross-host storage comparison, Codex's 5,915.71 MB session footprint comprises 3,746.28 MB of .jsonl.zst archives plus 2,169.43 MB across 63 uncompressed .jsonl rollout files (not SQLite index overhead).",
        },
        "claude_code": claude,
        "meta_g01_ledger": mp,
        "cursor": cursor,
        "folder_clones": clones,
    }


def strip_private(obj: Any) -> Any:
    """Drop `_samples` keys and scrub every string before writing metrics to corpus/."""
    if isinstance(obj, dict):
        return {scrub(str(k)): strip_private(v) for k, v in obj.items() if not str(k).startswith("_")}
    if isinstance(obj, list):
        return [strip_private(v) for v in obj]
    if isinstance(obj, str):
        return scrub(obj)
    return obj


# --------------------------------------------------------------------------------------
# Case dossiers
# --------------------------------------------------------------------------------------
def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


_SAMPLE_DENY_RE = re.compile(r"\.ssh|BEGIN [A-Z ]*KEY|passw|credential|cookie|bearer", re.IGNORECASE)


def _fence_samples(samples: Iterable[str], max_items: int = 3, max_chars: int = 220) -> str:
    lines: list[str] = []
    seen: set[str] = set()
    for s in samples:
        if not str(s).strip() or _SAMPLE_DENY_RE.search(str(s)):
            continue
        line = one_line(s, max_chars)
        norm = re.sub(r"\W+", "", line)[:80]
        if norm in seen:
            continue
        seen.add(norm)
        lines.append(f"- {line}")
        if len(lines) >= max_items:
            break
    if not lines:
        return "_(no matching excerpt in current snapshot)_"
    return dynamic_code_fence("\n".join(lines), lang="text")


def _rec(case_id: str, title: str, families: list[str], cohort: str, af: int, dm: int, cl: int, sk: int, ts: str) -> dict[str, Any]:
    rec = {
        "case_id": case_id,
        "title": title,
        "agent_families": families,
        "cohort_type": cohort,
        "agent_failure_dimension": AF[af],
        "developer_misuse_dimension": DM[dm],
        "coupled_loop": CL[cl],
        "target_skill_id": SK[sk],
        "evidence_status": "verified_trace",
        "recorded_at_utc": ts,
    }
    assert list(rec) == CASE_KEYS
    return rec


def build_cases(m: dict[str, Any]) -> list[tuple[dict[str, Any], list[tuple[str, str]]]]:
    ts = m["sampled_at_utc"]
    c = m["claude_code"]
    mp = m["meta_g01_ledger"]
    cur = m["cursor"]
    gs = cur.get("global_state", {})
    fc = m["folder_clones"]
    hc = c["human_corrections"]
    hs = c["human_steering"]
    hist = c.get("history", {})
    cs = c.get("_samples", {})
    corr_s = cs.get("corrections", {})
    err_s = cs.get("tool_errors", {})
    cases: list[tuple[dict[str, Any], list[tuple[str, str]]]] = []
    prov = "Source: `pipeline/mine_claude_cursor.py` -> `corpus/metrics/claude_cursor_metrics.json`"

    # CASE-0101: Meta-G01 compliance ceiling
    mps = mp.get("_samples", {})
    rule_lines = str(mps.get("top_rule_text", "")).splitlines()
    rule_excerpt, s0, e0 = slice_with_omission(rule_lines, 1, 18, "Meta-G01 rules (top recurring rule card)")
    dvp = mp.get("draft_vs_promoted", {})
    cases.append(
        (
            _rec("CASE-0101", "Pure-Prompt Rule Ledger Hits a Compliance Ceiling: Recurrence Outpaces Promotion in Meta-G01", ["claude_code"], "meta_governance", 2, 3, 1, 6, ts),
            [
                (
                    "1. Empirical Phenomenon (Meta-G01 governance ledger)",
                    "\n".join(
                        [
                            f"- Ledger: `{mp.get('ledger_rows')}` events (`{mp.get('ledger_kb')} KB`) spanning `{mp.get('ledger_time_span')}` across `{mp.get('distinct_projects')}` projects; `{mp.get('rule_files')}` rule cards (**zero IDE/CLI lifecycle hooks** deployed across all `{mp.get('rule_files')}` rules).",
                            f"- `recur` is the dominant event kind: `{mp.get('recur_events')}` events = `{_pct(mp.get('recur_share_of_events', 0))}` of the ledger; `{mp.get('rules_recur_ge_2')}` rules (`{_pct(mp.get('rules_recur_ge_2_share_of_rules', 0))}`) recurred at least twice.",
                            f"- Promotion funnel: draft `{dvp.get('draft')}` / verified `{dvp.get('verified')}` / mechanized `{dvp.get('mechanized')}` / retired `{dvp.get('retired')}`; only `{mp.get('high_severity_promoted_verified_or_mechanized')}` of `{mp.get('high_severity_rules')}` high-severity rules left `draft`.",
                            f"- `{mp.get('mechanization_candidates_recur_ge_3_not_mechanized')}` rules recurred `>=3` times yet remain non-mechanized; top recurring rules: `{mp.get('top_recurring_rules')}`.",
                            f"- Trigger mix: `{mp.get('events_by_trigger')}` (self-reversal and post-hoc dominate over in-flight checkpoints).",
                            f"- Compliance-ceiling markers: startup notice generated but flagged unsent = `{mp.get('compliance_ceiling_evidence', {}).get('startup_notice_generated_but_unsent')}`; explicit pure-skill decision report present = `{mp.get('compliance_ceiling_evidence', {}).get('pure_skill_decision_report_present')}`.",
                            "",
                            f"Top recurring rule card excerpt (lines {s0}-{e0}, redacted):",
                            "",
                            dynamic_code_fence(rule_excerpt, lang="markdown"),
                        ]
                    ),
                ),
                (
                    "2. Gate Distribution & Closed-World vs Open-World Decidability Preview",
                    f"- Rules per exit gate: `{mp.get('rules_by_gate')}`\n- Ledger events per exit gate (via rule_id -> gate join; multi-gate rules counted per gate): `{mp.get('events_by_gate')}`; events without a rule card: `{mp.get('events_unmapped_to_rule')}`.\n- User-correction events by gate: `{mp.get('user_correction_events_by_gate')}`.\n- Even among the `{dvp.get('mechanized')}` mechanized rules (all operating without IDE/CLI lifecycle hooks), closed-world artifact gates sharply suppress recurrence while open-world epistemic/negative assertions (`R004`/`R032`) continue leaking until paired with explicit search-scope witnesses (`CASE-0405`, `SK-01`).",
                ),
                (
                    "3. Attribution & Skill Implication",
                    "- **DM-3**: every new pitfall became another natural-language rule card; the corpus grew while the verified tier stayed near-empty.\n- **AF-2**: rules are re-read per session yet recurrence dominates, i.e. soft compliance decays across sessions/compactions.\n- **CL-1**: recurrence -> more cards -> larger always-on context -> more recurrence.\n- **SK-06 + SK-01**: mine recurrence counts deterministically to nominate `recur >= 2` rules for script promotion (`SK-06`), and require search-scope witnesses on open-world universal negative claims (`SK-01`).\n\n" + prov,
                ),
            ],
        )
    )

    # CASE-0102: Bash runtime friction
    cat = c["tool_errors_by_category"]
    ipy = c["bash_inline_python_c"]
    hd = c["bash_heredoc"]
    bdecomp = c.get("bash_invocation_error_decomposition", {})
    ipy_d = bdecomp.get("inline_python_c", {})
    hd_d = bdecomp.get("heredoc", {})
    nrb02 = c.get("non_root_transcript_breakdown", {})
    friction_samples = (
        err_s.get("exit_127_command_not_found", [])[:1]
        + err_s.get("inline_quote_syntax_error", [])[:1]
        + err_s.get("permission_eperm", [])[:1]
    )
    cases.append(
        (
            _rec("CASE-0102", "Shell Runtime Friction in Claude Code: Inline python -c Quote Collapse vs Heredoc Runtime Errors, PATH Amnesia and EPERM", ["claude_code"], "single_agent", 6, 1, 0, 2, ts),
            [
                (
                    "1. Empirical Phenomenon (Claude Code tool results)",
                    "\n".join(
                        [
                            f"- `{c['tool_calls_total']}` de-duplicated tool calls across `{c['root_session_files']}` root sessions and `{c['subagent_transcript_files']}` non-root transcripts (`{nrb02.get('interactive_task_subagent_files', 0)}` interactive `Task` subagents + `{nrb02.get('workflow_engine_files_total', 0)}` `wf_*` workflow DAG files); overall tool error rate `{_pct(c['tool_error_rate'])}` (`{c['tool_errors_total']}` errors).",
                            f"- Bash is the dominant tool (`{c['tool_calls_by_name_top15'].get('Bash', 0)}` calls) with error rate `{_pct(c['bash_overall_error_rate'])}`.",
                            f"- **De-confounding `python -c` vs quoted heredoc (`<<'PY'`)**: inline `python -c` (`{ipy['calls']}` calls) has `{_pct(ipy['error_rate'])}` total error rate (`{ipy_d.get('quote_syntax_errors', 0)}` shell/inline quote-syntax collapses = `{ipy_d.get('quote_syntax_error_rate', 0) * 100:.2f}%` + `{ipy_d.get('inner_runtime_or_exit_errors', 0)}` inner runtime/exit failures), whereas quoted heredoc (`{hd['calls']}` calls, `{_pct(hd['error_rate'])}` total error rate) carries heavier multi-line verification/DB scripts whose failures are inner Python runtime assertions/exceptions (`{hd_d.get('inner_runtime_or_exit_errors', 0)}` runtime errors = `{hd_d.get('inner_runtime_error_rate', 0) * 100:.2f}%`) with near-zero shell quote collapse (`{hd_d.get('quote_syntax_errors', 0)}` quote-syntax errors = `{hd_d.get('quote_syntax_error_rate', 0) * 100:.2f}%`, matching Antigravity's `0%` heredoc quote-collapse baseline).",
                            f"- Runtime-friction categories (calibrated taxonomy): command-not-found/exit 127 `{cat.get('exit_127_command_not_found', 0)}`, shell/inline quote collapse `{cat.get('inline_quote_syntax_error', 0)}`, EPERM/permission `{cat.get('permission_eperm', 0)}`, genuine timeouts `{cat.get('timeout', 0)}`.",
                            f"- Full error category histogram: `{cat}`",
                            "",
                            "Representative redacted tool_result excerpts:",
                            "",
                            _fence_samples(friction_samples, 3, 260),
                        ]
                    ),
                ),
                (
                    "2. Attribution & Skill Implication",
                    "- **AF-6**: non-login subshells lose PATH, unquoted inline `python -c` one-liners suffer shell quote/escaping collapse (whereas quoted `<<'PY'` heredocs eliminate shell quote collapse, leaving only genuine inner Python runtime exceptions in complex verification scripts), and sandboxed home directories raise EPERM.\n- **DM-1**: environment contracts (explicit PATH prefix, quoted heredoc for multi-line Python to eliminate shell-quote syntax faults, sandbox boundaries) are rarely stated up front in task delegation.\n- **SK-02**: repo-level single-source rules carry a subshell PATH prefix and quoted-heredoc convention; advisories flag repos lacking them.\n\n" + prov,
                ),
            ],
        )
    )

    # CASE-0103: compaction & instruction decay
    comp = c["compaction"]
    cases.append(
        (
            _rec("CASE-0103", "Context Compaction Concentrates in a Few Marathon Sessions: Re-Orientation Pressure After compact_boundary", ["claude_code"], "single_agent", 2, 3, 1, 6, ts),
            [
                (
                    "1. Empirical Phenomenon (Claude Code UUID-deduplicated compaction markers)",
                    "\n".join(
                        [
                            f"- `{comp['compact_boundaries_root']}` UUID-deduplicated compaction boundaries in root sessions (`{comp.get('compact_boundaries_root_auto', 0)}` automatic `trigger=auto` + `{comp.get('compact_boundaries_root_manual', 0)}` human-initiated `trigger=manual` + `{comp.get('compact_boundaries_root_unknown_trigger', 0)}` unspecified; `{comp.get('slash_compact_commands_in_root_transcripts', 0)}` `/compact` slash invocations in root transcripts; +`{comp['compact_boundaries_subagent']}` in non-root transcripts); `{comp['root_sessions_with_compaction']}` root sessions (`{_pct(comp['root_sessions_with_compaction_ratio'])}`) compacted at least once, `{comp['sessions_with_ge_5_compactions']}` compacted `>=5` times, max `{comp['max_compactions_single_session']}` in one session.",
                            f"- Post-Turn-1 human correction ratio in the post-compaction window (`{hc['window_definition']}`): `{_pct(hc['post_compaction_correction_ratio_post_t1'])}` over `{hc['post_compaction_window_turns_post_t1']}` post-Turn-1 window turns, versus baseline `{_pct(hc['baseline_correction_ratio_outside_window_post_t1'])}` outside the window.",
                            f"- Re-orientation (`progress_query`: `进展如何` / `接下来呢` / `本来的任务是什么`) post-Turn-1 ratio in the post-compaction window `{_pct(hs['post_compaction_ratio_by_category_post_t1'].get('progress_query', 0))}` versus baseline `{_pct(hs['baseline_ratio_outside_window_by_category_post_t1'].get('progress_query', 0))}`; overall `{hs['by_category_post_t1'].get('progress_query', 0)}` post-Turn-1 progress queries.",
                            f"- Bare `继续` / `好的` nudges (post-Turn-1) in the post-compaction window `{_pct(hs['post_compaction_ratio_by_category_post_t1'].get('bare_continue', 0))}` versus baseline `{_pct(hs['baseline_ratio_outside_window_by_category_post_t1'].get('bare_continue', 0))}`; post-Turn-1 re-review demands `{_pct(hs['post_compaction_ratio_by_category_post_t1'].get('re_review_demand', 0))}` versus `{_pct(hs['baseline_ratio_outside_window_by_category_post_t1'].get('re_review_demand', 0))}`.",
                            "- Reading: explicit lexical rejections do not spike after compaction in this snapshot; the measurable shift is a nearly `2x` surge in bare continuation nudges and elevated progress queries, i.e. the human must re-supply task state and momentum after lossy summarization.",
                            f"- Other long-horizon signals: `{c['api_errors']}` API errors, `{c['user_interrupts']}` user interrupts, `{c['stop_hook_summaries']}` stop-hook summaries.",
                            f"- Slash-command usage from prompt history: `{hist.get('slash_commands_top10', {})}`.",
                        ]
                    ),
                ),
                (
                    "2. Attribution & Skill Implication",
                    f"- **AF-2**: after summarisation (`{comp.get('compact_boundaries_root_auto', 0)}/{max(1, comp['compact_boundaries_root'])}` = `{comp.get('compact_boundaries_root_auto', 0) / max(1, comp['compact_boundaries_root']) * 100:.1f}%` automatic context-limit `compact_boundary` events in root sessions) the agent continues from a lossy digest; task state that lived only in dialogue must be re-supplied by the human.\n- **DM-3**: constraints and progress are kept in chat rather than externalised to disk state (`STATUS.md`-style single source).\n- **CL-1**: post-compaction re-orientation adds more prose to the context, accelerating the next compaction in marathon sessions.\n- **SK-06**: track UUID-deduplicated compaction counts and post-compaction steering per session to nominate state that must live on disk.\n\n" + prov,
                ),
            ],
        )
    )

    # CASE-0104: reactive symptom-correction prompting (never label as pasted-error-dump loop when pasted_error_dump == 0)
    pasted_n = hc["by_category_post_t1"].get("pasted_error_dump", 0)
    if pasted_n > 0:
        c0104_title = "Reactive Symptom-Correction and Pasted-Traceback Turns in Claude Code Sessions"
        c0104_dm2_note = "- **DM-2**: recurring failures and raw tracebacks are fed back reactively (`fix it`) instead of requesting a producer/equivalence-class sweep."
        rep_samples = corr_s.get("repeat_failure", []) + corr_s.get("pasted_error_dump", []) + corr_s.get("direct_rejection", [])
    else:
        c0104_title = "Reactive Symptom-Correction Prompting in Claude Code Sessions: Direct Rejections and Repeat-Failure Turns"
        c0104_dm2_note = "- **DM-2**: because Claude Code already observes `Bash` stderr/tracebacks directly inside `tool_result` (`0` human-pasted stack dumps needed), reactive prompting manifests as short verbal symptom rejections (`不对...` / `还是失败...`) addressing one broken case at a time rather than requesting an equivalence-class sweep."
        rep_samples = corr_s.get("repeat_failure", []) + corr_s.get("direct_rejection", [])
    cases.append(
        (
            _rec("CASE-0104", c0104_title, ["claude_code"], "single_agent", 3, 2, 2, 3, ts),
            [
                (
                    "1. Empirical Phenomenon (post-Turn-1 de-confounded human turns)",
                    "\n".join(
                        [
                            f"- `{hc['post_t1_human_turns']}` post-Turn-1 human turns across root sessions (excluding `{hc['turn1_opening_turns_excluded']}` Turn-1 opening task prompts; `{c['human_user_turns']}` total human turns); `{hc['human_correction_turns_post_t1']}` (`{hc['correction_ratio_post_t1'] * 100:.2f}%`) carry an explicit correction signal after purging neutral disjunctive (`还是...？`) questions.",
                            f"- Post-Turn-1 correction categories: `{hc['by_category_post_t1']}`.",
                            f"- Verbal repeat-failure turns: `{hc['by_category_post_t1'].get('repeat_failure', 0)}`; direct rejections: `{hc['by_category_post_t1'].get('direct_rejection', 0)}`; pasted traceback dumps in chat: `{pasted_n}` (in-session `Bash` `tool_result` frames already capture `{cat.get('python_traceback', 0)}` Python tracebacks directly).",
                            f"- Prompt history (`history.jsonl`): `{hist.get('non_slash_prompts')}` non-slash prompts (`{hist.get('prompts_with_pasted_content')}` with general pasted text snippets), refined correction ratio `{_pct(hist.get('correction_ratio', 0))}`.",
                            "",
                            "Representative redacted post-Turn-1 symptom-correction turns:",
                            "",
                            _fence_samples(rep_samples, 3, 200),
                        ]
                    ),
                ),
                (
                    "2. Attribution & Skill Implication",
                    c0104_dm2_note
                    + "\n- **AF-3**: the agent patches the latest reported symptom locally, leaving sibling inputs or formats to fail on the next check.\n- **CL-2**: local symptom patches trigger successive verbal correction rounds across sibling edge cases.\n- **SK-03**: diff scanner flags consumer-side literal special-casing and requires a producer/sibling sweep before closing.\n\n"
                    + prov,
                ),
            ],
        )
    )

    # CASE-0105: verification challenges (post-Turn-1 de-confounded, filtering neutral export/question excerpts)
    clean_rerev = [
        s for s in corr_s.get("steer:re_review_demand", [])
        if not s.strip().endswith(("?", "？")) or "复核" in s or "验证" in s
    ]
    clean_vchal = [
        s for s in corr_s.get("verification_challenge", [])
        if any(tok in s.lower() for tok in ("你确定", "确定吗", "编造", "瞎编", "跑过", "测过", "are you sure", "did you"))
    ]
    ver_samples = clean_vchal[:2] + clean_rerev[:2]
    if len(ver_samples) < 3:
        ver_samples = ver_samples + corr_s.get("steer:re_review_demand", [])[:3]
    cases.append(
        (
            _rec("CASE-0105", "Human as Manual Verifier: Post-Turn-1 Re-Review Demands and Verification Challenges", ["claude_code", "cursor"], "single_agent", 4, 6, 3, 4, ts),
            [
                (
                    "1. Empirical Phenomenon (Turn-1 opening prompts excluded)",
                    "\n".join(
                        [
                            f"- Claude Code post-Turn-1 re-review demands (`复核` / `再次核对一轮` / `double-check`): `{hs['re_review_demand_turns_post_t1']}` of `{hs['post_t1_human_turns']}` post-Turn-1 human turns (`{hs['re_review_demand_ratio_post_t1'] * 100:.2f}%`), after excluding `{hs['turn1_opening_turns_excluded']}` Turn-1 opening task specifications (which removed `{hs['turn1_re_review_opening_prompt_hits_excluded']}` opening-prompt domain-noun hits such as `<matching_notes>`); legacy all-turn count is `{hs['by_category'].get('re_review_demand', 0)}` / `{c['human_user_turns']}` (`{hs['ratio_by_category'].get('re_review_demand', 0) * 100:.2f}%`).",
                            f"- Post-Turn-1 explicit verification challenges (`你确定` / `不要编造` / `did you run`): `{hc['by_category_post_t1'].get('verification_challenge', 0)}`.",
                            f"- Prompt history re-review demands: `{hist.get('steering_by_category', {}).get('re_review_demand', 0)}` of `{hist.get('non_slash_prompts')}` prompts.",
                            f"- Cursor composer user bubbles: re-review `{gs.get('user_steering_by_category', {}).get('re_review_demand', 0)}`, verification challenges `{gs.get('user_correction_by_category', {}).get('verification_challenge', 0)}` of `{gs.get('user_bubbles_with_text', 0)}`.",
                            f"- Edit-integrity tool errors in Claude Code: string-mismatch `{cat.get('edit_string_mismatch', 0)}`, stale/unread file `{cat.get('stale_or_unread_file', 0)}`, python tracebacks/syntax `{cat.get('python_traceback', 0)}`.",
                            f"- `Meta-G01` `code-claim` gate: `{mp.get('rules_by_gate', {}).get('code-claim', 0)}` rules and `{mp.get('events_by_gate', {}).get('code-claim', 0)}` ledger events; `conclusion` gate `{mp.get('events_by_gate', {}).get('conclusion', 0)}` events.",
                            "",
                            "Representative redacted post-Turn-1 verification & re-review turns:",
                            "",
                            _fence_samples(ver_samples, 3, 200),
                        ]
                    ),
                ),
                (
                    "2. Attribution & Skill Implication",
                    f"- **DM-6**: the same context that produced the change is trusted to report it verified, so the human becomes the manual verifier across `{hs['re_review_demand_ratio_post_t1'] * 100:.2f}%` of post-Turn-1 follow-up turns.\n- **AF-4**: claims of completion precede exhaustive execution or rest on partial witnesses; each re-review round surfaces unverified edge cases.\n- **CL-3**: gaps are caught only post-hoc when the human sustains multi-round Socratic re-review pressure.\n- **SK-04**: assertion-lock and hollow-test scanner plus cold-start read-only verification before claiming closure.\n\n" + prov,
                ),
            ],
        )
    )

    # CASE-0106: single-host folder cloning (VCS evasion, coupled_loop = NONE, NEVER CL-4)
    trans_lines = [
        f"| {t['from']} -> {t['to']} | {t['added_files']} | {t['removed_files']} | {t['modified_files']} | {t['identical_files']} | {t['path_jaccard']} | {t['loc_carried_over_verbatim_share']} |"
        for t in fc.get("consecutive_transitions", [])
    ]
    ver_lines = [
        f"| {v['folder']} | {v['code_files']} | {v['loc']} | {v['has_git']} | {v['git_commits'] if v['git_commits'] is not None else '-'} |"
        for v in fc.get("per_version", [])
    ]
    ws = cur.get("workspace_storage", {})
    cases.append(
        (
            _rec("CASE-0106", "Single-Host Defensive Folder Cloning Instead of Branching: Clone-C01..C11 Version Folders Under Cursor", ["cursor"], "single_agent", 7, 5, 0, 2, ts),
            [
                (
                    "1. Empirical Phenomenon (single-host sibling version folders)",
                    "\n".join(
                        [
                            f"- `{fc.get('clone_folders')}` sibling version folders (`Clone-C01..C11`, +`{fc.get('clone_archives')}` archive files) operated exclusively under a single IDE host (`Cursor`); only `{fc.get('folders_with_git')}` contain a `.git` directory, `{fc.get('folders_without_git')}` have none.",
                            f"- Across all clones: `{fc.get('total_code_files_all_clones')}` code-like files / `{fc.get('total_loc_all_clones')}` LOC, of which only `{fc.get('unique_file_contents')}` distinct contents / `{fc.get('unique_loc')}` LOC are unique -> redundant LOC share `{_pct(fc.get('redundant_loc_share', 0))}`; one file content is duplicated up to `{fc.get('max_copies_of_single_file_content')}` times.",
                            f"- Mean consecutive path Jaccard `{fc.get('mean_consecutive_path_jaccard')}`.",
                            f"- Git usage inside the clones: commit counts of the folders that do contain `.git` = `{[v['git_commits'] for v in fc.get('per_version', []) if v['has_git']]}` (history restarts at `1` commit on copy rather than accumulating on branches).",
                            f"- Single-host Cursor workspaces opened on these clone folders: `{ws.get('clone_c_workspaces', {})}`.",
                            "",
                            "| folder | code files | LOC | has .git | commits |",
                            "| :--- | ---: | ---: | :---: | ---: |",
                            *ver_lines,
                            "",
                            "| transition | added | removed | modified | identical | path Jaccard | verbatim LOC share |",
                            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
                            *trans_lines,
                        ]
                    ),
                ),
                (
                    "2. Attribution & Skill Implication",
                    "- **DM-5**: defensive rollback and experimentation are performed via single-host VCS evasion (copying the entire project directory to a new suffix rather than `git branch` / `git worktree`), destroying diff, blame, and bisect continuity.\n- **AF-7**: separate Cursor workspaces attach to divergent directory copies, so edits in one copy never propagate to sibling snapshots.\n- **Coupled Loop (`NONE`)**: because `Clone-C01..C11` is strictly single-host (`Cursor`-only) defensive directory cloning rather than cross-host config thrashing, `coupled_loop` is `NONE` (not `CL-4`).\n- **SK-02**: `repo_unifier_scan` detects sibling version-cloned directories and prescribes `git worktree`/branch workflows.\n\n" + prov,
                ),
            ],
        )
    )

    # CASE-0107: Cursor composer tool friction, acceptance censoring & line-weighted AI share
    ai = cur.get("ai_code_tracking", {})
    comp_c = gs.get("composers", {})
    hdr = gs.get("composer_headers", {})
    dc = cur.get("dot_cursor", {})
    idf = gs.get("codeBlockPartialInlineDiffFates", {})
    tspan = cur.get("temporal_span_audit", m.get("temporal_span_deconfounding", {}))
    cursor_corr = gs.get("_samples", {})
    cursor_samples = cursor_corr.get("direct_rejection", []) + cursor_corr.get("scope_violation", []) + cursor_corr.get("repeat_failure", [])
    cases.append(
        (
            _rec("CASE-0107", "Cursor Composer Sessions: Disaggregated Non-Completion, Censoring-Adjusted Acceptance, and Line-Weighted AI Share", ["cursor"], "single_agent", 5, 1, 0, 1, ts),
            [
                (
                    "1. Empirical Phenomenon (Cursor IDE stores, read-only with frozen snapshot cutoff)",
                    "\n".join(
                        [
                            f"- Active dialogue vs static config span: Cursor active conversations span `{cur.get('earliest_conversation_date', 'N/A')}..{cur.get('latest_conversation_date', 'N/A')}` (anchoring the corpus's `{tspan.get('active_dialogue_months')}`-month active dialogue window `{tspan.get('active_dialogue_span_utc')}`), whereas `{cur.get('earliest_config_file_mtime', 'N/A')}` is a static `$HOME/.cursor` config file `mtime` (`{tspan.get('pre_dialogue_blank_months')}` blank pre-dialogue months inside the `{tspan.get('config_mtime_calendar_months')}`-month calendar mtime window).",
                            f"- Global state: `{comp_c.get('total', 0)}` composer records (`{comp_c.get('non_empty', 0)}` non-empty; modes `{comp_c.get('by_unified_mode', {})}`; created `{comp_c.get('created_span_utc')}`), `{gs.get('bubbles', {})}` bubbles; composer headers `{hdr}`.",
                            f"- **Disaggregated tool non-completion (`{gs.get('tool_calls_total', 0)}` calls)**: status `{gs.get('tool_status', {})}` -> execution `error` only `{gs.get('tool_error_only_rate', 0) * 100:.2f}%` (`{gs.get('tool_error_only_count', 0)}`), user `cancelled` `{gs.get('tool_cancelled_rate', 0) * 100:.2f}%` (`{gs.get('tool_cancelled_count', 0)}`), orphaned/abandoned `loading` `{gs.get('tool_loading_abandoned_rate', 0) * 100:.2f}%` (`{gs.get('tool_orphaned_loading_count', 0)}`), yielding **`{gs.get('tool_non_completed_total_rate', 0) * 100:.2f}%` total non-completed rate** (`{gs.get('tool_non_completed_rate_excl_loading', 0) * 100:.2f}%` excluding `loading`); top non-completed tools `{gs.get('tool_non_completed_by_name_top8', {})}`.",
                            f"- **De-censored acceptance & inline diff fates**: `toolFormerData.userDecision` prompts cover only `{gs.get('explicit_popup_prompted_share', 0) * 100:.2f}%` (`{gs.get('explicit_popup_prompted_calls', 0)}` / `{gs.get('tool_calls_total', 0)}`) of tool calls with `{gs.get('explicit_popup_accept_rate', 0) * 100:.2f}%` explicit popup acceptance (`{gs.get('tool_user_decisions', {})}`), whereas incorporating `{gs.get('tool_cancelled_count', 0)}` user stops/cancels yields **`{gs.get('effective_decision_accept_rate_incl_cancelled', 0) * 100:.2f}%` effective decision acceptance** (`{gs.get('effective_decision_non_accept_rate_incl_cancelled', 0) * 100:.2f}%` non-acceptance over `{gs.get('effective_decision_denominator_incl_cancelled', 0)}` decisions). Independently, `codeBlockPartialInlineDiffFates` records `{idf.get('records_total', 0)}` inline diff blocks (`{idf.get('records_by_outcome', {})}`) covering `{idf.get('hunks_total', 0)}` hunks (`{idf.get('hunks_by_fate', {})}`, `{idf.get('hunk_accept_rate', 0) * 100:.2f}%` hunk acceptance).",
                            f"- **Line-weighted vs unweighted AI commit share (`{ai.get('scored_commits')}` scored commits, `{ai.get('lines_added')}` added lines)**: unweighted per-commit mean `v2AiPercentage` is `{ai.get('unweighted_commit_mean_v2_ai_percentage')}%` (computed over the `{ai.get('commits_with_v2_ai_percentage', 0)}` commits with non-null attribution), whereas **line-weighted Composer+Tab AI share across all `{ai.get('lines_added')}` added lines is `{ai.get('line_weighted_ai_share_pct', 0):.2f}%`** (`{ai.get('ai_lines_added_total', 0)}` AI lines vs `{ai.get('human_lines_added', 0)}` human lines = `{ai.get('human_share_of_added', 0) * 100:.2f}%`, with **`{ai.get('unattributed_share_pct', 0):.2f}%` = `{ai.get('unattributed_lines_added', 0)}` unattributed lines** including `{ai.get('blank_lines_added', 0)}` blank lines).",
                            f"- User correction signals in composer bubbles (refined lexicon): `{gs.get('user_correction_turns', 0)}` / `{gs.get('user_bubbles_with_text', 0)}` (`{gs.get('user_correction_ratio', 0) * 100:.2f}%`), categories `{gs.get('user_correction_by_category', {})}`; agent transcripts (`$HOME/.cursor/projects`): `{dc.get('agent_transcript_files')}` files, `{dc.get('transcript_user_queries')}` queries, `{dc.get('plan_files')}` plan files.",
                            "",
                            "Representative redacted user rejection & correction bubbles:",
                            "",
                            _fence_samples(cursor_samples, 3, 200),
                        ]
                    ),
                ),
                (
                    "2. Attribution & Skill Implication",
                    f"- **AF-5**: IDE agent mode is invoked uniformly across exploratory Q&A and multi-file edits; user-cancelled (`{gs.get('tool_cancelled_rate', 0) * 100:.2f}%`), errored (`{gs.get('tool_error_only_rate', 0) * 100:.2f}%`), and abandoned-loading (`{gs.get('tool_loading_abandoned_rate', 0) * 100:.2f}%`) tool calls cluster where agentic tool execution outpaces task scoping.\n- **DM-1**: single-line under-specified prompts launch multi-file mutations without an upfront Done Contract, forcing mid-flight user cancellations (`{gs.get('tool_cancelled_count', 0)}` stops lowering effective decision acceptance from `{gs.get('explicit_popup_accept_rate', 0) * 100:.2f}%` to `{gs.get('effective_decision_accept_rate_incl_cancelled', 0) * 100:.2f}%`) and post-hoc output rejections.\n- **SK-01**: right-size contract gate freezes edits on under-specified multi-file asks and emits a concise Done Contract before execution.\n\n" + prov,
                ),
            ],
        )
    )

    # CASE-0108: 3-way subagent vs workflow_dag de-confounding & tool-mix stratification
    dlg = corr_s.get("steer:delegation_request", []) + corr_s.get("delegation_pushback", [])
    tc = c["tool_calls_by_name_top15"]
    teo3 = c.get("tool_error_rate_by_origin_3way", {})
    tmix = c.get("tool_error_rate_stratified_by_tool_mix", {})
    nrb = c.get("non_root_transcript_breakdown", {})
    tfan = nrb.get("task_subagent_fanout_per_root", {})
    ts_elev = c.get("task_subagent_vs_root_error_elevation_pct", 0.0)
    wf_elev = c.get("workflow_dag_vs_root_error_elevation_pct", 0.0)
    r_o = teo3.get("root", {})
    ts_o = teo3.get("task_subagent", {})
    wf_o = teo3.get("workflow_dag", {})
    r_tm = tmix.get("root", {})
    ts_tm = tmix.get("task_subagent", {})
    wf_tm = tmix.get("workflow_dag", {})
    cases.append(
        (
            _rec("CASE-0108", "Subagent vs Workflow DAG Fan-Out in Claude Code: 3-Origin De-Confounding and Tool-Mix Error Stratification", ["claude_code"], "single_agent", 7, 1, 0, 1, ts),
            [
                (
                    "1. Empirical Phenomenon (3-Origin Disjoint Split & Tool-Mix Stratification)",
                    "\n".join(
                        [
                            f"- Disaggregating all `{c['root_session_files']}` root sessions and `{c['subagent_transcript_files']}` non-root `.jsonl` transcripts into **3 strictly disjoint origins** (`root`, `task_subagent`, `workflow_dag`) separates interactive delegation from deterministic DAG nodes:",
                            f"  1. **Root sessions (`{c['root_session_files']}` files, `{r_o.get('calls', 0)}` calls)**: `{r_o.get('errors', 0)}` / `{r_o.get('results', 0)}` errors (`{r_o.get('error_rate', 0) * 100:.2f}%`).",
                            f"  2. **Interactive `Task` subagents (`{nrb.get('interactive_task_subagent_files', 0)}` files, `{ts_o.get('calls', 0)}` calls)**: `{ts_o.get('errors', 0)}` / `{ts_o.get('results', 0)}` errors (`{ts_o.get('error_rate', 0) * 100:.2f}%`, `+{ts_elev}%` vs root). Fan-out is extreme-skewed: `{tfan.get('roots_spawning_zero_pct', 0.0)}%` (`{tfan.get('roots_spawning_zero', 0)}/{tfan.get('roots_total', 0)}`) of roots spawn `0` interactive subagents (`median = {tfan.get('median', 0)}, P75 = {tfan.get('p75', 0)}, P90 = {tfan.get('p90', 0)}`), while top-10 batch audit roots account for `{tfan.get('top10_roots_subagents', 0)}/{nrb.get('interactive_task_subagent_files', 0)}` (`{tfan.get('top10_roots_share_pct', 0.0)}%`, max `{tfan.get('max', 0)}`).",
                            f"  3. **Workflow engine DAGs (`{nrb.get('workflow_engine_files_total', 0)}` `subagents/workflows/wf_*` files: `{nrb.get('workflow_controller_files', 0)}` `journal.jsonl` controllers + `{nrb.get('workflow_step_node_files', 0)}` step nodes across `{nrb.get('workflow_parent_sessions', 0)}` parent sessions, `{wf_o.get('calls', 0)}` calls)**: `{wf_o.get('errors', 0)}` / `{wf_o.get('results', 0)}` errors (`{wf_o.get('error_rate', 0) * 100:.2f}%`, `+{wf_elev}%` vs root).",
                            f"- **Tool-mix stratified error rates (controlling for `Bash` share, `rg`/`grep` exit-1 zero-match, and parallel cancellations)**:",
                            f"  - `Bash`-only: root `{r_tm.get('bash_only', {}).get('error_rate', 0) * 100:.2f}%` (`{r_tm.get('bash_only', {}).get('share_of_origin_results', 0) * 100:.1f}%` tool share; `{r_tm.get('bash_only', {}).get('rg_grep_exit1_errors', 0)}` `rg`/`grep` exit-1 results -> `{r_tm.get('bash_only', {}).get('error_rate_excl_rg_grep_exit1', 0) * 100:.2f}%` excl. `rg` exit-1) vs `task_subagent` `{ts_tm.get('bash_only', {}).get('error_rate', 0) * 100:.2f}%` (`{ts_tm.get('bash_only', {}).get('share_of_origin_results', 0) * 100:.1f}%` share; `{ts_tm.get('bash_only', {}).get('rg_grep_exit1_errors', 0)}` `rg`/`grep` exit-1 -> `{ts_tm.get('bash_only', {}).get('error_rate_excl_rg_grep_exit1', 0) * 100:.2f}%` excl. `rg` exit-1) vs `workflow_dag` `{wf_tm.get('bash_only', {}).get('error_rate', 0) * 100:.2f}%` (`{wf_tm.get('bash_only', {}).get('share_of_origin_results', 0) * 100:.1f}%` share; `{wf_tm.get('bash_only', {}).get('rg_grep_exit1_errors', 0)}` `rg`/`grep` exit-1 -> `{wf_tm.get('bash_only', {}).get('error_rate_excl_rg_grep_exit1', 0) * 100:.2f}%` excl. `rg` exit-1).",
                            f"  - `Read/Edit/Grep` (non-`Bash` file ops): root `{r_tm.get('read_edit_grep', {}).get('error_rate', 0) * 100:.2f}%` (`{r_tm.get('read_edit_grep', {}).get('errors', 0)}/{r_tm.get('read_edit_grep', {}).get('results', 0)}`) vs **`task_subagent` `{ts_tm.get('read_edit_grep', {}).get('error_rate', 0) * 100:.2f}%`** (`{ts_tm.get('read_edit_grep', {}).get('errors', 0)}/{ts_tm.get('read_edit_grep', {}).get('results', 0)}`, cold-start path guessing) vs **`workflow_dag` `{wf_tm.get('read_edit_grep', {}).get('error_rate', 0) * 100:.2f}%`** (`{wf_tm.get('read_edit_grep', {}).get('errors', 0)}/{wf_tm.get('read_edit_grep', {}).get('results', 0)}`); parallel/sibling cancellations `{ {o: tmix.get(o, {}).get('sibling_or_parallel_cancelled_errors', 0) for o in ('root', 'task_subagent', 'workflow_dag')} }`.",
                            f"- Orchestration tooling: Agent `{tc.get('Agent', 0)}`, SendMessage `{tc.get('SendMessage', 0)}`, TaskStop `{tc.get('TaskStop', 0)}`, AskUserQuestion `{tc.get('AskUserQuestion', 0)}` calls; post-Turn-1 human fan-out requests `{hs['by_category_post_t1'].get('delegation_request', 0)}`, scope-violation complaints `{hc['by_category_post_t1'].get('scope_violation', 0)}`, post-Turn-1 re-review demands `{hs['re_review_demand_turns_post_t1']}`.",
                            "",
                            "Representative redacted post-Turn-1 delegation turns:",
                            "",
                            _fence_samples(dlg, 3, 200),
                        ]
                    ),
                ),
                (
                    "2. Attribution & Skill Implication",
                    f"- **AF-7**: de-confounding `task_subagent` (`{ts_o.get('error_rate', 0) * 100:.2f}%` overall, `{ts_tm.get('read_edit_grep', {}).get('error_rate', 0) * 100:.2f}%` on `Read/Edit/Grep`) from `workflow_dag` (`{wf_o.get('error_rate', 0) * 100:.2f}%` overall, only `{wf_tm.get('read_edit_grep', {}).get('error_rate', 0) * 100:.2f}%` on `Read/Edit/Grep` where errors come instead from `Bash` `rg` probes and `StructuredOutput`/API schema checks) shows that cold-start interactive subagents suffer higher file-navigation error rates than root (`{ts_tm.get('read_edit_grep', {}).get('error_rate', 0) * 100:.2f}%` vs `{r_tm.get('read_edit_grep', {}).get('error_rate', 0) * 100:.2f}%`), plus higher `Bash` concentration (`{ts_tm.get('bash_only', {}).get('share_of_origin_results', 0) * 100:.1f}%` vs `{r_tm.get('bash_only', {}).get('share_of_origin_results', 0) * 100:.1f}%`).\n- **DM-1**: batch fan-out is launched without per-subagent file-path anchors, Done Contracts, or search-scope witnesses, shifting cold-start discovery failures and result reconciliation back onto the human.\n- **SK-01**: right-size gate keeps 1-2 file tasks single-threaded and requires explicit file targets, ownership boundaries, and search-scope witnesses before spawning subagents.\n\n" + prov,
                ),
            ],
        )
    )
    return cases


# --------------------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------------------
def headline(m: dict[str, Any]) -> dict[str, Any]:
    c, mp, fc = m["claude_code"], m["meta_g01_ledger"], m["folder_clones"]
    gs = m["cursor"].get("global_state", {})
    ai = m["cursor"].get("ai_code_tracking", {})
    nrb = c.get("non_root_transcript_breakdown", {})
    tspan = m.get("temporal_span_deconfounding", {})
    return {
        "sampled_at_utc": m["sampled_at_utc"],
        "active_dialogue_span_utc": tspan.get("active_dialogue_span_utc"),
        "active_dialogue_months": tspan.get("active_dialogue_months"),
        "earliest_config_file_mtime": tspan.get("earliest_config_file_mtime"),
        "claude_root_sessions": c["root_session_files"],
        "claude_non_root_transcripts": c["subagent_transcript_files"],
        "claude_interactive_task_subagents": nrb.get("interactive_task_subagent_files"),
        "claude_workflow_engine_files": nrb.get("workflow_engine_files_total"),
        "claude_task_fanout_median": nrb.get("task_subagent_fanout_per_root", {}).get("median"),
        "claude_human_turns": c["human_user_turns"],
        "claude_human_turns_post_t1": c.get("human_user_turns_post_t1"),
        "claude_tool_calls": c["tool_calls_total"],
        "claude_tool_error_rate": c["tool_error_rate"],
        "claude_tool_error_rate_3way": {
            k: v.get("error_rate") for k, v in (c.get("tool_error_rate_by_origin_3way") or {}).items()
        },
        "claude_task_subagent_error_elevation_pct": c.get("task_subagent_vs_root_error_elevation_pct"),
        "claude_correction_ratio_post_t1": c.get("human_correction_ratio_post_t1"),
        "claude_re_review_ratio_post_t1": c.get("re_review_demand_ratio_post_t1"),
        "claude_compactions_root_dedup": c["compaction"]["compact_boundaries_root"],
        "claude_compactions_root_auto": c["compaction"].get("compact_boundaries_root_auto"),
        "claude_compactions_root_manual": c["compaction"].get("compact_boundaries_root_manual"),
        "meta_g01_ledger_rows": mp.get("ledger_rows"),
        "meta_g01_recur_share": mp.get("recur_share_of_events"),
        "meta_g01_rules_by_status": mp.get("rules_by_status"),
        "cursor_bubbles": gs.get("bubbles"),
        "cursor_tool_non_completed_total_rate": gs.get("tool_non_completed_total_rate"),
        "cursor_tool_error_only_rate": gs.get("tool_error_only_rate"),
        "cursor_explicit_popup_accept_rate": gs.get("explicit_popup_accept_rate"),
        "cursor_effective_accept_rate_incl_cancelled": gs.get("effective_decision_accept_rate_incl_cancelled"),
        "cursor_inline_diff_fates_records": (gs.get("codeBlockPartialInlineDiffFates") or {}).get("records_total"),
        "cursor_line_weighted_ai_share_pct": ai.get("line_weighted_ai_share_pct"),
        "cursor_unattributed_share_pct": ai.get("unattributed_share_pct"),
        "clone_folders": fc.get("clone_folders"),
        "clone_redundant_loc_share": fc.get("redundant_loc_share"),
    }


def write_outputs(m: dict[str, Any], out_dir: Path) -> list[Path]:
    cases = build_cases(m)
    records = [rec for rec, _ in cases]
    rendered = [(rec, render_case_markdown(rec, secs)) for rec, secs in cases]
    metrics_path = out_dir / "metrics" / "claude_cursor_metrics.json"
    index_path = out_dir / "index" / "cases_claude_cursor.jsonl"
    cases_dir = out_dir / "cases"
    for p in [metrics_path, index_path] + [cases_dir / f"{r['case_id']}.md" for r in records]:
        if p.is_symlink():
            raise RuntimeError(f"Refusing to write through symlink: {p}")
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    cases_dir.mkdir(parents=True, exist_ok=True)
    tmp = metrics_path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(strip_private(m), ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(metrics_path)
    write_jsonl_atomic(index_path, [{k: scrub(v) if isinstance(v, str) else v for k, v in r.items()} for r in records])
    written = [metrics_path, index_path]
    for rec, md in rendered:
        p = cases_dir / f"{rec['case_id']}.md"
        tmpc = p.with_suffix(".md.tmp")
        tmpc.write_text(scrub(md), encoding="utf-8")
        tmpc.replace(p)
        written.append(p)
    return written


def main(argv: list[str] | None = None, sources: Sources | None = None) -> int:
    ap = argparse.ArgumentParser(description="Mine Claude Code, Cursor and Meta-G01 governance traces.")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("--write", action="store_true")
    ap.add_argument("--output-dir", type=Path, default=REPO_ROOT / "corpus")
    ap.add_argument("--workers", type=int, default=0)
    ap.add_argument("--snapshot-cutoff-utc", default="auto")
    args = ap.parse_args(argv)
    src = sources or Sources()
    if args.workers:
        src.workers = args.workers
    if args.snapshot_cutoff_utc != "auto" or sources is None:
        src.snapshot_cutoff_utc = args.snapshot_cutoff_utc
    try:
        metrics = collect_metrics(src)
    except SandboxBlockedError as exc:
        print(f"[mine_claude_cursor] ERROR (exit={EXIT_SANDBOX_BLOCKED}): {exc}. Refusing to emit false-zero metrics.", file=sys.stderr)
        return EXIT_SANDBOX_BLOCKED
    if args.dry_run:
        print(json.dumps(strip_private(headline(metrics)), ensure_ascii=False, indent=2))
        return 0
    written = write_outputs(metrics, args.output_dir)
    for p in written:
        try:
            shown = p.relative_to(REPO_ROOT).as_posix()
        except ValueError:
            shown = scrub(str(p))
        print(f"[mine_claude_cursor] wrote {shown}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

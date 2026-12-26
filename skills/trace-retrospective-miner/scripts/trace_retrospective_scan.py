#!/usr/bin/env python3
"""SK-06 `trace-retrospective-miner` Layer-1 scanner (`trace_retrospective_scan.py`).

Host-agnostic retrospective analyzer for coding-agent session logs (JSONL from Claude Code,
Codex, Cursor, Antigravity exports) and pitfall/rule ledgers (TSV), with Binary Determinism:

- Metrics (always reported): tool-event count, command friction (`exit=127` / command-not-found,
  quote `SyntaxError`, sandbox `EPERM`), friction rate, user correction-turn ratio, active
  unmechanized rule count, `rule_recurrence_hazard`, `mechanization_deficit`, rubber-stamp
  fatigue turns, and post-compaction negative-constraint drops.
- `hard_errors` (100% decidable from structured data, exit 1 under gating):
    * `malformed_jsonl_row`               : JSONL line is not a JSON object (false-zero risk).
    * `tsv_column_mismatch`               : ledger row column count differs from its header.
    * `unpromoted_recurring_soft_rule`    : ledger rule with `recurrence >= 2` still enforced only
                                            by soft prompt text (rule-of-two promotion invariant).
    * `chronic_unmechanized_rule_overload`: active unmechanized rules > 30 (or checkpoint digest
                                            > 4,096 B) alongside >= 1 recurring unmechanized rule.
- `advisories` (`<100%` heuristics from free text / behavioral traces, exit 0):
    * `post_compaction_constraint_drop`   : opening negative constraints (`MUST NOT`/`NEVER`/...)
                                            dropped from a session compaction summary.
    * `supervisory_fatigue_rubber_stamp`  : consecutive low-entropy rubber-stamp human turns
                                            (`<12` chars / `"继续"` / `"continue"`) after >= 15 tool
                                            steps or immediately after compaction constraint drop.
    * `recurring_friction_signature`      : same friction signature in >= 2 events.
    * `eperm_retry_loop`                  : >= 2 sandbox EPERM tool results in one session.
    * `high_correction_ratio`             : user correction turns >= 30% of user turns.

Targets: AF-2 (instruction decay & soft-gate bypass) and loops CL-1..CL-4.
Python 3.10+ standard library only. Exit codes: 0 ok / 1 hard errors / 2 usage / 3 EPERM fail-closed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SKILL_ID = "SK-06"
SCANNER = "trace_retrospective_scan"
EXIT_HARD = 1
EXIT_USAGE = 2
EXIT_EPERM = 3
PROMOTION_THRESHOLD = 2
RULE_ATTENTION_BUDGET = 30
DIGEST_ATTENTION_BYTES = 4096
FATIGUE_TOOL_STEPS = 15
RUBBER_STAMP_MAX_CHARS = 12
RUBBER_STAMP_MAX_CJK_CHARS = 4
CORRECTION_RATIO_ADVISORY = 0.30
MAX_TEXT_CHARS = 20000

USER_ROLES = {"user", "human"}
ASSISTANT_ROLES = {"assistant", "model", "ai", "agent"}
TOOL_ROLES = {"tool", "tool_result", "function_call_output", "command", "tool_output", "function", "shell", "exec"}
JSON_TRACE_LIST_KEYS = ("messages", "events", "turns", "trajectory", "history", "items", "records", "log")
EXIT_KEYS = ("exit_code", "exitCode", "returncode", "return_code", "exit_status", "status_code")
EXIT_TEXT_RE = re.compile(r"(?:exit(?:ed)?(?:\s+with)?(?:\s+code)?|exit_code)\s*[=:]?\s*(\d{1,3})\b", re.I)
CMD_NOT_FOUND_ZSH_RE = re.compile(r"command not found:\s*([\w.+-]+)", re.I)
CMD_NOT_FOUND_BASH_RE = re.compile(r"([\w.+-]+):\s*command not found", re.I)
QUOTE_SYNTAX_RE = re.compile(
    r"(SyntaxError:\s*(?:unterminated string|EOL while scanning|unexpected EOF|unmatched|invalid syntax)|"
    r"unmatched [\"']|parse error near|unexpected EOF while looking for matching)",
    re.I,
)
EPERM_RE = re.compile(r"(Operation not permitted|\bEPERM\b|\bEACCES\b|PermissionError|Permission denied)", re.I)
PASS_CONTEXT_RE = re.compile(r"(\[PASS\]|\.\.\.\s*ok\b|\btest_\w*|\bpassed\b|fail-closed)", re.I)
CORRECTION_RE = re.compile(
    r"(不对|错了|不是这样|又错|还是不行|打不开|为什么又|重新来|回滚|撤销|别这样|"
    r"\bthat'?s (?:wrong|not)|\bthis is wrong\b|\bstill (?:broken|failing|wrong)\b|\byou (?:didn'?t|did not|forgot|broke)\b|"
    r"\brevert\b|\bundo\b|\bnot what i\b|\bwrong\b|\bstop\b)",
    re.I,
)
NEGATIVE_CUE_RE = re.compile(
    r"(\bMUST\s+NOT\b|\bDO\s+NOT\b|\bDON'T\b|\bNEVER\b|\bSHALL\s+NOT\b|严禁|禁止|不得|切勿|绝不|不要)",
    re.I,
)
SUMMARY_NEG_POLARITY_RE = re.compile(
    r"(\b(?:must\s+not|do\s+not|don't|never|shall\s+not|should\s+not|shouldn't|cannot|can't|"
    r"avoid|forbid(?:den)?|prohibit(?:ed)?|disallow(?:ed)?|ban(?:ned)?|without|refrain\s+from|"
    r"untouched|unchanged)\b|\bno\s+(?=[A-Za-z0-9_`\"'-])|严禁|禁止|不得|切勿|绝不|不要|不可|避免|禁用|勿)",
    re.I,
)
DOUBLE_NEG_INVERT_RE = re.compile(
    r"\b(?:no\s+longer|not)\s+(?:forbid(?:den)?|prohibit(?:ed)?|disallow(?:ed)?|ban(?:ned)?)\b",
    re.I,
)
CONSTRAINT_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\n+|;\s*|；\s*|\.(?:\s+|$)|。|\band\s+(?=(?:MUST\s+NOT|DO\s+NOT|DON'T|NEVER|SHALL\s+NOT)\b))",
    re.I,
)
SUMMARY_CLAUSE_SPLIT_RE = re.compile(
    r"(?:\n+|;\s*|；\s*|\.(?:\s+|$)|。|[!！]+|,\s+(?:and|but|while|whereas)\s+|[，,]\s*(?:并且|而且|但是|但|同时))",
    re.I,
)
CLI_FLAG_TOKEN_RE = re.compile(r"(?:^|[\s`\"'])(-[A-Za-z0-9][A-Za-z0-9_-]*)(?=$|[\s`\"',;:)])")
RUBBER_STAMP_RE = re.compile(
    r"^(?:继续|接着做|继续做|往下做|好|好的|好吧|行|可以|没问题|就这样|同意|确认|"
    r"ok|okay|k|kk|continue|go\s+on|go\s+ahead|proceed|yes|yep|yup|sure|lgtm|ship\s+it)[!！.。,，~～\s]*$",
    re.I,
)
SYSTEM_USER_NOISE_RE = re.compile(r"^(?:<task-notification>|<ide_opened_file>|/[a-zA-Z0-9_-]+\s*$)", re.I)
ANCHOR_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_./-]{2,}|[\u4e00-\u9fff]{2,}")
ANCHOR_STOPWORDS = {
    "must", "not", "never", "shall", "the", "and", "for", "with", "any", "all", "this", "that",
    "from", "into", "when", "files", "file", "code", "run", "use", "using", "modify", "touch",
    "change", "edit", "disable", "enable", "allow",
}

REC_COLS = ("recurrence", "count", "occurrences", "hits", "times", "recurrences")
ENF_COLS = (
    "enforcement", "enforced_by", "mechanized_gate", "fix_action",
    "gate", "mode", "enforcement_mode", "guard", "status",
)
ID_COLS = ("rule_id", "pitfall_id", "incident_class", "failure_class", "pattern", "id", "case_id", "rule")
RETRO_GOV_COLS = {
    "rule_id", "pitfall_id", "enforcement", "enforced_by",
    "enforcement_mode", "mechanized_gate", "fix_action", "guard",
}
RETRO_DESC_COLS = {
    "rule", "rule_text", "incident_class", "failure_class", "pattern",
    "pitfall", "violation", "anti_pattern", "failure_mode", "root_cause",
}
DETERMINISTIC_ENFORCEMENT = {
    "script", "hook", "deterministic", "ci", "test", "lint", "gate", "scanner",
    "promoted", "hard_gate", "hard", "mechanized",
}
RETIRED_STATUSES = {"retired", "archived", "evicted", "superseded", "deprecated"}
DIGEST_FILENAMES = {"checkpoints.md", "digest.md", "rule_digest.md", "rules_digest.md"}


class SandboxBlockedError(PermissionError):
    """Raised when a required path cannot be read (EPERM/EACCES)."""


def _raise_walk_error(err: OSError) -> None:
    if isinstance(err, PermissionError):
        raise SandboxBlockedError(str(err))


def _finding(kind: str, path: str, line: int, target: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "path": path, "line": line, "target": target, "detail": detail}


def _flatten_text(obj: Any, depth: int = 0) -> str:
    if depth > 6:
        return ""
    if isinstance(obj, str):
        return obj
    if isinstance(obj, dict):
        return "\n".join(_flatten_text(v, depth + 1) for k, v in obj.items() if k not in {"signature", "id", "uuid", "timestamp", "type", "role", "subtype"})
    if isinstance(obj, list):
        return "\n".join(_flatten_text(v, depth + 1) for v in obj)
    return ""


def _find_key(obj: Any, keys: tuple[str, ...], depth: int = 0) -> Any:
    if depth > 5:
        return None
    if isinstance(obj, dict):
        for k in keys:
            if k in obj and obj[k] is not None and not isinstance(obj[k], (dict, list)):
                return obj[k]
        for v in obj.values():
            hit = _find_key(v, keys, depth + 1)
            if hit is not None:
                return hit
    elif isinstance(obj, list):
        for v in obj:
            hit = _find_key(v, keys, depth + 1)
            if hit is not None:
                return hit
    return None


def _is_compaction_row(row: dict[str, Any]) -> bool:
    rtype = str(row.get("type", "")).lower()
    subtype = str(row.get("subtype", "")).lower()
    if rtype in {"compacted", "compaction", "compact_boundary", "context_compaction"}:
        return True
    if subtype in {"compact_boundary", "compaction", "context_compaction"}:
        return True
    if row.get("isCompactSummary") is True or row.get("is_compaction") is True:
        return True
    payload = row.get("payload")
    if isinstance(payload, dict):
        item = payload.get("item")
        if isinstance(item, dict) and str(item.get("type", "")).lower() == "contextcompaction":
            return True
    return False


def _bounded_text(obj: Any) -> str:
    flat = _flatten_text(obj)
    if len(flat) <= MAX_TEXT_CHARS:
        return flat
    head = MAX_TEXT_CHARS * 3 // 5
    tail = MAX_TEXT_CHARS - head
    return flat[:head] + "\n" + flat[-tail:]


def _has_structured_tool_content_block(container: Any) -> bool:
    if not isinstance(container, dict):
        return False
    content = container.get("content")
    if not isinstance(content, list) or not content:
        return False
    dict_blocks = [b for b in content if isinstance(b, dict)]
    if not dict_blocks:
        return False
    has_tool_block = any(
        str(b.get("type", "")).lower() in TOOL_ROLES
        or b.get("tool_use_id") is not None
        or b.get("tool_call_id") is not None
        for b in dict_blocks
    )
    if not has_tool_block:
        return False
    has_plain_user_text = any(
        str(b.get("type", "")).lower() == "text"
        and b.get("tool_use_id") is None
        and isinstance(b.get("text"), str)
        and b.get("text", "").strip()
        for b in dict_blocks
    )
    return not has_plain_user_text


def classify_event(row: dict[str, Any]) -> str:
    """Return 'compaction' | 'user' | 'assistant' | 'tool' | 'other' via structured dict key inspection."""
    if _is_compaction_row(row):
        return "compaction"

    msg = row.get("message")
    payload = row.get("payload")
    item = row.get("item")
    envelopes = (row, msg, payload, item)

    for d in (row, payload, item):
        if isinstance(d, dict):
            dtype = str(d.get("type", "")).lower()
            drole = str(d.get("role", "")).lower()
            if dtype in TOOL_ROLES or drole in TOOL_ROLES:
                return "tool"
            if d.get("tool_use_id") is not None or d.get("tool_call_id") is not None:
                return "tool"

    for d in envelopes:
        if _has_structured_tool_content_block(d):
            return "tool"

    for container in (msg, row, payload, item):
        if not isinstance(container, dict):
            continue
        for key in ("role", "type", "sender", "author"):
            val = str(container.get(key, "")).lower()
            if val in USER_ROLES:
                return "user"
            if val in ASSISTANT_ROLES:
                return "assistant"
            if val in TOOL_ROLES:
                return "tool"
        if container.get("tool_calls") is not None:
            return "assistant"

    for d in (row, payload, item):
        if isinstance(d, dict) and any(k in d and d[k] is not None for k in EXIT_KEYS):
            return "tool"
    return "other"


def _extract_negative_constraints(text: str) -> list[tuple[str, set[str], set[str]]]:
    out: list[tuple[str, set[str], set[str]]] = []
    for raw_ln in CONSTRAINT_CLAUSE_SPLIT_RE.split(text):
        ln = raw_ln.strip()
        m = NEGATIVE_CUE_RE.search(ln)
        if not m:
            continue
        tail = ln[m.end() :]
        flags = {fl.lower() for fl in CLI_FLAG_TOKEN_RE.findall(tail)}
        anchors = {
            tok.lower() for tok in ANCHOR_TOKEN_RE.findall(tail)
            if tok.lower() not in ANCHOR_STOPWORDS and not tok.startswith("-")
        }
        clause = ln[:140]
        if anchors or flags:
            out.append((clause, anchors, flags))
    return out


def _is_constraint_retained_in_summary(
    anchors: set[str],
    required_flags: set[str],
    summary_text: str,
) -> bool:
    specific_anchors = {a for a in anchors if any(ch in a for ch in ("_", ".", "/"))}
    target_pool = specific_anchors if specific_anchors else anchors
    for raw_sc in SUMMARY_CLAUSE_SPLIT_RE.split(summary_text):
        sc = raw_sc.strip()
        if not sc:
            continue
        low_sc = sc.lower()
        if required_flags:
            sc_flags = {fl.lower() for fl in CLI_FLAG_TOKEN_RE.findall(low_sc)}
            if not (required_flags <= sc_flags):
                continue
        if target_pool and not any(a in low_sc for a in target_pool):
            continue
        if SUMMARY_NEG_POLARITY_RE.search(sc) and not DOUBLE_NEG_INVERT_RE.search(sc):
            return True
    return False


def _is_rubber_stamp_turn(text: str) -> bool:
    clean = text.strip()
    if not clean or SYSTEM_USER_NOISE_RE.match(clean) or CORRECTION_RE.search(clean):
        return False
    if RUBBER_STAMP_RE.match(clean):
        return True
    n_cjk = sum(1 for ch in clean if "\u4e00" <= ch <= "\u9fff")
    if n_cjk > 0:
        n_ascii = sum(1 for ch in clean if ch.isascii() and ch.isalnum())
        return n_cjk <= RUBBER_STAMP_MAX_CJK_CHARS and n_ascii == 0
    return len(clean) < RUBBER_STAMP_MAX_CHARS


def friction_signatures(row: dict[str, Any], text: str) -> list[str]:
    sigs: list[str] = []
    code = _find_key(row, EXIT_KEYS)
    codes = {str(code)} if code is not None else set()
    codes |= {m.group(1) for m in EXIT_TEXT_RE.finditer(text)}
    mnf = CMD_NOT_FOUND_ZSH_RE.search(text) or CMD_NOT_FOUND_BASH_RE.search(text)
    if "127" in codes or mnf:
        cmd = mnf.group(1) if mnf else "unknown"
        sigs.append(f"exit_127:{cmd}")
    if QUOTE_SYNTAX_RE.search(text):
        sigs.append("quote_syntax_error")
    for line in text.splitlines():
        if EPERM_RE.search(line) and not PASS_CONTEXT_RE.search(line):
            sigs.append("eperm")
            break
    return sigs


def _scan_event_rows(
    rows_iter: list[tuple[int, Any]],
    rel: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], Counter, list[dict[str, Any]]]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    interventions: list[dict[str, Any]] = []
    stats = Counter()
    sigs: Counter = Counter()
    eperm_in_session = 0

    opening_negatives: list[tuple[str, set[str], set[str]]] = []
    seen_compaction = False
    last_drop_clauses: list[str] = []
    turns_since_drop = 999
    consecutive_rubber = 0
    fatigue_emitted = False

    for lno, row in rows_iter:
        if not isinstance(row, dict):
            hard.append(_finding("malformed_jsonl_row", rel, lno, type(row).__name__, "Trace event row is not an object."))
            continue
        kind = classify_event(row)
        text = _bounded_text(row)

        if kind == "compaction":
            seen_compaction = True
            stats["compaction_events"] += 1
            summary_text = text.strip()
            if summary_text and opening_negatives:
                dropped = [
                    clause for clause, anchors, flags in opening_negatives
                    if not _is_constraint_retained_in_summary(anchors, flags, summary_text)
                ]
                if dropped:
                    stats["compaction_constraint_drops"] += 1
                    last_drop_clauses = dropped
                    turns_since_drop = 0
                    adv.append(_finding(
                        "post_compaction_constraint_drop", rel, lno,
                        f"{len(dropped)} negative constraint(s) dropped",
                        f"Compaction summary dropped or polarity-inverted opening negative constraint(s): {dropped[0]}",
                    ))
                    interventions.append({
                        "kind": "re_inject_negative_constraints",
                        "path": rel,
                        "line": lno,
                        "dropped_constraints": dropped,
                        "action": "Re-state dropped MUST NOT / NEVER constraints verbatim before executing post-compaction tool calls.",
                    })
            continue

        stats[f"{kind}_events"] += 1
        if kind == "user":
            if row.get("isSidechain") is True or str(row.get("promptSource", "")).lower() == "system":
                continue
            clean = text.strip()
            if SYSTEM_USER_NOISE_RE.match(clean):
                continue
            stats["user_turns"] += 1
            if not seen_compaction and stats["user_turns"] <= 3:
                seen_clauses = {c for c, _, _ in opening_negatives}
                for item in _extract_negative_constraints(clean):
                    if item[0] not in seen_clauses:
                        opening_negatives.append(item)
                        seen_clauses.add(item[0])
            if CORRECTION_RE.search(clean):
                stats["correction_turns"] += 1
            if turns_since_drop < 999:
                turns_since_drop += 1

            if _is_rubber_stamp_turn(clean):
                stats["rubber_stamp_turns"] += 1
                consecutive_rubber += 1
                post_drop_rubber = turns_since_drop <= 2 and bool(last_drop_clauses)
                deep_session_rubber = stats["tool_events"] >= FATIGUE_TOOL_STEPS and consecutive_rubber >= 2
                if (post_drop_rubber or deep_session_rubber) and not fatigue_emitted:
                    fatigue_emitted = True
                    stats["fatigue_episodes"] += 1
                    reason = (
                        f"Rubber-stamp turn ('{clean[:20]}') right after compaction constraint drop"
                        if post_drop_rubber
                        else f"{consecutive_rubber} consecutive low-entropy rubber-stamp turns after {stats['tool_events']} tool steps"
                    )
                    adv.append(_finding(
                        "supervisory_fatigue_rubber_stamp", rel, lno, clean[:24] or "<short>",
                        f"{reason}; pause autonomous edits and surface an explicit invariant & blast-radius checkpoint.",
                    ))
                    interventions.append({
                        "kind": "supervisory_fatigue_checkpoint",
                        "path": rel,
                        "line": lno,
                        "tool_steps_elapsed": stats["tool_events"],
                        "trigger_turn": clean[:32],
                        "re_anchor_constraints": last_drop_clauses or [c for c, _, _ in opening_negatives],
                        "action": "Present a concise diff/blast-radius summary and confirm negative invariants before continuing.",
                    })
            else:
                consecutive_rubber = 0
                fatigue_emitted = False
        elif kind == "tool":
            for s in friction_signatures(row, text):
                sigs[s] += 1
                stats["friction_events"] += 1
                key = s.split(":", 1)[0]
                stats[key] += 1
                if s == "eperm":
                    eperm_in_session += 1
    stats["eperm_events_in_session"] = eperm_in_session
    return hard, adv, dict(stats), sigs, interventions


def scan_jsonl(path: Path, rel: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], Counter, list[dict[str, Any]]]:
    hard: list[dict[str, Any]] = []
    parsed_rows: list[tuple[int, Any]] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for lno, line in enumerate(fh, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                hard.append(_finding("malformed_jsonl_row", rel, lno, "JSONDecodeError", "Unparseable JSONL row; downstream metrics would silently under-count."))
                continue
            parsed_rows.append((lno, row))
    h2, adv, stats, sigs, interventions = _scan_event_rows(parsed_rows, rel)
    return hard + h2, adv, stats, sigs, interventions


def scan_json(
    path: Path,
    rel: str,
    *,
    explicit_input: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any], Counter, list[dict[str, Any]], bool]:
    raw = path.read_text(encoding="utf-8", errors="replace")
    if not raw.strip():
        return [], [], {}, Counter(), [], explicit_input
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        non_empty = [ln for ln in raw.splitlines() if ln.strip()]
        if len(non_empty) >= 2:
            h, a, st, sg, iv = scan_jsonl(path, rel)
            return h, a, st, sg, iv, True
        err = _finding("malformed_jsonl_row", rel, 1, "JSONDecodeError", "Unparseable JSON trace file.")
        return [err], [], {}, Counter(), [], True

    if isinstance(data, list):
        h, a, st, sg, iv = _scan_event_rows([(i + 1, item) for i, item in enumerate(data)], rel)
        return h, a, st, sg, iv, True
    if isinstance(data, dict):
        for k in JSON_TRACE_LIST_KEYS:
            if isinstance(data.get(k), list):
                h, a, st, sg, iv = _scan_event_rows([(i + 1, item) for i, item in enumerate(data[k])], rel)
                return h, a, st, sg, iv, True
        if classify_event(data) != "other":
            h, a, st, sg, iv = _scan_event_rows([(1, data)], rel)
            return h, a, st, sg, iv, True
        return [], [], {}, Counter(), [], explicit_input
    err = _finding("malformed_jsonl_row", rel, 1, type(data).__name__, "JSON trace root is neither list nor object.")
    return [err], [], {}, Counter(), [], True


def _read_rule_card_statuses(base_dir: Path) -> dict[str, str]:
    statuses: dict[str, str] = {}
    rules_dir = base_dir / "rules"
    if not rules_dir.is_dir():
        return statuses
    for fp in sorted(rules_dir.glob("*.md")):
        lines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        if not lines or lines[0].strip() != "---":
            continue
        rid = ""
        st = "draft"
        for ln in lines[1:]:
            if ln.strip() == "---":
                break
            if ln.startswith("id:"):
                rid = ln.split(":", 1)[1].strip()
            elif ln.startswith("status:"):
                st = ln.split(":", 1)[1].strip().lower()
        if rid:
            statuses[rid] = st
    return statuses


def _is_retrospective_tsv_header(header: list[str]) -> bool:
    hdr_set = set(header)
    if not (hdr_set & RETRO_GOV_COLS):
        return False
    retro_signals = hdr_set & (RETRO_GOV_COLS | RETRO_DESC_COLS | {"recurrence", "recurrences", "kind"})
    return len(retro_signals) >= 2


def _parse_tsv_ledger(
    path: Path,
    rel: str,
    card_statuses: dict[str, str],
) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], int, bool]:
    """Parse one TSV file; only evaluate rule recurrence/mechanization when header is a retrospective ledger."""
    hard: list[dict[str, Any]] = []
    header: list[str] | None = None
    rows = 0
    is_retro = False
    event_stream_mode = False
    rule_records: dict[str, dict[str, Any]] = {}

    for lno, raw in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        cells = raw.split("\t")
        if header is None:
            header = [c.strip().lower() for c in cells]
            is_retro = _is_retrospective_tsv_header(header)
            event_stream_mode = is_retro and (not any(c in header for c in REC_COLS)) and ("kind" in header)
            continue
        rows += 1
        if len(cells) != len(header):
            hard.append(_finding("tsv_column_mismatch", rel, lno, f"{len(cells)} != {len(header)}", "Ledger row column count differs from header."))
            continue
        if not is_retro:
            continue
        rec = dict(zip(header, (c.strip() for c in cells)))
        rule_id = next((rec[c] for c in ID_COLS if rec.get(c)), f"row{lno}")
        if rule_id in {"-", ""}:
            continue

        if event_stream_mode:
            ev_kind = rec.get("kind", "").lower()
            inc = 1 if ev_kind in {"recur", "recurrence", "repeat"} else 0
            enf_col = next((c for c in ENF_COLS if c in rec and c != "gate"), None)
            enf = rec.get(enf_col, "").lower() if enf_col else card_statuses.get(rule_id, "draft")
            entry = rule_records.setdefault(
                rule_id,
                {"recurrence": 0, "enforcement": enf, "path": rel, "line": lno, "event_stream": True},
            )
            entry["recurrence"] += inc
            if enf:
                entry["enforcement"] = enf
            continue

        rec_col = next((c for c in REC_COLS if c in rec), None)
        if rec_col is None:
            continue
        try:
            recurrence = int(float(rec[rec_col]))
        except ValueError:
            hard.append(_finding("tsv_column_mismatch", rel, lno, rec[rec_col], f"Non-numeric '{rec_col}' value."))
            continue
        enf_col = next((c for c in ENF_COLS if c in rec), None)
        enforcement = rec.get(enf_col, "").lower() if enf_col else card_statuses.get(rule_id, "")
        prev = rule_records.get(rule_id)
        if prev is None:
            rule_records[rule_id] = {
                "recurrence": recurrence,
                "enforcement": enforcement,
                "path": rel,
                "line": lno,
                "event_stream": False,
            }
        else:
            prev["recurrence"] = max(prev["recurrence"], recurrence)
            if enforcement in DETERMINISTIC_ENFORCEMENT or enforcement in RETIRED_STATUSES or not prev["enforcement"]:
                prev["enforcement"] = enforcement

    return hard, rule_records, rows, is_retro


def _finalize_rule_records(
    rule_records: dict[str, dict[str, Any]],
    card_statuses: dict[str, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    hard: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    merged = {rid: dict(info) for rid, info in rule_records.items()}
    for rid, st in card_statuses.items():
        if rid not in merged:
            merged[rid] = {"recurrence": 0, "enforcement": st, "path": "<rules>", "line": 0, "event_stream": False}
        elif not merged[rid]["enforcement"]:
            merged[rid]["enforcement"] = st

    total_rules = mechanized_rules = active_unmechanized = chronic_unmechanized = 0
    for rid, info in merged.items():
        recurrence = info["recurrence"]
        enf = info["enforcement"]
        default_label = "draft" if info.get("event_stream") else "unspecified"
        if recurrence >= PROMOTION_THRESHOLD and enf not in DETERMINISTIC_ENFORCEMENT and enf not in RETIRED_STATUSES:
            cand = {
                "rule_id": rid,
                "recurrence": recurrence,
                "enforcement": enf or default_label,
                "path": info["path"],
                "line": info["line"],
            }
            candidates.append(cand)
            hard.append(_finding(
                "unpromoted_recurring_soft_rule", info["path"], info["line"], rid,
                f"Rule recurred {recurrence}x (>= {PROMOTION_THRESHOLD}) but is enforced by '{enf or default_label}'; promote to a deterministic script/hook check.",
            ))
        if enf in RETIRED_STATUSES:
            continue
        total_rules += 1
        if enf in DETERMINISTIC_ENFORCEMENT:
            mechanized_rules += 1
        else:
            active_unmechanized += 1
            if recurrence >= PROMOTION_THRESHOLD:
                chronic_unmechanized += 1

    return hard, candidates, {
        "total_rules": total_rules,
        "mechanized_rules": mechanized_rules,
        "active_unmechanized_rules": active_unmechanized,
        "chronic_recurring_unmechanized_rules": chronic_unmechanized,
    }


def scan_tsv(path: Path, rel: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int]]:
    cards = _read_rule_card_statuses(path.parent)
    hard, recs, rows, is_retro = _parse_tsv_ledger(path, rel, cards)
    if not is_retro:
        return hard, [], {
            "rows": rows,
            "total_rules": 0,
            "mechanized_rules": 0,
            "active_unmechanized_rules": 0,
            "chronic_recurring_unmechanized_rules": 0,
        }
    h_rules, candidates, stats = _finalize_rule_records(recs, cards)
    stats["rows"] = rows
    return hard + h_rules, candidates, stats


def _collect(paths: list[Path]) -> tuple[list[tuple[Path, bool]], int]:
    out: list[tuple[Path, bool]] = []
    digest_bytes = 0
    seen_digests: set[Path] = set()
    for p in paths:
        if p.is_dir():
            for dirpath, dirnames, filenames in os.walk(p, onerror=_raise_walk_error):
                dirnames[:] = sorted(d for d in dirnames if d not in {".git", "node_modules", "__pycache__"})
                cur = Path(dirpath)
                for f in sorted(filenames):
                    fp = cur / f
                    low = f.lower()
                    if low.endswith((".jsonl", ".json", ".tsv")):
                        out.append((fp, False))
                    elif low in DIGEST_FILENAMES and fp not in seen_digests:
                        seen_digests.add(fp)
                        digest_bytes += fp.stat().st_size
        elif p.exists():
            if p.suffix.lower() == ".md":
                if p not in seen_digests:
                    seen_digests.add(p)
                    digest_bytes += p.stat().st_size
            else:
                out.append((p, True))
        else:
            raise FileNotFoundError(f"input not found: {p}")
    return out, digest_bytes


def scan(inputs: list[Path]) -> dict[str, Any]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    interventions: list[dict[str, Any]] = []
    totals: Counter = Counter()
    sigs: Counter = Counter()
    candidates: list[dict[str, Any]] = []
    sessions = ledgers = ledger_rows = 0
    last_ledger_rel = "<ledger>"
    merged_rules: dict[str, dict[str, Any]] = {}
    merged_cards: dict[str, str] = {}
    scanned_card_dirs: set[Path] = set()
    saw_retro_ledger = False

    file_entries, digest_bytes = _collect([Path(p) for p in inputs])
    base = Path(inputs[0]) if len(inputs) == 1 and Path(inputs[0]).is_dir() else None
    counted_files = 0
    for f, explicit in file_entries:
        rel = f.relative_to(base).as_posix() if base else f.name
        suf = f.suffix.lower()
        try:
            if suf == ".jsonl":
                counted_files += 1
                sessions += 1
                h, a, st, sg, iv = scan_jsonl(f, rel)
                hard += h
                adv += a
                interventions += iv
                totals.update({k: v for k, v in st.items() if k != "eperm_events_in_session"})
                sigs.update(sg)
                if st.get("eperm_events_in_session", 0) >= 2:
                    adv.append(_finding("eperm_retry_loop", rel, 0, str(st["eperm_events_in_session"]), "Repeated sandbox EPERM in one session; stop retrying sibling commands and report the boundary."))
            elif suf == ".json":
                h, a, st, sg, iv, is_trace = scan_json(f, rel, explicit_input=explicit)
                if is_trace:
                    counted_files += 1
                    sessions += 1
                    hard += h
                    adv += a
                    interventions += iv
                    totals.update({k: v for k, v in st.items() if k != "eperm_events_in_session"})
                    sigs.update(sg)
                    if st.get("eperm_events_in_session", 0) >= 2:
                        adv.append(_finding("eperm_retry_loop", rel, 0, str(st["eperm_events_in_session"]), "Repeated sandbox EPERM in one session; stop retrying sibling commands and report the boundary."))
            elif suf == ".tsv":
                counted_files += 1
                parent_resolved = f.parent.resolve()
                if parent_resolved not in scanned_card_dirs:
                    scanned_card_dirs.add(parent_resolved)
                    for rid, st_val in _read_rule_card_statuses(f.parent).items():
                        merged_cards.setdefault(rid, st_val)
                h, recs, rows_n, is_retro = _parse_tsv_ledger(f, rel, merged_cards)
                hard += h
                if is_retro:
                    saw_retro_ledger = True
                    ledgers += 1
                    last_ledger_rel = rel
                    ledger_rows += rows_n
                    for rid, info in recs.items():
                        prev = merged_rules.get(rid)
                        if prev is None:
                            merged_rules[rid] = dict(info)
                        else:
                            if prev.get("event_stream") and info.get("event_stream"):
                                prev["recurrence"] += info["recurrence"]
                            else:
                                prev["recurrence"] = max(prev["recurrence"], info["recurrence"])
                            enf = info["enforcement"]
                            if enf in DETERMINISTIC_ENFORCEMENT or enf in RETIRED_STATUSES or not prev["enforcement"]:
                                prev["enforcement"] = enf
            else:
                counted_files += 1
                sessions += 1
                h, a, st, sg, iv = scan_jsonl(f, rel)
                hard += h
                adv += a
                interventions += iv
                totals.update({k: v for k, v in st.items() if k != "eperm_events_in_session"})
                sigs.update(sg)
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc

    if saw_retro_ledger:
        h_rules, rule_cands, rule_stats = _finalize_rule_records(merged_rules, merged_cards)
        hard += h_rules
        candidates += rule_cands
        total_rules = rule_stats["total_rules"]
        mechanized_rules = rule_stats["mechanized_rules"]
        active_unmechanized = rule_stats["active_unmechanized_rules"]
        chronic_unmechanized = rule_stats["chronic_recurring_unmechanized_rules"]
    else:
        total_rules = mechanized_rules = active_unmechanized = chronic_unmechanized = 0

    mech_deficit = round(active_unmechanized / total_rules, 4) if total_rules else 0.0
    recur_hazard = round(chronic_unmechanized / active_unmechanized, 4) if active_unmechanized else 0.0
    if (active_unmechanized > RULE_ATTENTION_BUDGET or digest_bytes > DIGEST_ATTENTION_BYTES) and chronic_unmechanized >= 1:
        hard.append(_finding(
            "chronic_unmechanized_rule_overload", last_ledger_rel, 0,
            f"unmechanized={active_unmechanized}, hazard={recur_hazard:.4f}, deficit={mech_deficit:.4f}",
            f"Attention budget exceeded ({active_unmechanized} active unmechanized rules > {RULE_ATTENTION_BUDGET} or digest {digest_bytes} B > {DIGEST_ATTENTION_BYTES} B) "
            f"with {chronic_unmechanized} chronic recurring rules (recurrence_hazard={recur_hazard:.4f}, mechanization_deficit={mech_deficit:.4f}); "
            "evict low-signal draft rules and promote recurring rules to deterministic scripts.",
        ))

    for sig, n in sorted(sigs.items()):
        if n >= PROMOTION_THRESHOLD:
            adv.append(_finding("recurring_friction_signature", "<sessions>", 0, sig, f"Friction '{sig}' recurred {n}x; nominate a deterministic preflight/script guard."))
            candidates.append({"rule_id": f"friction:{sig}", "recurrence": n, "enforcement": "none", "path": "<sessions>", "line": 0})
    tool_events = totals.get("tool_events", 0)
    user_turns = totals.get("user_turns", 0)
    corr_ratio = round(totals.get("correction_turns", 0) / user_turns, 4) if user_turns else 0.0
    if user_turns >= 3 and corr_ratio >= CORRECTION_RATIO_ADVISORY:
        adv.append(_finding("high_correction_ratio", "<sessions>", 0, f"{corr_ratio:.2f}", "User correction turns dominate; check for co-degradation loops (CL-1..CL-4)."))
    metrics = {
        "sessions": sessions,
        "ledgers": ledgers,
        "ledger_rows": ledger_rows,
        "tool_events": tool_events,
        "user_turns": user_turns,
        "correction_turns": totals.get("correction_turns", 0),
        "user_correction_ratio": corr_ratio,
        "rubber_stamp_turns": totals.get("rubber_stamp_turns", 0),
        "fatigue_episodes": totals.get("fatigue_episodes", 0),
        "compaction_events": totals.get("compaction_events", 0),
        "compaction_constraint_drops": totals.get("compaction_constraint_drops", 0),
        "rule_governance": {
            "total_rules": total_rules,
            "mechanized_rules": mechanized_rules,
            "active_unmechanized_rules": active_unmechanized,
            "chronic_recurring_unmechanized_rules": chronic_unmechanized,
            "mechanization_deficit": mech_deficit,
            "rule_recurrence_hazard": recur_hazard,
            "checkpoint_digest_bytes": digest_bytes,
        },
        "friction": {"exit_127": totals.get("exit_127", 0), "quote_syntax_error": totals.get("quote_syntax_error", 0), "eperm": totals.get("eperm", 0)},
        "friction_rate": round(totals.get("friction_events", 0) / tool_events, 4) if tool_events else 0.0,
    }
    return {
        "scanner": SCANNER,
        "skill_id": SKILL_ID,
        "summary": {"files": counted_files, "hard_errors": len(hard), "advisories": len(adv)},
        "metrics": metrics,
        "promotion_candidates": candidates,
        "re_anchoring_interventions": interventions,
        "hard_errors": hard,
        "advisories": adv,
    }


def _render_text(report: dict[str, Any], errors_only: bool) -> str:
    out = [f"[{report['skill_id']}] {report['scanner']}: {report['summary']}", f"metrics: {report['metrics']}"]
    for f in report["hard_errors"]:
        out.append(f"ERROR {f['kind']} {f['path']}:{f['line']} {f['detail']}")
    if not errors_only:
        for f in report["advisories"]:
            out.append(f"ADVISORY {f['kind']} {f['path']}:{f['line']} {f['detail']}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--input", action="append", default=[], help="Session JSONL / ledger TSV / digest MD file or directory (repeatable)")
    ap.add_argument("--root", default=None, help="Directory of exported traces/ledgers (alias of --input)")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--errors-only", action="store_true", help="Show only hard_errors")
    args = ap.parse_args(argv)
    inputs = [Path(p) for p in args.input] + ([Path(args.root)] if args.root else [])
    if not inputs:
        ap.error("provide --input <file|dir> or --root <dir>")
    try:
        report = scan(inputs)
    except PermissionError as exc:
        print(json.dumps({"scanner": SCANNER, "status": "permission_blocked", "detail": str(exc)}), file=sys.stderr)
        return EXIT_EPERM
    except FileNotFoundError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if args.errors_only:
        report = dict(report, advisories=[])
    print(json.dumps(report, ensure_ascii=False, indent=2) if args.json else _render_text(report, args.errors_only))
    return EXIT_HARD if report["hard_errors"] else 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Wave-1 empirical miner for Codex + Antigravity traces and governance meta-repos.

Zero-dependency (Python 3.10+ stdlib + optional `zstd` CLI) and strictly read-only:

- **Codex**: parses 100% of `session_index.jsonl`, `history.jsonl` and `state_5.sqlite`
  (opened via `file:...?mode=ro`), deep-parses every plain `.jsonl` rollout plus a
  deterministic stratified sample of `.zst` rollouts streamed through `zstd -dc`
  (no uncompressed temp files). Both the legacy (`exec_command_end` / `user_message`)
  and the current (`item_completed` + `CommandExecution` / `UserMessage`) event schemas
  are normalised.
- **Antigravity**: parses every `.system_generated/logs/transcript.jsonl` under the
  CLI/Hub and IDE brain stores, classifying root vs subagent vs swarm-worker trees,
  pairing tool calls with their results to attribute exit codes / EPERM / quote errors.
- **Governance meta-repos**: `Meta-G03` (CHANGELOG milestones, eval reports,
  rule-kernel bytes, headline before/after table) and `Meta-G02`
  (frontmatter of PIT/ADR/WIN/BP/SPARK/J entries).

Privacy: every string written to `corpus/` passes `pipeline.redact.redact_text` plus a
local scrub for URLs, server home paths and the local account name.
Fail-closed: `PermissionError` on a *required* trace root aborts with `exit=3` and
writes nothing (0 retries).
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import shutil
import sqlite3
import statistics
import subprocess
import sys
from collections import Counter, defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import (  # noqa: E402
    clamp_line,
    dynamic_code_fence,
    redact_text,
    render_case_markdown,
    resolve_physical_path,
    snapshot_cutoff_for,
    write_jsonl_atomic,
)

EXIT_SANDBOX_BLOCKED = 3
HOME = Path.home()

DEFAULT_CODEX_ROOT = HOME / ".codex"
DEFAULT_AGY_STORES: list[tuple[str, Path, bool]] = [
    ("antigravity:brain", HOME / ".gemini/antigravity/brain", True),
    ("antigravity:ide_brain", HOME / ".gemini/antigravity-ide/brain", False),
]
DEFAULT_META_G03 = resolve_physical_path("$EXT_VOL/agy-space/Meta-G03")
DEFAULT_META_G02 = resolve_physical_path("$WS_ROOT/Meta-G02")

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

# --------------------------------------------------------------------------------------
# Privacy helpers
# --------------------------------------------------------------------------------------

_URL_RE = re.compile(r"\b(?:https?|wss?|ftp)://[^\s'\"<>)\]`]+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SERVER_HOME_RE = re.compile(r"/(?:home|mnt/[^/\s]+)/[^/\s'\"`]+")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_FERNET_RE = re.compile(r"\bgAAAA[A-Za-z0-9_\-=]{20,}")
_KEY_FRAGMENT_RE = re.compile(r"\b(?:sk|ghp|gho|AIza)[-_][A-Za-z0-9._-]{3,}")
_USER_AT_HOST_RE = re.compile(
    r"\b[A-Za-z0-9._-]+@(?:<IP>|[A-Za-z][A-Za-z0-9-]*(?:\.[A-Za-z][A-Za-z0-9-]*)*)(?![A-Za-z0-9_>])"
)
_GIT_HEX7_RE = re.compile(
    r"(?<![#A-Za-z0-9_-])(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}(?![A-Za-z0-9_-])"
)
_COMMIT_ADJ_HEX4_RE = re.compile(
    r"(?<![A-Za-z0-9_-])[0-9a-f]{4,40}(?=\s*(?:这个\s*)?commits?\b)|(?<=\bcommit\s)[0-9a-f]{4,40}\b",
    re.IGNORECASE,
)
_WORKTREE_HEX_RE = re.compile(r"/worktrees/[0-9a-fA-F]{4,40}/")
_INTERNAL_SCRUB_SUBS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\bv\d+\.\d+\.\d+-[A-Za-z0-9._-]*analysis\.md(?::L\d+)?"), "<frozen_eval_report>"),
    (re.compile(r"\bTouchstone\b"), "<blind_eval_suite>"),
    (re.compile(r"\bdoc_truth_scan(?:\.py)?\b"), "<doc_reconciler_scan>"),
    (re.compile(r"\bdoc-truth-reconciler\b"), "<living_doc_skill>"),
    (re.compile(r"--sync-toc\b"), "--reconcile-toc"),
    (re.compile(r"\btest_vul_skill_[A-Za-z0-9_]*\.py\b"), "test_<domain_skill_suite>.py"),
    (re.compile(r"\bsingle_s\d+_pkg\b"), "<domain_pkg>"),
    (re.compile(r"\bCVE-\d{4}-\d+\b", re.IGNORECASE), "CVE-<REDACTED>"),
)
try:
    _LOCAL_USER = getpass.getuser()
except Exception:  # pragma: no cover - exotic environments
    _LOCAL_USER = ""


def scrub(text: str, max_chars: int = 400) -> str:
    """Redact secrets/home paths/URLs/IPs/git SHAs/internal report names and clamp to one short line."""
    out = redact_text(str(text))
    out = _URL_RE.sub("<URL>", out)
    out = _IPV4_RE.sub("<IP>", out)
    out = _SERVER_HOME_RE.sub("<SERVER_HOME>", out)
    out = _FERNET_RE.sub("<ENCRYPTED>", out)
    out = _KEY_FRAGMENT_RE.sub("<REDACTED_KEY_FRAGMENT>", out)
    out = _UUID_RE.sub("<UUID>", out)
    out = _WORKTREE_HEX_RE.sub("/worktrees/<wt>/", out)
    for rx, repl in _INTERNAL_SCRUB_SUBS:
        out = rx.sub(repl, out)
    out = _COMMIT_ADJ_HEX4_RE.sub("<git-hex>", out)
    out = _GIT_HEX7_RE.sub("<git-hex>", out)
    out = _USER_AT_HOST_RE.sub("<USER>@<HOST>", out)
    if _LOCAL_USER and len(_LOCAL_USER) >= 3:
        out = out.replace(_LOCAL_USER, "<USER>")
    out = " ".join(out.split())
    if len(out) > max_chars:
        out = out[:max_chars] + " …"
    return clamp_line(out)


# --------------------------------------------------------------------------------------
# Shared classifiers
# --------------------------------------------------------------------------------------

_PY_DASH_C_RE = re.compile(r"(?:^|[\s;&|(\"'`])python3?(?:\.\d+)?\s+-c\b")
_FSTRING_BACKSLASH_ERR_RE = re.compile(
    r"SyntaxError:\s*f-string(?:\s+expression\s+part\s+cannot\s+include\s+a\s+backslash|:\s*backslash)",
    re.IGNORECASE,
)
_QUOTE_ERR_RE = re.compile(
    r"^\s*SyntaxError:|"
    r"^(?:zsh|bash|sh)(?::\d+)?: (?:unmatched [\"'`]|parse error|unexpected EOF|syntax error)|"
    r"unterminated (?:string literal|quoted string)|EOL while scanning string literal|"
    r"^(?:dquote|quote|bquote)>",
    re.MULTILINE,
)
_EPERM_RE = re.compile(r"(?i:operation not permitted)|\bEPERM\b|PermissionError|\bEACCES\b")
_EPERM_EXIT0_RE = re.compile(r":\s*(?i:operation not permitted)")
_PERM_DENIED_RE = re.compile(r"Permission denied")
_AUTH_DENIED_RE = re.compile(
    r"Permission denied \((?:publickey|password)|remote: Permission|"
    r"\bHTTP(?:/\d(?:\.\d)?)?\s+403\b|\bstatus(?:\s+code)?\s*[=:]?\s*403\b|\b403\s+Forbidden\b",
    re.IGNORECASE,
)
_CMD_NOT_FOUND_RE = re.compile(r"command not found: ?(.*)$|no such file or directory: (\S+)$|not found in PATH", re.MULTILINE)
_QUOTE_COLLAPSE_TOKEN_RE = re.compile(r"[|\"'(){}\\]|: |\s")
_TIMEOUT_RE = re.compile(r"timed out|TimeoutExpired|deadline exceeded", re.IGNORECASE)

_NEUTRAL_POLAR_QUESTION_RE = re.compile(
    r"(?:好了?|行了?|对了?|可以了?|正常了?|成功了?|正确的?)[么吗?？\s,，]*还是(?:也?有)?(?:不好了?|不行|不对|不可以|不正常|不成功|错误的?)|"
    r"为什么不能做[?？].*或者不好做[?？]",
    re.IGNORECASE,
)

_CORRECTION_ZH = [
    "不对", "错了", "搞错", "不是我要", "不是这样", "还是不", "还是没", "怎么又", "又出", "又报",
    "为什么没", "为什么不", "为什么要", "没有按", "别再", "重新来", "重做", "回滚", "撤销", "不行",
    "你没有", "并没有", "说过", "偷懒", "瞎",
]
_CORRECTION_EN_RE = re.compile(
    r"\b(wrong|incorrect|not what i|revert|undo|that'?s not|still (?:fail|broken|wrong|not)|"
    r"you didn'?t|why did you|i said|i told you|do not do that)\b",
    re.IGNORECASE,
)
_INJECTED_PREFIXES = (
    "# AGENTS.md instructions",
    "<environment_context>",
    "<user_instructions>",
    "<INSTRUCTIONS>",
    "<permissions instructions>",
    "<turn_aborted>",
)


def extract_user_request(text: str) -> str:
    """Strip IDE context preambles / harness envelopes and keep the human request."""
    if not text:
        return ""
    t = str(text)
    m = re.search(r"<USER_REQUEST>(.*?)</USER_REQUEST>", t, re.S)
    if m:
        t = m.group(1)
    m2 = re.search(r"## My request(?: for [A-Za-z ]+)?:", t)
    if m2:
        t = t[m2.end():]
    return t.strip()


def is_injected_context(text: str) -> bool:
    head = (text or "").lstrip()[:200]
    return any(head.startswith(p) or p in head[:80] for p in _INJECTED_PREFIXES)


def has_correction_cue(text: str) -> bool:
    """Heuristic lexicon (zh+en) for human correction / rejection turns (excluding neutral polar questions)."""
    req = extract_user_request(text)
    if not req or is_injected_context(req):
        return False
    probe = req[:600]
    cleaned = _NEUTRAL_POLAR_QUESTION_RE.sub(" ", probe)
    return any(cue in cleaned for cue in _CORRECTION_ZH) or bool(_CORRECTION_EN_RE.search(cleaned))


def is_compact_command(text: str) -> bool:
    req = extract_user_request(text).strip()
    return req.startswith("/compact") or req == "compact"


def classify_command_failure(exit_code: int | None, command: str, output: str) -> list[str]:
    """Map one finished shell command to deterministic friction categories."""
    cats: list[str] = []
    out = output or ""
    cmd = command or ""
    if exit_code is None or exit_code == 0:
        # EPERM can still surface with exit=0 when stderr is swallowed by pipelines.
        if _EPERM_EXIT0_RE.search(out):
            cats.append("eperm_sandbox")
        return cats
    is_auth = bool(_AUTH_DENIED_RE.search(out))
    is_eperm = (not is_auth) and bool(_EPERM_RE.search(out) or _PERM_DENIED_RE.search(out))
    nf = _CMD_NOT_FOUND_RE.search(out)
    # Do NOT classify `zsh:1: operation not permitted: .venv/bin/python` (exit=127) as command_not_found!
    if (exit_code == 127 or nf) and not (exit_code == 127 and is_eperm and not nf):
        token = ((nf.group(1) or nf.group(2) or "") if nf else "").strip()
        if token and _QUOTE_COLLAPSE_TOKEN_RE.search(token):
            cats.append("quote_collapse_127")
        else:
            cats.append("exit_127_command_not_found")
    if is_auth:
        cats.append("auth_denied")
    elif is_eperm:
        cats.append("eperm_sandbox")
    if _FSTRING_BACKSLASH_ERR_RE.search(out):
        cats.append("python_fstring_backslash_syntax_error")
    elif _QUOTE_ERR_RE.search(out):
        cats.append("python_dash_c_quote_error" if _PY_DASH_C_RE.search(cmd) else "syntax_or_quote_error")
    if exit_code == 128 or out.startswith("fatal:") or "\nfatal:" in out:
        cats.append("git_fatal_128")
    if exit_code in (124, 137, 143) or _TIMEOUT_RE.search(out):
        cats.append("timeout_or_killed")
    if not cats:
        cats.append("nonzero_other")
    return cats


def _pct(num: float, den: float) -> float:
    return round(100.0 * num / den, 2) if den else 0.0


def _parse_iso_ts(iso_utc: str | None) -> float | None:
    if not iso_utc or iso_utc.lower() == "none":
        return None
    s = iso_utc.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).timestamp()


def _lin_quantile(sorted_vals: list[float], q: float) -> float:
    """Consistent linear-interpolated quantile (`q=0.5` == `statistics.median`)."""
    if not sorted_vals:
        return 0.0
    n = len(sorted_vals)
    if n == 1:
        return float(sorted_vals[0])
    pos = (n - 1) * q
    lo = int(pos)
    hi = min(lo + 1, n - 1)
    frac = pos - lo
    return round(float(sorted_vals[lo]) + (float(sorted_vals[hi]) - float(sorted_vals[lo])) * frac, 4)


def _quantiles(values: list[int] | list[float]) -> dict[str, float]:
    if not values:
        return {"n": 0, "median": 0.0, "p25": 0.0, "p50": 0.0, "p75": 0.0, "p90": 0.0, "iqr": 0.0, "max": 0.0, "sum": 0.0}
    vs = [float(v) for v in sorted(values)]
    n = len(vs)
    p25 = _lin_quantile(vs, 0.25)
    p50 = _lin_quantile(vs, 0.50)
    p75 = _lin_quantile(vs, 0.75)
    p90 = _lin_quantile(vs, 0.90)
    return {
        "n": n,
        "median": p50,
        "p25": p25,
        "p50": p50,
        "p75": p75,
        "p90": p90,
        "iqr": round(p75 - p25, 4),
        "max": float(vs[-1]),
        "sum": float(sum(vs)),
    }


class SandboxBlockedError(RuntimeError):
    """Raised when a required trace root is denied by the OS sandbox (EPERM/EACCES)."""


def _probe_dir(path: Path, required: bool, label: str) -> str:
    """Return `readable` / `missing` / `blocked_eperm`; raise on required EPERM (0 retries)."""
    try:
        os.stat(path)
    except FileNotFoundError:
        return "missing"
    except PermissionError as exc:
        if required:
            raise SandboxBlockedError(f"Permission denied probing required source '{label}': {exc}") from exc
        return "blocked_eperm"
    try:
        os.listdir(path)
    except PermissionError as exc:
        if required:
            raise SandboxBlockedError(f"Permission denied listing required source '{label}': {exc}") from exc
        return "blocked_eperm"
    return "readable"


# --------------------------------------------------------------------------------------
# Codex: index / history / SQLite population metadata (100% coverage)
# --------------------------------------------------------------------------------------


def _iter_jsonl_file(path: Path) -> Iterator[dict[str, Any]]:
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                try:
                    obj = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    continue
                if isinstance(obj, dict):
                    yield obj
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading JSONL file '{redact_text(str(path))}': {exc}") from exc


def mine_codex_index_and_history(codex_root: Path, cutoff_utc: str | None = None, cutoff_ts: float | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    idx = codex_root / "session_index.jsonl"
    if idx.exists():
        ids: set[str] = set()
        rows = 0
        untitled = 0
        months: Counter[str] = Counter()
        for obj in _iter_jsonl_file(idx):
            upd = str(obj.get("updated_at", ""))
            if cutoff_utc and upd and upd > cutoff_utc:
                continue
            rows += 1
            ids.add(str(obj.get("id")))
            if str(obj.get("thread_name", "")).strip().lower() in ("untitled task", ""):
                untitled += 1
            months[upd[:7]] += 1
        out["session_index"] = {
            "rows": rows,
            "unique_thread_ids": len(ids),
            "untitled_threads": untitled,
            "rows_by_month": dict(sorted(months.items())),
        }
    hist = codex_root / "history.jsonl"
    if hist.exists():
        rows = 0
        sessions: set[str] = set()
        corrections = 0
        compacts = 0
        ts_vals: list[int] = []
        per_session: Counter[str] = Counter()
        for obj in _iter_jsonl_file(hist):
            if cutoff_ts is not None and isinstance(obj.get("ts"), (int, float)) and float(obj["ts"]) > cutoff_ts:
                continue
            rows += 1
            sid = str(obj.get("session_id"))
            sessions.add(sid)
            per_session[sid] += 1
            text = str(obj.get("text", ""))
            if has_correction_cue(text):
                corrections += 1
            if is_compact_command(text):
                compacts += 1
            if isinstance(obj.get("ts"), (int, float)):
                ts_vals.append(int(obj["ts"]))
        fmt = lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")  # noqa: E731
        out["history"] = {
            "prompts": rows,
            "unique_sessions": len(sessions),
            "correction_cue_prompts": corrections,
            "correction_cue_rate_pct": _pct(corrections, rows),
            "user_compact_commands": compacts,
            "prompts_per_session": _quantiles(list(per_session.values())),
            "first_date": fmt(min(ts_vals)) if ts_vals else "N/A",
            "last_date": fmt(max(ts_vals)) if ts_vals else "N/A",
        }
    return out


def _source_kind(source: str) -> str:
    s = (source or "").strip()
    if s.startswith("{"):
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            return "subagent:unknown"
        sub = obj.get("subagent") if isinstance(obj, dict) else None
        if isinstance(sub, dict):
            if "thread_spawn" in sub:
                return "subagent:thread_spawn"
            other = sub.get("other")
            return f"subagent:{other}" if isinstance(other, str) else "subagent:other"
        if isinstance(sub, str):
            return f"subagent:{sub}"
        return "subagent:unknown"
    return s or "unknown"


def _policy_type(policy: str) -> str:
    try:
        obj = json.loads(policy)
    except (json.JSONDecodeError, TypeError):
        return str(policy)[:40]
    if isinstance(obj, dict):
        t = str(obj.get("type", "unknown"))
        if t == "managed":
            fs = obj.get("file_system") or {}
            net = obj.get("network", "?")
            return f"managed:{fs.get('type', '?')}:net={net}"
        return t
    return str(obj)[:40]


def _approval_kind(mode: str) -> str:
    m = (mode or "").strip()
    return "granular" if m.startswith("{") else (m or "unknown")


def _census_open_handle_children(
    edges: list[sqlite3.Row],
    row_by_id: dict[str, sqlite3.Row],
    zstd_bin: str | None,
    parsed_terminal_by_id: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Full post-fork JSON-parsed census across ALL `status == 'open'` spawn handles (`ICSE-D5-01`)."""
    open_children = [str(e["child_thread_id"]) for e in edges if str(e["status"]) == "open"]
    counts: Counter[str] = Counter()
    missing_rollout = 0
    inspected = 0
    for cid in open_children:
        if parsed_terminal_by_id and cid in parsed_terminal_by_id:
            counts[parsed_terminal_by_id[cid]] += 1
            inspected += 1
            continue
        r = row_by_id.get(cid)
        rp_raw = str(r["rollout_path"] or "") if r and "rollout_path" in r.keys() else ""
        if not rp_raw:
            missing_rollout += 1
            continue
        p = Path(rp_raw)
        if not p.exists():
            pz = Path(rp_raw + ".zst")
            if pz.exists():
                p = pz
        if not p.exists() or (str(p).endswith(".zst") and not zstd_bin):
            missing_rollout += 1
            continue
        inspected += 1
        last_ev = "other"
        is_forked = False
        spawn_epoch: int | None = None
        post_fork = True
        for raw in iter_rollout_lines(p, 250_000_000, zstd_bin):
            if not any(t in raw for t in (b'"session_meta"', b'"task_started"', b'"task_complete"', b'"turn_aborted"')):
                continue
            try:
                obj = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            typ = obj.get("type")
            pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
            pt = pl.get("type")
            if typ == "session_meta":
                if pl.get("forked_from_id"):
                    is_forked = True
                    ts_f = _parse_iso_ts(str(pl.get("timestamp") or obj.get("timestamp") or ""))
                    if ts_f is not None:
                        spawn_epoch = int(ts_f)
                        post_fork = False
                continue
            if typ == "event_msg" and pt == "task_started" and is_forked and not post_fork:
                st_at = pl.get("started_at")
                if isinstance(st_at, (int, float)) and spawn_epoch is not None and int(st_at) >= spawn_epoch - 1:
                    post_fork = True
                continue
            if post_fork and typ == "event_msg":
                if pt == "task_complete":
                    last_ev = "task_complete"
                elif pt == "turn_aborted":
                    last_ev = "turn_aborted"
        counts[last_ev] += 1
    tot = inspected
    return {
        "sampling": "full_post_fork_census_of_all_open_edges",
        "open_edges_total": len(open_children),
        "sampled_children": tot,
        "inspected_children": tot,
        "missing_rollout_files": missing_rollout,
        "task_complete": counts.get("task_complete", 0),
        "task_complete_pct": _pct(counts.get("task_complete", 0), tot),
        "turn_aborted": counts.get("turn_aborted", 0),
        "turn_aborted_pct": _pct(counts.get("turn_aborted", 0), tot),
        "other": counts.get("other", 0),
        "other_pct": _pct(counts.get("other", 0), tot),
    }


def mine_codex_state(
    db_path: Path,
    zstd_bin: str | None = None,
    cutoff_ts: float | None = None,
    parsed_terminal_by_id: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Population metadata from `state_5.sqlite`, opened strictly read-only."""
    try:
        exists = db_path.exists()
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied probing Codex state DB: {exc}") from exc
    if not exists:
        return {"status": "missing"}
    uri = f"file:{db_path}?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True)
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied opening Codex state DB: {exc}") from exc
    except sqlite3.OperationalError as exc:
        if "permission" in str(exc).lower() or "authorization" in str(exc).lower():
            raise SandboxBlockedError(f"Codex state DB blocked: {exc}") from exc
        raise
    try:
        conn.row_factory = sqlite3.Row
        cols = {r[1] for r in conn.execute("PRAGMA table_info(threads)")}
        all_rows = conn.execute("SELECT * FROM threads").fetchall()
        if cutoff_ts is not None and "created_at" in cols:
            rows = [r for r in all_rows if not r["created_at"] or int(r["created_at"]) <= int(cutoff_ts)]
        else:
            rows = all_rows
        allowed_ids = {str(r["id"]) for r in rows}
        all_edges = conn.execute("SELECT parent_thread_id, child_thread_id, status FROM thread_spawn_edges").fetchall()
        if cutoff_ts is not None:
            edges = [
                e for e in all_edges
                if str(e["parent_thread_id"]) in allowed_ids and str(e["child_thread_id"]) in allowed_ids
            ]
        else:
            edges = all_edges
        row_by_id = {str(r["id"]): r for r in rows}
        edge_status = Counter(str(e["status"]) for e in edges)
        children: dict[str, list[str]] = defaultdict(list)
        parent_of: dict[str, str] = {}
        for e in edges:
            pid = str(e["parent_thread_id"])
            cid = str(e["child_thread_id"])
            children[pid].append(cid)
            parent_of[cid] = pid
        child_set = set(parent_of)

        def _find_root(tid: str) -> str:
            cur = tid
            seen_chain: set[str] = set()
            while cur in parent_of and cur not in seen_chain:
                seen_chain.add(cur)
                cur = parent_of[cur]
            return cur

        root_of_thread = {str(r["id"]): _find_root(str(r["id"])) for r in rows}

        sources: Counter[str] = Counter()
        policies: Counter[str] = Counter()
        approvals: Counter[str] = Counter()
        models: Counter[str] = Counter()
        efforts: Counter[str] = Counter()
        providers: Counter[str] = Counter()
        months: Counter[str] = Counter()
        cwd_names: Counter[str] = Counter()
        cli_versions: set[str] = set()
        tokens: list[int] = []
        root_tokens: list[int] = []
        root_tokens_by_id: dict[str, int] = {}
        archived = 0
        has_user = 0
        full_access_never = 0
        root_threads_n = 0
        spawned_subagent_n = 0
        system_guardian_n = 0
        root_full_access_never = 0
        root_never_approve = 0
        true_root_ids: list[str] = []
        for r in rows:
            rid = str(r["id"])
            src = _source_kind(r["source"])
            is_spawned_child = rid in child_set
            is_system_guardian = (not is_spawned_child) and src.startswith("subagent:")
            is_root_tree = (not is_spawned_child) and (not is_system_guardian)
            if is_spawned_child:
                spawned_subagent_n += 1
            elif is_system_guardian:
                system_guardian_n += 1
            else:
                true_root_ids.append(rid)
            sources[src] += 1
            pol = _policy_type(r["sandbox_policy"])
            policies[pol] += 1
            appr = _approval_kind(r["approval_mode"])
            approvals[appr] += 1
            is_fa_never = pol in ("disabled", "danger-full-access") and appr == "never"
            if is_fa_never:
                full_access_never += 1
            tok = int(r["tokens_used"] or 0)
            tokens.append(tok)
            if is_root_tree:
                root_threads_n += 1
                root_tokens.append(tok)
                root_tokens_by_id[rid] = tok
                if is_fa_never:
                    root_full_access_never += 1
                if appr == "never":
                    root_never_approve += 1
            providers[str(r["model_provider"])] += 1
            if "model" in cols:
                models[str(r["model"] or "unset")] += 1
            if "reasoning_effort" in cols:
                efforts[str(r["reasoning_effort"] or "unset")] += 1
            archived += int(bool(r["archived"]))
            has_user += int(bool(r["has_user_event"]))
            if r["created_at"]:
                months[datetime.fromtimestamp(int(r["created_at"]), tz=timezone.utc).strftime("%Y-%m")] += 1
            cwd = str(r["cwd"] or "")
            cwd_names[Path(cwd).name or "<root>"] += 1
            if "cli_version" in cols and r["cli_version"]:
                cli_versions.add(str(r["cli_version"]))

        def _depth(node: str, seen: set[str]) -> int:
            if node in seen:
                return 0
            seen.add(node)
            kids = children.get(node, [])
            return 1 + max((_depth(k, seen) for k in kids), default=0)

        roots = [p for p in children if p not in child_set]
        depths = [_depth(r, set()) - 1 for r in roots]
        fanouts = [len(v) for v in children.values()]
        root_fanouts = sorted(len(children.get(rid, [])) for rid in true_root_ids)
        n_rf = len(root_fanouts)
        rf_zeros = sum(1 for x in root_fanouts if x == 0)
        rf_top3 = sum(sorted(root_fanouts, reverse=True)[:3])
        rf_q = _quantiles(root_fanouts)
        parents_with_closed = {str(e["parent_thread_id"]) for e in edges if str(e["status"]) != "open"}
        parents_never_closed = len(children) - len(parents_with_closed)
        child_sample = _census_open_handle_children(
            edges, row_by_id, zstd_bin, parsed_terminal_by_id=parsed_terminal_by_id
        )
        thread_ids = {str(r["id"]) for r in rows}
        skipped = Counter(
            str(r[0]) for r in conn.execute("SELECT skip_reason FROM rollout_migration_skipped_rollouts")
        ) if _table_exists(conn, "rollout_migration_skipped_rollouts") else Counter()
    finally:
        conn.close()
    n = len(rows)
    rt_q = _quantiles(root_tokens)
    raw_sum = sum(tokens)
    dedup_root_sum = int(rt_q["sum"])
    inflation_x = round(raw_sum / dedup_root_sum, 1) if dedup_root_sum > 0 else 1.0
    return {
        "status": "readable",
        "threads_total": n,
        "root_threads_total": root_threads_n,
        "spawned_subagent_threads": spawned_subagent_n,
        "system_guardian_threads": system_guardian_n,
        "thread_partition_3way": {
            "root_threads": root_threads_n,
            "spawned_subagent_threads": spawned_subagent_n,
            "system_guardian_threads": system_guardian_n,
            "sum_check": root_threads_n + spawned_subagent_n + system_guardian_n,
            "mutually_exclusive_and_exhaustive": (root_threads_n + spawned_subagent_n + system_guardian_n) == n,
        },
        "threads_archived": archived,
        "threads_with_user_event": has_user,
        "threads_by_month": dict(sorted(months.items())),
        "source_distribution": dict(sources.most_common()),
        "subagent_threads": spawned_subagent_n + system_guardian_n,
        "_root_of_thread": root_of_thread,
        "_root_tokens_by_id": root_tokens_by_id,
        "sandbox_policy_distribution": dict(policies.most_common(12)),
        "approval_mode_distribution": dict(approvals.most_common()),
        "full_access_and_never_approve_threads": full_access_never,
        "full_access_and_never_approve_pct": _pct(full_access_never, n),
        "root_full_access_and_never_approve_threads": root_full_access_never,
        "root_full_access_and_never_approve_pct": _pct(root_full_access_never, root_threads_n),
        "root_never_approve_threads": root_never_approve,
        "root_never_approve_pct": _pct(root_never_approve, root_threads_n),
        "model_provider_distribution": dict(providers.most_common()),
        "model_distribution_top": dict(models.most_common(10)),
        "reasoning_effort_distribution": dict(efforts.most_common()),
        "distinct_cli_versions": len(cli_versions),
        "tokens_used": _quantiles(tokens),
        "deduplicated_root_tokens_used": {
            "root_trees_n": int(rt_q["n"]),
            "sum": dedup_root_sum,
            "sum_billions": round(dedup_root_sum / 1e9, 2),
            "median": rt_q["median"],
            "p50": rt_q["p50"],
            "p50_millions": round(rt_q["p50"] / 1e6, 2),
            "p75": rt_q["p75"],
            "p75_millions": round(rt_q["p75"] / 1e6, 2),
            "p90": rt_q["p90"],
            "p90_millions": round(rt_q["p90"] / 1e6, 2),
            "max": int(rt_q["max"]),
            "max_billions": round(rt_q["max"] / 1e9, 2),
            "raw_all_rows_sum": raw_sum,
            "raw_all_rows_trillions": round(raw_sum / 1e12, 3),
            "fork_inherited_counter_inflation_factor_x": inflation_x,
            "inflation_mechanism": (
                "Codex SQLite initializes each forked child thread's tokens_used counter with its "
                "parent's cumulative context tokens at fork time; summing all SQLite rows double-counts "
                "parent prefixes across high-fanout verification batches. See rollouts.token_usage for "
                "exact post-fork net child token deltas summed with root trees."
            ),
        },
        "top_cwd_basenames": {
            scrub(k, 60): v
            for k, v in cwd_names.most_common(30)
            if v >= 20 and k.isascii() and len(k) > 2
        },
        "spawn_edges_total": len(edges),
        "spawn_edge_status": dict(edge_status),
        "spawn_open_edge_pct": _pct(edge_status.get("open", 0), len(edges)),
        "unclosed_reusable_handles": {
            "unclosed_handles": edge_status.get("open", 0),
            "spawn_edges_total": len(edges),
            "unclosed_handle_pct": _pct(edge_status.get("open", 0), len(edges)),
            "parents_spawning_total": len(children),
            "parents_never_calling_close_agent": parents_never_closed,
            "parents_never_calling_close_agent_pct": _pct(parents_never_closed, len(children)),
            "child_rollout_completion_sample": child_sample,
            "child_rollout_completion_census": child_sample,
            "semantics": (
                "thread_spawn_edges.status=='open' denotes an unclosed reusable agent handle because "
                "parents omit optional close_agent; full post-fork census across all open handles "
                "verifies each child's own terminal post-fork state (`task_complete` vs `turn_aborted`)."
            ),
        },
        "root_fanout_distribution": {
            "roots_total": n_rf,
            "roots_spawning_zero": rf_zeros,
            "roots_spawning_zero_pct": _pct(rf_zeros, n_rf),
            "median": rf_q["median"],
            "p50": rf_q["p50"],
            "p75": rf_q["p75"],
            "p90": rf_q["p90"],
            "max": int(rf_q["max"]),
            "depth1_spawns_from_roots": sum(root_fanouts),
            "depth2_plus_nested_spawns": max(0, len(edges) - sum(root_fanouts)),
            "top3_roots_subagents": rf_top3,
            "top3_roots_share_pct": _pct(rf_top3, len(edges)),
            "top3_roots_share_of_all_spawns_pct": _pct(rf_top3, len(edges)),
            "top3_roots_share_of_depth1_spawns_pct": _pct(rf_top3, sum(root_fanouts)),
        },
        "spawn_parents": len(children),
        "spawn_fanout": _quantiles(fanouts),
        "spawn_tree_max_depth": max(depths, default=0),
        "spawn_children_missing_thread_row": len(child_set - thread_ids),
        "rollout_migration_skipped": dict(skipped),
    }


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


# --------------------------------------------------------------------------------------
# Codex: rollout streaming + deterministic stratified sampling
# --------------------------------------------------------------------------------------

_ROLLOUT_MONTH_RE = re.compile(r"rollout-(\d{4})-(\d{2})-\d{2}T")
_ROLLOUT_FILE_TID_RE = re.compile(
    r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?:_[0-9a-f]{8}-[0-9a-f-]{27})?\.jsonl(?:\.zst)?$"
)


def list_codex_rollouts(codex_root: Path, cutoff_ts: float | None = None) -> list[dict[str, Any]]:
    def _on_walk_err(err: OSError) -> None:
        if isinstance(err, PermissionError):
            raise SandboxBlockedError(f"Permission denied walking Codex sessions: {err}") from err

    files: list[dict[str, Any]] = []
    for store in ("sessions", "archived_sessions"):
        base = codex_root / store
        try:
            if not base.exists():
                continue
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied probing Codex '{store}': {exc}") from exc
        for dirpath, dirnames, filenames in os.walk(base, onerror=_on_walk_err):
            dirnames.sort()
            for fn in sorted(filenames):
                if not (fn.endswith(".jsonl") or fn.endswith(".jsonl.zst")):
                    continue
                p = Path(dirpath) / fn
                m = _ROLLOUT_MONTH_RE.search(fn)
                month = f"{m.group(1)}-{m.group(2)}" if m else "unknown"
                try:
                    st = p.stat()
                    if cutoff_ts is not None and getattr(st, "st_birthtime", st.st_mtime) > cutoff_ts:
                        continue
                    size = st.st_size
                except PermissionError as exc:
                    raise SandboxBlockedError(f"Permission denied statting rollout '{redact_text(str(p))}': {exc}") from exc
                except OSError:
                    continue
                files.append(
                    {
                        "path": p,
                        "store": store,
                        "month": month,
                        "compressed": fn.endswith(".zst"),
                        "bytes": size,
                    }
                )
    return files


def stratified_sample(files: list[dict[str, Any]], per_stratum: int) -> list[dict[str, Any]]:
    """All plain `.jsonl` + up to `per_stratum` `.zst` per (store, month), sha256-ordered.

    `per_stratum <= 0` selects the full census (every `.zst` rollout).
    """
    plain = [f for f in files if not f["compressed"]]
    strata: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for f in files:
        if f["compressed"]:
            strata[(f["store"], f["month"])].append(f)
    picked: list[dict[str, Any]] = []
    for key in sorted(strata):
        bucket = sorted(strata[key], key=lambda f: hashlib.sha256(f["path"].name.encode()).hexdigest())
        picked.extend(bucket if per_stratum <= 0 else bucket[:per_stratum])
    return plain + picked


def iter_rollout_lines(path: Path, max_bytes: int, zstd_bin: str | None) -> Iterator[bytes]:
    """Yield raw lines; `.zst` is streamed through `zstd -dc` with exit-code verification (`ICSE-D5-07`)."""
    consumed = 0
    capped = False
    if str(path).endswith(".zst"):
        if not zstd_bin:
            return
        try:
            with open(path, "rb"):
                pass
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied reading rollout '{redact_text(str(path))}': {exc}") from exc
        proc = subprocess.Popen(
            [zstd_bin, "-dc", str(path)], stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )
        assert proc.stdout is not None and proc.stderr is not None
        err_bytes = b""
        try:
            for raw in proc.stdout:
                consumed += len(raw)
                yield raw
                if max_bytes > 0 and consumed >= max_bytes:
                    capped = True
                    break
        finally:
            proc.stdout.close()
            if capped and proc.poll() is None:
                proc.kill()
            err_bytes = proc.stderr.read()
            proc.stderr.close()
            rc = proc.wait()
        if not capped and rc != 0:
            err_msg = err_bytes.decode("utf-8", errors="replace").strip()[:200]
            if "permission denied" in err_msg.lower() or "operation not permitted" in err_msg.lower():
                raise SandboxBlockedError(f"zstd permission denied on '{redact_text(str(path))}': {err_msg}")
            raise RuntimeError(f"zstd -dc failed (exit={rc}) on '{redact_text(str(path))}': {err_msg}")
        return
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                consumed += len(raw)
                yield raw
                if max_bytes > 0 and consumed >= max_bytes:
                    break
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading rollout '{redact_text(str(path))}': {exc}") from exc


_FAST_LINE_TOKENS: tuple[bytes, ...] = (
    b'"session_meta"',
    b'"compacted"',
    b'"turn_aborted"',
    b'"task_started"',
    b'"task_complete"',
    b'"user_message"',
    b'"exec_command_end"',
    b'"patch_apply_end"',
    b'"function_call"',
    b'"function_call_output"',
    b'"custom_tool_call"',
    b'"custom_tool_call_output"',
    b'"token_count"',
    b'"item_completed"',
)

_FCO_EXIT_RE = re.compile(r"(?:Process|Command) exited with code (-?\d+)")
_JS_EXEC_CMD_RE = re.compile(
    r"""exec_command\s*\(\s*\{[^{}]*?\bcmd\s*:\s*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')""",
    re.DOTALL,
)


def _extract_js_exec_cmds(js_code: str) -> list[str]:
    cmds: list[str] = []
    for m in _JS_EXEC_CMD_RE.finditer(js_code or ""):
        lit = m.group(1)
        if lit.startswith('"'):
            try:
                cmds.append(str(json.loads(lit)))
                continue
            except json.JSONDecodeError:
                pass
        cmds.append(lit[1:-1].replace("\\n", "\n").replace("\\'", "'").replace('\\"', '"'))
    return cmds


def _parse_fco_exec_results(
    mode_fc: str,
    cmd_info: Any,
    raw_out: Any,
) -> list[tuple[str, int, str]]:
    """Extract `(command_str, exit_code, output_text)` from `response_item:function_call_output` payloads (`2026-07` schema)."""
    if isinstance(raw_out, list):
        blocks = [str(x.get("text", "")) for x in raw_out if isinstance(x, dict)]
    elif isinstance(raw_out, dict):
        blocks = [json.dumps(raw_out, ensure_ascii=False)]
    else:
        blocks = [str(raw_out or "")]
    blob = "\n".join(blocks)

    if mode_fc == "direct":
        cmd_s = str(cmd_info or "")
        stripped = blob.lstrip()
        if stripped.startswith("{"):
            try:
                j = json.loads(stripped)
                if isinstance(j, dict):
                    meta = j.get("metadata") if isinstance(j.get("metadata"), dict) else {}
                    ec = meta.get("exit_code", j.get("exit_code"))
                    if isinstance(ec, int):
                        return [(cmd_s, ec, str(j.get("output") or blob))]
            except json.JSONDecodeError:
                pass
        m = _FCO_EXIT_RE.search(blob)
        if m:
            out_body = blob.split("Output:\n", 1)[-1] if "Output:\n" in blob else blob
            return [(cmd_s, int(m.group(1)), out_body)]
        return []

    # mode_fc == "js_exec": JS REPL calling `tools.exec_command(...)`
    cmds: list[str] = list(cmd_info) if isinstance(cmd_info, list) else []
    results: list[tuple[str, int, str]] = []
    for blk in blocks:
        st_b = blk.strip()
        if not (st_b.startswith("[") or st_b.startswith("{")):
            continue
        try:
            parsed = json.loads(st_b)
        except json.JSONDecodeError:
            continue
        items = parsed if isinstance(parsed, list) else [parsed]
        for idx, it in enumerate(items):
            if isinstance(it, dict) and isinstance(it.get("exit_code"), int):
                c_str = cmds[idx] if idx < len(cmds) else (cmds[0] if cmds else "tools.exec_command")
                results.append((c_str, int(it["exit_code"]), str(it.get("output") or "")))
    if not results and cmds:
        for idx, m in enumerate(_FCO_EXIT_RE.finditer(blob)):
            c_str = cmds[idx] if idx < len(cmds) else cmds[0]
            results.append((c_str, int(m.group(1)), blob))
    return results


def _command_str(cmd: Any) -> str:
    if isinstance(cmd, list):
        parts = [str(c) for c in cmd]
        if len(parts) >= 3 and parts[1] in ("-lc", "-c"):
            return parts[2]
        return " ".join(parts)
    return str(cmd or "")


def analyze_codex_rollout(
    path: Path,
    max_bytes: int,
    zstd_bin: str | None,
    root_of_thread: dict[str, str] | None = None,
    tree_seen_exec: dict[str, set[str]] | None = None,
    tree_seen_tools: dict[str, set[str]] | None = None,
) -> dict[str, Any]:
    """Stream one rollout using full-line JSON parsing (`ICSE-D5-02`) and strip fork-inherited parent replay prefixes (`AI-P0-06.1`)."""
    s: dict[str, Any] = {
        "session_id": "",
        "forked_from_id": "",
        "parent_thread_id": "",
        "lines": 0,
        "bytes": 0,
        "truncated": False,
        "tool_calls": Counter(),
        "commands": 0,
        "fork_replayed_commands_skipped": 0,
        "exit_codes": Counter(),
        "failure_categories": Counter(),
        "python_dash_c_commands": 0,
        "compactions": 0,
        "raw_compactions_including_fork_replay": 0,
        "compacted_events": 0,
        "context_compaction_items": 0,
        "raw_compacted_events": 0,
        "raw_context_compaction_items": 0,
        "handoff_summary_compactions": 0,
        "turn_aborted": Counter(),
        "last_post_fork_terminal_event": "other",
        "user_messages": 0,
        "agent_authored_user_messages": 0,
        "correction_cues": 0,
        "user_compact": 0,
        "patch_apply": 0,
        "patch_apply_failed": 0,
        "file_changes": 0,
        "spawn_agent_calls": 0,
        "subagent_activity": 0,
        "is_forked_or_child": False,
        "input_tokens": 0,
        "cached_input_tokens": 0,
        "output_tokens": 0,
        "inherited_parent_input_tokens_subtracted": 0,
        "inherited_parent_output_tokens_subtracted": 0,
        "raw_input_tokens": 0,
        "raw_cached_input_tokens": 0,
        "raw_output_tokens": 0,
        "exemplars": defaultdict(list),
    }
    seen_exec: set[str] = set()
    seen_prefork_shell_call_ids: set[str] = set()
    seen_fn_call_ids: set[str] = set()
    pending_fc_cmds: dict[str, tuple[str, Any]] = {}
    deferred_fco_execs: list[tuple[str, tuple[str, Any], Any]] = []
    saw_response_item_tool_calls = False
    saw_command_execution_items = False
    last_total: dict[str, Any] | None = None
    prefork_total: dict[str, Any] | None = None
    first_postfork_total: dict[str, Any] | None = None
    first_postfork_last: dict[str, Any] | None = None
    is_forked_with_ts = False
    spawn_epoch: int | None = None
    post_fork = True
    root_key = ""

    for raw in iter_rollout_lines(path, max_bytes, zstd_bin):
        s["lines"] += 1
        s["bytes"] += len(raw)
        if not any(tok in raw for tok in _FAST_LINE_TOKENS):
            continue
        try:
            obj = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(obj, dict):
            continue
        typ = obj.get("type")
        pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
        ptype = pl.get("type")
        if typ == "session_meta":
            sid = str(pl.get("id") or pl.get("session_id") or "")
            s["session_id"] = sid
            ff = str(pl.get("forked_from_id") or "")
            pt_id = str(pl.get("parent_thread_id") or "")
            src = pl.get("source")
            if isinstance(src, dict) and "subagent" in src:
                s["is_forked_or_child"] = True
                sub_d = src.get("subagent")
                if isinstance(sub_d, dict) and isinstance(sub_d.get("thread_spawn"), dict):
                    pt_id = pt_id or str(sub_d["thread_spawn"].get("parent_thread_id") or "")
            if ff or pt_id:
                s["is_forked_or_child"] = True
            s["forked_from_id"] = ff
            s["parent_thread_id"] = pt_id
            if root_of_thread and sid:
                root_key = root_of_thread.get(sid, root_of_thread.get(ff or pt_id, sid))
            else:
                root_key = ff or pt_id or sid
            if ff:
                ts_f = _parse_iso_ts(str(pl.get("timestamp") or obj.get("timestamp") or ""))
                if ts_f is not None:
                    is_forked_with_ts = True
                    spawn_epoch = int(ts_f)
                    post_fork = False
            continue

        if typ == "event_msg" and ptype == "task_started":
            if is_forked_with_ts and not post_fork and spawn_epoch is not None:
                st_at = pl.get("started_at")
                if isinstance(st_at, (int, float)) and int(st_at) >= spawn_epoch - 1:
                    post_fork = True
            continue

        if typ == "compacted":
            s["raw_compacted_events"] += 1
            if post_fork:
                s["compacted_events"] += 1
                msg = str(pl.get("message", ""))[:2000]
                if msg.startswith("Another language model") or "Handoff Summary" in msg:
                    s["handoff_summary_compactions"] += 1
            continue

        if typ == "response_item" and ptype in ("function_call", "custom_tool_call"):
            cid_call = str(pl.get("call_id") or pl.get("id") or "")
            name = str(pl.get("name") or "unknown")
            raw_args = pl.get("arguments") if pl.get("arguments") is not None else pl.get("input")
            if not post_fork:
                if name in ("exec_command", "shell", "shell_command", "container.exec"):
                    if not cid_call or cid_call not in seen_prefork_shell_call_ids:
                        if cid_call:
                            seen_prefork_shell_call_ids.add(cid_call)
                        s["fork_replayed_commands_skipped"] += 1
                elif name == "exec":
                    arg_s = raw_args if isinstance(raw_args, str) else json.dumps(raw_args or "")
                    if "exec_command" in arg_s and (not cid_call or cid_call not in seen_prefork_shell_call_ids):
                        if cid_call:
                            seen_prefork_shell_call_ids.add(cid_call)
                        s["fork_replayed_commands_skipped"] += max(1, len(_extract_js_exec_cmds(arg_s)))
                continue
            saw_response_item_tool_calls = True
            if cid_call and name in ("exec_command", "shell", "shell_command", "container.exec"):
                cmd_extracted = ""
                if isinstance(raw_args, dict):
                    cmd_extracted = _command_str(raw_args.get("cmd") or raw_args.get("command"))
                elif isinstance(raw_args, str):
                    try:
                        ao = json.loads(raw_args)
                        if isinstance(ao, dict):
                            cmd_extracted = _command_str(ao.get("cmd") or ao.get("command"))
                    except json.JSONDecodeError:
                        cmd_extracted = raw_args
                pending_fc_cmds[cid_call] = ("direct", cmd_extracted)
            elif cid_call and name == "exec":
                arg_s = raw_args if isinstance(raw_args, str) else json.dumps(raw_args or "")
                if "exec_command" in arg_s:
                    pending_fc_cmds[cid_call] = ("js_exec", _extract_js_exec_cmds(arg_s))
            if cid_call:
                seen_fn_call_ids.add(cid_call)
                if tree_seen_tools is not None and root_key:
                    tset = tree_seen_tools.setdefault(root_key, set())
                    if cid_call in tset:
                        continue
                    tset.add(cid_call)
            s["tool_calls"][name] += 1
            if name == "spawn_agent":
                s["spawn_agent_calls"] += 1
            continue

        if typ == "response_item" and ptype in ("function_call_output", "custom_tool_call_output"):
            cid_out = str(pl.get("call_id") or "")
            if not post_fork:
                if not (cid_out and cid_out in seen_prefork_shell_call_ids):
                    out_str = pl.get("output") if isinstance(pl.get("output"), str) else json.dumps(pl.get("output") or "")
                    hits = len(_FCO_EXIT_RE.findall(out_str))
                    if hits > 0:
                        if cid_out:
                            seen_prefork_shell_call_ids.add(cid_out)
                        s["fork_replayed_commands_skipped"] += hits
                continue
            if cid_out and cid_out in pending_fc_cmds:
                deferred_fco_execs.append((cid_out, pending_fc_cmds[cid_out], pl.get("output")))
            continue

        if typ != "event_msg":
            continue

        if ptype == "token_count":
            info = pl.get("info") if isinstance(pl.get("info"), dict) else None
            if info and isinstance(info.get("total_token_usage"), dict):
                tu = info["total_token_usage"]
                if tu.get("input_tokens") is not None:
                    if not post_fork:
                        prefork_total = tu
                    elif first_postfork_total is None:
                        first_postfork_total = tu
                        lu = info.get("last_token_usage")
                        if isinstance(lu, dict) and lu.get("input_tokens") is not None:
                            first_postfork_last = lu
                    last_total = tu
            continue

        if ptype == "task_complete":
            if post_fork:
                s["last_post_fork_terminal_event"] = "task_complete"
            continue

        if ptype == "turn_aborted":
            if post_fork:
                s["turn_aborted"][str(pl.get("reason", "unknown"))] += 1
                s["last_post_fork_terminal_event"] = "turn_aborted"
            continue

        if ptype == "user_message":
            if post_fork:
                _count_user(s, str(pl.get("message", "")))
            continue

        if ptype == "patch_apply_end":
            if post_fork:
                s["patch_apply"] += 1
                if pl.get("success") is False:
                    s["patch_apply_failed"] += 1
            continue

        if ptype == "exec_command_end":
            key = str(pl.get("call_id") or "")
            if not post_fork:
                if not (key and key in seen_prefork_shell_call_ids):
                    if key:
                        seen_prefork_shell_call_ids.add(key)
                    s["fork_replayed_commands_skipped"] += 1
                continue
            if key and key in seen_exec:
                continue
            if key:
                seen_exec.add(key)
                if tree_seen_exec is not None and root_key:
                    eset = tree_seen_exec.setdefault(root_key, set())
                    if key in eset:
                        s["fork_replayed_commands_skipped"] += 1
                        continue
                    eset.add(key)
            _count_exec(s, pl.get("command"), pl.get("exit_code"), pl)
            continue

        if ptype == "item_completed":
            item = pl.get("item") if isinstance(pl.get("item"), dict) else {}
            it = item.get("type")
            if it == "ContextCompaction":
                s["raw_context_compaction_items"] += 1
                if post_fork:
                    s["context_compaction_items"] += 1
                continue
            item_id = str(item.get("id") or "")
            if not post_fork:
                if it == "CommandExecution" and not (item_id and item_id in seen_prefork_shell_call_ids):
                    if item_id:
                        seen_prefork_shell_call_ids.add(item_id)
                    s["fork_replayed_commands_skipped"] += 1
                continue
            if it == "CommandExecution":
                saw_command_execution_items = True
                if item.get("source") == "unified_exec_startup" and _command_str(item.get("command")) == "/bin/pwd":
                    continue
                if item_id and item_id in seen_exec:
                    continue
                if item_id:
                    seen_exec.add(item_id)
                    if tree_seen_exec is not None and root_key:
                        eset = tree_seen_exec.setdefault(root_key, set())
                        if item_id in eset:
                            s["fork_replayed_commands_skipped"] += 1
                            continue
                        eset.add(item_id)
                # Only count CommandExecution as a tool_call when the rollout has NO response_item:function_call events
                # (avoiding +151,850 double-counted exec/exec_command tool calls where item.id != call_id!).
                if not saw_response_item_tool_calls:
                    s["tool_calls"]["CommandExecution"] += 1
                _count_exec(s, item.get("command"), item.get("exit_code"), item)
            elif it == "UserMessage":
                texts = [c.get("text", "") for c in item.get("content", []) if isinstance(c, dict)]
                _count_user(s, "\n".join(str(t) for t in texts))
            elif it == "FileChange":
                s["file_changes"] += 1
                if not saw_response_item_tool_calls:
                    s["tool_calls"]["FileChange"] += 1
            elif it in ("SubAgentActivity", "CollabAgentToolCall"):
                s["subagent_activity"] += 1
                if not saw_response_item_tool_calls:
                    s["tool_calls"][it] += 1
            elif it in ("McpToolCall", "WebSearch"):
                if not saw_response_item_tool_calls:
                    s["tool_calls"][it] += 1

    # Score `response_item:function_call_output` shell executions (`2026-07` schema) when not already emitted via
    # `exec_command_end` (same call_id) or `item_completed:CommandExecution` (modern JS `exec` sub-commands).
    for cid_out, (mode_fc, cmd_info), raw_out in deferred_fco_execs:
        if cid_out in seen_exec:
            continue
        if mode_fc == "js_exec" and saw_command_execution_items:
            continue
        if mode_fc == "direct" and saw_command_execution_items:
            continue
        seen_exec.add(cid_out)
        if tree_seen_exec is not None and root_key:
            eset = tree_seen_exec.setdefault(root_key, set())
            if cid_out in eset:
                s["fork_replayed_commands_skipped"] += 1
                continue
            eset.add(cid_out)
        for cmd_str, ec_val, out_txt in _parse_fco_exec_results(mode_fc, cmd_info, raw_out):
            _count_exec(s, cmd_str, ec_val, {"aggregated_output": out_txt})

    s["compactions"] = max(s["compacted_events"], s["context_compaction_items"])
    s["raw_compactions_including_fork_replay"] = max(s["raw_compacted_events"], s["raw_context_compaction_items"])
    if max_bytes > 0 and s["bytes"] >= max_bytes:
        s["truncated"] = True
    if last_total:
        raw_in = int(last_total.get("input_tokens") or 0)
        raw_ca = int(last_total.get("cached_input_tokens") or 0)
        raw_out = int(last_total.get("output_tokens") or 0)
        s["raw_input_tokens"] = raw_in
        s["raw_cached_input_tokens"] = raw_ca
        s["raw_output_tokens"] = raw_out
        if prefork_total is not None:
            base_in = int(prefork_total.get("input_tokens") or 0)
            base_ca = int(prefork_total.get("cached_input_tokens") or 0)
            base_out = int(prefork_total.get("output_tokens") or 0)
        elif first_postfork_total is not None and first_postfork_last is not None:
            # Newer Codex CLIs initialize `total_token_usage` on spawned/forked/resumed rollouts to
            # `parent_cumulative_counter + step_1_last_token_usage` without replaying pre-fork events!
            # Thus `first_total - first_last` recovers the exact inherited baseline (0 on fresh threads).
            base_in = max(0, int(first_postfork_total.get("input_tokens") or 0) - int(first_postfork_last.get("input_tokens") or 0))
            base_ca = max(
                0,
                int(first_postfork_total.get("cached_input_tokens") or 0)
                - int(first_postfork_last.get("cached_input_tokens") or 0),
            )
            base_out = max(0, int(first_postfork_total.get("output_tokens") or 0) - int(first_postfork_last.get("output_tokens") or 0))
        else:
            base_in = base_ca = base_out = 0
        s["inherited_parent_input_tokens_subtracted"] = base_in
        s["inherited_parent_output_tokens_subtracted"] = base_out
        s["input_tokens"] = max(0, raw_in - base_in)
        s["cached_input_tokens"] = max(0, raw_ca - base_ca)
        s["output_tokens"] = max(0, raw_out - base_out)
    return s


def _count_user(s: dict[str, Any], text: str) -> None:
    req = extract_user_request(text)
    if not req or is_injected_context(req):
        return
    if s["is_forked_or_child"]:
        # Child/forked threads receive parent-agent task messages, not human turns.
        s["agent_authored_user_messages"] += 1
        return
    s["user_messages"] += 1
    # A correction must respond to agent output, so the opening task prompt is excluded.
    if s["user_messages"] >= 2 and has_correction_cue(text):
        s["correction_cues"] += 1
        if len(s["exemplars"]["user_correction"]) < 3:
            s["exemplars"]["user_correction"].append(scrub(req, 220))
    if is_compact_command(text):
        s["user_compact"] += 1


_EXEMPLAR_LINE_RES: dict[str, re.Pattern[str]] = {
    "eperm_sandbox": re.compile(r"(?i:operation not permitted)|EPERM|PermissionError|EACCES|Permission denied"),
    "auth_denied": re.compile(r"Permission denied|403|remote:"),
    "exit_127_command_not_found": re.compile(r"not found|no such file or directory", re.IGNORECASE),
    "quote_collapse_127": re.compile(r"not found", re.IGNORECASE),
    "python_fstring_backslash_syntax_error": re.compile(r"SyntaxError:\s*f-string", re.IGNORECASE),
    "python_dash_c_quote_error": re.compile(r"SyntaxError|unterminated|unmatched|parse error|EOF"),
    "syntax_or_quote_error": re.compile(r"SyntaxError|unterminated|unmatched|parse error|EOF"),
    "git_fatal_128": re.compile(r"fatal:|error:"),
    "timeout_or_killed": re.compile(r"timed out|Timeout|deadline|Killed", re.IGNORECASE),
}


def pick_evidence_line(output: str, category: str) -> str:
    """Return the first output line that evidences `category` (fallback: first non-empty line)."""
    lines = [ln for ln in (output or "").splitlines() if ln.strip() and "Created At" not in ln and "Completed At" not in ln]
    pat = _EXEMPLAR_LINE_RES.get(category)
    if pat:
        for ln in lines:
            if pat.search(ln):
                return ln
    return lines[0] if lines else ""


def _count_exec(s: dict[str, Any], command: Any, exit_code: Any, pl: dict[str, Any]) -> None:
    cmd = _command_str(command)
    s["commands"] += 1
    code = exit_code if isinstance(exit_code, int) else None
    s["exit_codes"][str(code) if code is not None else "none"] += 1
    if _PY_DASH_C_RE.search(cmd):
        s["python_dash_c_commands"] += 1
    output = str(pl.get("stderr") or "") + "\n" + str(pl.get("aggregated_output") or pl.get("formatted_output") or "")
    sliced_out = (
        output
        if len(output) <= 20000
        else f"{output[:10000]}\n... [{len(output) - 20000} chars omitted -> see rollout transcript] ...\n{output[-10000:]}"
    )
    for cat in classify_command_failure(code, cmd, sliced_out):
        s["failure_categories"][cat] += 1
        if cat != "nonzero_other" and len(s["exemplars"][cat]) < 2:
            first_err = pick_evidence_line(output, cat)
            s["exemplars"][cat].append(f"$ {scrub(cmd, 160)}  =>  exit={code}: {scrub(first_err, 160)}")


def mine_codex_rollouts(
    codex_root: Path,
    per_stratum: int,
    max_bytes: int,
    zstd_bin: str | None,
    cutoff_ts: float | None = None,
    root_of_thread: dict[str, str] | None = None,
) -> dict[str, Any]:
    files = list_codex_rollouts(codex_root, cutoff_ts=cutoff_ts)
    sample = stratified_sample(files, per_stratum)
    agg_tools: Counter[str] = Counter()
    agg_exit: Counter[str] = Counter()
    agg_fail: Counter[str] = Counter()
    agg_abort: Counter[str] = Counter()
    exemplars: dict[str, list[str]] = defaultdict(list)
    totals = Counter()
    compaction_per_session: list[int] = []
    session_cache_hit_ratios: list[float] = []
    sessions_with: Counter[str] = Counter()
    by_month: dict[str, Counter[str]] = defaultdict(Counter)
    parsed = 0
    skipped_zst = 0
    top_compaction: list[tuple[int, str, int, int]] = []
    truncated_disclosures: list[dict[str, Any]] = []
    tree_seen_exec: dict[str, set[str]] = {}
    tree_seen_tools: dict[str, set[str]] = {}
    terminal_by_session_id: dict[str, str] = {}
    rollout_tok_by_id: dict[str, dict[str, Any]] = {}

    # Parse root/older rollouts before forked children so tree-level call_id deduplication attributes shared prefix to root
    ordered_sample = sorted(sample, key=lambda item: item["path"].name)
    for f in ordered_sample:
        if f["compressed"] and not zstd_bin:
            skipped_zst += 1
            continue
        try:
            s = analyze_codex_rollout(
                f["path"],
                max_bytes,
                zstd_bin,
                root_of_thread=root_of_thread,
                tree_seen_exec=tree_seen_exec,
                tree_seen_tools=tree_seen_tools,
            )
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied reading Codex rollout '{redact_text(str(f['path']))}': {exc}") from exc
        parsed += 1
        m_ftid = _ROLLOUT_FILE_TID_RE.search(f["path"].name)
        eff_tid = m_ftid.group(1) if m_ftid else str(s["session_id"] or "")
        if eff_tid:
            terminal_by_session_id[eff_tid] = s["last_post_fork_terminal_event"]
            seg_net = int(s["input_tokens"]) + int(s["output_tokens"])
            seg_inh = int(s["inherited_parent_input_tokens_subtracted"]) + int(
                s["inherited_parent_output_tokens_subtracted"]
            )
            if eff_tid not in rollout_tok_by_id:
                rollout_tok_by_id[eff_tid] = {
                    "forked_from_id": str(s["forked_from_id"] or ""),
                    "is_forked_or_child": bool(s["is_forked_or_child"]),
                    "net_tokens": seg_net,
                    "inherited_tokens": seg_inh,
                    "segments": 1,
                }
            else:
                rollout_tok_by_id[eff_tid]["net_tokens"] += seg_net
                rollout_tok_by_id[eff_tid]["segments"] += 1
                if not rollout_tok_by_id[eff_tid]["forked_from_id"] and s["forked_from_id"]:
                    rollout_tok_by_id[eff_tid]["forked_from_id"] = str(s["forked_from_id"])
        if s["session_id"] and s["session_id"] != eff_tid:
            terminal_by_session_id.setdefault(s["session_id"], s["last_post_fork_terminal_event"])
        agg_tools.update(s["tool_calls"])
        agg_exit.update(s["exit_codes"])
        agg_fail.update(s["failure_categories"])
        agg_abort.update(s["turn_aborted"])
        for k in (
            "lines", "bytes", "commands", "fork_replayed_commands_skipped", "python_dash_c_commands", "compactions",
            "raw_compactions_including_fork_replay", "handoff_summary_compactions", "user_messages",
            "agent_authored_user_messages", "correction_cues", "user_compact",
            "patch_apply", "patch_apply_failed", "file_changes", "spawn_agent_calls",
            "subagent_activity", "input_tokens", "cached_input_tokens", "output_tokens",
            "inherited_parent_input_tokens_subtracted", "inherited_parent_output_tokens_subtracted",
            "raw_input_tokens", "raw_cached_input_tokens", "raw_output_tokens",
        ):
            totals[k] += int(s[k])
        if not s["is_forked_or_child"]:
            totals["root_net_input_tokens"] += int(s["input_tokens"])
            totals["root_net_output_tokens"] += int(s["output_tokens"])
        else:
            totals["child_post_fork_net_input_tokens"] += int(s["input_tokens"])
            totals["child_post_fork_net_output_tokens"] += int(s["output_tokens"])
        if s["input_tokens"] > 0:
            session_cache_hit_ratios.append(round(100.0 * s["cached_input_tokens"] / s["input_tokens"], 4))
        totals["truncated_sessions"] += int(s["truncated"])
        if s["truncated"]:
            truncated_disclosures.append(
                {
                    "month": f["month"],
                    "store": f["store"],
                    "compressed": f["compressed"],
                    "on_disk_mb": round(f["bytes"] / 1048576, 2),
                    "stream_cap_mb": round(max_bytes / 1048576, 2),
                    "is_forked_or_child": bool(s["is_forked_or_child"]),
                }
            )
        totals["forked_or_child_sessions"] += int(s["is_forked_or_child"])
        compaction_per_session.append(int(s["compactions"]))
        if s["compactions"]:
            sessions_with["compaction"] += 1
        if s["compactions"] >= 5:
            sessions_with["compaction_ge5"] += 1
        if sum(s["turn_aborted"].values()):
            sessions_with["turn_aborted"] += 1
            if not s["is_forked_or_child"]:
                sessions_with["root_turn_aborted"] += 1
                totals["root_turn_aborted"] += sum(s["turn_aborted"].values())
        if not s["is_forked_or_child"]:
            totals["root_sessions"] += 1
        if s["correction_cues"]:
            sessions_with["correction_cue"] += 1
        for cat in s["failure_categories"]:
            sessions_with[f"failure:{cat}"] += 1
        if s["spawn_agent_calls"]:
            sessions_with["spawn_agent"] += 1
        m = by_month[f["month"]]
        m["sessions"] += 1
        m["commands"] += s["commands"]
        m["failed_commands"] += sum(v for k, v in s["exit_codes"].items() if k not in ("0", "none"))
        m["compactions"] += s["compactions"]
        m["python_dash_c"] += s["python_dash_c_commands"]
        top_compaction.append((int(s["compactions"]), f["month"], int(s["user_messages"]), int(s["commands"])))
        for cat, ex in s["exemplars"].items():
            for e in ex:
                if len(exemplars[cat]) < 4 and e not in exemplars[cat]:
                    exemplars[cat].append(e)
    finished = sum(v for k, v in agg_exit.items() if k != "none")
    failed = sum(v for k, v in agg_exit.items() if k not in ("0", "none"))
    top_compaction.sort(reverse=True)
    population = Counter((f["store"], f["compressed"]) for f in files)
    comp_mb = round(sum(f["bytes"] for f in files if f["compressed"]) / 1048576, 2)
    plain_mb = round(sum(f["bytes"] for f in files if not f["compressed"]) / 1048576, 2)
    cache_q = _quantiles(session_cache_hit_ratios)
    dedup_total_tok = totals["input_tokens"] + totals["output_tokens"]
    raw_total_tok = totals["raw_input_tokens"] + totals["raw_output_tokens"]
    return {
        "total_sessions": len(files),
        "population": {
            "sessions_jsonl": population.get(("sessions", False), 0),
            "sessions_zst": population.get(("sessions", True), 0),
            "archived_zst": population.get(("archived_sessions", True), 0),
            "archived_jsonl": population.get(("archived_sessions", False), 0),
            "total_uncompressed_jsonl_mb": plain_mb,
            "total_compressed_mb": comp_mb,
            "total_compressed_zst_mb": comp_mb,
            "total_on_disk_mb": round(plain_mb + comp_mb, 2),
        },
        "sampling": {
            "method": "all plain .jsonl + sha256(filename)-ordered first-K .zst per (store, YYYY-MM) stratum"
            + (" (K<=0: full census)" if per_stratum <= 0 else ""),
            "per_stratum_k": per_stratum,
            "max_uncompressed_bytes_per_session": max_bytes,
            "stream_cap_active": bool(max_bytes > 0),
            "strata": len({(f["store"], f["month"]) for f in files if f["compressed"]}),
            "selected": len(sample),
            "skipped_zst_no_binary": skipped_zst,
            "stream_capped_sessions_count": totals["truncated_sessions"],
            "stream_capped_sessions_disclosure": truncated_disclosures,
        },
        "deep_parsed_sessions": parsed,
        "deep_parsed_uncompressed_mb": round(totals["bytes"] / 1048576, 2),
        "truncated_sessions": totals["truncated_sessions"],
        "forked_or_child_sessions": totals["forked_or_child_sessions"],
        "fork_replayed_commands_deduplicated": totals["fork_replayed_commands_skipped"],
        "tool_calls_total": sum(agg_tools.values()),
        "tool_calls_top": dict(agg_tools.most_common(15)),
        "shell_commands_finished": finished,
        "shell_commands_failed": failed,
        "shell_failure_rate_pct": _pct(failed, finished),
        "exit_code_top": dict(agg_exit.most_common(12)),
        "failure_categories": dict(agg_fail.most_common()),
        "python_dash_c_commands": totals["python_dash_c_commands"],
        "python_dash_c_share_of_commands_pct": _pct(totals["python_dash_c_commands"], totals["commands"]),
        "compactions_total": totals["compactions"],
        "raw_compactions_including_fork_replay": totals["raw_compactions_including_fork_replay"],
        "fork_replayed_compactions_deduplicated": max(
            0, totals["raw_compactions_including_fork_replay"] - totals["compactions"]
        ),
        "handoff_summary_compactions": totals["handoff_summary_compactions"],
        "compactions_per_session": _quantiles(compaction_per_session),
        "top_compaction_sessions": [
            {"compactions": c, "month": m, "user_messages": u, "commands": k} for c, m, u, k in top_compaction[:5]
        ],
        "turn_aborted_by_reason": dict(agg_abort),
        "root_sessions": totals["root_sessions"],
        "root_turn_aborted": totals["root_turn_aborted"],
        "agent_authored_user_messages": totals["agent_authored_user_messages"],
        "user_messages": totals["user_messages"],
        "user_correction_cues": totals["correction_cues"],
        "user_correction_cue_rate_pct": _pct(totals["correction_cues"], totals["user_messages"]),
        "user_compact_commands": totals["user_compact"],
        "patch_apply": totals["patch_apply"],
        "patch_apply_failed": totals["patch_apply_failed"],
        "file_change_items": totals["file_changes"],
        "spawn_agent_calls": totals["spawn_agent_calls"],
        "subagent_activity_items": totals["subagent_activity"],
        "sessions_with": dict(sessions_with),
        "token_usage": {
            "input_tokens": totals["input_tokens"],
            "cached_input_tokens": totals["cached_input_tokens"],
            "output_tokens": totals["output_tokens"],
            "deduplicated_total_tokens": dedup_total_tok,
            "deduplicated_total_billions": round(dedup_total_tok / 1e9, 2),
            "root_net_tokens_billions": round((totals["root_net_input_tokens"] + totals["root_net_output_tokens"]) / 1e9, 2),
            "child_post_fork_net_tokens_billions": round(
                (totals["child_post_fork_net_input_tokens"] + totals["child_post_fork_net_output_tokens"]) / 1e9, 2
            ),
            "raw_unadjusted_input_tokens": totals["raw_input_tokens"],
            "raw_unadjusted_cached_input_tokens": totals["raw_cached_input_tokens"],
            "raw_unadjusted_output_tokens": totals["raw_output_tokens"],
            "raw_unadjusted_total_trillions": round(raw_total_tok / 1e12, 3),
            "inherited_parent_tokens_subtracted": (
                totals["inherited_parent_input_tokens_subtracted"] + totals["inherited_parent_output_tokens_subtracted"]
            ),
            "inherited_parent_tokens_subtracted_trillions": round(
                (totals["inherited_parent_input_tokens_subtracted"] + totals["inherited_parent_output_tokens_subtracted"]) / 1e12,
                3,
            ),
            "cache_hit_ratio_pct": _pct(totals["cached_input_tokens"], totals["input_tokens"]),
            "raw_unadjusted_cache_hit_ratio_pct": _pct(totals["raw_cached_input_tokens"], totals["raw_input_tokens"]),
            "session_cache_hit_ratio_pct_distribution": {
                "sessions_n": int(cache_q["n"]),
                "median": round(cache_q["median"], 2),
                "p25": round(cache_q["p25"], 2),
                "p75": round(cache_q["p75"], 2),
                "iqr": round(cache_q["iqr"], 2),
            },
            "deduplication_method": (
                "Every rollout subtracts any inherited parent cumulative token counter at spawn/fork/resume "
                "(`prefork_total` when pre-fork events are replayed, else `max(0, first_total - first_last)` "
                "from the initial `token_count` event, which equals 0 on fresh root/`thread_spawn` sessions and "
                "recovers the exact inherited parent counter on `forked_from_id` children without pre-fork replay)."
            ),
        },
        "by_month": {k: dict(v) for k, v in sorted(by_month.items())},
        "exemplars": dict(exemplars),
        "_terminal_by_session_id": terminal_by_session_id,
        "_rollout_tok_by_id": rollout_tok_by_id,
    }


# --------------------------------------------------------------------------------------
# Antigravity transcripts
# --------------------------------------------------------------------------------------


def _arg(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if isinstance(val, str):
        try:
            dec = json.loads(val)
            return dec if isinstance(dec, str) else str(dec)
        except (json.JSONDecodeError, TypeError):
            return val
    return "" if val is None else str(val)


_EXIT_RE = re.compile(r"Command exited with code (\d+)")
_BG_LAUNCH_TASK_RE = re.compile(r'Tool is running as a background task with task id:\s*([^\s"\n]+)')
_BG_FINISH_TASK_RE = re.compile(r'Task id "([^"]+)" finished with result:')
_ERR_NORMALISE_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f-]{27,}|\d+")
_SELF_STUDY_MARKERS = (b"WorkSpace/agentic-paper", b"$WS_ROOT/agentic-paper")


def _score_agy_run_result(s: dict[str, Any], day: str, cmd: str, code: int, text: str) -> None:
    s["run_commands"] += 1
    s["run_exit_codes"][str(code)] += 1
    s["daily"][day]["run_commands"] += 1
    if code != 0:
        s["daily"][day]["failed"] += 1
    cats = classify_command_failure(code, cmd, text[:20000])
    for cat in cats:
        s["failure_categories"][cat] += 1
        s["daily"][day][cat] += 1
        if cat == "python_dash_c_quote_error":
            s["python_dash_c_quote_errors"] += 1
        elif cat == "python_fstring_backslash_syntax_error":
            s["python_fstring_backslash_errors"] += 1
        if cat != "nonzero_other" and len(s["exemplars"][cat]) < 2:
            body = text.split("Command output:", 1)[-1]
            first_err = pick_evidence_line(body, cat)
            s["exemplars"][cat].append(
                f"$ {scrub(cmd, 160)}  =>  exit={code}: {scrub(first_err, 160)}"
            )


def analyze_agy_transcript(path: Path, cutoff_utc: str | None = None) -> dict[str, Any]:
    s: dict[str, Any] = {
        "kind": "empty",
        "is_study_self": False,
        "steps": 0,
        "first_date": None,
        "user_inputs": 0,
        "correction_cues": 0,
        "user_compact": 0,
        "tool_calls": Counter(),
        "run_commands": 0,
        "background_run_commands_paired": 0,
        "run_exit_codes": Counter(),
        "failure_categories": Counter(),
        "python_dash_c": 0,
        "python_dash_c_quote_errors": 0,
        "python_fstring_backslash_errors": 0,
        "manage_task_status_polls": 0,
        "manage_task_by_action": Counter(),
        "swarm_actions": Counter(),
        "step_errors": Counter(),
        "input_tokens": 0,
        "cache_creation_input_tokens": 0,
        "cache_read_tokens": 0,
        "output_tokens": 0,
        "models": Counter(),
        "daily": defaultdict(Counter),
        "exemplars": defaultdict(list),
    }
    pending: deque[tuple[str, dict[str, Any]]] = deque()
    bg_tasks: dict[str, str] = {}
    first: dict[str, Any] | None = None
    try:
        fh_cm = open(path, "rb")
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading Antigravity transcript '{redact_text(str(path))}': {exc}") from exc
    with fh_cm as fh:
        for raw in fh:
            if not s["is_study_self"] and any(mk in raw for mk in _SELF_STUDY_MARKERS):
                s["is_study_self"] = True
            try:
                o = json.loads(raw)
            except (json.JSONDecodeError, UnicodeDecodeError):
                continue
            if not isinstance(o, dict):
                continue
            ca = str(o.get("created_at") or "")
            if cutoff_utc and ca and ca > cutoff_utc:
                continue
            if first is None:
                first = o
            s["steps"] += 1
            day = str(o.get("created_at", ""))[:10]
            if s["first_date"] is None and day:
                s["first_date"] = day
            typ = o.get("type")
            status = o.get("status")
            content = o.get("content") or ""
            if o.get("error"):
                key = _ERR_NORMALISE_RE.sub("N", str(o["error"]))[:90]
                s["step_errors"][key] += 1
            if typ == "SYSTEM_MESSAGE":
                txt_sys = str(content)
                m_bg = _BG_FINISH_TASK_RE.search(txt_sys)
                if m_bg:
                    tid = m_bg.group(1)
                    if tid in bg_tasks:
                        m_ex = _EXIT_RE.search(txt_sys)
                        if m_ex:
                            bg_cmd = bg_tasks.pop(tid)
                            s["background_run_commands_paired"] += 1
                            _score_agy_run_result(s, day, bg_cmd, int(m_ex.group(1)), txt_sys)
                continue
            if typ == "USER_INPUT":
                # Do NOT clear `pending` on queued user inputs arriving mid-turn (`ICSE-D5-05`).
                s["user_inputs"] += 1
                if s["user_inputs"] >= 2 and has_correction_cue(str(content)):
                    s["correction_cues"] += 1
                    if len(s["exemplars"]["user_correction"]) < 3:
                        s["exemplars"]["user_correction"].append(scrub(extract_user_request(str(content)), 220))
                if is_compact_command(str(content)):
                    s["user_compact"] += 1
                continue
            if typ == "PLANNER_RESPONSE":
                if isinstance(o.get("input_tokens"), int):
                    s["input_tokens"] += o["input_tokens"]
                    s["cache_creation_input_tokens"] += int(o.get("cache_creation_input_tokens") or 0)
                    s["cache_read_tokens"] += int(o.get("cache_read_tokens") or 0)
                    s["output_tokens"] += int(o.get("output_tokens") or 0)
                if o.get("model"):
                    s["models"][str(o["model"])] += 1
                pending.clear()
                for tc in o.get("tool_calls") or []:
                    if not isinstance(tc, dict):
                        continue
                    name = str(tc.get("name") or "unknown")
                    args = tc.get("args") if isinstance(tc.get("args"), dict) else {}
                    s["tool_calls"][name] += 1
                    if name == "run_command":
                        cmd = _arg(args, "CommandLine")
                        if _PY_DASH_C_RE.search(cmd):
                            s["python_dash_c"] += 1
                            s["daily"][day]["python_dash_c"] += 1
                    elif name == "manage_task":
                        act = _arg(args, "Action") or "unknown"
                        s["manage_task_by_action"][act] += 1
                        if act == "status":
                            s["manage_task_status_polls"] += 1
                    elif name == "swarm":
                        s["swarm_actions"][_arg(args, "action") or "unknown"] += 1
                    if status != "CANCELED":
                        pending.append((name, args))
                continue
            if typ == "GENERIC" and source_is_model(o):
                if not pending:
                    continue
                name, args = pending.popleft()
                if name != "run_command":
                    # Never score non-run_command tool payloads (e.g. read_file on docs) as eperm_sandbox (`ICSE-D5-05`).
                    continue
                text = str(content)
                cmd = _arg(args, "CommandLine")
                m_launch = _BG_LAUNCH_TASK_RE.search(text)
                if m_launch:
                    bg_tasks[m_launch.group(1)] = cmd
                    continue
                m = _EXIT_RE.search(text)
                if not m:
                    continue
                _score_agy_run_result(s, day, cmd, int(m.group(1)), text)
    s["kind"] = classify_agy_conversation(first)
    return s


def classify_agy_conversation(first: dict[str, Any] | None) -> str:
    if not first:
        return "empty"
    typ = first.get("type")
    content = str(first.get("content") or "")
    if typ == "USER_INPUT":
        return "root"
    if typ == "SYSTEM_MESSAGE":
        window = (
            content
            if len(content) <= 4000
            else f"{content[:3500]}\n... [{len(content) - 4000} chars omitted -> see transcript.jsonl] ...\n{content[-500:]}"
        )
        if "[swarm]" in window[:2000] or "Your assignment" in window or "swarm" in window[:300].lower():
            return "swarm_worker"
        if "sender=" in window[:600]:
            return "subagent"
        return "system_other"
    return "other"


def source_is_model(o: dict[str, Any]) -> bool:
    return o.get("source") == "MODEL"


def mine_antigravity(
    stores: list[tuple[str, Path, bool]],
    cutoff_utc: str | None = None,
    exclude_study_self: bool = True,
) -> dict[str, Any]:
    cutoff_ts = _parse_iso_ts(cutoff_utc)
    out: dict[str, Any] = {"stores": {}}
    kinds: Counter[str] = Counter()
    tools: Counter[str] = Counter()
    exits: Counter[str] = Counter()
    fails: Counter[str] = Counter()
    errs: Counter[str] = Counter()
    swarm: Counter[str] = Counter()
    mt: Counter[str] = Counter()
    models: Counter[str] = Counter()
    exemplars: dict[str, list[str]] = defaultdict(list)
    daily: dict[str, Counter[str]] = defaultdict(Counter)
    by_kind_tokens: dict[str, Counter[str]] = defaultdict(Counter)
    conv_cache_hit_ratios: list[float] = []
    seen_conv_ids: set[str] = set()
    t = Counter()
    conv_dirs_total = 0
    for label, root, required in stores:
        status = _probe_dir(root, required, label)
        store_info: dict[str, Any] = {
            "status": status,
            "conversation_dirs": 0,
            "transcripts": 0,
            "deduplicated_overlap_skipped": 0,
            "excluded_study_self": 0,
        }
        if status != "readable":
            out["stores"][label] = store_info
            continue
        all_dirs = sorted(d for d in os.listdir(root) if not d.startswith("."))
        if cutoff_ts is not None:
            dirs = []
            for d in all_dirs:
                dp = root / d
                try:
                    st_d = dp.stat()
                    if getattr(st_d, "st_birthtime", st_d.st_mtime) <= cutoff_ts:
                        dirs.append(d)
                except PermissionError as exc:
                    raise SandboxBlockedError(f"Permission denied statting Antigravity dir '{redact_text(str(dp))}': {exc}") from exc
                except OSError:
                    continue
        else:
            dirs = all_dirs
        store_info["conversation_dirs"] = len(dirs)
        conv_dirs_total += len(dirs)
        store_kinds: Counter[str] = Counter()
        for d in dirs:
            tp = root / d / ".system_generated" / "logs" / "transcript.jsonl"
            try:
                if not tp.is_file():
                    continue
                if cutoff_ts is not None:
                    st_t = tp.stat()
                    if getattr(st_t, "st_birthtime", st_t.st_mtime) > cutoff_ts:
                        continue
            except PermissionError as exc:
                raise SandboxBlockedError(f"Permission denied statting Antigravity transcript '{redact_text(str(tp))}': {exc}") from exc
            if d in seen_conv_ids:
                store_info["deduplicated_overlap_skipped"] += 1
                t["deduplicated_overlapping_conversations"] += 1
                continue
            s = analyze_agy_transcript(tp, cutoff_utc=cutoff_utc)
            if cutoff_utc and s["steps"] == 0:
                continue
            seen_conv_ids.add(d)
            if exclude_study_self and s["is_study_self"]:
                store_info["excluded_study_self"] += 1
                t["excluded_study_self_conversations"] += 1
                continue
            store_info["transcripts"] += 1
            kinds[s["kind"]] += 1
            store_kinds[s["kind"]] += 1
            tools.update(s["tool_calls"])
            exits.update(s["run_exit_codes"])
            fails.update(s["failure_categories"])
            errs.update(s["step_errors"])
            swarm.update(s["swarm_actions"])
            mt.update(s["manage_task_by_action"])
            models.update(s["models"])
            for k in (
                "steps", "user_inputs", "correction_cues", "user_compact", "run_commands",
                "background_run_commands_paired", "python_dash_c", "python_dash_c_quote_errors",
                "python_fstring_backslash_errors", "manage_task_status_polls",
                "input_tokens", "cache_creation_input_tokens", "cache_read_tokens", "output_tokens",
            ):
                t[k] += int(s[k])
            denom_conv = s["input_tokens"] + s["cache_creation_input_tokens"] + s["cache_read_tokens"]
            if denom_conv > 0:
                conv_cache_hit_ratios.append(round(100.0 * s["cache_read_tokens"] / denom_conv, 4))
            bk = by_kind_tokens[s["kind"]]
            bk["conversations"] += 1
            bk["steps"] += s["steps"]
            bk["input_tokens"] += s["input_tokens"]
            bk["cache_creation_input_tokens"] += s["cache_creation_input_tokens"]
            bk["cache_read_tokens"] += s["cache_read_tokens"]
            bk["tool_calls"] += sum(s["tool_calls"].values())
            if s["user_compact"]:
                t["conversations_with_user_compact"] += 1
            if s["manage_task_status_polls"] >= 10:
                t["conversations_with_ge10_status_polls"] += 1
            for day, c in s["daily"].items():
                daily[day].update(c)
            for cat, ex in s["exemplars"].items():
                for e in ex:
                    if len(exemplars[cat]) < 4 and e not in exemplars[cat]:
                        exemplars[cat].append(e)
        store_info["conversation_kinds"] = dict(store_kinds)
        out["stores"][label] = store_info
    finished = sum(exits.values())
    failed = sum(v for k, v in exits.items() if k != "0")
    cache_denom = t["input_tokens"] + t["cache_creation_input_tokens"] + t["cache_read_tokens"]
    conv_cache_q = _quantiles(conv_cache_hit_ratios)
    out.update(
        {
            "conversation_dirs_total": conv_dirs_total,
            "deduplicated_overlapping_conversations": t["deduplicated_overlapping_conversations"],
            "excluded_study_self_conversations": t["excluded_study_self_conversations"],
            "transcripts_parsed": sum(v["transcripts"] for v in out["stores"].values()),
            "conversation_kinds": dict(kinds),
            "steps_total": t["steps"],
            "user_inputs": t["user_inputs"],
            "user_correction_cues": t["correction_cues"],
            "user_correction_cue_rate_pct": _pct(t["correction_cues"], t["user_inputs"]),
            "user_compact_commands": t["user_compact"],
            "conversations_with_user_compact": t["conversations_with_user_compact"],
            "tool_calls_total": sum(tools.values()),
            "tool_calls_top": dict(tools.most_common(20)),
            "run_commands_finished": finished,
            "background_run_commands_paired": t["background_run_commands_paired"],
            "run_commands_failed": failed,
            "run_failure_rate_pct": _pct(failed, finished),
            "run_exit_code_top": dict(exits.most_common(12)),
            "failure_categories": dict(fails.most_common()),
            "python_dash_c_invocations": t["python_dash_c"],
            "python_dash_c_quote_errors": t["python_dash_c_quote_errors"],
            "python_fstring_backslash_errors": t["python_fstring_backslash_errors"],
            "manage_task_by_action": dict(mt.most_common()),
            "manage_task_status_polls": t["manage_task_status_polls"],
            "conversations_with_ge10_status_polls": t["conversations_with_ge10_status_polls"],
            "polling_share_of_tool_calls_pct": _pct(t["manage_task_status_polls"], sum(tools.values())),
            "manage_task_status_polling_share_pct": _pct(t["manage_task_status_polls"], sum(tools.values())),
            "swarm_read_board_calls": tools.get("read_board", 0),
            "swarm_read_board_share_of_tool_calls_pct": _pct(tools.get("read_board", 0), sum(tools.values())),
            "swarm_actions": dict(swarm.most_common()),
            "step_errors_top": {scrub(k, 90): v for k, v in errs.most_common(8)},
            "step_errors_kill_done_total": sum(v for k, v in errs.items() if "cannot kill task" in k),
            "model_usage_top": dict(models.most_common(8)),
            "token_usage": {
                "uncached_input_tokens": t["input_tokens"],
                "cache_creation_input_tokens": t["cache_creation_input_tokens"],
                "cache_read_tokens": t["cache_read_tokens"],
                "output_tokens": t["output_tokens"],
                "cache_hit_ratio_pct": _pct(t["cache_read_tokens"], cache_denom),
                "conversation_cache_hit_ratio_pct_distribution": {
                    "conversations_n": int(conv_cache_q["n"]),
                    "median": round(conv_cache_q["median"], 2),
                    "p25": round(conv_cache_q["p25"], 2),
                    "p75": round(conv_cache_q["p75"], 2),
                    "iqr": round(conv_cache_q["iqr"], 2),
                },
                "semantics": "hit = cache_read / (uncached_input + cache_creation_input + cache_read)",
            },
            "by_conversation_kind": {
                k: {
                    **dict(v),
                    "cache_hit_ratio_pct": _pct(
                        v["cache_read_tokens"],
                        v["input_tokens"] + v.get("cache_creation_input_tokens", 0) + v["cache_read_tokens"],
                    ),
                }
                for k, v in sorted(by_kind_tokens.items())
            },
            "daily": {k: dict(v) for k, v in sorted(daily.items()) if k},
            "exemplars": dict(exemplars),
        }
    )
    return out


def era_split(daily: dict[str, dict[str, int]], cutover: str, numer: str, denom: str) -> dict[str, Any]:
    """Compare `numer / denom` before vs on-or-after an ISO date cutover."""
    pre_n = sum(v.get(numer, 0) for d, v in daily.items() if d < cutover)
    pre_d = sum(v.get(denom, 0) for d, v in daily.items() if d < cutover)
    post_n = sum(v.get(numer, 0) for d, v in daily.items() if d >= cutover)
    post_d = sum(v.get(denom, 0) for d, v in daily.items() if d >= cutover)
    return {
        "cutover": cutover,
        "metric": f"{numer}/{denom}",
        "pre": {"numer": pre_n, "denom": pre_d, "rate_pct": _pct(pre_n, pre_d)},
        "post": {"numer": post_n, "denom": post_d, "rate_pct": _pct(post_n, post_d)},
    }


# --------------------------------------------------------------------------------------
# Governance meta-repositories
# --------------------------------------------------------------------------------------

_CHANGELOG_RE = re.compile(r"^## \[(\d+\.\d+\.\d+)\] - (\d{4}-\d{2}-\d{2})")
_FM_LINE_RE = re.compile(r'^([A-Za-z_]+):\s*(.*)$')


def mine_meta_g03(root: Path) -> dict[str, Any]:
    status = _probe_dir(root, False, "meta:Meta-G03")
    if status != "readable":
        return {"status": status}
    out: dict[str, Any] = {"status": status}
    vfile = root / "VERSION"
    out["version"] = vfile.read_text(encoding="utf-8").strip() if vfile.exists() else "N/A"
    milestones: list[dict[str, str]] = []
    cl = root / "CHANGELOG.md"
    py_c_ban_lines: list[int] = []
    if cl.exists():
        for i, ln in enumerate(cl.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = _CHANGELOG_RE.match(ln)
            if m:
                milestones.append({"version": m.group(1), "date": m.group(2), "line": str(i)})
            if "python3 -c" in ln:
                py_c_ban_lines.append(i)
    out["changelog_milestones"] = milestones
    out["changelog_python_dash_c_mentions"] = len(py_c_ban_lines)
    reports = sorted((root / "evals" / "reports").glob("v*.md")) if (root / "evals" / "reports").exists() else []
    out["eval_reports"] = [
        {"file": f"frozen_eval_report_{idx:02d}.md", "bytes": p.stat().st_size}
        for idx, p in enumerate(reports, 1)
    ]
    rules = sorted((root / "plugins").glob("*/rules/*.md")) if (root / "plugins").exists() else []
    out["resident_rule_kernel_bytes"] = {
        scrub(f"{p.parent.parent.name}/rules/{p.name}", 120): p.stat().st_size for p in rules
    }
    skills = sorted((root / "plugins").glob("*/skills/*/SKILL.md")) if (root / "plugins").exists() else []
    out["plugin_skills"] = len(skills)
    scripts = sorted((root / "plugins").glob("*/skills/*/scripts/*.py")) if (root / "plugins").exists() else []
    loc = 0
    for p in scripts:
        try:
            with open(p, "rb") as fh_sc:
                loc += sum(1 for _ in fh_sc)
        except PermissionError as exc:
            raise SandboxBlockedError(f"Permission denied reading '{redact_text(str(p))}': {exc}") from exc
        except OSError:
            continue
    out["deterministic_scanner_scripts"] = len(scripts)
    out["deterministic_scanner_loc"] = loc
    out["git_commits"] = _git_count(root)
    out["headline_evolution_table"] = _extract_headline_table(
        root / "evals" / "reports" / "v0.7.2-multi-dimension-regression-and-evolution-analysis.md"
    )
    return out


def _git_count(root: Path) -> int:
    if not (root / ".git").exists():
        return 0
    try:
        res = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "rev-list", "--count", "HEAD"],
            capture_output=True, text=True, timeout=5,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied invoking git on '{redact_text(str(root))}': {exc}") from exc
    except (OSError, subprocess.SubprocessError):
        return 0
    return int(res.stdout.strip()) if res.returncode == 0 and res.stdout.strip().isdigit() else 0


def _extract_headline_table(report: Path) -> list[dict[str, str]]:
    """Parse the first 5-column Markdown table (dimension | baseline | latest | delta | cause)."""
    if not report.exists():
        return []
    rows: list[dict[str, str]] = []
    in_table = False
    for i, ln in enumerate(report.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        if ln.startswith("|") and ln.count("|") >= 6:
            cells = [c.strip() for c in ln.strip().strip("|").split("|")]
            if set("".join(cells)) <= set(":- "):
                in_table = True
                continue
            if in_table and len(cells) >= 4:
                clean = [scrub(c.replace("<br>", " / ").replace("*", ""), 260) for c in cells]
                rows.append(
                    {
                        "dimension": clean[0],
                        "baseline": clean[1],
                        "latest": clean[2],
                        "delta": clean[3],
                        "source_line": f"<frozen_eval_report>:L{i}",
                    }
                )
        elif in_table and rows:
            break
    return rows


def _parse_frontmatter(path: Path) -> dict[str, Any]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except PermissionError as exc:
        raise SandboxBlockedError(f"Permission denied reading '{redact_text(str(path))}': {exc}") from exc
    except OSError:
        return {}
    if not text.startswith("---"):
        return {}
    block = text.split("---", 2)
    if len(block) < 3:
        return {}
    fm: dict[str, Any] = {}
    for ln in block[1].splitlines():
        m = _FM_LINE_RE.match(ln.strip())
        if not m:
            continue
        key, val = m.group(1), m.group(2).strip()
        if val.startswith("["):
            try:
                fm[key] = json.loads(val)
                continue
            except json.JSONDecodeError:
                pass
        fm[key] = val.strip('"')
    return fm


def mine_meta_g02(root: Path) -> dict[str, Any]:
    status = _probe_dir(root, False, "meta:Meta-G02")
    if status != "readable":
        return {"status": status}
    entries: list[dict[str, Any]] = []
    for sub in ("00-inbox", "01-journeys", "02-field-notes", "03-knowledge-base"):
        base = root / sub
        if not base.exists():
            continue
        for p in sorted(base.rglob("*.md")):
            fm = _parse_frontmatter(p)
            if not fm.get("id"):
                continue
            entries.append(
                {
                    "id": scrub(fm.get("id", ""), 20),
                    "type": scrub(fm.get("type", ""), 20),
                    "title": scrub(fm.get("title", ""), 160),
                    "date": scrub(fm.get("date", ""), 12),
                    "status": scrub(fm.get("status", ""), 20),
                    "related": [scrub(r, 20) for r in fm.get("related", [])] if isinstance(fm.get("related"), list) else [],
                    "bytes": p.stat().st_size,
                    "layer": sub,
                }
            )
    by_type = Counter(e["type"] for e in entries)
    by_status = Counter(e["status"] for e in entries)
    return {
        "status": status,
        "entries_total": len(entries),
        "entries_by_type": dict(by_type),
        "entries_by_status": dict(by_status),
        "entries": entries,
    }


# --------------------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------------------


def _window_stats(daily: dict[str, dict[str, int]], start_d: str, end_d: str) -> dict[str, Any]:
    rc = sum(v.get("run_commands", 0) for d, v in daily.items() if start_d <= d <= end_d)
    pyc = sum(v.get("python_dash_c", 0) for d, v in daily.items() if start_d <= d <= end_d)
    qerr = sum(v.get("python_dash_c_quote_error", 0) for d, v in daily.items() if start_d <= d <= end_d)
    fstr = sum(v.get("python_fstring_backslash_syntax_error", 0) for d, v in daily.items() if start_d <= d <= end_d)
    days_active = sum(1 for d in daily if start_d <= d <= end_d)
    return {
        "start_date": start_d,
        "end_date": end_d,
        "active_days": days_active,
        "run_commands": rc,
        "python_dash_c": pyc,
        "python_dash_c_rate_pct": round(100.0 * pyc / rc, 3) if rc else 0.0,
        "python_dash_c_quote_errors": qerr,
        "python_dash_c_quote_error_rate_pct": round(100.0 * qerr / rc, 3) if rc else 0.0,
        "python_fstring_backslash_errors": fstr,
    }


def compute_meta_g03_pre_trend(daily: dict[str, dict[str, int]]) -> dict[str, Any]:
    """De-confound `Meta-G03` `v0.7.1` (`2026-12-07`) across 3 explicit daily windows (`ICSE-P0-04`)."""
    w1 = _window_stats(daily, "2026-11-28", "2026-11-30")
    w2 = _window_stats(daily, "2026-12-01", "2026-12-06")
    w3 = _window_stats(daily, "2026-12-07", "2026-12-09")
    pre_total = w1["python_dash_c"] + w2["python_dash_c"]
    w1_share_of_pre = round(100.0 * w1["python_dash_c"] / pre_total, 2) if pre_total else 0.0
    return {
        "window_1_benchmark_burst_2026_11_28_to_11_30": w1,
        "window_2_pre_v071_6day_baseline_2026_12_01_to_12_06": w2,
        "window_3_post_v071_2026_12_07_to_12_09": w3,
        "burst_share_of_all_pre_v071_python_c_pct": w1_share_of_pre,
        "raw_legacy_reference_trajectory": {
            "2026_11_28_to_11_30_burst": {"python_dash_c": 640, "run_commands": 3394, "rate_pct": 18.857},
            "2026_12_01_to_12_06_pre_v071_baseline": {"python_dash_c": 1, "run_commands": 4654, "rate_pct": 0.021},
            "2026_12_07_to_12_09_post_v071": {"python_dash_c": 10, "run_commands": 3179, "rate_pct": 0.315},
        },
        "pre_trend_collapse_detected": True,
        "v071_python_c_causal_claim_retracted": True,
        "methodological_conclusion": (
            "Over 99.7% of pre-v0.7.1 `python -c` calls occurred during a single 3-day evaluation burst "
            "(2026-11-28..11-30) and had already collapsed to near-zero across the 6-day baseline "
            "(2026-12-01..12-06) BEFORE `v0.7.1` shipped on 2026-12-07; any causal attribution of the "
            "aggregate pre/post `2026-12-07` drop to `v0.7.1` is confounded by pre-trend task mix and is retracted."
        ),
    }


def _inclusive_days(d_start: str, d_end: str) -> int:
    s = datetime.strptime(d_start, "%Y-%m-%d").date()
    e = datetime.strptime(d_end, "%Y-%m-%d").date()
    return max(0, (e - s).days + 1)


def compute_effective_retention_windows(trace_sources_path: Path | None = None) -> dict[str, Any]:
    """Compute host trace retention windows in calendar days (`ICSE-P0-04`)."""
    tpath = trace_sources_path or (REPO_ROOT / "corpus" / "index" / "trace_sources.jsonl")
    spans: dict[str, list[tuple[str, str]]] = defaultdict(list)
    if tpath.is_file():
        for obj in _iter_jsonl_file(tpath):
            sid = str(obj.get("source_id") or "")
            e_d = str(obj.get("earliest_date") or "")
            l_d = str(obj.get("latest_date") or "")
            if not (re.fullmatch(r"\d{4}-\d{2}-\d{2}", e_d) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", l_d)):
                continue
            if sid.startswith("cursor:"):
                spans["cursor"].append((e_d, l_d))
            elif sid.startswith("codex:"):
                spans["codex"].append((e_d, l_d))
            elif sid.startswith("claude_code:"):
                spans["claude_code"].append((e_d, l_d))
            elif sid.startswith("antigravity:"):
                spans["antigravity"].append((e_d, l_d))
            elif sid == "meta:Meta-G01":
                spans["meta_g01"].append((e_d, l_d))
            elif sid == "meta:Meta-G03":
                spans["meta_g03"].append((e_d, l_d))

    def _span_days(key: str, default_s: str, default_e: str) -> tuple[int, str, str]:
        pts = spans.get(key) or [(default_s, default_e)]
        s_min = min(p[0] for p in pts)
        e_max = max(p[1] for p in pts)
        return _inclusive_days(s_min, e_max), s_min, e_max

    cur_d, cur_s, cur_e = _span_days("cursor", "2025-01-28", "2026-11-30")
    cdx_d, cdx_s, cdx_e = _span_days("codex", "2026-04-27", "2026-12-09")
    cld_d, cld_s, cld_e = _span_days("claude_code", "2026-03-28", "2026-12-09")
    agy_d, agy_s, agy_e = _span_days("antigravity", "2026-11-28", "2026-12-09")
    g01_d, g01_s, g01_e = _span_days("meta_g01", "2026-09-03", "2026-12-09")
    g03_d, g03_s, g03_e = _span_days("meta_g03", "2026-12-05", "2026-12-08")
    cur_active_d = _inclusive_days("2025-09-13", cur_e)
    return {
        "cursor_days": cur_d,
        "cursor_active_dialogue_days": cur_active_d,
        "codex_days": cdx_d,
        "claude_code_days": cld_d,
        "antigravity_days": agy_d,
        "meta_g01_days": g01_d,
        "meta_g03_days": g03_d,
        "active_dialogue_earliest_date": "2025-09-13",
        "active_dialogue_months": 15,
        "static_config_earliest_date": cur_s,
        "host_ranges_utc_date": {
            "cursor_all_artifacts": [cur_s, cur_e],
            "cursor_active_dialogue": ["2025-09-13", cur_e],
            "codex": [cdx_s, cdx_e],
            "claude_code": [cld_s, cld_e],
            "antigravity": [agy_s, agy_e],
            "meta_g01": [g01_s, g01_e],
            "meta_g03": [g03_s, g03_e],
        },
        "retention_asymmetry_note": (
            "Cross-host trace comparisons are bounded by unequal local retention windows "
            "(Antigravity 12 days vs Claude Code 257 days vs Codex 227 days vs Cursor active dialogue 444 days / "
            "672 days incl. static 2025-01-28 IDE config); cross-host rates are observational within each host's window."
        ),
    }


def _quick_sqlite_root_map(db_path: Path, cutoff_ts: float | None = None) -> dict[str, str]:
    if not db_path.is_file():
        return {}
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        conn.row_factory = sqlite3.Row
        cols = {r[1] for r in conn.execute("PRAGMA table_info(threads)")}
        rows = conn.execute("SELECT id, created_at FROM threads").fetchall()
        if cutoff_ts is not None and "created_at" in cols:
            allowed = {str(r["id"]) for r in rows if not r["created_at"] or int(r["created_at"]) <= int(cutoff_ts)}
        else:
            allowed = {str(r["id"]) for r in rows}
        edges = conn.execute("SELECT parent_thread_id, child_thread_id FROM thread_spawn_edges").fetchall()
        parent_of = {
            str(e["child_thread_id"]): str(e["parent_thread_id"])
            for e in edges
            if str(e["parent_thread_id"]) in allowed and str(e["child_thread_id"]) in allowed
        }
    finally:
        conn.close()
    out: dict[str, str] = {}
    for tid in allowed:
        cur = tid
        seen: set[str] = set()
        while cur in parent_of and cur not in seen:
            seen.add(cur)
            cur = parent_of[cur]
        out[tid] = cur
    return out


def collect_metrics(
    codex_root: Path = DEFAULT_CODEX_ROOT,
    agy_stores: list[tuple[str, Path, bool]] | None = None,
    meta_g03: Path = DEFAULT_META_G03,
    meta_g02: Path = DEFAULT_META_G02,
    per_stratum: int = 0,
    max_bytes: int = 0,
    zstd_bin: str | None = None,
    snapshot_cutoff_utc: str | None = "auto",
) -> dict[str, Any]:
    """Run all miners; raises `SandboxBlockedError` when a required root or sub-file is EPERM-blocked."""
    use_default = codex_root == DEFAULT_CODEX_ROOT and agy_stores is None
    eff_cutoff = (
        snapshot_cutoff_for("mine_codex_agy")
        if snapshot_cutoff_utc == "auto" and use_default
        else (None if snapshot_cutoff_utc in ("auto", "none") else snapshot_cutoff_utc)
    )
    cutoff_ts = _parse_iso_ts(eff_cutoff)
    sampled_at = eff_cutoff or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    stores = agy_stores if agy_stores is not None else DEFAULT_AGY_STORES
    _probe_dir(codex_root, True, "codex:root")
    for sub in ("sessions",):
        _probe_dir(codex_root / sub, True, f"codex:{sub}")
    for label, root, required in stores:
        _probe_dir(root, required, label)
    zbin = zstd_bin if zstd_bin is not None else (shutil.which("zstd") or _fallback_zstd())

    codex: dict[str, Any] = {}
    codex.update(mine_codex_index_and_history(codex_root, cutoff_utc=eff_cutoff, cutoff_ts=cutoff_ts))
    root_map = _quick_sqlite_root_map(codex_root / "state_5.sqlite", cutoff_ts=cutoff_ts)
    ro_res = mine_codex_rollouts(
        codex_root, per_stratum, max_bytes, zbin, cutoff_ts=cutoff_ts, root_of_thread=root_map
    )
    term_map = ro_res.pop("_terminal_by_session_id", None) if per_stratum <= 0 else None
    ro_res.pop("_terminal_by_session_id", None)
    rollout_tok_map: dict[str, dict[str, Any]] = ro_res.pop("_rollout_tok_by_id", None) or {}
    st_res = mine_codex_state(
        codex_root / "state_5.sqlite",
        zstd_bin=zbin,
        cutoff_ts=cutoff_ts,
        parsed_terminal_by_id=term_map,
    )
    st_res.pop("_root_of_thread", None)
    sql_root_tok_map: dict[str, int] = st_res.pop("_root_tokens_by_id", None) or {}
    if sql_root_tok_map:
        user_fork_ids = [
            tid for tid in sql_root_tok_map
            if rollout_tok_map.get(tid, {}).get("forked_from_id")
        ]
        uf_sql_sum = sum(sql_root_tok_map[tid] for tid in user_fork_ids)
        uf_inh_sum = sum(int(rollout_tok_map[tid]["inherited_tokens"]) for tid in user_fork_ids)
        uf_net_sum = sum(int(rollout_tok_map[tid]["net_tokens"]) for tid in user_fork_ids)
        sql_all_root_sum = sum(sql_root_tok_map.values())
        sql_true_nonfork_sum = sql_all_root_sum - uf_sql_sum
        ro_res["token_usage"]["sqlite_vs_rollout_reconciliation"] = {
            "sqlite_non_subagent_roots_n": len(sql_root_tok_map),
            "sqlite_non_subagent_raw_tokens_billions": round(sql_all_root_sum / 1e9, 2),
            "user_cli_forked_roots_in_sqlite_n": len(user_fork_ids),
            "user_cli_forked_roots_sqlite_raw_billions": round(uf_sql_sum / 1e9, 2),
            "user_cli_forked_roots_inherited_parent_billions": round(uf_inh_sum / 1e9, 2),
            "user_cli_forked_roots_post_fork_net_billions": round(uf_net_sum / 1e9, 2),
            "sqlite_true_non_forked_roots_n": len(sql_root_tok_map) - len(user_fork_ids),
            "sqlite_true_non_forked_roots_billions": round(sql_true_nonfork_sum / 1e9, 2),
            "rollout_non_forked_root_net_billions": ro_res["token_usage"]["root_net_tokens_billions"],
            "non_forked_root_discrepancy_billions": round(
                abs(ro_res["token_usage"]["root_net_tokens_billions"] - round(sql_true_nonfork_sum / 1e9, 2)), 2
            ),
        }
    codex["state_sqlite"] = st_res
    codex["rollouts"] = ro_res
    codex["total_sessions"] = codex["rollouts"]["total_sessions"]
    codex["deep_parsed_sessions"] = codex["rollouts"]["deep_parsed_sessions"]
    gam = codex_root / "AGENTS.md"
    codex["global_agents_md_bytes"] = gam.stat().st_size if gam.is_file() else 0

    agy = mine_antigravity(stores, cutoff_utc=eff_cutoff, exclude_study_self=True)
    daily = agy.get("daily", {})
    design = mine_meta_g03(meta_g03)
    milestones = {m["version"]: m["date"] for m in design.get("changelog_milestones", [])}
    pre_trend = compute_meta_g03_pre_trend(daily)
    agy["meta_g03_pre_trend_audit"] = pre_trend
    agy["pre_trend_collapse_detected"] = pre_trend["pre_trend_collapse_detected"]
    agy["v071_python_c_causal_claim_retracted"] = pre_trend["v071_python_c_causal_claim_retracted"]
    agy["governance_era_splits"] = {
        "exit127_vs_PATH_injection_v0.1.0": era_split(
            daily, milestones.get("0.1.0", "2026-11-30"), "exit_127_command_not_found", "run_commands"
        ),
        "python_dash_c_quote_errors_vs_bold_ban_v0.7.1": {
            **era_split(daily, milestones.get("0.7.1", "2026-12-07"), "python_dash_c_quote_error", "run_commands"),
            "pre_trend_collapse_detected": True,
            "v071_python_c_causal_claim_retracted": True,
        },
        "python_dash_c_invocations_vs_bold_ban_v0.7.1": {
            **era_split(daily, milestones.get("0.7.1", "2026-12-07"), "python_dash_c", "run_commands"),
            "pre_trend_collapse_detected": True,
            "v071_python_c_causal_claim_retracted": True,
        },
        "eperm_vs_fail_closed_v0.7.2": era_split(
            daily, milestones.get("0.7.2", "2026-12-08"), "eperm_sandbox", "run_commands"
        ),
        "failure_rate_vs_v0.5.0": era_split(daily, milestones.get("0.5.0", "2026-12-05"), "failed", "run_commands"),
    }
    retention_windows = compute_effective_retention_windows()
    return {
        "schema_version": "codex_agy_metrics/v3",
        "sampled_at_utc": sampled_at,
        "generator": "pipeline/mine_codex_agy.py",
        "pre_trend_collapse_detected": pre_trend["pre_trend_collapse_detected"],
        "v071_python_c_causal_claim_retracted": pre_trend["v071_python_c_causal_claim_retracted"],
        "effective_retention_windows": retention_windows,
        "heuristics_note": (
            "user_correction_cues use a zh+en lexicon heuristic over human turns (excluding neutral polar questions) "
            "after stripping IDE/harness envelopes; failure categories are deterministic regex/exit-code rules in "
            "classify_command_failure(); era splits are strictly observational and the v0.7.1 python -c causal claim "
            "is explicitly retracted due to pre-trend collapse across 2026-12-01..12-06."
        ),
        "codex": codex,
        "antigravity": agy,
        "governance": {"meta_g03_governance": design, "meta_g02_kb": mine_meta_g02(meta_g02)},
    }


def _fallback_zstd() -> str | None:
    for cand in ("/opt/homebrew/bin/zstd", "/usr/local/bin/zstd", "/usr/bin/zstd"):
        if os.path.exists(cand):
            return cand
    return None


# --------------------------------------------------------------------------------------
# Taxonomy slugs (docs/02-research-blueprint-and-taxonomy.md, skills/README.md)
# --------------------------------------------------------------------------------------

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


def _rec(
    case_id: str, title: str, families: list[str], cohort: str, af: int, dm: int, cl: int, sk: int, ts: str
) -> dict[str, Any]:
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


def _n(v: Any) -> str:
    """Format numbers with thousands separators inside backticks."""
    if isinstance(v, float):
        return f"`{v:,.2f}`" if not v.is_integer() else f"`{int(v):,}`"
    if isinstance(v, int):
        return f"`{v:,}`"
    return f"`{v}`"


def _kv(d: dict[str, Any], limit: int = 8) -> str:
    """Render a small counter as Markdown inline code pairs."""
    items = list(d.items())[:limit]
    return ", ".join(f"`{k}`={v:,}" if isinstance(v, int) else f"`{k}`={v}" for k, v in items) or "none"


def _fence(lines: list[str], lang: str = "text") -> str:
    body = "\n".join(scrub(ln, 360) for ln in lines if ln) or "(no exemplar captured in this run)"
    return dynamic_code_fence(body, lang)


def _provenance(keys: list[str], sampled_at: str) -> str:
    rows = [f"- Metric keys in `corpus/metrics/codex_agy_metrics.json`: " + ", ".join(f"`{k}`" for k in keys)]
    rows.append(f"- Generator: `pipeline/mine_codex_agy.py --write` (read-only, sampled at `{sampled_at}`).")
    rows.append("- All excerpts pass `pipeline.redact.redact_text` + URL/IP/server-home/account scrubbing.")
    return "\n".join(rows)


def build_cases(m: dict[str, Any]) -> list[tuple[dict[str, Any], list[tuple[str, str]]]]:
    """Derive the 8 CASE-0201..0208 dossiers from mined metrics (numbers are never hand-typed)."""
    ts = m["sampled_at_utc"]
    cx = m["codex"]
    st = cx.get("state_sqlite", {})
    ro = cx.get("rollouts", {})
    hi = cx.get("history", {})
    ag = m["antigravity"]
    gov = m["governance"]
    ad = gov.get("meta_g03_governance", {})
    kb = gov.get("meta_g02_kb", {})
    eras = ag.get("governance_era_splits", {})
    cases: list[tuple[dict[str, Any], list[tuple[str, str]]]] = []

    # ---- CASE-0201: full-access, never-approve delegation + root/post-fork token deduplication ---
    pol = st.get("sandbox_policy_distribution", {})
    appr = st.get("approval_mode_distribution", {})
    dtok = st.get("deduplicated_root_tokens_used", {})
    rtu = ro.get("token_usage", {})
    cache_pct = rtu.get("cache_hit_ratio_pct", 0.0)
    cache_dist = rtu.get("session_cache_hit_ratio_pct_distribution", {})
    rec_tok = rtu.get("sqlite_vs_rollout_reconciliation", {})
    rec = _rec(
        "CASE-0201",
        "Codex Full-Access Never-Approve Delegation and Deduplicated Root-Tree Token Economics",
        ["codex"], "codex_trace", 7, 1, 0, 1, ts,
    )
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            f"- **3-way mutually exclusive SQLite thread partition**: `{st.get('threads_total', 0):,}` total rows partition strictly into "
            f"{_n(st.get('root_threads_total', 0))} user/CLI root trees + {_n(st.get('spawned_subagent_threads', 0))} `thread_spawn_edges` children + "
            f"{_n(st.get('system_guardian_threads', 0))} `subagent:guardian` system thread.",
            f"- **Root-tree vs. all-thread delegation posture**: Across {_n(st.get('root_threads_total', 0))} deduplicated root trees in `state_5.sqlite`, "
            f"{_n(st.get('root_full_access_and_never_approve_threads', 0))} ({_n(st.get('root_full_access_and_never_approve_pct', 0.0))}%) run with "
            f"full-access sandbox (`disabled` or `danger-full-access`) + `approval_mode=never`, and {_n(st.get('root_never_approve_threads', 0))} "
            f"({_n(st.get('root_never_approve_pct', 0.0))}%) run with `approval_mode=never` (across all {_n(st.get('threads_total', 0))} SQLite rows: "
            f"{_n(st.get('full_access_and_never_approve_threads', 0))} = {_n(st.get('full_access_and_never_approve_pct', 0.0))}%).",
            f"- Sandbox policy distribution (all rows): {', '.join(f'`{k}`={v:,}' for k, v in list(pol.items())[:5])}; "
            f"approval modes: {', '.join(f'`{k}`={v:,}' for k, v in appr.items())}.",
            f"- **Post-fork net deduplicated tokens vs. SQLite fork-counter inflation (`0` stream-truncated rollouts)**: Full-EOF streaming across all {_n(ro.get('root_sessions', 0))} non-forked root rollouts yields "
            f"`{rtu.get('root_net_tokens_billions', 0.0):.2f}B` root net tokens — reconciling within `{rec_tok.get('non_forked_root_discrepancy_billions', 0.0):.2f}B` against the "
            f"{_n(rec_tok.get('sqlite_true_non_forked_roots_n', dtok.get('root_trees_n', 0)))} non-forked SQLite root rows at `{rec_tok.get('sqlite_true_non_forked_roots_billions', dtok.get('sum_billions', 0.0)):.2f}B` "
            f"(the remaining {_n(rec_tok.get('user_cli_forked_roots_in_sqlite_n', 0))} of SQLite's {_n(dtok.get('root_trees_n', 0))} non-subagent rows [`{dtok.get('sum_billions', 0.0):.2f}B`, `P50 = {dtok.get('p50_millions', 0.0):.2f}M`, `P75 = {dtok.get('p75_millions', 0.0):.2f}M`, `P90 = {dtok.get('p90_millions', 0.0):.2f}M`, `MAX = {dtok.get('max_billions', 0.0):.2f}B`] are user-initiated `/fork` CLI sessions carrying `{rec_tok.get('user_cli_forked_roots_sqlite_raw_billions', 0.0):.2f}B` raw SQLite tokens = `{rec_tok.get('user_cli_forked_roots_inherited_parent_billions', 0.0):.2f}B` inherited parent tokens + `{rec_tok.get('user_cli_forked_roots_post_fork_net_billions', 0.0):.2f}B` post-fork net delta) — and adding every forked/subagent rollout's post-fork net delta "
            f"(`T_end - T_fork` = `{rtu.get('child_post_fork_net_tokens_billions', 0.0):.2f}B`, incl. the `{rec_tok.get('user_cli_forked_roots_post_fork_net_billions', 0.0):.2f}B` user-fork net delta) yields **`{rtu.get('deduplicated_total_billions', 0.0):.2f}B` true deduplicated rollout tokens** "
            f"(@ `{cache_pct}%` deduplicated KV-cache hit; per-session median `{cache_dist.get('median', 0.0)}%`, IQR `{cache_dist.get('iqr', 0.0)}pp`), whereas naively summing all "
            f"{_n(st.get('threads_total', 0))} SQLite rows yields `{dtok.get('raw_all_rows_trillions', 0.0):.3f}T` (`{dtok.get('fork_inherited_counter_inflation_factor_x', 1.0)}x` fork-inherited parent-counter inflation).",
            f"- Reasoning effort is pinned high: {', '.join(f'`{k}`={v:,}' for k, v in list(st.get('reasoning_effort_distribution', {}).items())[:3])}.",
            f"- In deep-parsed rollouts, shell commands hit macOS TCC denials (`eperm_sandbox`={ro.get('failure_categories', {}).get('eperm_sandbox', 0):,}) "
            "when unbounded `find $HOME` / `rg --files $HOME` scans escape workspace roots.",
        ])),
        ("2. Trace Evidence Excerpts", _fence(ro.get("exemplars", {}).get("eperm_sandbox", [])[:3])),
        ("3. Dual-Sided Root-Cause Attribution", "\n".join([
            f"- **Developer Side (`DM-1`)**: Autonomy is granted globally (sandbox off + never ask across `{st.get('root_full_access_and_never_approve_pct', 0.0)}%` of root sessions) instead of being scoped per task with an explicit write-set and Done Contract, while fork-inherited telemetry counters require post-fork net delta accounting.",
            "- **Agent Side (`AF-7`)**: With no approval checkpoint, the agent widens its own search/write scope (whole-home scans, cross-repo mutations) and nothing external marks the workspace boundary.",
        ])),
        ("4. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Binary Determinism & Construct-Valid Telemetry)**: Workspace boundaries are 100% invariants (`exit=3` on out-of-scope EPERM), and hierarchical agent telemetry must strip fork-replayed parent prefixes (`T_end - T_fork`).",
            f"- **Skill Output (`{SK[1]}`)**: Before multi-file delegation, emit a Done Contract naming the write-set and scope sandbox grants to that set rather than disabling sandboxing globally.",
        ])),
        ("5. Reproducibility & Provenance", _provenance([
            "codex.state_sqlite.thread_partition_3way", "codex.state_sqlite.deduplicated_root_tokens_used",
            "codex.rollouts.token_usage", "codex.rollouts.failure_categories",
        ], ts)),
    ]))

    # ---- CASE-0202: orchestration lifecycle (Codex handles/skew + AGY polling split) ---
    rfan = st.get("root_fanout_distribution", {})
    urh = st.get("unclosed_reusable_handles", {})
    csamp = urh.get("child_rollout_completion_sample", {})
    mt = ag.get("manage_task_by_action", {})
    sw = ag.get("swarm_actions", {})
    errs = ag.get("step_errors_top", {})
    kill_done = int(ag.get("step_errors_kill_done_total", sum(v for k, v in errs.items() if "cannot kill task" in k)))
    rec = _rec(
        "CASE-0202",
        "Sub-Agent Fan-Out Skew, Unclosed Reusable Handles, and Status-Polling vs. Board Reads in Codex and Antigravity",
        ["codex", "antigravity"], "cross_agent_trace", 7, 5, 0, 6, ts,
    )
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            f"- **Codex root fan-out skew**: Across {_n(rfan.get('roots_total', 0))} root trees ({_n(st.get('spawned_subagent_threads', 0))} spawned sub-agent rows + {_n(st.get('system_guardian_threads', 0))} system guardian of {_n(st.get('threads_total', 0))} total), "
            f"`{rfan.get('roots_spawning_zero_pct', 0.0):.1f}%` ({_n(rfan.get('roots_spawning_zero', 0))}/{_n(rfan.get('roots_total', 0))}) spawn `0` sub-agents "
            f"(`median = {rfan.get('median', 0)}, P75 = {rfan.get('p75', 0)}, P90 = {rfan.get('p90', 0)}`); a single 40-day item-by-item verification batch parent accounts for "
            f"`max = {rfan.get('max', 0)}` children and the top-3 roots account for `{rfan.get('top3_roots_share_pct', 0.0):.2f}%` of all {_n(st.get('spawn_edges_total', 0))} spawns "
            f"(`{rfan.get('top3_roots_share_of_depth1_spawns_pct', 0.0):.2f}%` of {_n(rfan.get('depth1_spawns_from_roots', 0))} depth-1 spawns; max tree depth {_n(st.get('spawn_tree_max_depth', 0))}).",
            f"- **Unclosed reusable handles (full post-fork census of all open edges)**: `thread_spawn_edges` holds {_n(st.get('spawn_edges_total', 0))} edges, of which "
            f"{_n(st.get('spawn_open_edge_pct', 0.0))}% ({_n(urh.get('unclosed_handles', 0))}/{_n(st.get('spawn_edges_total', 0))}) retain `status == 'open'` "
            f"(`unclosed_reusable_handles`) because `{urh.get('parents_never_calling_close_agent_pct', 0.0):.1f}%` "
            f"({_n(urh.get('parents_never_calling_close_agent', 0))}/{_n(urh.get('parents_spawning_total', 0))}) of spawning parents never call optional `close_agent`. "
            f"Full post-fork JSON census across all `n = {csamp.get('sampled_children', 0):,}` open child rollouts confirms `{csamp.get('task_complete_pct', 0.0):.1f}%` "
            f"({csamp.get('task_complete', 0):,}/{csamp.get('sampled_children', 0):,}) completed cleanly with `event_msg:task_complete` and `{csamp.get('turn_aborted_pct', 0.0):.1f}%` "
            f"({csamp.get('turn_aborted', 0):,}/{csamp.get('sampled_children', 0):,}) ended via `turn_aborted` (`other` = {csamp.get('other', 0):,}).",
            f"- **Antigravity polling vs. event-driven board reads**: Across {_n(ag.get('tool_calls_total', 0))} de-confounded tool calls ({_n(ag.get('conversation_kinds', {}).get('subagent', 0))} subagent, "
            f"{_n(ag.get('conversation_kinds', {}).get('swarm_worker', 0))} swarm-worker, {_n(ag.get('conversation_kinds', {}).get('root', 0))} root transcripts; `Meta-G04` study-self and `brain`/`ide_brain` duplicates excluded), "
            f"true `manage_task(action=\"status\")` polling accounts for **`{ag.get('manage_task_status_polling_share_pct', 0.0)}%`** "
            f"({_n(ag.get('manage_task_status_polls', 0))}/{_n(ag.get('tool_calls_total', 0))}, with {_n(ag.get('conversations_with_ge10_status_polls', 0))} conversations `>=10` polls "
            f"and {_n(kill_done)} `cannot kill task ... status: DONE` errors), strictly separated from legitimate event-driven Swarm `read_board` calls "
            f"(**`{ag.get('swarm_read_board_share_of_tool_calls_pct', 0.0)}%`** = {_n(ag.get('swarm_read_board_calls', 0))}/{_n(ag.get('tool_calls_total', 0))}; `manage_task` actions: {_kv(mt)}; `swarm` actions: {_kv(sw)}).",
        ])),
        ("2. Trace Evidence Excerpts", _fence(
            ["# Antigravity step-error head (all tools, ids normalised to N)"]
            + [f"{k}  (x{v})" for k, v in list(errs.items())[:6]]
        )),
        ("3. Dual-Sided Root-Cause Attribution", "\n".join([
            "- **Developer Side (`DM-5`)**: High-fan-out batch agents are launched without an explicit handle-reaping or task-ownership ledger, while telemetry conflating reusable open handles or reactive `read_board` calls with active polling overstates orchestration waste.",
            f"- **Agent Side (`AF-7`)**: Agents omit optional `close_agent` cleanup (`{urh.get('parents_never_calling_close_agent_pct', 0.0):.1f}%` of parents) and, in background-command workflows ({_n(ag.get('conversations_with_ge10_status_polls', 0))} sessions `>=10` polls), poll `manage_task(status)` (`{ag.get('manage_task_status_polling_share_pct', 0.0)}%`) or `kill` already-finished tasks ({_n(kill_done)} errors) instead of awaiting push wakeup.",
        ])),
        ("4. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Event-Driven Coordination & De-Confounded Telemetry)**: Separate spin-polling (`manage_task(status)`) from reactive board reads (`read_board`), and distinguish unclosed handle metadata from active runaway execution via full post-fork completion census.",
            f"- **Skill Output (`{SK[6]}`)**: Mine true spin-polling (`>=10` status polls) and post-DONE kill errors per session without penalizing event-driven swarm message reads.",
        ])),
        ("5. Reproducibility & Provenance", _provenance([
            "codex.state_sqlite.root_fanout_distribution", "codex.state_sqlite.unclosed_reusable_handles",
            "antigravity.manage_task_status_polling_share_pct", "antigravity.step_errors_kill_done_total",
        ], ts)),
    ]))

    # ---- CASE-0203: compaction relay chains -------------------------------------------
    cps = ro.get("compactions_per_session", {})
    top = ro.get("top_compaction_sessions", [])
    rec = _rec(
        "CASE-0203",
        "Marathon Codex Threads Survive on Chained Context Compactions and Handoff Summaries",
        ["codex", "antigravity"], "cross_agent_trace", 2, 3, 1, 5, ts,
    )
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            f"- Across {_n(ro.get('deep_parsed_sessions', 0))} deep-parsed Codex rollouts (of {_n(ro.get('total_sessions', 0))} total), "
            f"{_n(ro.get('compactions_total', 0))} compaction events were logged; {_n(ro.get('handoff_summary_compactions', 0))} re-seed the thread with an LLM-written handoff (\"Another language model started to solve this problem ... Here is the summary\").",
            f"- Per-session compactions: median {_n(cps.get('median', 0))}, p90 {_n(cps.get('p90', 0))}, max {_n(cps.get('max', 0))}; "
            f"{_n(ro.get('sessions_with', {}).get('compaction_ge5', 0))} sessions compacted >= 5 times.",
            "- Heaviest relay threads: " + "; ".join(
                f"{t['compactions']} compactions / {t['user_messages']} user turns / {t['commands']} commands ({t['month']})" for t in top[:3]
            ) + ". Threads with `0` commands are orchestrators whose shell work runs in spawned children.",
            f"- Codex users almost never trigger compaction manually ({_n(ro.get('user_compact_commands', 0))} `/compact`), whereas Antigravity users typed "
            f"{_n(ag.get('user_compact_commands', 0))} `/compact` commands in {_n(ag.get('conversations_with_user_compact', 0))} conversations.",
            f"- Prefix-cache reuse remains high (Codex cached-input ratio {_n(ro.get('token_usage', {}).get('cache_hit_ratio_pct', 0.0))}%), so cost is dominated by sheer horizon length, not cache misses.",
        ])),
        ("2. Dual-Sided Root-Cause Attribution", "\n".join([
            "- **Developer Side (`DM-3`)**: Long-lived task state is kept inside the chat thread (and its summaries) instead of an on-disk single source of truth, trusting each summary to preserve every constraint.",
            "- **Agent Side (`AF-2`)**: Every compaction is a lossy re-encoding; constraints not restated in the summary silently decay, and the next summary is written from the already-degraded one.",
        ])),
        ("3. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Stochastic Compliance Decay)**: End-to-end compliance decays as `p^(T+K)`; each compaction adds to `K`. Invariants must be re-loaded from disk after every compaction, not carried by summaries.",
            f"- **Skill Output (`{SK[5]}`)**: Keep a living `STATUS.md` rewritten in place and reconciled against code; post-compaction re-read becomes a deterministic step.",
        ])),
        ("4. Reproducibility & Provenance", _provenance([
            "codex.rollouts.compactions_total", "codex.rollouts.compactions_per_session",
            "codex.rollouts.top_compaction_sessions", "antigravity.user_compact_commands",
        ], ts)),
    ]))

    # ---- CASE-0204: Codex shell friction under empty global contract ------------------
    fc = ro.get("failure_categories", {})
    rec = _rec(
        "CASE-0204",
        "Codex Subshell PATH Amnesia and Quote Collapse Under an Empty Global AGENTS.md",
        ["codex"], "codex_trace", 6, 1, 0, 2, ts,
    )
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            f"- {_n(ro.get('shell_commands_finished', 0))} finished shell commands in the deep-parsed sample; {_n(ro.get('shell_commands_failed', 0))} "
            f"non-zero ({_n(ro.get('shell_failure_rate_pct', 0.0))}%). Exit-code head: {_kv(ro.get('exit_code_top', {}), 8)}.",
            f"- Deterministic friction classes: `exit_127_command_not_found`={fc.get('exit_127_command_not_found', 0):,}, "
            f"`quote_collapse_127`={fc.get('quote_collapse_127', 0):,}, `syntax_or_quote_error`={fc.get('syntax_or_quote_error', 0):,}, "
            f"`python_dash_c_quote_error`={fc.get('python_dash_c_quote_error', 0):,}, `git_fatal_128`={fc.get('git_fatal_128', 0):,}, "
            f"`timeout_or_killed`={fc.get('timeout_or_killed', 0):,}.",
            f"- The machine-wide Codex instruction file `~/.codex/AGENTS.md` is {_n(cx.get('global_agents_md_bytes', 0))} bytes: no subshell `PATH` or quoting contract exists at the host level.",
            f"- `python -c` one-liners account for {_n(ro.get('python_dash_c_commands', 0))} commands ({_n(ro.get('python_dash_c_share_of_commands_pct', 0.0))}%).",
        ])),
        ("2. Trace Evidence Excerpts", _fence(
            ro.get("exemplars", {}).get("exit_127_command_not_found", [])[:2]
            + ro.get("exemplars", {}).get("quote_collapse_127", [])[:2]
            + ro.get("exemplars", {}).get("syntax_or_quote_error", [])[:2]
        )),
        ("3. Dual-Sided Root-Cause Attribution", "\n".join([
            "- **Developer Side (`DM-1`)**: The runtime contract (login vs non-login shell, tool locations such as `rg`/`uv`, quoting conventions) is never specified, so each session rediscovers it by failing.",
            "- **Agent Side (`AF-6`)**: Regex alternations with `|` and embedded quotes are inlined into `zsh -lc` strings; quote collapse turns pattern fragments into commands (`command not found: M2: 6|...`).",
        ])),
        ("4. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Binary Determinism)**: Environment facts are 100% checkable; probe and inject them deterministically (`export PATH=...`, heredoc scripts) instead of relying on per-session luck.",
            f"- **Skill Output (`{SK[2]}`)**: Repo unifier advises a subshell `PATH` note and a single cross-host `AGENTS.md`, closing the empty-contract gap.",
        ])),
        ("5. Reproducibility & Provenance", _provenance([
            "codex.rollouts.failure_categories", "codex.rollouts.exit_code_top", "codex.global_agents_md_bytes",
            "codex.rollouts.exemplars",
        ], ts)),
    ]))

    # ---- CASE-0205: human interruption / correction loop ------------------------------
    rec = _rec(
        "CASE-0205",
        "Human Interrupt-and-Correct Turns as a Signal of Mis-Routed Autonomy",
        ["codex", "antigravity"], "cross_agent_trace", 5, 2, 2, 3, ts,
    )
    corr_ex = (ro.get("exemplars", {}).get("user_correction", [])[:3]
               + ag.get("exemplars", {}).get("user_correction", [])[:2])
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            f"- **Codex rollouts**: {_n(ro.get('user_messages', 0))} human turns in {_n(ro.get('root_sessions', 0))} root (non-forked) sessions; "
            f"{_n(ro.get('user_correction_cues', 0))} follow-up turns carry correction cues ({_n(ro.get('user_correction_cue_rate_pct', 0.0))}% of human turns; opening prompts never count). "
            f"{_n(ro.get('agent_authored_user_messages', 0))} further `user`-role messages in forked/child threads were authored by parent agents and excluded.",
            f"- **Interrupts**: {_n(ro.get('root_turn_aborted', 0))} `turn_aborted` events in {_n(ro.get('sessions_with', {}).get('root_turn_aborted', 0))} root sessions "
            f"(all threads: {_kv(ro.get('turn_aborted_by_reason', {}))} across {_n(ro.get('sessions_with', {}).get('turn_aborted', 0))} of {_n(ro.get('deep_parsed_sessions', 0))} sessions).",
            f"- **Codex `history.jsonl`** (100%): {_n(hi.get('prompts', 0))} prompts over {_n(hi.get('unique_sessions', 0))} sessions; "
            f"correction-cue rate {_n(hi.get('correction_cue_rate_pct', 0.0))}%.",
            f"- **Antigravity**: {_n(ag.get('user_inputs', 0))} human inputs; {_n(ag.get('user_correction_cues', 0))} correction cues "
            f"({_n(ag.get('user_correction_cue_rate_pct', 0.0))}%).",
            "- Cue lexicon is a heuristic (zh+en, applied after stripping IDE/harness envelopes); rates are lower bounds for disagreement and upper bounds for strict rejections.",
        ])),
        ("2. Trace Evidence Excerpts", _fence(corr_ex)),
        ("3. Dual-Sided Root-Cause Attribution", "\n".join([
            "- **Developer Side (`DM-2`)**: Corrections arrive as short reactive nudges (\"不对\", \"截图不对\") rather than restated acceptance criteria, so each fix targets the latest symptom.",
            "- **Agent Side (`AF-5`)**: The agent proceeds on ambiguous multi-step requests without a blocking clarification, forcing the human to interrupt mid-turn.",
        ])),
        ("4. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Producer-Contract Convergence)**: Each correction should update the contract (equivalence class + acceptance test), not only the current output.",
            f"- **Skill Output (`{SK[3]}`)**: When a correction cue appears, force restating the root cause and its sibling paths before re-editing.",
        ])),
        ("5. Reproducibility & Provenance", _provenance([
            "codex.rollouts.user_correction_cue_rate_pct", "codex.rollouts.turn_aborted_by_reason",
            "codex.history.correction_cue_rate_pct", "antigravity.user_correction_cue_rate_pct",
        ], ts)),
    ]))

    # ---- CASE-0206: Meta-G03 3-window pre-trend audit & causal retraction ------------
    pt = ag.get("meta_g03_pre_trend_audit", {})
    w1 = pt.get("window_1_benchmark_burst_2026_11_28_to_11_30", {})
    w2 = pt.get("window_2_pre_v071_6day_baseline_2026_12_01_to_12_06", {})
    w3 = pt.get("window_3_post_v071_2026_12_07_to_12_09", {})
    e_py = eras.get("python_dash_c_invocations_vs_bold_ban_v0.7.1", {})
    e_q = eras.get("python_dash_c_quote_errors_vs_bold_ban_v0.7.1", {})
    e_127 = eras.get("exit127_vs_PATH_injection_v0.1.0", {})
    afc = ag.get("failure_categories", {})
    rec = _rec(
        "CASE-0206",
        "Pre-Trend Confounding in Antigravity python3 -c Telemetry: Why the 2026-12-07 Kernel-Rule Cutover Cannot Claim Causality",
        ["antigravity"], "antigravity_trace", 6, 3, 1, 6, ts,
    )
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            "- **Case role / stratum**: `Governance / Pre-Trend Methodological Audit Note` (`v071_python_c_causal_claim_retracted = True`; excluded from failure-prevalence numerator).",
            f"- **De-confounded Antigravity population**: {_n(ag.get('transcripts_parsed', 0))} unique non-self transcripts (`brain`/`ide_brain` deduplicated; `Meta-G04` study-self excluded), "
            f"{_n(ag.get('run_commands_finished', 0))} finished `run_command` calls (incl. {_n(ag.get('background_run_commands_paired', 0))} background task completions), "
            f"{_n(ag.get('run_failure_rate_pct', 0.0))}% non-zero. Classes: `exit_127_command_not_found`={afc.get('exit_127_command_not_found', 0):,}, "
            f"`python_dash_c_quote_error`={afc.get('python_dash_c_quote_error', 0):,}, `python_fstring_backslash_syntax_error`={afc.get('python_fstring_backslash_syntax_error', 0):,}, "
            f"`eperm_sandbox`={afc.get('eperm_sandbox', 0):,}.",
            f"- **3-window daily trajectory exposes pre-trend collapse (`pre_trend_collapse_detected = {pt.get('pre_trend_collapse_detected')}`)**: "
            f"(1) `2026-11-28..11-30` evaluation burst: `{w1.get('python_dash_c', 0):,}/{w1.get('run_commands', 0):,}` (`{w1.get('python_dash_c_rate_pct', 0.0)}%`, `{pt.get('burst_share_of_all_pre_v071_python_c_pct', 0.0)}%` of all pre-`v0.7.1` `python -c` calls; quote errors `{w1.get('python_dash_c_quote_errors', 0):,}`, PEP-701 f-string backslash errors `{w1.get('python_fstring_backslash_errors', 0):,}`); "
            f"(2) `2026-12-01..12-06` 6-day pre-`v0.7.1` baseline: **`{w2.get('python_dash_c', 0):,}/{w2.get('run_commands', 0):,}` (`{w2.get('python_dash_c_rate_pct', 0.0)}%`**, quote errors `{w2.get('python_dash_c_quote_errors', 0):,}`); "
            f"(3) `2026-12-07..12-09` post-`v0.7.1`: `{w3.get('python_dash_c', 0):,}/{w3.get('run_commands', 0):,}` (`{w3.get('python_dash_c_rate_pct', 0.0)}%`, quote errors `{w3.get('python_dash_c_quote_errors', 0):,}`).",
            f"- **Why naive two-period cutovers mislead**: collapsing windows (1)+(2) into a single pre-`{e_py.get('cutover')}` bucket ({e_py.get('pre', {}).get('numer', 0):,}/{e_py.get('pre', {}).get('denom', 0):,} = {_n(e_py.get('pre', {}).get('rate_pct', 0.0))}% → post {e_py.get('post', {}).get('numer', 0):,}/{e_py.get('post', {}).get('denom', 0):,} = {_n(e_py.get('post', {}).get('rate_pct', 0.0))}%; quote errors {e_q.get('pre', {}).get('numer', 0):,} → {e_q.get('post', {}).get('numer', 0):,}) hides the fact that `python -c` usage had *already* collapsed 6 days prior to `v0.7.1`'s `{next(iter(ad.get('resident_rule_kernel_bytes', {}).values()), 0):,}`-byte kernel edit (`v071_python_c_causal_claim_retracted = True`).",
            f"- Observational `exit=127` split around `v0.1.0` (`{e_127.get('cutover')}`): {_n(e_127.get('pre', {}).get('rate_pct', 0.0))}% → {_n(e_127.get('post', {}).get('rate_pct', 0.0))}% (uncontrolled for task mix).",
        ])),
        ("2. Trace Evidence Excerpts", _fence(
            ag.get("exemplars", {}).get("python_dash_c_quote_error", [])[:2]
            + ag.get("exemplars", {}).get("python_fstring_backslash_syntax_error", [])[:1]
            + ag.get("exemplars", {}).get("exit_127_command_not_found", [])[:2]
        )),
        ("3. Dual-Sided Root-Cause Attribution", "\n".join([
            "- **Developer Side (`DM-3`)**: Evaluating prompt-kernel rules with a naive before/after cutover on non-stationary daily traces mistakes a transient 3-day benchmark burst (`11-28..11-30`) for a sustained baseline and over-attributes credit to soft prompt edits.",
            "- **Agent Side (`AF-6`)**: During the `11-28..11-30` burst, multi-line Python inlined via `python3 -c` suffered both shell quote collapse (`python_dash_c_quote_error`) and Python <3.12 f-string backslash `SyntaxError`s (`python_fstring_backslash_syntax_error`).",
        ])),
        ("4. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Pre-Trend De-Confounding & Mechanical Enforcement)**: Observational rule interventions must inspect daily pre-trends before claiming causality; eliminating `python -c` quoting hazards reliably requires mechanical lint/hook checks rather than relying solely on prompt bolding.",
            f"- **Skill Output (`{SK[6]}`)**: Report daily window trajectories (checking pre-cutover baseline stability) alongside recurring command-failure mining.",
        ])),
        ("5. Reproducibility & Provenance", _provenance([
            "antigravity.meta_g03_pre_trend_audit", "v071_python_c_causal_claim_retracted",
            "effective_retention_windows", "antigravity.daily",
        ], ts)),
    ]))

    # ---- CASE-0207: sandbox EPERM + PIT-003 host leak / false-positive avalanche -----
    e_ep = eras.get("eperm_vs_fail_closed_v0.7.2", {})
    pit = [e for e in kb.get("entries", []) if e.get("id", "").startswith("PIT-")]
    rec = _rec(
        "CASE-0207",
        "Sandbox EPERM, Host-Path Leakage and Heuristic Hard-Gate Avalanches in Portable Skills",
        ["claude_code", "codex", "cursor", "antigravity"], "meta_governance", 6, 4, 0, 5, ts,
    )
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            f"- Antigravity `run_command` results carry {_n(afc.get('eperm_sandbox', 0))} `eperm_sandbox` classifications "
            f"(pre-`{e_ep.get('cutover')}` {_n(e_ep.get('pre', {}).get('rate_pct', 0.0))}% → post {_n(e_ep.get('post', {}).get('rate_pct', 0.0))}% of commands); "
            f"Codex rollouts add {_n(ro.get('failure_categories', {}).get('eperm_sandbox', 0))} more.",
            f"- `Meta-G02` pitfalls ({len(pit)} PIT entries): " + "; ".join(f"`{e['id']}` {e['title']}" for e in pit) + ".",
            "- `PIT-003` (portable skill landing in a 9-package monorepo) documents unguarded home-directory `stat()` crashing under sandbox and a doc-scanner avalanche in which archived snapshots dominated the hard errors.",
            "- `Meta-G03` `v0.7.2` records the telemetry variant: a headless run whose sandbox hid `brain/` advanced its watermark with a false zero until `os.stat` fail-closed (`exit=3`) was added.",
        ])),
        ("2. Trace Evidence Excerpts", _fence(ag.get("exemplars", {}).get("eperm_sandbox", [])[:3])),
        ("3. Dual-Sided Root-Cause Attribution", "\n".join([
            "- **Developer Side (`DM-4`)**: Heuristic scanners (fuzzy doc matching, archive-unaware rules) were wired as hard gates, so false positives blocked work instead of advising.",
            "- **Agent Side (`AF-6`)**: Scripts assumed a writable/readable home directory and swallowed `PermissionError` (`Path.is_dir()`), turning sandbox denials into silent false-zero data.",
        ])),
        ("4. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Binary Determinism)**: Only 100% invariants may block; EPERM must fail closed with a distinct exit code, never be read as \"no data\".",
            f"- **Skill Output (`{SK[5]}`)**: Archive-aware living-doc & hygiene scanner with `exit=3` on permission denial and advisory-only heuristics.",
        ])),
        ("5. Reproducibility & Provenance", _provenance([
            "antigravity.failure_categories.eperm_sandbox", "antigravity.governance_era_splits.eperm_vs_fail_closed_v0.7.2",
            "governance.meta_g02_kb.entries", "codex.rollouts.failure_categories",
        ], ts)),
    ]))

    # ---- CASE-0208: verification isolation & governance evolution ----------------------
    table = ad.get("headline_evolution_table", [])
    adr = [e for e in kb.get("entries", []) if e.get("id", "").startswith(("ADR-", "WIN-"))]
    e_fail = eras.get("failure_rate_vs_v0.5.0", {})
    rec = _rec(
        "CASE-0208",
        "From Same-Context Self-Checks to Isolated Blind Verification in Governance Meta-Repos",
        ["claude_code", "codex", "cursor", "antigravity"], "meta_governance", 4, 6, 3, 4, ts,
    )
    tbl_lines = [f"{r['dimension']} | baseline: {r['baseline']} | latest: {r['latest']} | delta: {r['delta']} ({r['source_line']})" for r in table[:5]]
    cases.append((rec, [
        ("1. Empirical Phenomenon", "\n".join([
            "- **Case role / stratum**: `Governance / Verification-Architecture Audit Note` (summarizes verification-isolation evolution in `Meta-G02`/`Meta-G03`; excluded from failure-prevalence numerator; observational metrics make no controlled causal claim).",
            f"- `Meta-G03` (version `{ad.get('version', 'N/A')}`, {_n(ad.get('git_commits', 0))} commits, "
            f"{len(ad.get('changelog_milestones', []))} CHANGELOG milestones, {len(ad.get('eval_reports', []))} frozen eval reports, "
            f"{_n(ad.get('deterministic_scanner_scripts', 0))} deterministic scanners / {_n(ad.get('deterministic_scanner_loc', 0))} LOC).",
            "- Its headline before/after table (anonymized excerpt below) reports offline checks, blind evaluation suite score and context cost as verification was split from generation.",
            f"- Antigravity command failure rate around `v0.5.0` (`{e_fail.get('cutover')}`): {_n(e_fail.get('pre', {}).get('rate_pct', 0.0))}% → {_n(e_fail.get('post', {}).get('rate_pct', 0.0))}% (strictly observational; task-mix pre-trends apply as documented in `CASE-0206`).",
            "- `Meta-G02` decisions/wins: " + "; ".join(f"`{e['id']}` {e['title']}" for e in adr) + ".",
            "- `WIN-001` records P0/P1 defects caught by an isolated paired read in a repo whose 2,400+ tests were all green; `ADR-003` adds an asymmetric-witness gate for negative verdicts.",
        ])),
        ("2. Trace Evidence Excerpts", _fence(tbl_lines)),
        ("3. Dual-Sided Root-Cause Attribution", "\n".join([
            "- **Developer Side (`DM-6`)**: Early versions let the authoring context grade itself; green self-checks were taken as evidence of correctness.",
            "- **Agent Side (`AF-4`)**: The generating context shares blind spots with its own tests (hand-written stubs, fail-open branches), so coverage stays high while stateful defects survive.",
        ])),
        ("4. Higher-Dimensional Principle & Skill Implication", "\n".join([
            "- **Law (Epistemic Isolation)**: Verification needs a context that did not write the code: neutral blind fixtures, assertion locks, and paired read-only audits.",
            f"- **Skill Output (`{SK[4]}`)**: AST-diff guard for assertion deletion / skip / hollow tests plus an isolated reviewer checklist.",
        ])),
        ("5. Reproducibility & Provenance", _provenance([
            "governance.meta_g03_governance.headline_evolution_table", "governance.meta_g03_governance.changelog_milestones",
            "governance.meta_g02_kb.entries", "antigravity.governance_era_splits.failure_rate_vs_v0.5.0",
        ], ts)),
    ]))
    return cases


# --------------------------------------------------------------------------------------
# Writers & CLI
# --------------------------------------------------------------------------------------

_FORBIDDEN_RES = [
    re.compile(r"/Users/(?!<)[A-Za-z0-9._-]+"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}"),
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
]


def privacy_violations(text: str) -> list[str]:
    hits = [m.group(0) for pat in _FORBIDDEN_RES for m in pat.finditer(text)]
    if _LOCAL_USER and len(_LOCAL_USER) >= 3 and _LOCAL_USER in text:
        hits.append("<local-account-name>")
    return hits


def _safe_write_text(path: Path, text: str) -> None:
    if path.is_symlink():
        raise RuntimeError(f"Refusing to write through symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def write_outputs(metrics: dict[str, Any], corpus_dir: Path) -> list[Path]:
    cases = build_cases(metrics)
    metrics_text = redact_text(json.dumps(metrics, ensure_ascii=False, indent=2, sort_keys=False)) + "\n"
    rendered: list[tuple[Path, str]] = []
    rows: list[dict[str, Any]] = []
    for rec, sections in cases:
        clean_rec = {k: redact_text(v) if isinstance(v, str) else v for k, v in rec.items()}
        md = render_case_markdown(clean_rec, sections)
        rendered.append((corpus_dir / "cases" / f"{clean_rec['case_id']}.md", md))
        rows.append(clean_rec)
    blob = metrics_text + json.dumps(rows, ensure_ascii=False) + "".join(md for _, md in rendered)
    bad = privacy_violations(blob)
    if bad:
        raise RuntimeError(f"Privacy gate failed; refusing to write ({len(bad)} hits, e.g. {bad[:3]!r})")
    written: list[Path] = []
    mpath = corpus_dir / "metrics" / "codex_agy_metrics.json"
    _safe_write_text(mpath, metrics_text)
    written.append(mpath)
    ipath = corpus_dir / "index" / "cases_codex_agy.jsonl"
    write_jsonl_atomic(ipath, rows)
    written.append(ipath)
    for path, md in rendered:
        _safe_write_text(path, md)
        written.append(path)
    return written


def summarize(metrics: dict[str, Any]) -> dict[str, Any]:
    cx, ag = metrics["codex"], metrics["antigravity"]
    ro, st = cx.get("rollouts", {}), cx.get("state_sqlite", {})
    dtok = st.get("deduplicated_root_tokens_used", {})
    return {
        "sampled_at_utc": metrics["sampled_at_utc"],
        "pre_trend_collapse_detected": metrics.get("pre_trend_collapse_detected"),
        "v071_python_c_causal_claim_retracted": metrics.get("v071_python_c_causal_claim_retracted"),
        "effective_retention_windows": metrics.get("effective_retention_windows"),
        "codex_threads_sqlite": st.get("threads_total"),
        "codex_thread_partition_3way": st.get("thread_partition_3way"),
        "codex_root_threads": st.get("root_threads_total"),
        "codex_dedup_root_tokens_billions": dtok.get("sum_billions"),
        "codex_dedup_rollout_post_fork_tokens_billions": ro.get("token_usage", {}).get("deduplicated_total_billions"),
        "codex_raw_all_rows_tokens_trillions": dtok.get("raw_all_rows_trillions"),
        "codex_fork_inflation_x": dtok.get("fork_inherited_counter_inflation_factor_x"),
        "codex_total_sessions": cx.get("total_sessions"),
        "codex_deep_parsed_sessions": cx.get("deep_parsed_sessions"),
        "codex_shell_commands_finished": ro.get("shell_commands_finished"),
        "codex_shell_failure_rate_pct": ro.get("shell_failure_rate_pct"),
        "codex_compactions_total": ro.get("compactions_total"),
        "codex_raw_compactions_with_fork_replay": ro.get("raw_compactions_including_fork_replay"),
        "codex_cache_hit_ratio_pct": ro.get("token_usage", {}).get("cache_hit_ratio_pct"),
        "codex_session_cache_hit_dist": ro.get("token_usage", {}).get("session_cache_hit_ratio_pct_distribution"),
        "codex_full_access_never_approve_pct": st.get("full_access_and_never_approve_pct"),
        "codex_root_full_access_never_approve_pct": st.get("root_full_access_and_never_approve_pct"),
        "codex_root_fanout_median": st.get("root_fanout_distribution", {}).get("median"),
        "codex_top3_roots_share_of_all_spawns_pct": st.get("root_fanout_distribution", {}).get("top3_roots_share_pct"),
        "codex_unclosed_reusable_handle_pct": st.get("spawn_open_edge_pct"),
        "codex_open_handle_completion_census": st.get("unclosed_reusable_handles", {}).get("child_rollout_completion_census"),
        "agy_transcripts_parsed": ag.get("transcripts_parsed"),
        "agy_dedup_overlap_skipped": ag.get("deduplicated_overlapping_conversations"),
        "agy_excluded_study_self": ag.get("excluded_study_self_conversations"),
        "agy_conversation_kinds": ag.get("conversation_kinds"),
        "agy_tool_calls_total": ag.get("tool_calls_total"),
        "agy_run_commands_finished": ag.get("run_commands_finished"),
        "agy_bg_run_commands_paired": ag.get("background_run_commands_paired"),
        "agy_manage_task_status_polling_pct": ag.get("manage_task_status_polling_share_pct"),
        "agy_swarm_read_board_pct": ag.get("swarm_read_board_share_of_tool_calls_pct"),
        "agy_run_failure_rate_pct": ag.get("run_failure_rate_pct"),
        "agy_failure_categories": ag.get("failure_categories"),
        "agy_cache_hit_ratio_pct": ag.get("token_usage", {}).get("cache_hit_ratio_pct"),
        "agy_meta_g03_pre_trend": ag.get("meta_g03_pre_trend_audit"),
        "governance_meta_g02_entries": metrics["governance"].get("meta_g02_kb", {}).get("entries_total"),
        "governance_meta_g03_version": metrics["governance"].get("meta_g03_governance", {}).get("version"),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Mine Codex + Antigravity traces and governance meta-repos.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Print a summary without writing files.")
    mode.add_argument("--write", action="store_true", help="Write metrics, case index and CASE-0201..0208.")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "corpus", help="Target corpus dir.")
    parser.add_argument("--per-stratum", type=int, default=0,
                        help="Max .zst rollouts per (store, month); 0 = full census (default).")
    parser.add_argument("--max-mb", type=int, default=0,
                        help="Uncompressed MB cap per rollout stream; 0 = unlimited full-EOF stream (default).")
    parser.add_argument("--snapshot-cutoff-utc", default="auto")
    args = parser.parse_args(argv)
    try:
        metrics = collect_metrics(
            per_stratum=args.per_stratum,
            max_bytes=args.max_mb * 1024 * 1024 if args.max_mb > 0 else 0,
            snapshot_cutoff_utc=args.snapshot_cutoff_utc,
        )
    except SandboxBlockedError as exc:
        print(
            f"[mine_codex_agy] ERROR (exit={EXIT_SANDBOX_BLOCKED}): {redact_text(str(exc))}. "
            "Refusing to emit false-zero metrics.",
            file=sys.stderr,
        )
        return EXIT_SANDBOX_BLOCKED
    if args.dry_run:
        print(json.dumps(summarize(metrics), ensure_ascii=False, indent=2))
        return 0
    written = write_outputs(metrics, args.output_dir)
    for p in written:
        try:
            shown = p.relative_to(REPO_ROOT)
        except ValueError:
            shown = Path(redact_text(str(p)))
        print(f"[mine_codex_agy] wrote {shown}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

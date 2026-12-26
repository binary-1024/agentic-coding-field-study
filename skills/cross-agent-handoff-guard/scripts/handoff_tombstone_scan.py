#!/usr/bin/env python3
"""SK-07 `cross-agent-handoff-guard` Layer-1 scanner (`handoff_tombstone_scan.py`).

Audits a repository (or subpackage) and optional unified diffs against `.agent-handoff.json`
(or `HANDOFF.md` frontmatter) plus working-tree VCS blast-radius invariants with Binary Determinism:

- `hard_errors` (100% decidable handoff contract or blast-radius violations, exit 1 under gating):
    * `resurrected_falsified_hypothesis`: working tree or diff added lines re-introduce a
                                          tombstoned pattern/symbol without structured verified
                                          `superseded_by_evidence`.
    * `broken_handoff_invariant_lock`   : an anchored invariant file/region or SHA-256 slice/file
                                          lock is missing or mutated on disk (or slice/anchor mutated in diff).
    * `tombstone_lock_violated`         : `--diff` modifies a whole-file `expected_sha256`-locked path
                                          without valid structured reopen/superseding evidence.
    * `extreme_uncommitted_blast_radius`: > 50 dirty/untracked entries (or exceeding contract blast-radius
                                          limits) without a VCS checkpoint.
    * `malformed_handoff_contract`      : `.agent-handoff.json` / `HANDOFF.md` contract cannot be parsed.
- `advisories` (`<100%` heuristics, exit 0):
    * `handoff_dirty_worktree_warning`  : > 10 dirty/untracked entries on an explicit or stale
                                          handoff (> 12h since HEAD commit / missing STATUS.md), or
                                          contract `updated_at_utc` > 7 days old with dirty state.
    * `no_vcs_untracked_workspace`      : target workspace lies outside any Git worktree and has no
                                          handoff contract tracking its files.
    * `superseded_tombstone_active`     : tombstoned pattern present with verified `superseded_by_evidence`.

Targets: AF-7 (cross-agent amnesia & workspace hazards) x DM-5 (uncoordinated agent switching), CL-4.
Python 3.10+ standard library only. Exit codes: 0 ok / 1 hard errors / 2 usage / 3 EPERM fail-closed.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SKILL_ID = "SK-07"
SCANNER = "handoff_tombstone_scan"
EXIT_HARD = 1
EXIT_USAGE = 2
EXIT_EPERM = 3

BLAST_HARD_FILES = 50
BLAST_HARD_TOP_DIRS = 3
BLAST_WARN_FILES = 10
FRESH_CHECKPOINT_S = 12 * 3600
STALE_CONTRACT_S = 7 * 86400
MAX_WALK_FILES = 10_000

IGNORE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".tox", "dist", "build", "out", ".next", ".nuxt", "target", "vendor", ".idea",
    ".vscode", "coverage", "tmp", ".tmp", "temp", ".cache", ".runs", "_runs", ".eval_runs",
    ".field_trial_runs", ".run_ledgers",
}
CONTRACT_FILES = (".agent-handoff.json", "HANDOFF.md")
ALLOWED_CONTRACT_TOP_KEYS = {
    "schema_version",
    "updated_at_utc",
    "from_agent",
    "to_agent",
    "summary",
    "notes",
    "status",
    "tombstones",
    "locked_invariants",
    "max_dirty_files",
    "allowed_blast_radius_globs",
    "blast_radius_globs",
}
CONTRACT_RULE_KEYS = {
    "tombstones",
    "locked_invariants",
    "max_dirty_files",
    "allowed_blast_radius_globs",
    "blast_radius_globs",
}
SHA256_HEX_RE = re.compile(r"^(?:sha256:)?([0-9a-fA-F]{64})$")
STRUCTURED_TEST_RECEIPT_RE = re.compile(r"^test:[^\s:][^\n:]*:exit=0$")
STRUCTURED_SHA256_RECEIPT_RE = re.compile(r"^sha256:[0-9a-fA-F]{64}$")
STRUCTURED_COMMIT_RECEIPT_RE = re.compile(r"^commit:[0-9a-fA-F]{7,64}$")
WITNESS_FILE_EXTS = (".py", ".ts", ".tsx", ".js", ".jsx", ".rs", ".go", ".java", ".sql", ".sh")


class SandboxBlockedError(PermissionError):
    """Raised when a required path cannot be read (EPERM/EACCES)."""


def _raise_walk_error(err: OSError) -> None:
    if isinstance(err, PermissionError):
        raise SandboxBlockedError(str(err))


def _finding(kind: str, path: str, line: int, target: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "path": path, "line": line, "target": target, "detail": detail}


def init_template() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "from_agent": "claude_code",
        "to_agent": "codex",
        "tombstones": [
            {
                "id": "DEAD-01",
                "forbidden_pattern_or_symbol": "legacy_unsafe_fallback\\(",
                "target_globs": ["src/**/*.py"],
                "falsified_by_evidence": "tests/test_core.py::test_rejects_fallback",
                "reason": "Fallback silently drops schema validation errors under partial payloads.",
                "superseded_by_evidence": "",
            }
        ],
        "locked_invariants": [
            {
                "id": "INV-01",
                "path": "src/core.py",
                "line_anchor_regex_or_sha256": "^def verify_contract\\(",
                "slice_lines": [1, 20],
                "expected_sha256": "",
                "negative_constraint": "MUST NOT return True from exception handlers (fail-closed).",
            }
        ],
    }


def slice_sha256(text: str, slice_lines: list[int] | None = None) -> str:
    """Compute canonical SHA-256 over trailing-whitespace-normalized lines (1-indexed inclusive)."""
    lines = [ln.rstrip() for ln in text.splitlines()]
    if slice_lines and len(slice_lines) == 2:
        start = max(1, int(slice_lines[0]))
        end = min(len(lines), int(slice_lines[1]))
        selected = lines[start - 1 : end] if start <= end else []
    else:
        selected = lines
    return hashlib.sha256("\n".join(selected).encode("utf-8")).hexdigest()


def _normalize_globs(raw_globs: Any, default: list[str] | None = None) -> list[str]:
    """Normalize `target_globs` safely so bare strings like `'src/*.py'` never split into `['*', ...]`."""
    fallback = list(default) if default is not None else ["*"]
    if raw_globs is None:
        return fallback
    if isinstance(raw_globs, str):
        s = raw_globs.strip()
        return [s] if s else fallback
    if isinstance(raw_globs, (list, tuple, set)):
        cleaned = [str(g).strip() for g in raw_globs if isinstance(g, (str, os.PathLike)) and str(g).strip()]
        return cleaned if cleaned else fallback
    return fallback


def _parse_handoff_md(text: str) -> dict[str, Any]:
    lines = text.splitlines()
    if lines and lines[0].strip() == "---":
        for idx, ln in enumerate(lines[1:], start=1):
            if ln.strip() == "---":
                block = "\n".join(lines[1:idx]).strip()
                if block.startswith("{"):
                    return json.loads(block)
                meta: dict[str, Any] = {}
                for raw in lines[1:idx]:
                    if ":" in raw and not raw.lstrip().startswith(("#", "-")):
                        k, v = raw.split(":", 1)
                        val = v.strip().strip("\"'")
                        if val.startswith(("[", "{")):
                            meta[k.strip()] = json.loads(val)
                        else:
                            meta[k.strip()] = val
                m_json = re.search(r"```json\s*(\{.*?\})\s*```", "\n".join(lines[idx + 1 :]), re.S)
                if m_json:
                    body = json.loads(m_json.group(1))
                    if isinstance(body, dict):
                        meta.update(body)
                return meta
    m_json = re.search(r"```json\s*(\{.*?\})\s*```", text, re.S)
    if m_json:
        return json.loads(m_json.group(1))
    raise ValueError("HANDOFF.md lacks JSON frontmatter or ```json handoff contract block")


def _load_contract(root: Path, explicit: Path | None = None) -> tuple[dict[str, Any] | None, str | None, dict[str, Any] | None]:
    candidates = [explicit] if explicit else [root / name for name in CONTRACT_FILES]
    for fp in candidates:
        if fp is None or not fp.is_file():
            continue
        rel = fp.relative_to(root).as_posix() if root in fp.parents or fp.parent == root else fp.name
        try:
            raw = fp.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        try:
            data = json.loads(raw) if fp.suffix.lower() == ".json" else _parse_handoff_md(raw)
        except (ValueError, json.JSONDecodeError) as exc:
            return None, rel, _finding("malformed_handoff_contract", rel, 1, type(exc).__name__, f"Invalid handoff contract: {exc}")
        if not isinstance(data, dict):
            return None, rel, _finding("malformed_handoff_contract", rel, 1, type(data).__name__, "Handoff contract root must be an object.")
        unknown_keys = sorted(set(data.keys()) - ALLOWED_CONTRACT_TOP_KEYS)
        if unknown_keys:
            return (
                None,
                rel,
                _finding(
                    "malformed_handoff_contract",
                    rel,
                    1,
                    ",".join(unknown_keys[:3]),
                    f"Handoff contract contains unknown or misspelled top-level key(s) {unknown_keys}; allowed keys: {sorted(ALLOWED_CONTRACT_TOP_KEYS)}.",
                ),
            )
        if not data or not (set(data.keys()) & CONTRACT_RULE_KEYS):
            return (
                None,
                rel,
                _finding(
                    "malformed_handoff_contract",
                    rel,
                    1,
                    "missing_rule_keys",
                    "Handoff contract must define at least one recognized governance key ('tombstones', 'locked_invariants', 'max_dirty_files', or 'allowed_blast_radius_globs').",
                ),
            )
        for list_key in ("tombstones", "locked_invariants"):
            if list_key in data and not isinstance(data[list_key], list):
                return (
                    None,
                    rel,
                    _finding(
                        "malformed_handoff_contract",
                        rel,
                        1,
                        list_key,
                        f"Handoff contract field '{list_key}' must be a JSON array.",
                    ),
                )
        return data, rel, None
    return None, None, None


def _matches_globs(rel_path: str, globs: list[str]) -> bool:
    if not globs:
        return True
    name = Path(rel_path).name
    for g in globs:
        if fnmatch.fnmatch(rel_path, g) or fnmatch.fnmatch(name, g):
            return True
        if g.startswith("**/") and fnmatch.fnmatch(rel_path, g[3:]):
            return True
        if "/**/" in g:
            collapsed = g.replace("/**/", "/")
            if fnmatch.fnmatch(rel_path, collapsed):
                return True
    return False


def _compile_pattern(raw: str) -> re.Pattern[str]:
    try:
        return re.compile(raw)
    except re.error:
        return re.compile(re.escape(raw))


def _valid_superseding_evidence(root: Path, ev: str) -> bool:
    """Validate structured superseding/reopen evidence; arbitrary prose ('trust me bro') ALWAYS fails."""
    ev = ev.strip()
    if not ev:
        return False
    if (
        STRUCTURED_TEST_RECEIPT_RE.match(ev)
        or STRUCTURED_SHA256_RECEIPT_RE.match(ev)
        or STRUCTURED_COMMIT_RECEIPT_RE.match(ev)
    ):
        return True

    parts = ev.split("::", 1)
    file_part = parts[0].split(":", 1)[0].strip()
    node_part = parts[1].strip() if len(parts) == 2 else ""
    if not file_part or file_part in CONTRACT_FILES or Path(file_part).name in CONTRACT_FILES:
        return False
    if "/" not in file_part and not file_part.endswith(WITNESS_FILE_EXTS):
        return False
    if not file_part.endswith(WITNESS_FILE_EXTS):
        return False

    fp = root / file_part
    if not fp.is_file() or fp.is_symlink():
        return False
    try:
        root_real = root.resolve()
        fp_real = fp.resolve()
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except OSError:
        return False
    if root_real != fp_real.parent and root_real not in fp_real.parents:
        return False
    try:
        content = fp.read_text(encoding="utf-8", errors="replace")
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    if not content.strip():
        return False
    if node_part:
        sym = node_part.split("[", 1)[0].split("::", -1)[-1].strip()
        if not sym or not re.search(rf"\b{re.escape(sym)}\b", content):
            return False
    return True


def _collect_repo_files(root: Path, cap: int = 3000, max_dirs: int = 3000) -> tuple[list[tuple[str, Path]], set[str]]:
    files: list[tuple[str, Path]] = []
    top_dirs: set[str] = set()
    dirs_seen = 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_walk_error, followlinks=False):
        dirs_seen += 1
        cur = Path(dirpath)
        kept = []
        for d in sorted(dirnames):
            dp = cur / d
            if d in IGNORE_DIRS or dp.is_symlink() or "venv" in d.lower():
                continue
            kept.append(d)
        dirnames[:] = kept
        for fn in sorted(filenames):
            if fn == ".DS_Store":
                continue
            fp = cur / fn
            if fp.is_symlink():
                continue
            rel = fp.relative_to(root).as_posix()
            if "/" in rel:
                top_dirs.add(rel.split("/", 1)[0])
            files.append((rel, fp))
            if len(files) >= cap:
                return files, top_dirs
        if dirs_seen >= max_dirs:
            return files, top_dirs
    return files, top_dirs


def _parse_diff(text: str) -> dict[str, dict[str, Any]]:
    files: dict[str, dict[str, Any]] = {}
    cur: dict[str, Any] | None = None
    cur_hunk: dict[str, Any] | None = None
    new_ln = old_ln = 0
    prev = ""
    for raw in text.splitlines():
        prev_line, prev = prev, raw
        if raw.startswith("+++ ") and prev_line.startswith("--- "):
            path = raw[4:].strip()
            path = path[2:] if path.startswith("b/") else path
            is_deleted = path == "/dev/null"
            if is_deleted:
                path = prev_line[4:].strip()
                path = path[2:] if path.startswith("a/") else path
            cur = files.setdefault(path, {"added": [], "removed": [], "is_deleted": is_deleted, "hunks": []})
            cur_hunk = None
            continue
        if raw.startswith(("diff --git", "index ", "--- ")) and (cur is None or raw.startswith(("diff --git", "--- a/", "--- /dev/null"))):
            if raw.startswith("diff --git"):
                cur_hunk = None
            continue
        m = re.match(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", raw)
        if m:
            old_ln, new_ln = int(m.group(1)), int(m.group(3))
            old_cnt = int(m.group(2)) if m.group(2) is not None else 1
            new_cnt = int(m.group(4)) if m.group(4) is not None else 1
            if cur is not None:
                cur_hunk = {"old_start": old_ln, "old_count": old_cnt, "new_start": new_ln, "new_count": new_cnt, "lines": []}
                cur["hunks"].append(cur_hunk)
            continue
        if cur is None or raw.startswith("\\"):
            continue
        if raw.startswith("+"):
            cur["added"].append((new_ln, raw[1:]))
            if cur_hunk is not None:
                cur_hunk["lines"].append(("+", raw[1:]))
            new_ln += 1
        elif raw.startswith("-"):
            cur["removed"].append((old_ln, raw[1:]))
            if cur_hunk is not None:
                cur_hunk["lines"].append(("-", raw[1:]))
            old_ln += 1
        else:
            body = raw[1:] if raw.startswith(" ") else raw
            if cur_hunk is not None:
                cur_hunk["lines"].append((" ", body))
            new_ln += 1
            old_ln += 1
    return files


def _apply_hunks_forward(disk_lines: list[str], hunks: list[dict[str, Any]]) -> list[str] | None:
    if not hunks:
        return None
    out: list[str] = []
    cursor = 0
    for hk in hunks:
        idx = max(0, hk["old_start"] - 1)
        expected = [txt for tag, txt in hk["lines"] if tag in (" ", "-")]
        replacement = [txt for tag, txt in hk["lines"] if tag in (" ", "+")]
        if idx < cursor or idx + len(expected) > len(disk_lines):
            return None
        if disk_lines[idx : idx + len(expected)] != expected:
            return None
        out.extend(disk_lines[cursor:idx])
        out.extend(replacement)
        cursor = idx + len(expected)
    out.extend(disk_lines[cursor:])
    return out


def _audit_tombstones(
    root: Path,
    contract: dict[str, Any],
    repo_files: list[tuple[str, Path]],
    diffs: list[dict[str, dict[str, Any]]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    for item in contract.get("tombstones", []) or []:
        if not isinstance(item, dict):
            continue
        tid = str(item.get("id") or "TOMBSTONE")
        raw_pat = str(
            item.get("forbidden_pattern_or_symbol")
            or item.get("forbidden_pattern")
            or item.get("forbidden_symbol")
            or ""
        ).strip()
        if not raw_pat:
            continue
        rx = _compile_pattern(raw_pat)
        globs = _normalize_globs(item.get("target_globs"), default=["*"])
        falsified = str(item.get("falsified_by_evidence") or "prior session")
        reason = str(item.get("reason") or "Falsified dead-end hypothesis.")
        superseded = str(
            item.get("superseded_by_evidence")
            or item.get("superseding_evidence")
            or item.get("reopen_evidence")
            or ""
        ).strip()
        is_superseded = _valid_superseding_evidence(root, superseded)

        hits: list[tuple[str, int, str]] = []
        for rel, fp in repo_files:
            if rel in CONTRACT_FILES or not _matches_globs(rel, globs):
                continue
            try:
                text = fp.read_text(encoding="utf-8", errors="replace")
            except PermissionError as exc:
                raise SandboxBlockedError(str(exc)) from exc
            for lno, line in enumerate(text.splitlines(), start=1):
                if rx.search(line):
                    hits.append((rel, lno, line.strip()[:100]))
                    break
        for dmap in diffs:
            for rel, ch in dmap.items():
                if rel in CONTRACT_FILES or not _matches_globs(rel, globs):
                    continue
                for lno, line in ch["added"]:
                    if rx.search(line):
                        hits.append((rel, lno, line.strip()[:100]))
                        break
        if hits:
            rel, lno, snippet = hits[0]
            if is_superseded:
                adv.append(_finding(
                    "superseded_tombstone_active", rel, lno, tid,
                    f"Tombstone '{tid}' matched '{snippet}', permitted by superseding evidence '{superseded}'; retire tombstone once merged.",
                ))
            else:
                hard.append(_finding(
                    "resurrected_falsified_hypothesis", rel, lno, tid,
                    f"Resurrected tombstoned pattern '{raw_pat}' (falsified by {falsified}: {reason}). Provide valid structured superseded_by_evidence or revert.",
                ))
    return hard, adv


def _collect_lock_entries(contract: dict[str, Any]) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for item in contract.get("locked_invariants", []) or []:
        if isinstance(item, dict) and str(item.get("path") or "").strip():
            entries.append(item)
    for item in contract.get("tombstones", []) or []:
        if isinstance(item, dict) and str(item.get("path") or "").strip():
            has_lock_key = any(
                str(item.get(k) or "").strip()
                for k in ("expected_sha256", "line_anchor_regex_or_sha256", "line_anchor_regex")
            ) or isinstance(item.get("slice_lines"), list)
            if has_lock_key:
                entries.append(item)
    return entries


def _audit_locked_invariants(
    root: Path,
    contract: dict[str, Any],
    contract_rel: str | None,
    diffs: list[dict[str, dict[str, Any]]],
) -> list[dict[str, Any]]:
    hard: list[dict[str, Any]] = []
    # Note: Blanket timestamp-only exemption (`contract_updated_in_diff`) is intentionally REMOVED.
    # Every locked invariant or hash-locked tombstone is enforced independently in both disk and `--diff` modes.
    for item in _collect_lock_entries(contract):
        iid = str(item.get("id") or "INV")
        rel = str(item.get("path") or "").strip()
        if not rel:
            continue
        neg = str(item.get("negative_constraint") or item.get("reason") or "load-bearing handoff invariant")
        anchor_or_sha = str(item.get("line_anchor_regex_or_sha256") or item.get("line_anchor_regex") or "").strip()
        exp_sha = str(item.get("expected_sha256") or "").strip().lower()
        slice_lines = item.get("slice_lines")
        has_slice = isinstance(slice_lines, list) and len(slice_lines) == 2
        m_sha = SHA256_HEX_RE.match(anchor_or_sha)
        if m_sha and not exp_sha:
            exp_sha = m_sha.group(1).lower()
            anchor_regex = ""
        else:
            anchor_regex = anchor_or_sha
        if exp_sha.startswith("sha256:"):
            exp_sha = exp_sha.split(":", 1)[1]

        reopen_ev = str(
            item.get("reopen_evidence")
            or item.get("superseded_by_evidence")
            or item.get("superseding_evidence")
            or ""
        ).strip()
        has_valid_reopen = _valid_superseding_evidence(root, reopen_ev)

        fp = root / rel
        if not fp.is_file():
            if not has_valid_reopen:
                hard.append(_finding(
                    "broken_handoff_invariant_lock", rel, 0, iid,
                    f"Locked invariant file '{rel}' ({iid}: {neg}) is missing on disk.",
                ))
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc

        anchor_line = 0
        if anchor_regex:
            rx = _compile_pattern(anchor_regex)
            for idx, ln in enumerate(text.splitlines(), start=1):
                if rx.search(ln):
                    anchor_line = idx
                    break
            if anchor_line == 0 and not has_valid_reopen:
                hard.append(_finding(
                    "broken_handoff_invariant_lock", rel, 1, iid,
                    f"Locked invariant anchor '{anchor_regex}' ({iid}: {neg}) was mutated or deleted.",
                ))
                continue

        if exp_sha:
            actual_sha = slice_sha256(text, slice_lines if has_slice else None)
            if actual_sha != exp_sha and not has_valid_reopen:
                lno = int(slice_lines[0]) if has_slice else (anchor_line or 1)
                hard.append(_finding(
                    "broken_handoff_invariant_lock", rel, lno, iid,
                    f"SHA-256 lock mismatch on '{rel}' ({iid}: {neg}); expected {exp_sha[:12]}.., got {actual_sha[:12]}..",
                ))
                continue

        if diffs and not has_valid_reopen:
            for dmap in diffs:
                if rel not in dmap:
                    continue
                ch = dmap[rel]
                has_diff_mutation = bool(ch["added"] or ch["removed"] or ch.get("is_deleted"))
                if not has_diff_mutation:
                    continue
                first_ln = (
                    ch["added"][0][0]
                    if ch["added"]
                    else (ch["removed"][0][0] if ch["removed"] else 1)
                )

                # Whole-file expected_sha256 lock in --diff mode: ANY patch mutating this locked file
                # without valid structured reopen evidence fails closed with `tombstone_lock_violated`.
                if exp_sha and not has_slice:
                    post_lines = _apply_hunks_forward(text.splitlines(), ch.get("hunks") or [])
                    post_sha = slice_sha256("\n".join(post_lines), None) if post_lines is not None else ""
                    if ch.get("is_deleted") or post_lines is None or post_sha != exp_sha:
                        hard.append(_finding(
                            "tombstone_lock_violated",
                            rel,
                            first_ln,
                            iid,
                            f"Diff modifies whole-file SHA-256 locked path '{rel}' ({iid}: {neg}) without valid reopen evidence (contract: {contract_rel or '.agent-handoff.json'}).",
                        ))
                        break

                if has_slice:
                    lo, hi = int(slice_lines[0]), int(slice_lines[1])
                    touched = [n for n, _ in ch["removed"] + ch["added"] if lo <= n <= hi]
                    post_slice_mismatch = False
                    if exp_sha:
                        post_lines = _apply_hunks_forward(text.splitlines(), ch.get("hunks") or [])
                        if post_lines is not None and slice_sha256("\n".join(post_lines), [lo, hi]) != exp_sha:
                            post_slice_mismatch = True
                    if touched or post_slice_mismatch or ch.get("is_deleted"):
                        hard.append(_finding(
                            "broken_handoff_invariant_lock",
                            rel,
                            touched[0] if touched else lo,
                            iid,
                            f"Diff mutates locked slice lines {lo}..{hi} ({iid}: {neg}) without valid reopen evidence.",
                        ))
                        break

                if anchor_regex:
                    rx = _compile_pattern(anchor_regex)
                    rem_hit = any(rx.search(ln) for _, ln in ch["removed"])
                    add_hit = any(rx.search(ln) for _, ln in ch["added"])
                    if (rem_hit and not add_hit) or ch.get("is_deleted"):
                        hard.append(_finding(
                            "broken_handoff_invariant_lock",
                            rel,
                            anchor_line or first_ln,
                            iid,
                            f"Diff removes locked invariant anchor '{anchor_regex}' ({iid}: {neg}) without valid reopen evidence.",
                        ))
                        break
    return hard


def _parse_iso_utc(raw: str) -> float | None:
    raw = raw.strip()
    if not raw:
        return None
    try:
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        dt = datetime.fromisoformat(raw)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _detect_git_worktree(root: Path) -> Path | None:
    """Return resolved Git worktree toplevel if `root` is inside a Git worktree, else `None`."""
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=15,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    try:
        return Path(proc.stdout.strip()).resolve()
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except OSError:
        return None


def _unquote_porcelain_path(raw_p: str) -> str:
    s = raw_p.strip()
    if " -> " in s:
        s = s.split(" -> ", 1)[1].strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    return s


def _worktree_blast_radius(
    root: Path,
    contract: dict[str, Any] | None,
    contract_rel: str | None,
    repo_files: list[tuple[str, Path]],
    non_git_top_dirs: set[str],
    now_ts: float | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    now = time.time() if now_ts is None else now_ts
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    git_toplevel = _detect_git_worktree(root)
    has_git = git_toplevel is not None
    status_search_roots = [root] + ([git_toplevel] if git_toplevel and git_toplevel != root.resolve() else [])
    has_status = any((sr / p).is_file() for sr in status_search_roots for p in ("STATUS.md", "docs/STATUS.md", "status.md"))
    dirty_paths: list[str] = []
    top_dirs: set[str] = set()
    head_age_s: float | None = None

    if has_git and git_toplevel is not None:
        try:
            rel_prefix = ""
            try:
                rel_to_top = root.resolve().relative_to(git_toplevel).as_posix()
                if rel_to_top != ".":
                    rel_prefix = rel_to_top + "/"
            except ValueError:
                rel_prefix = ""

            proc = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(root), "status", "--porcelain", "-uall", "--", "."],
                capture_output=True, text=True, timeout=60,
            )
            if proc.returncode == 0:
                entries = [ln for ln in proc.stdout.splitlines() if ln.strip()]
                for ln in entries:
                    raw_p = _unquote_porcelain_path(ln[3:])
                    if rel_prefix and raw_p.startswith(rel_prefix):
                        sub_p = raw_p[len(rel_prefix) :]
                    elif rel_prefix and raw_p == rel_prefix.rstrip("/"):
                        sub_p = "."
                    else:
                        sub_p = raw_p
                    if not sub_p or sub_p in CONTRACT_FILES:
                        # Note: keep dirty_entries accurate; contract files in git porcelain still count if tracked/untracked unless filtered?
                        pass
                    dirty_paths.append(sub_p)
                    if "/" in sub_p:
                        top_dirs.add(sub_p.split("/", 1)[0])
            hproc = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(root), "log", "-1", "--format=%ct"],
                capture_output=True, text=True, timeout=30,
            )
            if hproc.returncode == 0 and hproc.stdout.strip().isdigit():
                head_age_s = max(0.0, now - int(hproc.stdout.strip()))
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        dirty_paths = [rel for rel, _ in repo_files if rel not in CONTRACT_FILES]
        top_dirs = set(non_git_top_dirs)

    dirty_count = len(dirty_paths)
    contract_age_s: float | None = None
    if contract and isinstance(contract.get("updated_at_utc"), str):
        ts = _parse_iso_utc(contract["updated_at_utc"])
        if ts is not None:
            contract_age_s = max(0.0, now - ts)

    max_dirty_limit = BLAST_HARD_FILES
    if contract is not None and contract.get("max_dirty_files") is not None:
        try:
            max_dirty_limit = max(0, int(contract["max_dirty_files"]))
        except (TypeError, ValueError):
            max_dirty_limit = BLAST_HARD_FILES

    allowed_blast_globs: list[str] = []
    if contract is not None:
        raw_bg = contract.get("allowed_blast_radius_globs") or contract.get("blast_radius_globs")
        if raw_bg is not None:
            allowed_blast_globs = _normalize_globs(raw_bg, default=[])

    outside_blast = [
        p for p in dirty_paths
        if p not in CONTRACT_FILES and allowed_blast_globs and not _matches_globs(p, allowed_blast_globs)
    ]

    # Note: Unconditional `allow_dirty_blast_radius` bypass AND `<3` top-level dir loophole are REMOVED.
    if dirty_count > max_dirty_limit:
        mode = "uncommitted git entries" if has_git else "untracked non-git files"
        hard.append(_finding(
            "extreme_uncommitted_blast_radius",
            ".",
            0,
            f"{dirty_count} entries / {len(top_dirs)} top_dirs",
            f"Working tree holds {dirty_count} {mode} (> {max_dirty_limit} blast-radius limit across {len(top_dirs)} top-level dir(s)); checkpoint in VCS before agent handoff.",
        ))
    elif outside_blast:
        hard.append(_finding(
            "extreme_uncommitted_blast_radius",
            outside_blast[0],
            0,
            f"{len(outside_blast)} file(s) outside blast_radius_globs",
            f"Dirty/untracked file '{outside_blast[0]}' (+{max(0, len(outside_blast) - 1)} more) exceeds contract allowed_blast_radius_globs {allowed_blast_globs}.",
        ))
    else:
        fresh_git_session = (
            has_git
            and contract is None
            and has_status
            and head_age_s is not None
            and head_age_s <= FRESH_CHECKPOINT_S
        )
        if dirty_count > BLAST_WARN_FILES and not fresh_git_session:
            adv.append(_finding(
                "handoff_dirty_worktree_warning", contract_rel or ".", 0, f"{dirty_count} dirty entries",
                f"Moderate dirty working tree ({dirty_count} > {BLAST_WARN_FILES} entries) without a fresh checkpoint; commit or update STATUS.md / .agent-handoff.json before switching agents.",
            ))
        elif contract is not None and contract_age_s is not None and contract_age_s > STALE_CONTRACT_S and dirty_count > 0:
            days = round(contract_age_s / 86400.0, 1)
            adv.append(_finding(
                "handoff_dirty_worktree_warning", contract_rel or ".agent-handoff.json", 0, f"stale {days}d",
                f"Handoff contract timestamp is {days} days old (> 7d) while working tree has {dirty_count} uncommitted entries.",
            ))

    if not has_git and contract is None and dirty_count > 0:
        adv.append(_finding(
            "no_vcs_untracked_workspace",
            ".",
            0,
            f"{dirty_count} untracked non-vcs files",
            "Workspace is outside any Git worktree and lacks .agent-handoff.json; initialize Git before cross-agent handoff.",
        ))

    meta = {
        "has_git": has_git,
        "vcs_state": "git_worktree" if has_git else "no_vcs_untracked_workspace",
        "has_contract": contract is not None,
        "contract_path": contract_rel,
        "dirty_entries": dirty_count,
        "dirty_top_dirs": len(top_dirs),
        "head_age_hours": round(head_age_s / 3600.0, 2) if head_age_s is not None else None,
    }
    return hard, adv, meta


def scan(
    root: Path | None = None,
    inputs: list[Path] | None = None,
    contract_path: Path | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    root = Path(root or ".")
    if not root.is_dir():
        raise FileNotFoundError(f"root not found: {root}")
    try:
        any(root.iterdir())
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc

    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    contract, contract_rel, parse_err = _load_contract(root, contract_path)
    if parse_err is not None:
        hard.append(parse_err)

    diffs: list[dict[str, dict[str, Any]]] = []
    for p in inputs or []:
        p = Path(p)
        if not p.exists():
            raise FileNotFoundError(f"diff input not found: {p}")
        try:
            diffs.append(_parse_diff(p.read_text(encoding="utf-8", errors="replace")))
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc

    repo_files, non_git_dirs = _collect_repo_files(root)

    if contract is not None:
        th, ta = _audit_tombstones(root, contract, repo_files, diffs)
        hard += th
        adv += ta
        hard += _audit_locked_invariants(root, contract, contract_rel, diffs)

    bh, ba, meta = _worktree_blast_radius(root, contract, contract_rel, repo_files, non_git_dirs, now_ts=now_ts)
    hard += bh
    adv += ba

    summary = {
        **meta,
        "tombstones": len(contract.get("tombstones", []) or []) if contract else 0,
        "locked_invariants": len(contract.get("locked_invariants", []) or []) if contract else 0,
        "diffs_audited": len(diffs),
        "hard_errors": len(hard),
        "advisories": len(adv),
    }
    return {"scanner": SCANNER, "skill_id": SKILL_ID, "summary": summary, "hard_errors": hard, "advisories": adv}


def _render_text(report: dict[str, Any], errors_only: bool) -> str:
    out = [f"[{report['skill_id']}] {report['scanner']}: {report['summary']}"]
    for f in report["hard_errors"]:
        out.append(f"ERROR {f['kind']} {f['path']}:{f['line']} {f['target']} {f['detail']}")
    if not errors_only:
        for f in report["advisories"]:
            out.append(f"ADVISORY {f['kind']} {f['path']}:{f['line']} {f['target']} {f['detail']}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".", help="Repository root or subdirectory to audit (read-only)")
    ap.add_argument("--diff", "--input", dest="inputs", action="append", default=[], help="Unified diff/patch to audit (repeatable)")
    ap.add_argument("--contract", default=None, help="Explicit path to .agent-handoff.json or HANDOFF.md")
    ap.add_argument("--init-template", action="store_true", help="Print starter .agent-handoff.json template to stdout and exit 0")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--errors-only", action="store_true", help="Show only hard_errors")
    args = ap.parse_args(argv)
    if args.init_template:
        print(json.dumps(init_template(), ensure_ascii=False, indent=2))
        return 0
    try:
        report = scan(
            Path(args.root),
            [Path(p) for p in args.inputs],
            Path(args.contract) if args.contract else None,
        )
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

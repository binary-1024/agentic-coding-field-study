#!/usr/bin/env python3
"""SK-01 `right-size-contract-gate` Layer-1 scanner (`contract_gate_scan.py`).

Audits spec/RFC drafts and multi-file task plans (Markdown) with Binary Determinism:

- `hard_errors` (100% decidable contract defects, exit 1 under gating):
    * `broken_target_ref`     : a referenced repo file is missing on disk and the line does not
                                declare it as new/planned (`(new)`, `Create`, `[Planned]`,
                                `[设计预留 / 待实装]`, `TODO(confirm)`).
    * `missing_done_contract` : the plan touches `>= 3` distinct target files but has no
                                `Done Contract` / `Definition of Done` / `完成契约` section.
- `advisories` (`<100%` heuristics, exit 0, left to semantic judgment):
    * `unanchored_numeric_parameter` : timeout/retry/backoff/SLA/TTL numbers lacking a
                                `file:line` evidence anchor or a `TODO(confirm)` placeholder.
    * `unwitnessed_negative_or_universal_claim` : universal negative/absence assertions
                                (e.g., `"0 occurrences"`, `"does not exist"`, `"no callers"`)
                                lacking an explicit search-scope witness.
    * `out_of_range_line_anchor` : `file:line` / `#L123-L145` evidence anchor whose line
                                numbers exceed the actual line count of the file on disk.

Targets: AF-5 (mis-calibrated task routing) x DM-1 (under-specified delegation).
Python 3.10+ standard library only. Exit codes: 0 ok / 1 hard errors / 2 usage / 3 EPERM fail-closed.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

SKILL_ID = "SK-01"
SCANNER = "contract_gate_scan"
EXIT_HARD = 1
EXIT_USAGE = 2
EXIT_EPERM = 3
PLAN_FILE_THRESHOLD = 3
MULTILINE_WITNESS_WINDOW = 8

IGNORE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", "dist", "build", "out", "target",
    "vendor", ".tox", ".nox", "coverage", "raw_staging",
}
PATH_EXTS = {
    "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "go", "rs", "java", "kt", "swift", "c", "cc",
    "cpp", "h", "hpp", "rb", "php", "sh", "bash", "zsh", "md", "json", "jsonl", "yaml", "yml",
    "toml", "ini", "cfg", "sql", "proto", "html", "css", "scss", "txt", "tsv", "csv",
}
WELL_KNOWN_ROOT_FILES = {
    "Makefile", "Dockerfile", "Containerfile", "Justfile", "Procfile", "Gemfile", "Rakefile",
    "CMakeLists.txt", "AGENTS.md", "CLAUDE.md", "GEMINI.md", "README.md", "STATUS.md",
    "pyproject.toml", "package.json", "tsconfig.json", "Cargo.toml", "go.mod",
}
WELL_KNOWN_BASENAMES = {
    "Makefile", "Dockerfile", "Containerfile", "Justfile", "Procfile", "Gemfile", "Rakefile",
    "CMakeLists.txt",
}
PLAN_NAME_RE = re.compile(r"(plan|spec|rfc|design|proposal|task|todo|方案|计划|需求|设计)", re.I)
PLAN_DIR_NAMES = {"plans", "specs", "rfcs", "rfc", "design", "proposals"}
FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")
HEADING_ANY_RE = re.compile(r"^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$")
INLINE_CODE_RE = re.compile(
    r"(?<!`)``(?!`)(?P<code2>(?:[^`\n]|`(?!`)){1,160}?)``(?!`)"
    r"|(?<!`)`(?!`)(?P<code1>[^`\n]{1,160})`(?!`)"
)
MD_LINK_RE = re.compile(
    r"(?<!!)\[[^\]\n]*\]\((?P<target><[^>\n]+>|(?:[^()\s]|\([^()\s]*\))+)(?:\s+\"[^\"\n]*\")?\)"
)
PATH_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.@/\-]+\.([A-Za-z0-9]{1,6})$")
ANCHOR_SUFFIX_RE = re.compile(r"(?:#L\d+(?:-L?\d+)?|:L?\d+(?:-L?\d+)?)$", re.I)
NEW_MARKER_RE = re.compile(
    r"(\(new\)|\[new\]|\bnew file\b|\badd(?:ed)? new\b|新建|新增文件|"
    r"\[\s*(?:设计预留|待实装|Planned)[^\]]*\]|TODO\s*\(\s*confirm\s*\))",
    re.I,
)
CREATE_LEAD_RE = re.compile(r"(?:^|[:;,\-]\s*|\band\s+)\bcreate(?:d)?\s+$", re.I)
UPDATE_LEAD_RE = re.compile(r"\b(?:update[sd]?|modify|modifies|edit[sd]?|fix(?:es|ed)?|patch(?:es|ed)?|refactor[sd]?)\b", re.I)
DONE_HEADING_RE = re.compile(
    r"^\s{0,3}(?P<hashes>#{1,6})\s*(?:\d+(?:\.\d+)*[.)]?\s*)?"
    r"(?:done\s+contract|definition\s+of\s+done|完成契约|验收契约)"
    r"(?:\s*\([^)\n]*\))?\s*(?:[:：\-—]\s*(?P<inline>.*))?$",
    re.I,
)
DONE_HEADER_LINE_RE = re.compile(
    r"^\s*(?:(?:[-*+]|\d+[.)])\s+)?(?:"
    r"\*\*(?:done\s+contract|definition\s+of\s+done|完成契约|验收契约)\*\*\s*[:：\-—]?\s*|"
    r"(?:done\s+contract|definition\s+of\s+done|完成契约|验收契约)\s*[:：]\s*"
    r")(?P<rest>.*)$",
    re.I,
)
DONE_PLACEHOLDER_BODIES = {
    "", "none", "n/a", "na", "nil", "null", "tbd", "todo", "skip", "skipped", "-", "无", "暂无", "待定", "待补",
}
NUMERIC_KEYWORD_RE = re.compile(
    r"(time-?outs?|retr(?:y|ies)|back-?off|\bSLAs?\b|\bTTL\b|deadline|latency|interval|"
    r"rate[- ]limit|throttl|超时|重试|退避|时延|限流)",
    re.I,
)
NUMBER_RE = re.compile(r"(?<![\w.])\d+(?:\.\d+)?")
TODO_PLACEHOLDER_RE = re.compile(r"(TODO\s*\(\s*confirm\s*\)|【\s*待(?:补|确认)[^】]*】)", re.I)
FILE_LINE_ANCHOR_RE = re.compile(
    r"(?<![A-Za-z0-9_./:\-])(?P<file>[A-Za-z0-9_.@/\-]+)(?::L?|#L)(?P<start>\d+)(?:-(?:L)?(?P<end>\d+))?(?![0-9])"
)
NEGATIVE_OR_UNIVERSAL_CLAIM_RE = re.compile(
    r"(\b(?:0|zero|no)\s+(?:remaining\s+|other\s+|legacy\s+|direct\s+)?"
    r"(?:occurrences?|callers?|references?|usages?|matches|hits|instances?|consumers?|imports?)\b|"
    r"\bdoes\s+not\s+exist\b|\bnowhere\s+in\s+(?:the\s+)?(?:repo|codebase|project|tree)\b|"
    r"\bcompletely\s+absent\b|\bnever\s+(?:called|referenced|imported|used)\s+anywhere\b|"
    r"(?:不存在|零处|0\s*处|无任何(?:引用|调用|命中|匹配)|全仓无))",
    re.I,
)
SEARCH_CMD_TOKEN_RE = re.compile(
    r"\b(?:git\s+grep|rg|ripgrep|grep|find|fd|ast\.parse|python3?|pytest|unittest)\b",
    re.I,
)
SEARCH_WITNESS_RE = re.compile(
    r"(`[^`\n]*\b(?:git\s+grep|rg|ripgrep|grep|find|fd|ast\.parse|python3?|pytest|unittest)\b[^`\n]*`|"
    r"\b(?:witness|search[- ]scope|scope|verified\s+(?:via|by|with)|command|检索范围|验证命令|证据)\s*[:=])",
    re.I,
)
WITNESS_BULLET_KEY_RE = re.compile(
    r"^\s*(?:[-*+]|\d+[.)])\s*\*?\*?(?:witness|search[- ]scope|scope|command|evidence|verified|result|hits|检索范围|验证命令|证据)\b",
    re.I,
)
LIST_BULLET_RE = re.compile(r"^(\s*)(?:[-*+]|\d+[.)])\s+")
LEADING_ENUM_RE = re.compile(r"^\s*(?:#{1,6}\s*)?(?:[-*+]\s*)?(?:\d+(?:\.\d+)*[.)]\s+)?")


class SandboxBlockedError(PermissionError):
    """Raised when a required path cannot be read (EPERM/EACCES)."""


def _raise_walk_error(err: OSError) -> None:
    if isinstance(err, PermissionError):
        raise SandboxBlockedError(str(err))


def _finding(kind: str, path: str, line: int, target: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "path": path, "line": line, "target": target, "detail": detail}


def _normalize_ref(raw: str, *, from_link: bool = False, root: Path | None = None) -> str | None:
    tok = raw.strip().strip("'\"")
    if tok.startswith("<") and tok.endswith(">"):
        tok = tok[1:-1].strip()
    if not tok or tok.startswith(("/", "~", "http:", "https:", "mailto:", "#", "$")):
        return None
    if any(ch in tok for ch in "*<>{}|\\ ") or "://" in tok:
        return None
    tok = urllib.parse.unquote(tok.split("?", 1)[0]).split("#", 1)[0]
    tok = ANCHOR_SUFFIX_RE.sub("", tok)
    segs = [s for s in tok.split("/") if s]
    if len(segs) >= 2 and all(s not in {".", ".."} and re.fullmatch(r"\.[A-Za-z0-9]{1,8}", s) and s[1:].lower() in PATH_EXTS for s in segs):
        return None
    had_slash = "/" in tok
    if tok.startswith("./"):
        tok = tok[2:]
    if not tok:
        return None
    basename = tok.rsplit("/", 1)[-1]
    is_well_known_root = not had_slash and tok in WELL_KNOWN_ROOT_FILES
    is_well_known_base = had_slash and basename in WELL_KNOWN_BASENAMES
    if not (is_well_known_root or is_well_known_base):
        m = PATH_TOKEN_RE.match(tok)
        if not m or m.group(1).lower() not in PATH_EXTS:
            return None
        if not had_slash and not from_link:
            if root is None or not (root / tok).exists():
                return None
    return tok


def _iter_prose_lines(text: str):
    in_fence: str | None = None
    for lno, line in enumerate(text.splitlines(), start=1):
        m = FENCE_RE.match(line)
        if m:
            marker = m.group(1)
            if in_fence is None:
                in_fence = marker
            elif marker[0] == in_fence[0] and len(marker) >= len(in_fence) and not line.strip()[len(marker):].strip():
                in_fence = None
            continue
        if in_fence is None:
            yield lno, line


def _is_meaningful_criteria_line(line: str) -> bool:
    s = line.strip()
    if not s or s.startswith("<!--"):
        return False
    if FENCE_RE.match(line) or HEADING_ANY_RE.match(line):
        return False
    cleaned = re.sub(r"^(?:[-*+]|\d+[.)])\s*", "", s).strip().strip("`*_").strip().lower()
    return cleaned not in DONE_PLACEHOLDER_BODIES


def _has_valid_done_contract(text: str) -> bool:
    """Require Done Contract outside code fences as a heading/bold/bullet header with non-empty criteria."""
    lines = text.splitlines()
    in_fence: str | None = None
    prose_flags: list[bool] = []
    for line in lines:
        m = FENCE_RE.match(line)
        if m:
            marker = m.group(1)
            if in_fence is None:
                in_fence = marker
            elif marker[0] == in_fence[0] and len(marker) >= len(in_fence) and not line.strip()[len(marker):].strip():
                in_fence = None
            prose_flags.append(False)
            continue
        prose_flags.append(in_fence is None)

    for idx, line in enumerate(lines):
        if not prose_flags[idx]:
            continue
        mh = DONE_HEADING_RE.match(line)
        if mh:
            inline = (mh.group("inline") or "").strip()
            if inline and _is_meaningful_criteria_line(inline):
                return True
            level = len(mh.group("hashes"))
            for j in range(idx + 1, len(lines)):
                nxt = lines[j]
                if prose_flags[j]:
                    nxt_h = HEADING_ANY_RE.match(nxt)
                    if nxt_h and len(nxt_h.group(1)) <= level:
                        break
                    if _is_meaningful_criteria_line(nxt):
                        return True
                else:
                    if nxt.strip() and not FENCE_RE.match(nxt):
                        return True
            continue
        mi = DONE_HEADER_LINE_RE.match(line)
        if mi:
            rest = (mi.group("rest") or "").strip()
            if rest:
                if _is_meaningful_criteria_line(rest):
                    return True
                continue
            for j in range(idx + 1, len(lines)):
                nxt = lines[j]
                if prose_flags[j]:
                    if HEADING_ANY_RE.match(nxt):
                        break
                    if _is_meaningful_criteria_line(nxt):
                        return True
                else:
                    if nxt.strip() and not FENCE_RE.match(nxt):
                        return True
    return False


def _ref_declared_new(line: str, start: int, end: int, total_refs_on_line: int) -> bool:
    if NEW_MARKER_RE.search(line[end : end + 40]):
        return True
    if total_refs_on_line == 1 and NEW_MARKER_RE.search(line):
        return True
    prefix = line[:start]
    if CREATE_LEAD_RE.search(prefix):
        return True
    if re.match(r"^\s*(?:[-*+]|\d+[.)])?\s*create[sd]?\b", line, re.I) and not UPDATE_LEAD_RE.search(prefix):
        return True
    return False


def _inspect_line_anchors(
    line: str,
    doc: Path,
    root: Path,
    line_counts: dict[Path, int],
) -> tuple[bool, list[tuple[str, str]]]:
    has_valid = bool(TODO_PLACEHOLDER_RE.search(line))
    oob: list[tuple[str, str]] = []
    for m in FILE_LINE_ANCHOR_RE.finditer(line):
        raw_file = m.group("file")
        clean_file = raw_file[2:] if raw_file.startswith("./") else raw_file
        basename = clean_file.rsplit("/", 1)[-1]
        if basename not in WELL_KNOWN_ROOT_FILES and basename not in WELL_KNOWN_BASENAMES:
            if "." not in basename or basename.rsplit(".", 1)[-1].lower() not in PATH_EXTS:
                continue
        target_path: Path | None = None
        if (root / clean_file).is_file():
            target_path = (root / clean_file).resolve()
        elif (doc.parent / clean_file).is_file():
            target_path = (doc.parent / clean_file).resolve()
        if target_path is None:
            continue
        if target_path not in line_counts:
            line_counts[target_path] = len(target_path.read_text(encoding="utf-8", errors="replace").splitlines())
        max_ln = line_counts[target_path]
        start_ln = int(m.group("start"))
        end_ln = int(m.group("end")) if m.group("end") is not None else start_ln
        raw_anchor = m.group(0)
        if start_ln < 1 or end_ln < start_ln or start_ln > max_ln or end_ln > max_ln:
            oob.append((
                raw_anchor,
                f"Line anchor '{raw_anchor}' is out of range for '{clean_file}' (actual line count: {max_ln}).",
            ))
        else:
            has_valid = True
    return has_valid, oob


def _has_multiline_witness(
    all_lines: list[str],
    claim_idx: int,
    doc: Path,
    root: Path,
    line_counts: dict[Path, int],
) -> bool:
    claim_line = all_lines[claim_idx]
    mb = LIST_BULLET_RE.match(claim_line)
    base_indent = len(mb.group(1)) if mb else None
    in_fence: str | None = None
    limit = min(len(all_lines), claim_idx + 1 + MULTILINE_WITNESS_WINDOW)
    for j in range(claim_idx + 1, limit):
        ln = all_lines[j]
        mf = FENCE_RE.match(ln)
        if mf:
            marker = mf.group(1)
            if in_fence is None:
                in_fence = marker
            elif marker[0] == in_fence[0] and len(marker) >= len(in_fence) and not ln.strip()[len(marker):].strip():
                in_fence = None
            continue
        if in_fence is not None:
            if SEARCH_CMD_TOKEN_RE.search(ln):
                return True
            continue
        if HEADING_ANY_RE.match(ln):
            break
        if NEGATIVE_OR_UNIVERSAL_CLAIM_RE.search(ln):
            break
        if base_indent is not None:
            mb_j = LIST_BULLET_RE.match(ln)
            if mb_j and len(mb_j.group(1)) <= base_indent and not WITNESS_BULLET_KEY_RE.match(ln):
                break
        if SEARCH_WITNESS_RE.search(ln):
            return True
        valid_anc, _ = _inspect_line_anchors(ln, doc, root, line_counts)
        if valid_anc:
            return True
        if "|" in ln and (SEARCH_CMD_TOKEN_RE.search(ln) or re.search(r"\b(?:scope|witness|hits|0)\b", ln, re.I)):
            return True
    return False


def scan_document(doc: Path, root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    text = doc.read_text(encoding="utf-8", errors="replace")
    all_lines = text.splitlines()
    try:
        rel = doc.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        rel = doc.name
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    targets: dict[str, bool] = {}
    line_counts: dict[Path, int] = {}

    for lno, line in _iter_prose_lines(text):
        raw_matches: list[tuple[str, bool, int, int]] = [
            ((m.group("code2") or m.group("code1") or ""), False, m.start(), m.end())
            for m in INLINE_CODE_RE.finditer(line)
        ]
        line_no_code = INLINE_CODE_RE.sub(lambda m: " " * len(m.group(0)), line)
        raw_matches += [
            (m.group("target"), True, m.start(), m.end()) for m in MD_LINK_RE.finditer(line_no_code)
        ]
        norm_refs: list[tuple[str, int, int]] = []
        for raw, from_link, st_pos, end_pos in raw_matches:
            ref = _normalize_ref(raw, from_link=from_link, root=root)
            if ref is not None:
                norm_refs.append((ref, st_pos, end_pos))
        for ref, st_pos, end_pos in norm_refs:
            declared_new = _ref_declared_new(line, st_pos, end_pos, len(norm_refs))
            exists = (root / ref).exists() or (doc.parent / ref).exists()
            targets[ref] = targets.get(ref, False) or exists or declared_new
            if not exists and not declared_new:
                hard.append(_finding(
                    "broken_target_ref", rel, lno, ref,
                    f"Referenced target '{ref}' is missing on disk and not declared (new)/[Planned]/TODO(confirm).",
                ))

        has_valid_anchor, oob_anchors = _inspect_line_anchors(line, doc, root, line_counts)
        for raw_anc, oob_detail in oob_anchors:
            adv.append(_finding("out_of_range_line_anchor", rel, lno, raw_anc, oob_detail))

        if NUMERIC_KEYWORD_RE.search(line):
            stripped = LEADING_ENUM_RE.sub("", line)
            stripped = INLINE_CODE_RE.sub(
                lambda m: m.group(0)
                if not _normalize_ref((m.group("code2") or m.group("code1") or ""), from_link=False, root=root)
                else "",
                stripped,
            )
            if NUMBER_RE.search(stripped) and not has_valid_anchor:
                adv.append(_finding(
                    "unanchored_numeric_parameter", rel, lno, line.strip()[:120],
                    "Numeric timeout/retry/SLA lacks a valid in-bounds file:line anchor or TODO(confirm); confirm it is not invented.",
                ))
        if NEGATIVE_OR_UNIVERSAL_CLAIM_RE.search(line):
            has_inline_witness = bool(SEARCH_WITNESS_RE.search(line)) or has_valid_anchor
            if not has_inline_witness and not _has_multiline_witness(all_lines, lno - 1, doc, root, line_counts):
                adv.append(_finding(
                    "unwitnessed_negative_or_universal_claim", rel, lno, line.strip()[:120],
                    "Universal negative/absence claim lacks a search-scope witness (search command/scope, valid file:line, or TODO(confirm)).",
                ))
    has_done = _has_valid_done_contract(text)
    if len(targets) >= PLAN_FILE_THRESHOLD and not has_done:
        hard.append(_finding(
            "missing_done_contract", rel, 1, f"{len(targets)} target files",
            f"Plan touches {len(targets)} (>= {PLAN_FILE_THRESHOLD}) files but declares no non-empty Done Contract section.",
        ))
    meta = {"doc": rel, "target_files": len(targets), "has_done_contract": has_done}
    return hard, adv, meta


def _git_ignored_paths(root: Path) -> set[str]:
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "ls-files", "-oi", "--exclude-standard", "--directory", "-z"],
            capture_output=True, timeout=60,
        )
        if proc.returncode == 0:
            return {p.rstrip("/") for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p}
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except (OSError, subprocess.TimeoutExpired):
        pass
    return set()


def _load_gitignore_patterns(root: Path) -> list[str]:
    gi = root / ".gitignore"
    if not gi.is_file():
        return []
    pats: list[str] = []
    for raw in gi.read_text(encoding="utf-8", errors="replace").splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", "!")):
            continue
        pats.append(s.rstrip("/"))
    return pats


def _is_ignored(rel_path: str, name: str, git_ignored: set[str], gi_pats: list[str]) -> bool:
    if rel_path in git_ignored:
        return True
    for pat in gi_pats:
        clean_pat = pat.lstrip("/")
        if "/" in clean_pat:
            if fnmatch.fnmatch(rel_path, clean_pat) or rel_path.startswith(clean_pat + "/"):
                return True
        else:
            if fnmatch.fnmatch(name, clean_pat) or fnmatch.fnmatch(rel_path, clean_pat):
                return True
    return False


def _walk_md_docs(base_dir: Path, root: Path, *, require_plan_name: bool) -> list[Path]:
    docs: list[Path] = []
    git_ignored = _git_ignored_paths(root)
    gi_pats = _load_gitignore_patterns(root)
    for dirpath, dirnames, filenames in os.walk(base_dir, onerror=_raise_walk_error, followlinks=False):
        cur = Path(dirpath)
        try:
            rel_cur_parts = cur.resolve().relative_to(root.resolve()).parts
        except ValueError:
            rel_cur_parts = cur.relative_to(base_dir).parts
        rel_prefix = "/".join(rel_cur_parts)
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in IGNORE_DIRS or (cur / d).is_symlink() or "venv" in d.lower():
                continue
            rel_d = f"{rel_prefix}/{d}" if rel_prefix else d
            if _is_ignored(rel_d, d, git_ignored, gi_pats):
                continue
            kept.append(d)
        dirnames[:] = kept
        in_plan_dir = any(p.lower() in PLAN_DIR_NAMES for p in rel_cur_parts)
        for fn in sorted(filenames):
            if not fn.lower().endswith(".md") or (cur / fn).is_symlink():
                continue
            rel_f = f"{rel_prefix}/{fn}" if rel_prefix else fn
            if _is_ignored(rel_f, fn, git_ignored, gi_pats):
                continue
            if not require_plan_name or in_plan_dir or PLAN_NAME_RE.search(fn):
                docs.append(cur / fn)
    return docs


def discover_plan_docs(root: Path) -> list[Path]:
    return _walk_md_docs(Path(root), Path(root), require_plan_name=True)


def scan(root: Path, inputs: list[Path] | None = None) -> dict[str, Any]:
    root = Path(root)
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError(f"root not found: {root}")
    docs: list[Path] = []
    for raw_p in (inputs or []):
        p = Path(raw_p) if Path(raw_p).is_absolute() else root / raw_p
        if not p.exists():
            raise FileNotFoundError(f"input not found: {raw_p}")
        if p.is_dir():
            if p.resolve() == root.resolve():
                docs.extend(discover_plan_docs(root))
            else:
                plan_sub = _walk_md_docs(p, root, require_plan_name=True)
                docs.extend(plan_sub if plan_sub else _walk_md_docs(p, root, require_plan_name=False))
        else:
            docs.append(p)
    if not inputs:
        docs = discover_plan_docs(root)
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    metas: list[dict[str, Any]] = []
    for doc in docs:
        try:
            h, a, m = scan_document(doc, root)
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        hard += h
        adv += a
        metas.append(m)
    return {
        "scanner": SCANNER,
        "skill_id": SKILL_ID,
        "summary": {"documents": len(docs), "hard_errors": len(hard), "advisories": len(adv)},
        "documents": metas,
        "hard_errors": hard,
        "advisories": adv,
    }


def _render_text(report: dict[str, Any], errors_only: bool) -> str:
    out = [f"[{report['skill_id']}] {report['scanner']}: {report['summary']}"]
    for f in report["hard_errors"]:
        out.append(f"ERROR {f['kind']} {f['path']}:{f['line']} {f['detail']}")
    if not errors_only:
        for f in report["advisories"]:
            out.append(f"ADVISORY {f['kind']} {f['path']}:{f['line']} {f['detail']}")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=".", help="Repository root used to resolve target refs")
    ap.add_argument("--input", action="append", default=[], help="Plan/spec Markdown file (repeatable)")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--errors-only", action="store_true", help="Show only hard_errors")
    args = ap.parse_args(argv)
    try:
        report = scan(Path(args.root), [Path(p) for p in args.input])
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

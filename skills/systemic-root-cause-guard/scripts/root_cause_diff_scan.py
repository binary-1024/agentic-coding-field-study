#!/usr/bin/env python3
"""SK-03 `systemic-root-cause-guard` Layer-1 scanner (`root_cause_diff_scan.py`).

Audits unified Git diffs / patch files (only ADDED lines are gated) with Binary Determinism:

- `hard_errors` (100% decidable error-swallowing, exit 1 under gating):
    * `bare_except_added`          : newly added Python `except:`.
    * `silent_broad_except_added`  : newly added `except Exception/BaseException` whose body is
                                     only `pass` / `...` / `continue`.
    * `empty_catch_added`          : newly added JS/TS/Java/Go-style `catch (...) {}`.
- `advisories` (`<100%` heuristics, exit 0, decided by the Layer-2 six-gate protocol):
    * `consumer_side_literal_special_case` : added `if` special-casing typo/case variants of a
                                     string literal (or normalising case at the consumer).
    * `magic_threshold_cliff`      : added comparison against a bare numeric literal (or a
                                     threshold that was merely re-tuned).
    * `asymmetric_codec_edit`      : serializer/encoder/writer side edited without its
                                     parser/decoder/reader sibling (or vice versa).

Targets: AF-3 (consumer-side point fixing) x DM-2 (whack-a-mole prompting) x DM-4.
Python 3.10+ standard library only. Exit codes: 0 ok / 1 hard errors / 2 usage / 3 EPERM fail-closed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SKILL_ID = "SK-03"
SCANNER = "root_cause_diff_scan"
EXIT_HARD = 1
EXIT_USAGE = 2
EXIT_EPERM = 3
PATCH_SUFFIXES = {".diff", ".patch"}
CODE_EXTENSIONS = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".java", ".kt", ".rb", ".php",
    ".c", ".h", ".cc", ".cpp", ".cs", ".swift",
}

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@\s?(.*)$")
BARE_EXCEPT_RE = re.compile(r"^\s*except\s*:\s*(?:.*)?$")
BROAD_EXCEPT_RE = re.compile(
    r"^\s*except\s*(?:"
    r"\(?\s*(?:Exception|BaseException|RuntimeError)\s*\)?"
    r"|\(\s*[A-Za-z_][\w.]*\s*,\s*[A-Za-z_][\w.,\s]*\)"
    r")(?:\s+as\s+[A-Za-z_]\w*)?\s*:\s*(?P<body>.*)$"
)
SILENT_BODY_RE = re.compile(
    r"^(?:pass|\.\.\.|continue|return(?:\s+(?:None|False|\{\}|\[\]|\"\"|''))?)\s*$"
)
EMPTY_CATCH_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}")
CATCH_OPEN_RE = re.compile(r"\bcatch\s*(?:\([^)]*\))?\s*(?P<brace>\{)?\s*$")
CATCH_CLOSE_RE = re.compile(r"^\}\s*(?:;|\b(?:finally|catch|else)\b|$)")
COND_RE = re.compile(r"^\s*(?:\}\s*)?(?:if|elif|else\s+if|while)\b|\?\s*$|\bcase\b")
STR_LIT_RE = re.compile(r"(['\"])([^'\"\n]{1,64})\1")
NORMALIZE_CALL_RE = re.compile(r"\.(?:lower|upper|casefold|strip|toLowerCase|toUpperCase|trim)\s*\(\s*\)")
LITERAL_CMP_RE = re.compile(r"(?:==|!=|===|!==|\bin\b|\bnot in\b)\s*[\(\[\{]?\s*['\"]|['\"]\s*(?:==|!=|===|!==)")
NUM_CMP_RE = re.compile(r"(?<![=!<>])(?:<=|>=|<|>)\s*(-?\d+(?:\.\d+)?)\b")
DEF_RE = re.compile(
    r"^\s*(?:async\s+)?(?:def|function|func|fn)\s+([A-Za-z_][A-Za-z0-9_]*)|"
    r"^\s*(?:public|private|protected|static|\s)*[\w<>\[\]]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*\{"
)
PRODUCER_FN_RE = re.compile(
    r"^(?:_*(?:parse|normalize|normalise|ingest|load|clean|sanitize|sanitise|canonicalize|canonicalise|decode|deserialize|from_)[A-Za-z0-9_]*|__post_init__)$",
    re.I,
)
PY_COMMENT_OR_STR_RE = re.compile(r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')|(#[^\r\n]*)')
CODEC_PAIRS = [
    ("serialize", "deserialize"), ("serializer", "deserializer"), ("encode", "decode"),
    ("encoder", "decoder"), ("dumps", "loads"), ("marshal", "unmarshal"),
    ("pack", "unpack"), ("to_json", "from_json"), ("to_dict", "from_dict"),
    ("serializer", "parser"),
]
OUTBOUND_CODEC_TOKENS = {a for a, _ in CODEC_PAIRS}
INBOUND_CODEC_TOKENS = {b for _, b in CODEC_PAIRS}
CODEC_API_CALL_RE = re.compile(
    r"\b(encode|decode|dumps|loads|serialize|deserialize|marshal|unmarshal|pack|unpack|to_json|from_json|to_dict|from_dict)\s*\("
)


class SandboxBlockedError(PermissionError):
    """Raised when a required path cannot be read (EPERM/EACCES)."""


def _raise_walk_error(err: OSError) -> None:
    if isinstance(err, PermissionError):
        raise SandboxBlockedError(str(err))


@dataclass
class HunkLine:
    tag: str
    lno: int
    raw: str
    code: str = ""


@dataclass
class Hunk:
    header_context: str
    lines: list[HunkLine] = field(default_factory=list)


@dataclass
class FileDiff:
    path: str
    added: list[tuple[int, str]] = field(default_factory=list)
    removed: list[tuple[int, str]] = field(default_factory=list)
    hunk_contexts: list[str] = field(default_factory=list)
    hunks: list[Hunk] = field(default_factory=list)


def parse_unified_diff(text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    cur: FileDiff | None = None
    cur_hunk: Hunk | None = None
    new_ln = old_ln = 0
    prev = ""
    for raw in text.splitlines():
        prev_line, prev = prev, raw
        if raw.startswith("diff --git "):
            parts = raw.split(" b/", 1)
            cur = FileDiff(path=parts[1] if len(parts) == 2 else raw[11:])
            cur_hunk = None
            files.append(cur)
            continue
        if raw.startswith("+++ ") and prev_line.startswith("--- "):
            target = raw[4:].strip()
            target = target[2:] if target.startswith("b/") else target
            if cur is None or (cur.added or cur.removed):
                cur = FileDiff(path=target)
                cur_hunk = None
                files.append(cur)
            elif target != "/dev/null":
                cur.path = target
            continue
        if raw.startswith("--- ") and (cur is None or not cur.hunk_contexts or raw.startswith("--- a/") or raw.startswith("--- /dev/null")):
            continue
        m = HUNK_RE.match(raw)
        if m:
            if cur is None:
                cur = FileDiff(path="<stdin>")
                files.append(cur)
            old_ln, new_ln = int(m.group(1)), int(m.group(2))
            cur.hunk_contexts.append(m.group(3))
            cur_hunk = Hunk(header_context=m.group(3))
            cur.hunks.append(cur_hunk)
            continue
        if cur is None:
            continue
        if raw.startswith("+"):
            cur.added.append((new_ln, raw[1:]))
            if cur_hunk is not None:
                cur_hunk.lines.append(HunkLine("+", new_ln, raw[1:]))
            new_ln += 1
        elif raw.startswith("-"):
            cur.removed.append((old_ln, raw[1:]))
            if cur_hunk is not None:
                cur_hunk.lines.append(HunkLine("-", old_ln, raw[1:]))
            old_ln += 1
        elif raw.startswith(" ") or raw == "":
            ctx_raw = raw[1:] if raw.startswith(" ") else ""
            if cur_hunk is not None:
                cur_hunk.lines.append(HunkLine(" ", new_ln, ctx_raw))
            new_ln += 1
            old_ln += 1
    return files


def _finding(kind: str, path: str, line: int, target: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "path": path, "line": line, "target": target, "detail": detail}


def _segments(name: str) -> set[str]:
    snake = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower()
    segs = {s for s in re.split(r"[^a-z0-9]+", snake) if s}
    joined = "_".join(s for s in re.split(r"[^a-z0-9]+", snake) if s)
    for a, b in CODEC_PAIRS:
        for tok in (a, b):
            if "_" in tok and tok in joined:
                segs.add(tok)
    return segs


def _edit_distance_le2(a: str, b: str) -> bool:
    if abs(len(a) - len(b)) > 2:
        return False
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb))
        prev = cur
    return prev[-1] <= 2


def _indent_width(line: str) -> int:
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip())


def _strip_line_comments(line: str, ext: str, in_block: bool) -> tuple[str, bool]:
    """Strip line/block comments outside string literals while preserving leading indentation."""
    if ext == ".py":
        if line.lstrip().startswith("#"):
            return "", False
        return PY_COMMENT_OR_STR_RE.sub(lambda m: m.group(1) or "", line).rstrip(), False

    hash_comment = ext in {".rb", ".php"}
    out: list[str] = []
    i = 0
    n = len(line)
    quote: str | None = None
    while i < n:
        ch = line[i]
        if in_block:
            if ch == "*" and i + 1 < n and line[i + 1] == "/":
                in_block = False
                i += 2
            else:
                if ch in (" ", "\t") and not any(c not in (" ", "\t") for c in out):
                    out.append(ch)
                i += 1
            continue
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            break
        if ch == "/" and i + 1 < n and line[i + 1] == "*":
            in_block = True
            i += 2
            continue
        if hash_comment and ch == "#":
            break
        out.append(ch)
        i += 1
    rendered = "".join(out).rstrip()
    return ("" if not rendered.strip() else rendered), in_block


def _is_code_file(path: str) -> bool:
    if path == "<stdin>":
        return True
    return Path(path).suffix.lower() in CODE_EXTENSIONS


def _is_silent_except_body_in_hunk(hunk: Hunk, start_idx: int, except_lno: int, except_indent: int) -> bool:
    expected_lno = except_lno + 1
    stmts: list[str] = []
    for nxt in hunk.lines[start_idx + 1 :]:
        if nxt.tag == "-":
            continue
        if nxt.lno != expected_lno:
            break
        expected_lno += 1
        stripped = nxt.code.strip()
        if not stripped:
            continue
        if _indent_width(nxt.raw) <= except_indent:
            break
        stmts.append(stripped)
    return bool(stmts) and all(bool(SILENT_BODY_RE.match(s)) for s in stmts)


def _is_multiline_empty_catch_in_hunk(hunk: Hunk, start_idx: int, catch_lno: int, has_open_brace: bool) -> bool:
    expected_lno = catch_lno + 1
    saw_brace = has_open_brace
    for nxt in hunk.lines[start_idx + 1 :]:
        if nxt.tag == "-":
            continue
        if nxt.lno != expected_lno:
            break
        expected_lno += 1
        stripped = nxt.code.strip()
        if not stripped:
            continue
        if not saw_brace:
            if stripped == "{":
                saw_brace = True
                continue
            if stripped.startswith("{") and CATCH_CLOSE_RE.match(stripped[1:].strip()):
                return True
            return False
        return bool(CATCH_CLOSE_RE.match(stripped))
    return False


def scan_diff_text(text: str, source: str = "<diff>") -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    files = parse_unified_diff(text)
    touched: dict[str, set[str]] = {}
    for fd in files:
        if not _is_code_file(fd.path):
            continue
        ext = ".py" if fd.path == "<stdin>" else Path(fd.path).suffix.lower()
        is_python = fd.path == "<stdin>" or ext == ".py"
        supports_catch = fd.path == "<stdin>" or ext != ".py"

        names: set[str] = set()
        for ctx in fd.hunk_contexts:
            m = DEF_RE.search(ctx)
            if m:
                names |= _segments(m.group(1) or m.group(2) or "")

        removed_num_shapes: dict[str, str] = {}
        for _, ln in fd.removed:
            code_rm, _ = _strip_line_comments(ln, ext, False)
            if not code_rm:
                continue
            m_def = DEF_RE.match(code_rm)
            if m_def:
                names |= _segments(m_def.group(1) or m_def.group(2) or "")
            for mm in NUM_CMP_RE.finditer(code_rm):
                removed_num_shapes[NUM_CMP_RE.sub("<N>", code_rm).strip()] = mm.group(1)

        for hunk in fd.hunks:
            in_block = False
            hunk_removed_calls: set[str] = set()
            hunk_added_calls: set[str] = set()
            for hl in hunk.lines:
                if hl.tag == "-":
                    rm_code, _ = _strip_line_comments(hl.raw, ext, False)
                    for mc in CODEC_API_CALL_RE.finditer(rm_code):
                        hunk_removed_calls |= _segments(mc.group(1))
                    continue
                hl.code, in_block = _strip_line_comments(hl.raw, ext, in_block)

            current_fn = ""
            m_ctx = DEF_RE.search(hunk.header_context)
            if m_ctx:
                current_fn = m_ctx.group(1) or m_ctx.group(2) or ""

            for idx, hl in enumerate(hunk.lines):
                if hl.tag == "-":
                    continue
                code = hl.code
                if not code:
                    continue
                m_fn = DEF_RE.match(code)
                if m_fn:
                    current_fn = m_fn.group(1) or m_fn.group(2) or ""
                    if hl.tag == "+":
                        names |= _segments(current_fn)
                if hl.tag != "+":
                    continue

                for mc in CODEC_API_CALL_RE.finditer(code):
                    hunk_added_calls |= _segments(mc.group(1))

                lno = hl.lno
                ln = hl.raw
                if is_python and BARE_EXCEPT_RE.match(code):
                    hard.append(_finding("bare_except_added", fd.path, lno, ln.strip(), "Newly added bare `except:` swallows every error class."))
                    continue
                if is_python:
                    mb = BROAD_EXCEPT_RE.match(code)
                    if mb:
                        body = mb.group("body").strip()
                        is_silent = (
                            bool(SILENT_BODY_RE.match(body))
                            if body
                            else _is_silent_except_body_in_hunk(hunk, idx, lno, _indent_width(ln))
                        )
                        if is_silent:
                            hard.append(_finding("silent_broad_except_added", fd.path, lno, ln.strip(), "Newly added broad/tuple except silently discards the error without logging or raising."))
                            continue
                if supports_catch:
                    if EMPTY_CATCH_RE.search(code):
                        hard.append(_finding("empty_catch_added", fd.path, lno, ln.strip(), "Newly added empty catch block swallows the error."))
                        continue
                    mc_open = CATCH_OPEN_RE.search(code)
                    if mc_open and _is_multiline_empty_catch_in_hunk(hunk, idx, lno, bool(mc_open.group("brace"))):
                        hard.append(_finding("empty_catch_added", fd.path, lno, ln.strip(), "Newly added multi-line empty catch block swallows the error."))
                        continue

                if COND_RE.search(code):
                    lits = [m.group(2) for m in STR_LIT_RE.finditer(code)]
                    if lits and LITERAL_CMP_RE.search(code):
                        variant = any(
                            a != b and (a.casefold() == b.casefold() or _edit_distance_le2(a.casefold(), b.casefold()))
                            for i, a in enumerate(lits) for b in lits[i + 1 :]
                        )
                        is_producer = bool(current_fn and PRODUCER_FN_RE.match(current_fn))
                        if variant or (not is_producer and NORMALIZE_CALL_RE.search(code)):
                            adv.append(_finding(
                                "consumer_side_literal_special_case", fd.path, lno, ln.strip()[:120],
                                "Consumer-side branch special-cases literal typo/case variants; normalise at the producer contract instead.",
                            ))
                    for mm in NUM_CMP_RE.finditer(code):
                        try:
                            val = abs(float(mm.group(1)))
                        except ValueError:
                            continue
                        if val >= 3:
                            shape = NUM_CMP_RE.sub("<N>", code).strip()
                            retuned = shape in removed_num_shapes and removed_num_shapes[shape] != mm.group(1)
                            adv.append(_finding(
                                "magic_threshold_cliff", fd.path, lno, ln.strip()[:120],
                                ("Threshold re-tuned from %s to %s; " % (removed_num_shapes[shape], mm.group(1)) if retuned else "")
                                + "bare numeric cliff; derive from a named invariant or an equivalence-class boundary test.",
                            ))
                            break

            names |= (hunk_added_calls ^ hunk_removed_calls)

        touched[fd.path] = names

    all_names = set().union(*touched.values()) if touched else set()
    both_directions_covered = bool(all_names & OUTBOUND_CODEC_TOKENS) and bool(all_names & INBOUND_CODEC_TOKENS)
    if not both_directions_covered:
        for a, b in CODEC_PAIRS:
            for side, other in ((a, b), (b, a)):
                if side in all_names and other not in all_names:
                    where = next(p for p, n in touched.items() if side in n)
                    adv.append(_finding(
                        "asymmetric_codec_edit", where, 0, f"{side} without {other}",
                        f"Diff edits the '{side}' side but never touches its '{other}' sibling; sweep the reverse path.",
                    ))
    dedup: dict[tuple[str, str], dict[str, Any]] = {}
    for f in adv:
        if f["kind"] == "asymmetric_codec_edit":
            dedup.setdefault((f["path"], f["target"]), f)
    adv = [f for f in adv if f["kind"] != "asymmetric_codec_edit"] + list(dedup.values())
    meta = {"source": source, "files": len(files), "added_lines": sum(len(f.added) for f in files), "removed_lines": sum(len(f.removed) for f in files)}
    return hard, adv, meta


def _collect_inputs(paths: list[Path]) -> list[Path]:
    out: list[Path] = []
    for p in paths:
        if p.is_dir():
            for dirpath, dirnames, filenames in os.walk(p, onerror=_raise_walk_error):
                dirnames[:] = sorted(d for d in dirnames if d != ".git")
                out += [Path(dirpath) / f for f in sorted(filenames) if Path(f).suffix in PATCH_SUFFIXES]
        elif p.exists():
            out.append(p)
        else:
            raise FileNotFoundError(f"input not found: {p}")
    return out


def scan(inputs: list[Path]) -> dict[str, Any]:
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    metas: list[dict[str, Any]] = []
    for p in _collect_inputs([Path(x) for x in inputs]):
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        h, a, m = scan_diff_text(text, source=p.name)
        hard += h
        adv += a
        metas.append(m)
    return {
        "scanner": SCANNER,
        "skill_id": SKILL_ID,
        "summary": {"patches": len(metas), "hard_errors": len(hard), "advisories": len(adv)},
        "patches": metas,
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
    ap.add_argument("--input", action="append", default=[], help="Unified diff/patch file or directory (repeatable)")
    ap.add_argument("--root", default=None, help="Directory of *.diff/*.patch files (alias of --input)")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--errors-only", action="store_true", help="Show only hard_errors")
    args = ap.parse_args(argv)
    inputs = [Path(p) for p in args.input] + ([Path(args.root)] if args.root else [])
    if not inputs:
        ap.error("provide --input <patch> or --root <dir>  (e.g. git diff > change.diff)")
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

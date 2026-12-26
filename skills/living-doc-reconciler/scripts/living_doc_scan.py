#!/usr/bin/env python3
"""SK-05 `living-doc-reconciler` Layer-1 scanner (`living_doc_scan.py`).

Audits a repository's living Markdown documents against the files on disk with Binary Determinism.
Git-ignored trees, scratch/run folders and historical folders (`archive/`, `archived/`, `history/`,
`deprecated/`) are not living docs and are skipped.

- `hard_errors` (100% decidable, exit 1 under gating):
    * `unclosed_code_fence`   : a ``` / ~~~ fence (any length >= 3) that never closes.
    * `broken_relative_link`  : `[text](relative/path.md)` whose target is missing on disk.
    * `missing_backtick_path` : a repo-relative backtick path (`src/x.py`, top-level dir exists)
                                missing on disk and the line/section is not marked `[设计预留 / 待实装]` or `[Planned]`.
- `advisories` (`<100%` heuristics, exit 0, resolved by the Layer-2 three-way triage):
    * `unanchored_path_reference` : backtick path whose top-level directory is absent (likely a
                                cross-repo reference, so not 100% decidable as repo-relative).
    * `append_only_rule_collision` : an append-only `## Update` / `## 补充` section restates or
                                contradicts an earlier normative rule instead of overwriting it.

Targets: AF-1 (append-only bloat & stale-doc poisoning) x DM-3 (rule hoarding), loop CL-1.
Python 3.10+ standard library only. Exit codes: 0 ok / 1 hard errors / 2 usage / 3 EPERM fail-closed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any

SKILL_ID = "SK-05"
SCANNER = "living_doc_scan"
EXIT_HARD = 1
EXIT_USAGE = 2
EXIT_EPERM = 3
DEFAULT_MAX_DOCS = 3000
COLLISION_MIN_SHARED = 3
COLLISION_MIN_JACCARD = 0.3

IGNORE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".tox", "dist", "build", "out", ".next", ".nuxt", "target", "vendor", "coverage", ".idea", ".vscode",
    "tmp", ".tmp", "temp", ".cache", ".runs", "_runs", ".eval_runs", ".field_trial_runs", ".run_ledgers",
}
HISTORICAL_DIRS = {"archive", "archived", "archives", "history", "deprecated"}
PATH_EXTS = {
    "py", "ts", "tsx", "js", "jsx", "mjs", "cjs", "go", "rs", "java", "kt", "swift", "c", "cc", "cpp",
    "h", "hpp", "rb", "php", "sh", "bash", "zsh", "md", "json", "jsonl", "yaml", "yml", "toml", "ini",
    "cfg", "sql", "proto", "html", "css", "scss", "tsv", "csv", "txt",
}
FENCE_OPEN_RE = re.compile(r"^ {0,3}(?P<fence>`{3,}|~{3,})(?P<info>.*)$")
LINK_RE = re.compile(
    r"!?\[[^\]\n]*\]\((?P<target><[^>\n]+>|(?:[^()\s]|\([^()\s]*\))+)"
    r"(?:\s+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^()\n]*\)))?\)"
)
REF_DEF_RE = re.compile(
    r"^ {0,3}\[(?!\^)[^\]\n]+\]:\s*"
    r"(?P<target><[^>\n]+>|(?:[^()\s]|\([^()\s]*\))+)"
    r"(?:\s+(?:\"[^\"\n]*\"|'[^'\n]*'|\([^()\n]*\)))?\s*$"
)
INLINE_CODE_RE = re.compile(
    r"(?<!`)``(?!`)(?P<code2>(?:[^`\n]|`(?!`)){1,200}?)``(?!`)"
    r"|(?<!`)`(?!`)(?P<code1>[^`\n]{1,200})`(?!`)"
)
ANCHOR_SUFFIX_RE = re.compile(r"(?:#L\d+(?:-L?\d+)?|:\d+(?:-\d+)?)$")
PLANNED_RE = re.compile(
    r"(\[\s*(?:设计预留|待实装|规划中|Planned|Design\s+Reserved|Future\s+Work)[^\]]*\]|TODO\s*\(\s*confirm\s*\)|【\s*(?:待补|待实装)[^】]*】)",
    re.I,
)
PLACEHOLDER_RE = re.compile(r"(NNN|XXX|YYYY|MM-DD|[_-]N\.|\.\.\.|/N/)")
EXAMPLE_LINE_RE = re.compile(r"(\be\.g\.|\bfor example\b|例如|示例[:：])", re.I)
HEADING_RE = re.compile(r"^(?P<hashes>#{1,6})\s+(?P<title>.+?)\s*#*\s*$")
UPDATE_HEADING_RE = re.compile(
    r"^(?:\d+[.)]?\s*)?(?:updates?\b|updated\b|addendum|errata|postscript|changes since|补充|更新|追加|勘误|附加说明|后记)",
    re.I,
)
RULE_CUE_RE = re.compile(
    r"(\bmust\b|\bnever\b|\balways\b|\bshould\b|\bdo not\b|\bdon't\b|\bonly\b|禁止|必须|不要|不得|一律|严禁|务必|应当|只能)",
    re.I,
)
WORD_RE = re.compile(r"[A-Za-z][A-Za-z0-9_\-]{2,}|[\u4e00-\u9fff]+")
STOPWORDS = {
    "the", "and", "for", "with", "this", "that", "are", "you", "use", "must", "never", "always", "should",
    "not", "don't", "only", "any", "all", "from", "into", "when", "will", "can", "per", "via", "its",
}


class SandboxBlockedError(PermissionError):
    """Raised when a required path cannot be read (EPERM/EACCES)."""


def _raise_walk_error(err: OSError) -> None:
    if isinstance(err, PermissionError):
        raise SandboxBlockedError(str(err))


def _git_ignored_paths(root: Path) -> set[str]:
    """Repo-relative paths git ignores (`--directory` collapsed); empty when git/repo is unavailable.

    Ignored trees (build output, run snapshots, vendored deps) are not maintained repo state.
    """
    if not (root / ".git").exists():
        return set()
    try:
        proc = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), "ls-files", "-oi", "--exclude-standard", "--directory", "-z"],
            capture_output=True, timeout=120,
        )
    except PermissionError as exc:
        raise SandboxBlockedError(str(exc)) from exc
    except (OSError, subprocess.TimeoutExpired):
        return set()
    if proc.returncode != 0:
        return set()
    return {p.rstrip("/") for p in proc.stdout.decode("utf-8", errors="replace").split("\0") if p}


def _finding(kind: str, path: str, line: int, target: str, detail: str) -> dict[str, Any]:
    return {"kind": kind, "path": path, "line": line, "target": target, "detail": detail}


def _tokens(text: str) -> set[str]:
    out: set[str] = set()
    for w in WORD_RE.findall(text):
        if "\u4e00" <= w[0] <= "\u9fff":
            out |= {w[i:i + 2] for i in range(max(1, len(w) - 1))}
        else:
            lw = w.lower()
            if lw not in STOPWORDS:
                out.add(lw)
    return out


def _path_candidate(code: str) -> str | None:
    tok = code.strip()
    if not tok or tok.startswith(("/", "~", "http:", "https:", "$", "-")):
        return None
    if any(ch in tok for ch in " *<>{}|$\\\"'=,;[]") or "://" in tok:
        return None
    if "(" in tok or ")" in tok:
        if "()" in tok or tok.count("(") != tok.count(")") or re.search(r"\([^)]*$", tok):
            return None
    tok = ANCHOR_SUFFIX_RE.sub("", tok)
    if "/" not in tok.rstrip("/") or PLACEHOLDER_RE.search(tok):
        return None
    segs = [s for s in tok.split("/") if s]
    if segs and all(s not in {".", ".."} and re.fullmatch(r"\.[A-Za-z0-9]{1,8}", s) and s[1:].lower() in PATH_EXTS for s in segs):
        return None
    last = tok.rsplit("/", 1)[-1]
    if re.search(r"\([^)]*\)$", last):
        return None
    if "." not in last or last.rsplit(".", 1)[-1].lower() not in PATH_EXTS:
        return None
    return tok


def _exists_from(doc: Path, root: Path, rel: str) -> bool:
    if (root / rel).exists():
        return True
    cur = doc.parent
    while True:
        if (cur / rel).exists():
            return True
        if cur == root or root not in cur.parents:
            return False
        cur = cur.parent


def scan_markdown(doc: Path, root: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    text = doc.read_text(encoding="utf-8", errors="replace")
    rel = doc.relative_to(root).as_posix()
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    fence: tuple[str, int, int] | None = None  # (char, length, open_line)
    section_planned = False
    planned_level = 7
    in_update_level = 0
    update_heading_line = 0
    earlier_rules: list[tuple[int, str, set[str]]] = []

    for lno, line in enumerate(text.splitlines(), start=1):
        if fence is not None:
            m = re.match(r"^ {0,3}(`{3,}|~{3,})\s*$", line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= fence[1]:
                fence = None
            continue
        mo = FENCE_OPEN_RE.match(line)
        if mo and not (mo.group("fence")[0] == "`" and "`" in mo.group("info")):
            fence = (mo.group("fence")[0], len(mo.group("fence")), lno)
            continue
        mh = HEADING_RE.match(line)
        if mh:
            level = len(mh.group("hashes"))
            title = mh.group("title")
            if level <= planned_level:
                section_planned = bool(PLANNED_RE.search(title))
                planned_level = level if section_planned else 7
            if in_update_level and level <= in_update_level:
                in_update_level = 0
            if UPDATE_HEADING_RE.match(title):
                in_update_level = level
                update_heading_line = lno
            continue
        exempt = section_planned or bool(PLANNED_RE.search(line)) or bool(EXAMPLE_LINE_RE.search(line))

        line_no_code = INLINE_CODE_RE.sub(" ", line)
        targets = [m.group("target") for m in LINK_RE.finditer(line_no_code)]
        mref = REF_DEF_RE.match(line)
        if mref:
            ref_raw = mref.group("target")
            if ref_raw.startswith("<") and ref_raw.endswith(">"):
                targets.append(ref_raw)
            elif (
                re.match(r"^(?:[a-z][a-z0-9+.-]*:|#|/|\{\{)", ref_raw, re.I)
                or "/" in ref_raw
                or "#" in ref_raw
                or "?" in ref_raw
                or bool(re.search(r"\.[A-Za-z0-9]{1,8}$", ref_raw))
            ):
                targets.append(ref_raw)
        for raw in targets:
            tgt = raw[1:-1] if raw.startswith("<") and raw.endswith(">") else raw
            if re.match(r"^(?:[a-z][a-z0-9+.-]*:|#|/|\{\{)", tgt, re.I):
                continue
            path_part = ANCHOR_SUFFIX_RE.sub("", urllib.parse.unquote(tgt.split("#", 1)[0].split("?", 1)[0]))
            if not path_part or exempt:
                continue
            if not (doc.parent / path_part).exists():
                hard.append(_finding("broken_relative_link", rel, lno, tgt, f"Relative link target '{path_part}' is missing on disk."))

        prose = LINK_RE.sub(" ", line)
        if not exempt:
            for mc in INLINE_CODE_RE.finditer(prose):
                cand = _path_candidate(mc.group("code2") or mc.group("code1") or "")
                if not cand or _exists_from(doc, root, cand):
                    continue
                head = cand.split("/", 1)[0]
                if cand.startswith(("./", "../")) or _exists_from(doc, root, head):
                    hard.append(_finding(
                        "missing_backtick_path", rel, lno, cand,
                        f"Backtick path '{cand}' is missing on disk; restore it, overwrite the doc, or mark [Planned] / [设计预留 / 待实装].",
                    ))
                else:
                    adv.append(_finding(
                        "unanchored_path_reference", rel, lno, cand,
                        f"Top-level segment '{head}/' does not exist in this repo; likely a cross-repo/external reference, verify or label it.",
                    ))

        if RULE_CUE_RE.search(line):
            toks = _tokens(INLINE_CODE_RE.sub(lambda m: (m.group("code2") or m.group("code1") or ""), line))
            if in_update_level:
                for elno, eline, etoks in earlier_rules:
                    shared = toks & etoks
                    union = toks | etoks
                    if len(shared) >= COLLISION_MIN_SHARED and union and len(shared) / len(union) >= COLLISION_MIN_JACCARD:
                        adv.append(_finding(
                            "append_only_rule_collision", rel, lno, f"L{elno} <-> L{lno}",
                            f"Append-only section (heading L{update_heading_line}) restates/contradicts rule at L{elno}; overwrite the original rule in place.",
                        ))
                        break
            else:
                earlier_rules.append((lno, line, toks))

    if fence is not None:
        hard.append(_finding("unclosed_code_fence", rel, fence[2], fence[0] * fence[1], "Code fence opened here never closes; everything after it renders as code."))
    return hard, adv


def scan(root: Path, max_docs: int = DEFAULT_MAX_DOCS) -> dict[str, Any]:
    root = Path(root).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"root not found: {root}")
    docs: list[Path] = []
    truncated = False
    ignored = _git_ignored_paths(root)
    skipped_historical = 0
    for dirpath, dirnames, filenames in os.walk(root, onerror=_raise_walk_error, followlinks=False):
        cur = Path(dirpath)
        rel_cur = "" if cur == root else cur.relative_to(root).as_posix() + "/"
        kept = []
        for d in sorted(dirnames):
            if d in IGNORE_DIRS or (cur / d).is_symlink() or f"{rel_cur}{d}" in ignored:
                continue
            if d.lower() in HISTORICAL_DIRS:
                skipped_historical += 1
                continue
            kept.append(d)
        dirnames[:] = kept
        for fn in sorted(filenames):
            fp = cur / fn
            if fn.lower().endswith(".md") and not fp.is_symlink() and f"{rel_cur}{fn}" not in ignored:
                docs.append(fp)
        if len(docs) >= max_docs:
            truncated = True
            docs = docs[:max_docs]
            break
    hard: list[dict[str, Any]] = []
    adv: list[dict[str, Any]] = []
    for d in docs:
        try:
            h, a = scan_markdown(d, root)
        except PermissionError as exc:
            raise SandboxBlockedError(str(exc)) from exc
        hard += h
        adv += a
    if truncated:
        adv.append(_finding("scan_truncated", ".", 0, str(max_docs), "Markdown document budget reached; results are partial."))
    return {
        "scanner": SCANNER,
        "skill_id": SKILL_ID,
        "summary": {
            "markdown_docs": len(docs),
            "git_ignored_paths_skipped": len(ignored),
            "historical_dirs_skipped": skipped_historical,
            "truncated": truncated,
            "hard_errors": len(hard),
            "advisories": len(adv),
        },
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
    ap.add_argument("--root", default=".", help="Repository root whose Markdown docs are audited (read-only)")
    ap.add_argument("--json", action="store_true", help="Emit JSON report")
    ap.add_argument("--errors-only", action="store_true", help="Show only hard_errors")
    ap.add_argument("--max-docs", type=int, default=DEFAULT_MAX_DOCS)
    args = ap.parse_args(argv)
    try:
        report = scan(Path(args.root), max_docs=args.max_docs)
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

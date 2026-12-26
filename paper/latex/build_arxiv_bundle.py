#!/usr/bin/env python3
"""Build and verify a clean, double-blind arXiv submission archive (`arxiv_submission_en.tar.gz`).

Guarantees:
1. Self-contained arXiv compilation with `00README.json` (`main_en.tex` toplevel, `pdflatex`):
   - Physically removes any non-anonymous `\\ifanonymous ... \\else ... \\fi` author blocks.
   - Strips LaTeX comments containing internal notes while preserving `% !TEX program = pdflatex`,
     verbatim/CCSXML environments, and end-of-line `%` whitespace suppressors.
   - Rejects raw UTF-8 dashes (`\\u2010`..`\\u2015`, `\\u2212`) inside `\\code{...}` that break `pdflatex`.
   - Rewrites parent-relative `../figures/` graphic paths to archive-local `figures/` and enforces
     100% pure English (zero CJK characters or CJK font dependencies).
   - Bundles `00README.json`, `main_en.tex`, `sections_en/*.tex`, `references.bib`, `main_en.bbl`,
     any local `.cls`/`.bst`/`.sty` files, and subset-embedded `figures/fig1..7.pdf`.
2. Double-blind & redaction hygiene:
   - Verifies `pipeline.redact.redact_text` idempotence, zero macOS home paths, zero `agy-toc`,
     zero real usernames/project names from `local_env_map.json`, zero 7-8-hex raw Git SHAs,
     zero `\\else` author blocks, and 100% embedded PDF fonts across all bundled figures.
3. Deterministic reproducible `.tar.gz` metadata (`mtime=0`, `uid=0`, `gid=0`, sorted entries)
   and standalone `/tmp` compilation verification (`pdflatex` if available, else `tectonic`).
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import load_local_env_map, redact_text  # noqa: E402

REQUIRED_FIGURES = [
    "fig1_socio_technical_loop.pdf",
    "fig2_workspace_accumulation_and_orchestration.pdf",
    "fig3_fatigue_and_compaction.pdf",
    "fig4_interrogation_and_closure.pdf",
    "fig5_rule_crowding_and_chasm.pdf",
    "fig6_decidability_carriers.pdf",
    "fig7_skill_eval_and_field.pdf",
]

FORBIDDEN_SUFFIXES = {
    ".aux",
    ".log",
    ".out",
    ".toc",
    ".blg",
    ".fls",
    ".fdb_latexmk",
    ".synctex.gz",
    ".nav",
    ".snm",
    ".vrb",
    ".bcf",
    ".run.xml",
}

ARXIV_00README = {
    "sources": [
        {
            "filename": "main_en.tex",
            "usage": "toplevel",
        }
    ],
    "process": {
        "compiler": "pdflatex",
    },
}

RAW_UTF8_DASHES = frozenset({
    "\u2010",  # HYPHEN
    "\u2011",  # NON-BREAKING HYPHEN
    "\u2012",  # FIGURE DASH
    "\u2013",  # EN DASH
    "\u2014",  # EM DASH
    "\u2015",  # HORIZONTAL BAR
    "\u2212",  # MINUS SIGN
})

UNEMBEDDED_BASE14_FONTS = frozenset({
    "Courier",
    "Courier-Bold",
    "Courier-Oblique",
    "Courier-BoldOblique",
    "Helvetica",
    "Helvetica-Bold",
    "Helvetica-Oblique",
    "Helvetica-BoldOblique",
    "Times-Roman",
    "Times-Bold",
    "Times-Italic",
    "Times-BoldItalic",
    "Symbol",
    "ZapfDingbats",
})

_IF_TOKEN_RE = re.compile(r"\\(if[A-Za-z@]+|else|fi)\b")
_AUTHOR_MACRO_RE = re.compile(r"\\(?:author|affiliation|email|orcid|authornote)\b")
_PASSTHROUGH_ENV_BEGIN_RE = re.compile(r"\\begin\{(CCSXML|verbatim|lstlisting)\}")
_PASSTHROUGH_ENV_END_FMT = "\\end{{{env}}}"


def _mask_newif_declarations(tex_content: str) -> str:
    """Replace `\\newif\\iffoo` tokens with same-length spaces for conditional-nesting scans."""
    return re.sub(
        r"\\newif\s*\\if[A-Za-z@]+",
        lambda m: " " * len(m.group(0)),
        tex_content,
    )


PUBLISHED_AUTHOR_NAMES_EN: tuple[str, ...] = ("Wenhui Jin", "Wutong Sun")
PUBLISHED_AUTHOR_EMAILS: tuple[str, ...] = (
    "wenhui.jin@sectrend.com.cn",
    "wutong.sun@sectrend.com.cn",
)


def scrub_published_byline_emails(text: str) -> str:
    """Replace only the official published byline emails with `<REDACTED_EMAIL>` for idempotence checks."""
    out = text
    for em in PUBLISHED_AUTHOR_EMAILS:
        out = out.replace(em, "<REDACTED_EMAIL>")
    return out


def is_tex_anonymous_mode(tex_content: str) -> bool:
    """Return True unless an uncommented `\\anonymousfalse` appears after any `\\anonymoustrue`."""
    mode = True
    for raw_line in tex_content.splitlines():
        line = re.sub(r"(?<!\\)%.*$", "", raw_line)
        for m in re.finditer(r"\\(anonymoustrue|anonymousfalse)\b", line):
            mode = m.group(1) == "anonymoustrue"
    return mode


def resolve_ifanonymous_blocks(tex_content: str, *, anonymous: bool = True) -> str:
    """Resolve `\\ifanonymous ... \\else ... \\fi` blocks for either anonymous or named release."""
    cleaned_lines: list[str] = []
    for line in tex_content.splitlines():
        stripped = re.sub(
            r"\\(?:newif\s*\\ifanonymous|anonymoustrue|anonymousfalse)\b",
            "",
            line,
        )
        if stripped.strip() == "" and line.strip() != "":
            continue
        cleaned_lines.append(stripped)
    out = "\n".join(cleaned_lines)
    if tex_content.endswith("\n"):
        out += "\n"

    while True:
        masked = _mask_newif_declarations(out)
        m_start = re.search(r"\\ifanonymous\b", masked)
        if not m_start:
            break
        depth = 1
        else_span: tuple[int, int] | None = None
        fi_span: tuple[int, int] | None = None
        for tok in _IF_TOKEN_RE.finditer(masked, m_start.end()):
            cmd = tok.group(1)
            if cmd == "newif":
                continue
            if cmd.startswith("if"):
                depth += 1
            elif cmd == "else" and depth == 1 and else_span is None:
                else_span = (tok.start(), tok.end())
            elif cmd == "fi":
                depth -= 1
                if depth == 0:
                    fi_span = (tok.start(), tok.end())
                    break
        if fi_span is None:
            raise ValueError("Unclosed \\ifanonymous conditional in TeX source.")
        if anonymous:
            chosen_body = (
                out[m_start.end() : else_span[0]]
                if else_span is not None
                else out[m_start.end() : fi_span[0]]
            )
        else:
            chosen_body = (
                out[else_span[1] : fi_span[0]]
                if else_span is not None
                else ""
            )
        out = out[: m_start.start()] + chosen_body.strip("\r\n") + out[fi_span[1] :]

    return out


def strip_non_anonymous_author_blocks(tex_content: str) -> str:
    """Physically remove `\\ifanonymous ... \\else <author> \\fi` blocks and toggle declarations."""
    return resolve_ifanonymous_blocks(tex_content, anonymous=True)


def assert_resolved_author_hygiene(
    tex_content: str,
    source_label: str,
    *,
    anonymous: bool = True,
) -> None:
    """Fail if `\\ifanonymous` toggles remain, `\\else` holds author macros, or author mode mismatches."""
    if re.search(r"\\(?:ifanonymous|anonymoustrue|anonymousfalse)\b", tex_content):
        raise ValueError(f"Residual \\ifanonymous toggle in {source_label}")

    masked = _mask_newif_declarations(tex_content)
    stack: list[tuple[str, int | None]] = []
    for tok in _IF_TOKEN_RE.finditer(masked):
        cmd = tok.group(1)
        if cmd == "newif":
            continue
        if cmd.startswith("if"):
            stack.append((cmd, None))
        elif cmd == "else":
            if stack:
                if_name, _ = stack[-1]
                stack[-1] = (if_name, tok.end())
        elif cmd == "fi":
            if stack:
                if_name, else_pos = stack.pop()
                if else_pos is not None:
                    else_body = tex_content[else_pos : tok.start()]
                    if _AUTHOR_MACRO_RE.search(else_body):
                        raise ValueError(
                            f"Unresolved \\else author block detected under \\{if_name} in {source_label}"
                        )

    for m_auth in re.finditer(r"\\author(?:\[[^\]]*\])?\{([^{}]*)\}", tex_content):
        author_val = m_auth.group(1).strip()
        if anonymous and "Anonymous" not in author_val:
            raise ValueError(f"Non-anonymous \\author{{{author_val}}} detected in {source_label}")
        if not anonymous and "Anonymous" in author_val:
            raise ValueError(f"Anonymous \\author{{{author_val}}} left in named release {source_label}")

    if anonymous:
        for leak_tok in (*PUBLISHED_AUTHOR_NAMES_EN, *PUBLISHED_AUTHOR_EMAILS, "0000-0002-4647-6261", "Sectrend"):
            if leak_tok.lower() in tex_content.lower():
                raise ValueError(f"Published author identity token {leak_tok!r} leaked in anonymous {source_label}")

    if re.search(r"\\documentclass(?:\[[^\]]*\])?\{acmart\}", tex_content):
        assert_acmart_affiliation_country_and_city(tex_content, source_label)


def assert_acmart_affiliation_country_and_city(tex_content: str, source_label: str) -> None:
    """Fail if any `acmart` `\\affiliation{...}` block omits non-empty `\\country{...}` or `\\city{...}`."""
    for m_aff in re.finditer(r"\\affiliation(?:\[[^\]]*\])?\s*\{", tex_content):
        depth = 1
        i = m_aff.end()
        n = len(tex_content)
        while i < n and depth > 0:
            if tex_content[i] == "{":
                depth += 1
            elif tex_content[i] == "}":
                depth -= 1
            i += 1
        aff_body = tex_content[m_aff.end() : max(m_aff.end(), i - 1)]
        m_country = re.search(r"\\country\s*\{([^{}]*)\}", aff_body)
        if not m_country or not m_country.group(1).strip():
            raise ValueError(f"acmart \\affiliation missing non-empty \\country{{...}} in {source_label}")
        m_city = re.search(r"\\city\s*\{([^{}]*)\}", aff_body)
        if not m_city or not m_city.group(1).strip():
            raise ValueError(f"acmart \\affiliation missing non-empty \\city{{...}} in {source_label}")


def assert_no_else_author_blocks(tex_content: str, source_label: str) -> None:
    """Fail if `\\ifanonymous` remains or any `\\else` branch contains author/affiliation macros."""
    assert_resolved_author_hygiene(tex_content, source_label, anonymous=True)


def strip_latex_comments(tex_content: str) -> str:
    """Strip full-line and inline LaTeX comments while preserving `% !TEX`, EOL `%`, and verbatim blocks."""
    out_lines: list[str] = []
    active_env: str | None = None

    for idx, line in enumerate(tex_content.splitlines()):
        if active_env is not None:
            out_lines.append(line)
            if _PASSTHROUGH_ENV_END_FMT.format(env=active_env) in line:
                active_env = None
            continue

        m_env = _PASSTHROUGH_ENV_BEGIN_RE.search(line)
        if m_env:
            active_env = m_env.group(1)
            if _PASSTHROUGH_ENV_END_FMT.format(env=active_env) in line:
                active_env = None
            out_lines.append(line)
            continue

        lstripped = line.lstrip()
        if lstripped.startswith("%"):
            if idx == 0 and lstripped.startswith("% !TEX"):
                out_lines.append("% !TEX program = pdflatex")
            # Drop full-line comments completely so we do not inject blank `\par` lines
            continue

        # Scan for first unescaped `%` (preceded by an even number of contiguous backslashes)
        cut_idx: int | None = None
        i = 0
        n = len(line)
        while i < n:
            if line[i] == "%":
                bs_count = 0
                j = i - 1
                while j >= 0 and line[j] == "\\":
                    bs_count += 1
                    j -= 1
                if bs_count % 2 == 0:
                    cut_idx = i
                    break
            i += 1

        if cut_idx is None:
            out_lines.append(line)
        else:
            # Keep bare trailing `%` to preserve TeX end-of-line whitespace suppression
            out_lines.append(line[: cut_idx + 1])

    rendered = "\n".join(out_lines)
    if tex_content.endswith("\n"):
        rendered += "\n"
    return rendered


def strip_bibtex_comments(bib_content: str) -> str:
    """Strip full-line `%` comments from BibTeX databases and collapse redundant blank lines."""
    out_lines = [
        line.rstrip()
        for line in bib_content.splitlines()
        if not line.lstrip().startswith("%")
    ]
    cleaned = re.sub(r"\n{3,}", "\n\n", "\n".join(out_lines)).strip()
    return (cleaned + "\n") if cleaned else ""


def find_raw_utf8_dashes_in_code(tex_content: str) -> list[tuple[int, str]]:
    """Return `(1_based_line, snippet)` for any `\\code{...}` span containing raw UTF-8 dashes."""
    violations: list[tuple[int, str]] = []
    for m in re.finditer(r"\\code\s*\{", tex_content):
        depth = 1
        i = m.end()
        n = len(tex_content)
        esc = False
        while i < n and depth > 0:
            ch = tex_content[i]
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            i += 1
        inner = tex_content[m.end() : max(m.end(), i - 1)]
        if any(d in inner for d in RAW_UTF8_DASHES):
            line_no = tex_content.count("\n", 0, m.start()) + 1
            violations.append((line_no, inner))
    return violations


def normalize_tex_for_arxiv(
    tex_content: str,
    source_label: str = "<tex>",
    *,
    anonymous: bool | None = None,
) -> str:
    """Sanitize a `.tex` file for standalone arXiv `pdflatex` submission."""
    dash_hits = find_raw_utf8_dashes_in_code(tex_content)
    if dash_hits:
        formatted = ", ".join(f"{source_label}:{ln} (\\code{{{snip}}})" for ln, snip in dash_hits)
        raise ValueError(f"Raw UTF-8 dash inside \\code{{}} breaks pdflatex: {formatted}")

    anon_mode = is_tex_anonymous_mode(tex_content) if anonymous is None else anonymous
    content = resolve_ifanonymous_blocks(tex_content, anonymous=anon_mode)
    content = strip_latex_comments(content)
    content = content.replace("{../figures/}{figures/}", "{figures/}")
    content = content.replace("{../figures/}", "{figures/}")
    content = content.replace("../figures/", "figures/")

    assert_resolved_author_hygiene(content, source_label, anonymous=anon_mode)
    return content


def extract_sensitive_env_tokens(map_path: Path | None = None) -> set[str]:
    """Load real usernames, raw project names, and clone folder prefixes from `local_env_map.json`."""
    em = load_local_env_map(map_path)
    if not em:
        return set()

    coded_ids: set[str] = set()
    for spec in (em.get("cohort_repos") or {}).values():
        if isinstance(spec, dict) and spec.get("coded_id"):
            coded_ids.add(str(spec["coded_id"]))

    tokens: set[str] = set()
    home_prefix = "/" + "Users/"
    for phys in (em.get("physical_roots") or {}).values():
        m = re.search(home_prefix + r"([A-Za-z0-9._-]+)", str(phys))
        if m:
            tokens.add(m.group(1))

    for key, spec in (em.get("cohort_repos") or {}).items():
        if ":" in key:
            raw_name = key.split(":", 1)[1]
            if len(raw_name) >= 4 and raw_name not in coded_ids and raw_name != "agentic-paper":
                tokens.add(raw_name)
        if isinstance(spec, dict) and spec.get("physical_path"):
            base = Path(str(spec["physical_path"])).name
            if len(base) >= 4 and base not in coded_ids and base != "agentic-paper":
                tokens.add(base)

    for raw_name in em.get("meta_repo_raw_names") or []:
        s = str(raw_name)
        if len(s) >= 4 and s not in coded_ids and s != "agentic-paper":
            tokens.add(s)

    clone_cfg = em.get("clone_family") or {}
    raw_prefix = str(clone_cfg.get("raw_prefix") or "")
    if len(raw_prefix) >= 4:
        tokens.add(raw_prefix)
    for raw_clone in (clone_cfg.get("explicit_version_map") or {}).keys():
        s = str(raw_clone)
        if len(s) >= 4 and s not in coded_ids:
            tokens.add(s)

    return tokens


def parse_pdf_objects_and_streams(raw: bytes) -> tuple[dict[int, bytes], dict[int, tuple[bytes, bytes]]]:
    """Pure-stdlib sequential PDF 1.4/1.5 parser unpacking nested dicts and `/Type /ObjStm` streams."""
    obj_hdr_re = re.compile(rb"(?:^|[\r\n\s])(\d+)\s+(\d+)\s+obj\b")
    objs: dict[int, bytes] = {}
    streams: dict[int, tuple[bytes, bytes]] = {}
    pos = 0
    n = len(raw)

    while pos < n:
        m = obj_hdr_re.search(raw, pos)
        if not m:
            break
        line_start = raw.rfind(b"\n", 0, m.start(1)) + 1
        if b"%" in raw[line_start : m.start(1)]:
            pos = m.end()
            continue

        oid = int(m.group(1))
        cursor = m.end()
        while cursor < n and raw[cursor] in b" \t\r\n\x00\x0c":
            cursor += 1

        if raw[cursor : cursor + 2] == b"<<":
            depth = 0
            i = cursor
            in_str = 0
            esc = False
            while i < n:
                ch = raw[i]
                if in_str > 0:
                    if esc:
                        esc = False
                    elif ch == ord("\\"):
                        esc = True
                    elif ch == ord("("):
                        in_str += 1
                    elif ch == ord(")"):
                        in_str -= 1
                    i += 1
                    continue
                if ch == ord("%"):
                    nl = raw.find(b"\n", i)
                    i = n if nl == -1 else nl + 1
                    continue
                if ch == ord("("):
                    in_str = 1
                    i += 1
                    continue
                if raw[i : i + 2] == b"<<":
                    depth += 1
                    i += 2
                    continue
                if raw[i : i + 2] == b">>":
                    depth -= 1
                    i += 2
                    if depth == 0:
                        break
                    continue
                i += 1

            dict_bytes = raw[cursor:i]
            after_dict = i
            while after_dict < n and raw[after_dict] in b" \t\r\n":
                after_dict += 1

            if raw[after_dict : after_dict + 6] == b"stream":
                s_start = after_dict + 6
                if raw[s_start : s_start + 2] == b"\r\n":
                    s_start += 2
                elif raw[s_start : s_start + 1] == b"\n":
                    s_start += 1

                m_len = re.search(rb"/Length\s+(\d+)(?!\s+\d+\s+R)\b", dict_bytes)
                end_s = -1
                if m_len:
                    cand_end = s_start + int(m_len.group(1))
                    for pad in (0, 1, 2):
                        if raw[cand_end + pad : cand_end + pad + 9] == b"endstream":
                            end_s = cand_end + pad
                            break
                if end_s == -1:
                    end_s = raw.find(b"endstream", s_start)
                if end_s == -1:
                    raise ValueError(f"Malformed PDF stream without endstream in object {oid}")

                stream_raw = raw[s_start:end_s]
                if stream_raw.endswith(b"\r\n"):
                    stream_trimmed = stream_raw[:-2]
                elif stream_raw.endswith((b"\n", b"\r")):
                    stream_trimmed = stream_raw[:-1]
                else:
                    stream_trimmed = stream_raw

                end_obj = raw.find(b"endobj", end_s + 9)
                pos = (end_obj + 6) if end_obj != -1 else (end_s + 9)
                objs[oid] = dict_bytes

                if b"/FlateDecode" in dict_bytes:
                    try:
                        dec = zlib.decompress(stream_raw)
                    except zlib.error:
                        dec = zlib.decompress(stream_trimmed)
                    streams[oid] = (dict_bytes, dec)
                    if re.search(rb"/Type\s*/ObjStm\b", dict_bytes):
                        n_m = re.search(rb"/N\s+(\d+)", dict_bytes)
                        first_m = re.search(rb"/First\s+(\d+)", dict_bytes)
                        if n_m and first_m:
                            n_objs = int(n_m.group(1))
                            first_off = int(first_m.group(1))
                            hdr_toks = dec[:first_off].split()
                            pairs = [
                                (int(hdr_toks[2 * k]), int(hdr_toks[2 * k + 1]))
                                for k in range(n_objs)
                            ]
                            payload = dec[first_off:]
                            for k, (inner_id, rel_off) in enumerate(pairs):
                                end_off = pairs[k + 1][1] if k + 1 < n_objs else len(payload)
                                objs[inner_id] = payload[rel_off:end_off].strip()
                else:
                    streams[oid] = (dict_bytes, stream_trimmed)
                continue

        end_obj = raw.find(b"endobj", cursor)
        if end_obj == -1:
            break
        objs[oid] = raw[cursor:end_obj].strip()
        pos = end_obj + 6

    return objs, streams


def audit_pdf_embedded_fonts(pdf_path: Path) -> None:
    """Verify 100% of PDF fonts and `/FontDescriptor`s embed font data via `/FontFile*`."""
    objs, streams = parse_pdf_objects_and_streams(pdf_path.read_bytes())
    fonts = {oid: b for oid, b in objs.items() if re.search(rb"/Type\s*/Font\b", b)}
    descs = {oid: b for oid, b in objs.items() if re.search(rb"/Type\s*/FontDescriptor\b", b)}

    if not fonts or not descs:
        raise RuntimeError(f"{pdf_path} contains zero parsed /Font or /FontDescriptor objects.")

    for oid, body in sorted(descs.items()):
        m_ff = re.search(rb"/FontFile[23]?\s+(\d+)\s+\d+\s+R", body)
        if not m_ff:
            raise RuntimeError(f"Unembedded /FontDescriptor {oid} (missing /FontFile*) in {pdf_path}")
        ff_id = int(m_ff.group(1))
        if ff_id not in streams or len(streams[ff_id][1]) == 0:
            raise RuntimeError(f"Missing or empty /FontFile* stream {ff_id} in {pdf_path}")

    for oid, body in sorted(fonts.items()):
        sub_m = re.search(rb"/Subtype\s*/([A-Za-z0-9]+)", body)
        subtype = sub_m.group(1).decode("latin-1") if sub_m else ""
        bf_m = re.search(rb"/BaseFont\s*/([^\s/<>\[\]()]+)", body)
        base_font = bf_m.group(1).decode("latin-1") if bf_m else ""

        if base_font in UNEMBEDDED_BASE14_FONTS:
            raise RuntimeError(f"Unembedded Base-14 font {base_font!r} (obj {oid}) in {pdf_path}")

        if subtype == "Type0":
            m_df = re.search(rb"/DescendantFonts\s*\[\s*(\d+)\s+\d+\s+R", body)
            if not m_df or int(m_df.group(1)) not in fonts:
                raise RuntimeError(f"Type0 font {oid} ({base_font}) missing valid /DescendantFonts in {pdf_path}")
        elif subtype in {"CIDFontType0", "CIDFontType2", "Type1", "TrueType", "MMType1"}:
            m_fd = re.search(rb"/FontDescriptor\s+(\d+)\s+\d+\s+R", body)
            if not m_fd or int(m_fd.group(1)) not in descs:
                raise RuntimeError(
                    f"Font {oid} (/Subtype /{subtype} /BaseFont /{base_font}) missing /FontDescriptor in {pdf_path}"
                )
        else:
            raise RuntimeError(f"Unsupported / unembedded font subtype {subtype!r} (obj {oid}) in {pdf_path}")


def audit_staged_text_file(
    path: Path,
    rel_label: str,
    sensitive_tokens: set[str],
    *,
    anonymous: bool = True,
) -> None:
    """Verify redaction idempotence, zero home paths, zero real project names, and zero `agy-toc`."""
    home_prefix = "/" + "Users/"
    text = path.read_text(encoding="utf-8")
    if home_prefix in text:
        raise RuntimeError(f"Home directory path leaked in {rel_label}")
    if "agy-toc" in text:
        raise RuntimeError(f"Internal `agy-toc` marker leaked in {rel_label}")
    if "paper/reviews/" in text:
        raise RuntimeError(f"Internal review path `paper/reviews/` leaked in {rel_label}")
    cjk_m = re.search(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]+", text)
    if cjk_m:
        raise RuntimeError(f"CJK character(s) {cjk_m.group(0)!r} found in English arXiv file {rel_label}")
    for tok in sensitive_tokens:
        if tok in text:
            raise RuntimeError(f"Sensitive local environment token (len={len(tok)}) leaked in {rel_label}")
    expected = text
    if not anonymous and rel_label == "main_en.tex":
        expected = scrub_published_byline_emails(text)
    if redact_text(text) != expected:
        raise RuntimeError(f"File {rel_label} failed `redact_text` idempotence (unredacted SHA/path/secret).")
    if path.suffix == ".bib":
        if any(ln.lstrip().startswith("%") for ln in text.splitlines()):
            raise RuntimeError(f"Unstripped `%` comment line remaining in staged BibTeX {rel_label}")
    if path.suffix == ".tex":
        assert_resolved_author_hygiene(text, rel_label, anonymous=anonymous)
        dash_hits = find_raw_utf8_dashes_in_code(text)
        if dash_hits:
            raise RuntimeError(f"Raw UTF-8 dash inside \\code{{}} in {rel_label}: {dash_hits}")
        for non_texlive_font in ("Songti SC", "Noto Serif CJK", "PingFang", "STHeiti", "Hiragino", "Kaiti SC"):
            if non_texlive_font in text:
                raise RuntimeError(
                    f"Non-TeX-Live OS font {non_texlive_font!r} in {rel_label} triggers arXiv missing-file warnings"
                )


def collect_bundle_files(
    latex_dir: Path,
    figures_dir: Path,
    staging_dir: Path,
    *,
    anonymous: bool | None = None,
) -> list[Path]:
    """Populate `staging_dir` with clean arXiv submission sources and return sorted relative paths."""
    main_tex = latex_dir / "main_en.tex"
    if not main_tex.is_file():
        raise FileNotFoundError(f"Missing main TeX source: {main_tex}")
    main_tex_raw = main_tex.read_text(encoding="utf-8")
    anon_mode = is_tex_anonymous_mode(main_tex_raw) if anonymous is None else anonymous

    main_bbl = latex_dir / "main_en.bbl"
    if not main_bbl.is_file():
        raise FileNotFoundError(
            f"Missing pre-compiled BibTeX output {main_bbl}; run TeX+BibTeX build before bundling."
        )

    ref_bib = latex_dir / "references.bib"
    if not ref_bib.is_file():
        raise FileNotFoundError(f"Missing bibliography database: {ref_bib}")

    sensitive_tokens = extract_sensitive_env_tokens()
    bundled: list[Path] = []

    # 0. arXiv `00README.json` top-level `pdflatex` declaration
    readme_json_path = staging_dir / "00README.json"
    readme_json_path.write_text(json.dumps(ARXIV_00README, indent=2) + "\n", encoding="utf-8")
    audit_staged_text_file(readme_json_path, "00README.json", sensitive_tokens, anonymous=anon_mode)
    bundled.append(Path("00README.json"))

    # 1. Main TeX file (normalized, comments stripped, `\ifanonymous` conditional resolved)
    staged_main_tex = staging_dir / "main_en.tex"
    staged_main_tex.write_text(
        normalize_tex_for_arxiv(main_tex_raw, source_label="main_en.tex", anonymous=anon_mode),
        encoding="utf-8",
    )
    audit_staged_text_file(staged_main_tex, "main_en.tex", sensitive_tokens, anonymous=anon_mode)
    bundled.append(Path("main_en.tex"))

    # 2. Modular section TeX files (`sections_en/*.tex`)
    sections_dir = latex_dir / "sections_en"
    if sections_dir.is_dir():
        target_sec_dir = staging_dir / "sections_en"
        target_sec_dir.mkdir(parents=True, exist_ok=True)
        for sec_file in sorted(sections_dir.glob("*.tex")):
            rel_sec = Path("sections_en") / sec_file.name
            staged_sec = target_sec_dir / sec_file.name
            staged_sec.write_text(
                normalize_tex_for_arxiv(
                    sec_file.read_text(encoding="utf-8"),
                    source_label=rel_sec.as_posix(),
                    anonymous=anon_mode,
                ),
                encoding="utf-8",
            )
            audit_staged_text_file(staged_sec, rel_sec.as_posix(), sensitive_tokens, anonymous=anon_mode)
            bundled.append(rel_sec)

    # 3. Pre-compiled `.bbl` + `.bib` + any local `.cls` / `.bst` / `.sty`
    shutil.copy2(main_bbl, staging_dir / "main_en.bbl")
    audit_staged_text_file(staging_dir / "main_en.bbl", "main_en.bbl", sensitive_tokens)
    bundled.append(Path("main_en.bbl"))

    staged_bib = staging_dir / "references.bib"
    staged_bib.write_text(
        strip_bibtex_comments(ref_bib.read_text(encoding="utf-8")),
        encoding="utf-8",
    )
    audit_staged_text_file(staged_bib, "references.bib", sensitive_tokens)
    bundled.append(Path("references.bib"))

    for ext in ("*.cls", "*.bst", "*.sty"):
        for style_file in sorted(latex_dir.glob(ext)):
            dst_style = staging_dir / style_file.name
            shutil.copy2(style_file, dst_style)
            audit_staged_text_file(dst_style, style_file.name, sensitive_tokens)
            bundled.append(Path(style_file.name))

    # 4. All 7 subset-embedded vector PDF figures under `figures/`
    target_fig_dir = staging_dir / "figures"
    target_fig_dir.mkdir(parents=True, exist_ok=True)
    for fig_name in REQUIRED_FIGURES:
        src_fig = figures_dir / fig_name
        if not src_fig.is_file():
            raise FileNotFoundError(f"Missing required publication vector figure: {src_fig}")
        audit_pdf_embedded_fonts(src_fig)
        shutil.copy2(src_fig, target_fig_dir / fig_name)
        bundled.append(Path("figures") / fig_name)

    # Safety assertion: zero forbidden auxiliary artifacts
    for rel_path in bundled:
        if rel_path.name == ".DS_Store" or any(
            str(rel_path).endswith(suf) for suf in FORBIDDEN_SUFFIXES
        ):
            raise RuntimeError(f"Forbidden auxiliary file entered arXiv staging: {rel_path}")

    return sorted(bundled)


def write_deterministic_tar_gz(staging_dir: Path, rel_paths: list[Path], output_tar_gz: Path) -> None:
    """Write a deterministic `.tar.gz` archive with zeroed mtime/uid/gid."""
    output_tar_gz.parent.mkdir(parents=True, exist_ok=True)
    raw_buf = io.BytesIO()
    with tarfile.open(fileobj=raw_buf, mode="w") as tf:
        for rel in sorted(rel_paths):
            full_path = staging_dir / rel
            data = full_path.read_bytes()
            info = tarfile.TarInfo(name=rel.as_posix())
            info.size = len(data)
            info.mtime = 0
            info.uid = 0
            info.gid = 0
            info.uname = "root"
            info.gname = "root"
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))

    raw_buf.seek(0)
    with output_tar_gz.open("wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, mtime=0) as gz_out:
            gz_out.write(raw_buf.getvalue())


def _augmented_tex_env() -> dict[str, str]:
    env = dict(os.environ)
    extra = ["/Library/TeX/texbin", "/opt/homebrew/bin", str(Path.home() / ".local" / "bin")]
    cur_parts = [p for p in env.get("PATH", "").split(os.pathsep) if p]
    merged = list(dict.fromkeys([*extra, *cur_parts]))
    env["PATH"] = os.pathsep.join(merged)
    return env


def find_tex_compiler() -> tuple[str, str] | None:
    """Return `('pdflatex' | 'tectonic', executable_path)` preferring `pdflatex`, or `None`."""
    search_path = _augmented_tex_env()["PATH"]
    pdflatex = shutil.which("pdflatex", path=search_path)
    if pdflatex:
        return ("pdflatex", pdflatex)
    tectonic = shutil.which("tectonic", path=search_path)
    if tectonic:
        return ("tectonic", tectonic)
    return None


def verify_standalone_compile(archive_path: Path, verify_dir: Path) -> tuple[Path, str]:
    """Extract `archive_path` into an isolated directory, verify hygiene, and compile standalone."""
    if verify_dir.exists():
        shutil.rmtree(verify_dir)
    verify_dir.mkdir(parents=True, exist_ok=True)

    with tarfile.open(archive_path, mode="r:gz") as tf:
        members = tf.getnames()
        if "00README.json" not in members:
            raise RuntimeError("Missing required `00README.json` in arXiv archive.")
        for member in members:
            if member.startswith("/") or ".." in Path(member).parts:
                raise RuntimeError(f"Unsafe path in archive: {member}")
            if any(member.endswith(suf) for suf in FORBIDDEN_SUFFIXES):
                raise RuntimeError(f"Auxiliary junk found in archive: {member}")
        tf.extractall(verify_dir, filter="data")

    readme_data = json.loads((verify_dir / "00README.json").read_text(encoding="utf-8"))
    if readme_data != ARXIV_00README:
        raise RuntimeError(f"Unexpected 00README.json content: {readme_data}")

    extracted_main = (verify_dir / "main_en.tex").read_text(encoding="utf-8")
    anon_extracted = bool(re.search(r"\\author(?:\[[^\]]*\])?\{Anonymous", extracted_main))
    sensitive_tokens = extract_sensitive_env_tokens()
    for extracted in sorted(verify_dir.rglob("*")):
        if not extracted.is_file():
            continue
        rel_str = extracted.relative_to(verify_dir).as_posix()
        if extracted.suffix == ".pdf":
            audit_pdf_embedded_fonts(extracted)
        else:
            audit_staged_text_file(extracted, rel_str, sensitive_tokens, anonymous=anon_extracted)

    found = find_tex_compiler()
    if found is None:
        raise RuntimeError("Neither pdflatex nor tectonic found on PATH for standalone verification.")
    compiler_name, compiler_bin = found
    env = _augmented_tex_env()

    if compiler_name == "pdflatex":
        bibtex = shutil.which("bibtex", path=env["PATH"])
        cmds = [[compiler_bin, "-interaction=nonstopmode", "-halt-on-error", "main_en.tex"]]
        if bibtex and not (verify_dir / "main_en.bbl").is_file():
            cmds.append([bibtex, "main_en"])
        cmds.append([compiler_bin, "-interaction=nonstopmode", "-halt-on-error", "main_en.tex"])
        cmds.append([compiler_bin, "-interaction=nonstopmode", "-halt-on-error", "main_en.tex"])
        for cmd in cmds:
            proc = subprocess.run(cmd, cwd=verify_dir, env=env, capture_output=True, text=True)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Standalone pdflatex build failed ({cmd}):\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
                )
    else:
        proc = subprocess.run(
            [compiler_bin, "-X", "compile", "--keep-intermediates", "--keep-logs", "main_en.tex"],
            cwd=verify_dir,
            env=env,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Standalone tectonic build failed:\n{proc.stdout[-2000:]}\n{proc.stderr[-2000:]}"
            )

    out_pdf = verify_dir / "main_en.pdf"
    if not out_pdf.is_file() or out_pdf.stat().st_size == 0:
        raise RuntimeError(f"Standalone verification did not produce non-empty PDF: {out_pdf}")

    audit_pdf_embedded_fonts(out_pdf)

    log_file = verify_dir / "main_en.log"
    if log_file.is_file():
        log_text = log_file.read_text(encoding="utf-8", errors="replace")
        undef_refs = re.findall(r"LaTeX Warning: Reference `[^']+' on page \d+ undefined", log_text)
        undef_cites = re.findall(r"LaTeX Warning: Citation `[^']+' on page \d+ undefined", log_text)
        if undef_refs or undef_cites:
            raise RuntimeError(
                f"Undefined refs ({len(undef_refs)}) or citations ({len(undef_cites)}) in standalone build!"
            )

    return out_pdf, compiler_name


def main() -> int:
    parser = argparse.ArgumentParser(description="Build and verify arXiv submission tar.gz bundle.")
    default_latex = Path(__file__).resolve().parent
    parser.add_argument("--latex-dir", type=Path, default=default_latex)
    parser.add_argument("--figures-dir", type=Path, default=default_latex.parent / "figures")
    parser.add_argument(
        "--output",
        type=Path,
        default=default_latex / "arxiv_submission_en.tar.gz",
    )
    parser.add_argument(
        "--verify-dir",
        type=Path,
        default=None,
        help="Optional directory to extract and compile the archive standalone.",
    )
    parser.add_argument(
        "--anonymous",
        action="store_true",
        default=False,
        help="Force double-blind anonymous author block instead of auto-detecting main_en.tex mode.",
    )
    args = parser.parse_args()
    forced_anon: bool | None = True if args.anonymous else None

    with tempfile.TemporaryDirectory(prefix="arxiv_stage_") as tmp:
        staging_dir = Path(tmp)
        rel_paths = collect_bundle_files(args.latex_dir, args.figures_dir, staging_dir, anonymous=forced_anon)
        write_deterministic_tar_gz(staging_dir, rel_paths, args.output)

    print(f"[ok] Built {args.output} ({args.output.stat().st_size:,} bytes, {len(rel_paths)} files):")
    for rel in rel_paths:
        print(f"  - {rel.as_posix()}")

    if args.verify_dir is not None:
        pdf_path, compiler_used = verify_standalone_compile(args.output, args.verify_dir)
        print(
            f"[ok] Verified standalone compilation via {compiler_used} -> "
            f"{pdf_path} ({pdf_path.stat().st_size:,} bytes)"
        )

    return 0


if __name__ == "__main__":
    sys.exit(main())

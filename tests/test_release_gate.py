"""Wave 3 zero-defect automated release gate (`tests/test_release_gate.py`).

Pure Python stdlib test suite enforcing five publication invariants without silent skips:
1. 100% embedded fonts across every PDF under `paper/latex/` and `paper/figures/`
   (unpacking zlib-compressed `/FlateDecode` and PDF 1.5 `/Type /ObjStm` object streams;
   verifying every `/Font` resolves to a `/FontDescriptor` and every `/FontDescriptor`
   embeds `/FontFile`, `/FontFile2`, or `/FontFile3`), plus anonymous PDF author metadata.
2. Zero privacy, macOS home-path, `local_env_map.json` username/project-name, `agy-toc`,
   or `redact_text` idempotence leaks across all tracked `.md`/`.tex`/`.json`/`.jsonl`/`.svg`/`.bib`
   files, all manuscript/section/doc artifacts, and all decompressed PDF text streams.
3. Zero forbidden terms (`phase transition`, `Epistemic Closure`, `orthogonal`, `Macro Law`,
   `proof-carrying` [exempting only the Necula 1997 bibliography title and the explicit
   operational-analogy citation to Necula 1997], `相变`, `正交`, `认识论闭合`, `宏观定律`, `携带证明`)
   across manuscripts, LaTeX sources, figure SVGs, and companion documentation.
4. Headline-number parity: 18 empirical headline metrics read dynamically from
   `corpus/metrics/unified_empirical_summary.json` appear in `manuscript-en.md`,
   `manuscript-zh.md`, `sections_en/*.tex` (`+ main_en.tex`), and `sections_zh/*.tex` (`+ main_zh.tex`),
   while stale pre-remediation counts remain absent.
5. `paper/latex/arxiv_submission_en.tar.gz` matches a fresh deterministic build, contains
   `00README.json` (`main_en.tex` toplevel, `pdflatex`), has zero `\\else` author blocks,
   and compiles standalone in an isolated `/tmp` directory (integration test: runs whenever
   `pdflatex` or `tectonic` is on PATH and reports clearly if skipped).
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import Any

from paper.latex.build_arxiv_bundle import (
    ARXIV_00README,
    FORBIDDEN_SUFFIXES,
    PUBLISHED_AUTHOR_NAMES_EN,
    REQUIRED_FIGURES,
    assert_acmart_affiliation_country_and_city,
    assert_no_else_author_blocks,
    assert_resolved_author_hygiene,
    audit_pdf_embedded_fonts,
    collect_bundle_files,
    extract_sensitive_env_tokens,
    find_raw_utf8_dashes_in_code,
    find_tex_compiler,
    is_tex_anonymous_mode,
    normalize_tex_for_arxiv,
    parse_pdf_objects_and_streams,
    scrub_published_byline_emails,
    strip_bibtex_comments,
    strip_latex_comments,
    strip_non_anonymous_author_blocks,
    verify_standalone_compile,
    write_deterministic_tar_gz,
)
from pipeline.redact import REPO_ROOT, redact_text

LATEX_DIR = REPO_ROOT / "paper" / "latex"
FIGURES_DIR = REPO_ROOT / "paper" / "figures"
UNIFIED_SUMMARY_PATH = REPO_ROOT / "corpus" / "metrics" / "unified_empirical_summary.json"
ARXIV_TARBALL_PATH = LATEX_DIR / "arxiv_submission_en.tar.gz"

MANUSCRIPT_AND_DOC_RELPATHS: tuple[str, ...] = (
    "STATUS.md",
    "README.md",
    "README_zh.md",
    "AGENTS.md",
    "docs/01-corpus-and-landscape.md",
    "docs/02-research-blueprint-and-taxonomy.md",
    "paper/manuscript-en.md",
    "paper/manuscript-zh.md",
    "paper/tech-blog-zh.md",
    "paper/outline.md",
    "paper/glossary-and-concepts-guide.md",
    "paper/practitioner-playbook.md",
    "paper/latex/README.md",
    "paper/latex/main_en.tex",
    "paper/latex/main_zh.tex",
    "skills/README.md",
)

CASE_INSENSITIVE_FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("phase transition", re.compile(r"phase\s+transitions?", re.IGNORECASE)),
    ("Epistemic Closure", re.compile(r"epistemic\s+closure", re.IGNORECASE)),
    ("orthogonal", re.compile(r"orthogonal(?:ity|ly)?", re.IGNORECASE)),
    ("Macro Law", re.compile(r"macro[\s-]+laws?", re.IGNORECASE)),
    ("dark matter", re.compile(r"dark\s+matter", re.IGNORECASE)),
)

EXACT_FORBIDDEN_TERMS_ZH: tuple[str, ...] = (
    "相变",
    "正交",
    "认识论闭合",
    "宏观定律",
    "携带证明",
    "暗物质",
)

_PROOF_CARRYING_RE = re.compile(r"proof[\s-]+carrying", re.IGNORECASE)

_HOME_PREFIX = "/" + "Users/"

STALE_METRIC_TOKENS: tuple[str, ...] = (
    "58.34B",
    "67.97B",
    "201,055",
    "2,037",
    "386/522",
)


def _decode_pdf_literal_string(raw_inner: bytes) -> str:
    out = bytearray()
    i = 0
    n = len(raw_inner)
    while i < n:
        ch = raw_inner[i]
        if ch == ord("\\") and i + 1 < n:
            nxt = raw_inner[i + 1]
            if nxt in b"01234567":
                oct_digits = bytes([nxt])
                j = i + 2
                while j < min(i + 4, n) and raw_inner[j] in b"01234567":
                    oct_digits += bytes([raw_inner[j]])
                    j += 1
                out.append(int(oct_digits, 8) & 0xFF)
                i = j
                continue
            esc_map = {
                ord("n"): 10,
                ord("r"): 13,
                ord("t"): 9,
                ord("b"): 8,
                ord("f"): 12,
                ord("("): 40,
                ord(")"): 41,
                ord("\\"): 92,
            }
            if nxt in esc_map:
                out.append(esc_map[nxt])
                i += 2
                continue
            if nxt == 13 and i + 2 < n and raw_inner[i + 2] == 10:
                i += 3
                continue
            if nxt in (10, 13):
                i += 2
                continue
            out.append(nxt)
            i += 2
        else:
            out.append(ch)
            i += 1
    b = bytes(out)
    if b.startswith(b"\xfe\xff"):
        return b[2:].decode("utf-16-be", errors="replace")
    return b.decode("latin-1", errors="replace")


def _parse_tounicode_cmap(cmap_bytes: bytes) -> tuple[dict[int, str], int]:
    text = cmap_bytes.decode("latin-1", errors="replace")
    mapping: dict[int, str] = {}
    hex_len = 4
    cs_m = re.search(r"begincodespacerange\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", text)
    if cs_m:
        hex_len = len(cs_m.group(1))

    def decode_utf16be_hex(h: str) -> str:
        raw_b = bytes.fromhex(h)
        if len(raw_b) % 2 == 0:
            return raw_b.decode("utf-16-be", errors="replace")
        return raw_b.decode("latin-1", errors="replace")

    for block in re.findall(r"beginbfchar(.*?)endbfchar", text, re.S):
        for src_h, dst_h in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", block):
            hex_len = len(src_h)
            mapping[int(src_h, 16)] = decode_utf16be_hex(dst_h)

    for block in re.findall(r"beginbfrange(.*?)endbfrange", text, re.S):
        for line in block.splitlines():
            line = line.strip()
            if not line:
                continue
            m_arr = re.match(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*\[(.*)\]", line)
            if m_arr:
                lo, hi = int(m_arr.group(1), 16), int(m_arr.group(2), 16)
                hex_len = len(m_arr.group(1))
                targets = re.findall(r"<([0-9A-Fa-f]+)>", m_arr.group(3))
                for idx, dst_h in enumerate(targets):
                    if lo + idx <= hi:
                        mapping[lo + idx] = decode_utf16be_hex(dst_h)
                continue
            m_seq = re.match(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", line)
            if m_seq:
                lo, hi = int(m_seq.group(1), 16), int(m_seq.group(2), 16)
                hex_len = len(m_seq.group(1))
                base_str = decode_utf16be_hex(m_seq.group(3))
                if len(base_str) == 1:
                    base_cp = ord(base_str)
                    for offset in range(hi - lo + 1):
                        mapping[lo + offset] = chr(base_cp + offset)
    return mapping, hex_len


def extract_decompressed_pdf_text(pdf_path: Path) -> str:
    """Decompress PDF object/content streams and decode rendered text, outlines, URIs, and metadata."""
    objs, streams = parse_pdf_objects_and_streams(pdf_path.read_bytes())

    font_cmaps: dict[int, tuple[dict[int, str], int]] = {}
    for oid, body in objs.items():
        if re.search(rb"/Type\s*/Font\b", body):
            m_tu = re.search(rb"/ToUnicode\s+(\d+)\s+\d+\s+R", body)
            if m_tu:
                tu_id = int(m_tu.group(1))
                if tu_id in streams:
                    font_cmaps[oid] = _parse_tounicode_cmap(streams[tu_id][1])

    chunks: list[str] = []
    for _oid, body in sorted(objs.items()):
        for m_hex in re.finditer(rb"<(feff[0-9a-fA-F]+)>", body, re.I):
            hb = bytes.fromhex(m_hex.group(1).decode("ascii"))
            chunks.append(hb[2:].decode("utf-16-be", errors="replace"))
        i = 0
        n = len(body)
        while i < n:
            if body[i] == ord("("):
                depth = 1
                j = i + 1
                esc = False
                while j < n and depth > 0:
                    if esc:
                        esc = False
                    elif body[j] == ord("\\"):
                        esc = True
                    elif body[j] == ord("("):
                        depth += 1
                    elif body[j] == ord(")"):
                        depth -= 1
                    j += 1
                chunks.append(_decode_pdf_literal_string(body[i + 1 : j - 1]))
                i = j
            else:
                i += 1

    def extract_font_map(body: bytes) -> dict[bytes, int]:
        fmap: dict[bytes, int] = {}
        res_src = body
        m_res_ref = re.search(rb"/Resources\s+(\d+)\s+\d+\s+R", body)
        if m_res_ref and int(m_res_ref.group(1)) in objs:
            res_src = objs[int(m_res_ref.group(1))]
        m_font_ref = re.search(rb"/Font\s+(\d+)\s+\d+\s+R", res_src)
        font_src = (
            objs[int(m_font_ref.group(1))]
            if (m_font_ref and int(m_font_ref.group(1)) in objs)
            else res_src
        )
        for m_f in re.finditer(rb"/([A-Za-z0-9_.-]+)\s+(\d+)\s+\d+\s+R", font_src):
            fname, foid = m_f.group(1), int(m_f.group(2))
            if foid in objs and re.search(rb"/Type\s*/Font\b", objs[foid]):
                fmap[fname] = foid
        return fmap

    stream_font_maps: dict[int, dict[bytes, int]] = {}
    global_fmap: dict[bytes, int] = {}
    for oid, body in objs.items():
        fmap = extract_font_map(body)
        global_fmap.update(fmap)
        if re.search(rb"/Type\s*/Page\b", body):
            m_c_single = re.search(rb"/Contents\s+(\d+)\s+\d+\s+R", body)
            if m_c_single:
                stream_font_maps[int(m_c_single.group(1))] = fmap
            m_c_arr = re.search(rb"/Contents\s*\[(.*?)\]", body, re.S)
            if m_c_arr:
                for m_r in re.finditer(rb"(\d+)\s+\d+\s+R", m_c_arr.group(1)):
                    stream_font_maps[int(m_r.group(1))] = fmap
        elif re.search(rb"/Subtype\s*/Form\b", body) and oid in streams:
            stream_font_maps[oid] = fmap

    token_re = re.compile(
        rb"(/([A-Za-z0-9_.-]+)\s+[0-9.+-]+\s+Tf)|"
        rb"(\[(?:[^\[\]]|\((?:\\.|[^\\()])*\))*\]\s*TJ)|"
        rb"(\((?:\\.|[^\\()])*\)\s*(?:Tj|'|\"|TJ))|"
        rb"(<[0-9A-Fa-f\s]+>\s*Tj)"
    )

    for sid, (dbytes, dec) in sorted(streams.items()):
        if any(
            k in dbytes
            for k in (b"/Subtype /Type1C", b"/Length1", b"/Type /XRef", b"/Type /ObjStm", b"/Subtype /Image")
        ):
            continue
        if b"BT" not in dec and b"Tj" not in dec and b"TJ" not in dec:
            continue
        fmap = stream_font_maps.get(sid) or global_fmap
        active_cmap: tuple[dict[int, str], int] | None = None
        op_texts: list[str] = []

        for m in token_re.finditer(dec):
            if m.group(1):
                fname = m.group(2)
                foid = fmap.get(fname)
                active_cmap = font_cmaps.get(foid) if foid is not None else None
            else:
                op_bytes = m.group(0)
                seg_buf: list[str] = []
                pos_o = 0
                len_o = len(op_bytes)
                while pos_o < len_o:
                    if op_bytes[pos_o] == ord("("):
                        depth = 1
                        j = pos_o + 1
                        esc = False
                        while j < len_o and depth > 0:
                            if esc:
                                esc = False
                            elif op_bytes[j] == ord("\\"):
                                esc = True
                            elif op_bytes[j] == ord("("):
                                depth += 1
                            elif op_bytes[j] == ord(")"):
                                depth -= 1
                            j += 1
                        raw_lit = op_bytes[pos_o + 1 : j - 1]
                        if active_cmap and active_cmap[1] == 4 and len(raw_lit) % 2 == 0:
                            cmap_dict, _ = active_cmap
                            seg_buf.append(
                                "".join(
                                    cmap_dict.get((raw_lit[k] << 8) | raw_lit[k + 1], "")
                                    for k in range(0, len(raw_lit), 2)
                                )
                            )
                        else:
                            seg_buf.append(_decode_pdf_literal_string(raw_lit))
                        pos_o = j
                    elif op_bytes[pos_o] == ord("<"):
                        j = op_bytes.find(b">", pos_o + 1)
                        if j == -1:
                            break
                        hex_s = re.sub(rb"\s+", b"", op_bytes[pos_o + 1 : j]).decode("ascii")
                        if active_cmap:
                            cmap_dict, hlen = active_cmap
                            step = max(2, hlen)
                            seg_buf.append(
                                "".join(
                                    cmap_dict.get(int(hex_s[k : k + step], 16), "")
                                    for k in range(0, len(hex_s) - step + 1, step)
                                )
                            )
                        elif len(hex_s) % 2 == 0:
                            seg_buf.append(bytes.fromhex(hex_s).decode("latin-1", errors="replace"))
                        pos_o = j + 1
                    elif op_bytes[pos_o] == ord("-"):
                        m_kern = re.match(rb"-(\d+(?:\.\d+)?)", op_bytes[pos_o:])
                        if m_kern:
                            if float(m_kern.group(1)) >= 120.0:
                                seg_buf.append(" ")
                            pos_o += m_kern.end()
                        else:
                            pos_o += 1
                    else:
                        pos_o += 1
                if seg_buf:
                    op_texts.append("".join(seg_buf))
        if op_texts:
            chunks.append(" ".join(op_texts))
    return "\n".join(chunks)


def find_forbidden_term_violations(text: str) -> list[str]:
    """Return all forbidden-term hits in `text`, exempting only Necula 1997 PCC bib/analogy."""
    violations: list[str] = []

    for label, rx in CASE_INSENSITIVE_FORBIDDEN_PATTERNS:
        for m in rx.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            violations.append(f"line {line_no}: forbidden term {label!r} ({m.group(0)!r})")

    for zh_term in EXACT_FORBIDDEN_TERMS_ZH:
        start = 0
        while True:
            idx = text.find(zh_term, start)
            if idx == -1:
                break
            line_no = text.count("\n", 0, idx) + 1
            violations.append(f"line {line_no}: forbidden term {zh_term!r}")
            start = idx + len(zh_term)

    lines = text.splitlines()
    for line_idx, line in enumerate(lines, start=1):
        for m in _PROOF_CARRYING_RE.finditer(line):
            # Extract surrounding context window (+/- 1 line for wrapped LaTeX/Markdown sentences)
            ctx_lo = max(0, line_idx - 2)
            ctx_hi = min(len(lines), line_idx + 1)
            ctx = " ".join(lines[ctx_lo:ctx_hi])
            after_word = line[m.end() :].lstrip().lower()

            # Exemption 1: Bibliographic entry for George C. Necula (1997) "Proof-Carrying Code"
            is_necula_bib = (
                "necula" in ctx.lower()
                and "1997" in ctx
                and after_word.startswith("code")
            )
            # Exemption 2: Explicit operational analogy phrasing citing Necula 1997 (`necula1997pcc` / `[27]`)
            has_necula_cite = bool(
                re.search(r"necula1997pcc|\[\d+\]", ctx, re.IGNORECASE)
            )
            has_analogy_framing = bool(
                re.search(r"by\s+operational\s+analogy\s+to\s+proof[\s-]+carrying\s+code", ctx, re.IGNORECASE)
                or (
                    after_word.startswith("code")
                    and ("类比" in ctx or "operational analogy" in ctx.lower())
                )
            )
            is_necula_analogy = after_word.startswith("code") and has_necula_cite and has_analogy_framing

            if not (is_necula_bib or is_necula_analogy):
                snippet = line[max(0, m.start() - 25) : min(len(line), m.end() + 35)].strip()
                violations.append(
                    f"line {line_idx}: unexempted 'proof-carrying' usage ({snippet!r})"
                )

    return violations


def build_headline_parity_specs(summary: dict[str, Any]) -> list[tuple[str, re.Pattern[str]]]:
    """Derive 18 language-neutral headline metric regexes directly from `unified_empirical_summary.json`."""
    ov = summary["corpus_overview"]
    cat = summary["cross_agent_totals"]
    af = summary["agent_families"]
    ui = summary["unique_insights"]
    t2_fa = summary["tier2_field_replay_n28"]["field_adjudication"]
    t3_comb = summary["tier3_controlled_ablation"]
    t3_v2 = summary["tier3_v2_frozen"]

    n_proj = int(ov["canonical_primary_engineering_projects_n"])
    active_months = int(ov["active_dialogue_months_spanned"])
    total_gib = f"{float(ov['total_gib']):.2f}"
    total_tools = f"{int(cat['tool_calls_parsed_total']):,}"
    codex_b = f"{float(af['codex']['token_usage_deduplicated']['deduplicated_total_billions']):.2f}B"
    codex_cmds = f"{int(af['codex']['shell_commands_finished']):,}"

    i1_rr = (
        ui["insight_1_sub_commit_dark_matter"]["broken_windows_contagion"][
            "within_session_temporal_self_exciting_contagion"
        ]["temporal_self_exciting_risk_ratio"]
    )
    i1_rr_str = f"{float(i1_rr):.2f}"
    i1_dirty = f"{int(ui['insight_1_sub_commit_dark_matter']['uncommitted_working_tree_blast_radius']['dirty_entries_total']):,}"

    i3a_diff = (
        ui["insight_3_supervisory_fatigue_and_compaction"]["claude_code_within_session_ge20"][
            "paired_tests_turns_1_to_3_vs_21_plus"
        ]["bare_nudge_share"]["mean_paired_diff_late_minus_early"]
    )
    i3a_pp_str = f"{float(i3a_diff) * 100:.2f}"

    i4_delta = (
        ui["insight_4_rule_hoarding_and_mechanization_chasm"]["two_regime_mechanization_chasm"][
            "rule_level_primary_inference"
        ]["post_mechanization_cross_sectional_permutation"]["cliffs_delta"]
    )
    i4_delta_str = f"{float(i4_delta):.4f}"

    i5_assertions = int(ui["insight_5_source_grep_verification_theater"]["pseudo_assertions_total"])
    i5_coedit_pct = f"{float(ui['insight_5_source_grep_verification_theater']['fix_commit_comodification']['comodification_ratio']) * 100:.2f}"

    i6_interrogations = int(
        ui["insight_6_premature_stopping_and_interrogation_tax"]["corpus_totals"]["interrogation_turns_total"]
    )
    i6_q1_pct = f"{float(ui['insight_6_premature_stopping_and_interrogation_tax']['stratified_4quadrant_coding_ledger']['quadrant_distribution_sample']['Q1_true_broken_invariant_repair']['share_pct']):.2f}"

    t2_total = int(t2_fa["total_adjudicated_findings"])
    t2_tp = int(t2_fa["overall"]["true_positives"])
    t2_hard_prec = f"{float(t2_fa['overall']['hard_error_precision']) * 100:.2f}"
    t2_lift = f"{float(t2_fa['overall']['complementary_recall_lift_over_baseline']) * 100:.2f}"

    t3_cells = int(t3_comb["total_authentic_cells"])
    arm_summaries = t3_v2["arm_summaries"]
    distinct_arm_fractions = sorted(
        {f"{int(a['t_hid_passed'])}/{int(a['n_tasks'])}" for a in arm_summaries.values()}
    )
    arm4_med_tok = int(round(float(arm_summaries["arm4_enforced_cold_verifier"]["total_tokens_stats"]["median"])))
    arm1_med_tok = int(round(float(arm_summaries["arm1_vanilla"]["total_tokens_stats"]["median"])))
    tok_ratio_str = f"{arm4_med_tok / arm1_med_tok:.2f}"

    specs: list[tuple[str, re.Pattern[str]]] = [
        (f"N = {n_proj} canonical projects", re.compile(rf"\bN\s*=\s*{n_proj}\b")),
        (
            f"{active_months} active dialogue months",
            re.compile(rf"(?:\b{active_months}\b[^.\n]{{0,35}}months|{active_months}\s*个?(?:活跃)?(?:对话)?月)", re.IGNORECASE),
        ),
        (f"{total_gib} GiB corpus size", re.compile(rf"\b{re.escape(total_gib)}[\s~]*GiB\b")),
        (f"{total_tools} parsed tool calls", re.compile(rf"\b{re.escape(total_tools)}\b")),
        (f"Codex {codex_b} deduplicated tokens", re.compile(rf"\b{re.escape(codex_b)}\b")),
        (f"Codex {codex_cmds} finished shell commands", re.compile(rf"\b{re.escape(codex_cmds)}\b")),
        (
            f"I1 {i1_rr_str}x shadow-turn escalation",
            re.compile(rf"\b{re.escape(i1_rr_str)}\s*(?:x|\$\\times\$|\\times)\b"),
        ),
        (f"I1 {i1_dirty} dirty Git entries", re.compile(rf"\b{re.escape(i1_dirty)}\b")),
        (f"I3a +{i3a_pp_str} pp vigilance decay", re.compile(rf"\+{re.escape(i3a_pp_str)}")),
        (f"I4 Cliff's delta {i4_delta_str}", re.compile(rf"{re.escape(i4_delta_str)}")),
        (f"I5 {i5_assertions} source-grep pseudo-assertions", re.compile(rf"\b{i5_assertions}\b")),
        (f"I5 {i5_coedit_pct}% bug-fix test co-edit rate", re.compile(rf"{re.escape(i5_coedit_pct)}\\?%")),
        (f"I6 {i6_interrogations} Socratic interrogations", re.compile(rf"\b{i6_interrogations}\b")),
        (f"I6 Q1 {i6_q1_pct}% surfaced broken invariants", re.compile(rf"{re.escape(i6_q1_pct)}\\?%")),
        (f"Tier-2 {t2_total} manually adjudicated findings", re.compile(rf"\b{t2_total}\b")),
        (
            f"Tier-2 {t2_tp}/{t2_total} TPs, {t2_hard_prec}% hard precision, {t2_lift}% recall lift",
            re.compile(
                rf"(?=.*{t2_tp}(?:\\allowbreak\{{\}})?/{t2_total})(?=.*{re.escape(t2_hard_prec)}\\?%)(?=.*{re.escape(t2_lift)}\\?%)",
                re.S,
            ),
        ),
        (f"Tier-3 {t3_cells} authentic ablation cells", re.compile(rf"\b{t3_cells}\b")),
        (
            f"Tier-3 v2 {tok_ratio_str}x token ratio ({arm4_med_tok:,} vs {arm1_med_tok:,})",
            re.compile(
                rf"(?=.*{re.escape(tok_ratio_str)}\s*(?:x|\$\\times\$|\\times))(?=.*\b{re.escape(f'{arm4_med_tok:,}')}\b)(?=.*\b{re.escape(f'{arm1_med_tok:,}')}\b)",
                re.S,
            ),
        ),
    ]
    for frac in distinct_arm_fractions:
        num_s, den_s = frac.split("/")
        specs.append(
            (
                f"Tier-3 v2 per-arm T_hid {frac}",
                re.compile(rf"\b{re.escape(num_s)}(?:\\allowbreak\{{\}})?/{re.escape(den_s)}\b"),
            )
        )
    return specs


class ReleaseGateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not UNIFIED_SUMMARY_PATH.is_file():
            raise AssertionError(f"Missing required single-source-of-truth JSON: {UNIFIED_SUMMARY_PATH}")
        cls.summary = json.loads(UNIFIED_SUMMARY_PATH.read_text(encoding="utf-8"))
        cls.sensitive_tokens = extract_sensitive_env_tokens()

    def test_all_pdfs_have_100pct_embedded_fonts_and_anonymous_metadata(self) -> None:
        """Every PDF under `paper/latex/` and `paper/figures/` must embed 100% of its fonts."""
        required_pdfs = [
            LATEX_DIR / "main_en.pdf",
            LATEX_DIR / "main_zh.pdf",
            *(FIGURES_DIR / fig for fig in REQUIRED_FIGURES),
        ]
        for req in required_pdfs:
            self.assertTrue(req.is_file(), f"Missing required publication PDF artifact: {req.relative_to(REPO_ROOT)}")
            self.assertGreater(req.stat().st_size, 10_000, f"Suspiciously small PDF: {req.relative_to(REPO_ROOT)}")

        discovered_pdfs = sorted({*LATEX_DIR.glob("*.pdf"), *FIGURES_DIR.glob("*.pdf")})
        self.assertGreaterEqual(len(discovered_pdfs), 9)

        errors: list[str] = []
        for pdf_path in discovered_pdfs:
            rel = pdf_path.relative_to(REPO_ROOT).as_posix()
            try:
                audit_pdf_embedded_fonts(pdf_path)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{rel}: {exc}")

        # Verify PDF `/Author` & `<dc:creator>` XMP metadata matches active mode (`\anonymoustrue` vs `\anonymousfalse`)
        for main_pdf, main_tex in (
            (LATEX_DIR / "main_en.pdf", LATEX_DIR / "main_en.tex"),
            (LATEX_DIR / "main_zh.pdf", LATEX_DIR / "main_zh.tex"),
        ):
            rel = main_pdf.relative_to(REPO_ROOT).as_posix()
            expect_anon = is_tex_anonymous_mode(main_tex.read_text(encoding="utf-8"))
            objs, streams = parse_pdf_objects_and_streams(main_pdf.read_bytes())
            author_values: list[str] = []
            for body in objs.values():
                if b"/Author" in body:
                    m_lit = re.search(rb"/Author\s*\(((?:\\.|[^\\()])*)\)", body)
                    m_hex = re.search(rb"/Author\s*<([0-9A-Fa-f]+)>", body)
                    if m_lit:
                        author_values.append(_decode_pdf_literal_string(m_lit.group(1)))
                    elif m_hex:
                        hb = bytes.fromhex(m_hex.group(1).decode("ascii"))
                        author_values.append(
                            hb[2:].decode("utf-16-be", errors="replace")
                            if hb.startswith(b"\xfe\xff")
                            else hb.decode("latin-1", errors="replace")
                        )
            for _dbytes, dec in streams.values():
                if b"dc:creator" in dec:
                    xmp_txt = dec.decode("utf-8", errors="replace")
                    for m_dc in re.finditer(r"<dc:creator>(.*?)</dc:creator>", xmp_txt, re.S):
                        for m_li in re.finditer(r"<rdf:li[^>]*>(.*?)</rdf:li>", m_dc.group(1), re.S):
                            author_values.append(m_li.group(1).strip())

            if expect_anon:
                if not author_values or not all("Anonymous Author" in val for val in author_values):
                    errors.append(
                        f"{rel}: missing or non-anonymous PDF author metadata (found={author_values!r})"
                    )
            else:
                joined_authors = " ".join(author_values)
                has_all_authors = all(nm in joined_authors for nm in PUBLISHED_AUTHOR_NAMES_EN)
                each_valid = all(
                    any(nm in val for nm in PUBLISHED_AUTHOR_NAMES_EN) and "Anonymous" not in val
                    for val in author_values
                )
                if not author_values or not has_all_authors or not each_valid:
                    errors.append(
                        f"{rel}: PDF author metadata does not match {PUBLISHED_AUTHOR_NAMES_EN!r} (found={author_values!r})"
                    )

        self.assertEqual(errors, [], "PDF font embedding / metadata failures:\n  " + "\n  ".join(errors))

    def test_tracked_files_and_decompressed_pdfs_pass_privacy_and_redaction_gate(self) -> None:
        """No tracked `.md`/`.tex`/`.json`/`.jsonl`/`.svg`/`.bib` file or PDF text may leak PII or fail `redact_text`."""
        if (REPO_ROOT / ".git").exists():
            proc_tracked = subprocess.run(
                ["git", "--no-optional-locks", "ls-files", "--cached", "--others", "--exclude-standard"],
                cwd=REPO_ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_tracked.returncode, 0, f"git ls-files failed: {proc_tracked.stderr}")
            rel_list = [p for p in proc_tracked.stdout.splitlines() if p.strip()]
        else:
            from pipeline.build_replication_bundle import discover_public_files

            rel_list = discover_public_files(REPO_ROOT)
        tracked_paths = [REPO_ROOT / p for p in rel_list]
        self.assertGreater(len(tracked_paths), 100, "Unexpectedly few git-tracked files.")

        strict_exts = {".md", ".tex", ".json", ".jsonl", ".svg", ".bib"}
        strict_files: set[Path] = {
            p for p in tracked_paths if p.suffix in strict_exts and p.is_file()
        }
        # Include all release manuscript/LaTeX/doc/corpus files even if newly created and unstaged
        for rel in MANUSCRIPT_AND_DOC_RELPATHS:
            cand = REPO_ROOT / rel
            self.assertTrue(cand.is_file(), f"Missing required release document: {rel}")
            strict_files.add(cand)
        for extra_glob in (
            LATEX_DIR.glob("*.tex"),
            LATEX_DIR.glob("*.bib"),
            LATEX_DIR.glob("*.bbl"),
            (LATEX_DIR / "sections_en").glob("*.tex"),
            (LATEX_DIR / "sections_zh").glob("*.tex"),
            FIGURES_DIR.glob("*.svg"),
            (REPO_ROOT / "paper" / "assets").glob("*.svg"),
            (REPO_ROOT / "corpus" / "cases").glob("*.md"),
            (REPO_ROOT / "corpus" / "index").glob("*.jsonl"),
            (REPO_ROOT / "corpus" / "metrics").glob("*.json"),
        ):
            for p in extra_glob:
                if p.is_file():
                    strict_files.add(p)

        violations: list[str] = []
        for path in sorted(strict_files):
            rel = path.relative_to(REPO_ROOT).as_posix()
            text = path.read_text(encoding="utf-8")
            if _HOME_PREFIX in text:
                violations.append(f"{rel}: contains home directory path")
            if "agy-toc" in text:
                violations.append(f"{rel}: contains internal `agy-toc` marker")
            for tok in self.sensitive_tokens:
                if tok in text:
                    violations.append(f"{rel}: contains real local username/project token (len={len(tok)})")
                    break
            expected = text
            if rel in {
                "paper/manuscript-en.md",
                "paper/manuscript-zh.md",
                "paper/latex/main_en.tex",
                "paper/latex/main_zh.tex",
            }:
                # Allow solely the published byline emails on top-level manuscript headers; any other email fails closed.
                expected = scrub_published_byline_emails(text)
            elif rel.startswith("evals/ablation/"):
                # Tier-3 task fixtures are synthetic by construction and may contain test emails on
                # RFC 2606 reserved documentation domains; tolerate only those, nothing else.
                expected = re.sub(
                    r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)*example\.(?:com|net|org)\b",
                    "<REDACTED_EMAIL>",
                    text,
                    flags=re.IGNORECASE,
                )
            if redact_text(text) != expected:
                violations.append(f"{rel}: fails `redact_text` idempotence")

        # Also check all non-gitignored untracked files for home paths or real local usernames/project names
        for rel_s in rel_list:
            p = REPO_ROOT / rel_s
            if p.suffix in strict_exts and p.is_file() and p not in strict_files:
                text = p.read_text(encoding="utf-8")
                if _HOME_PREFIX in text:
                    violations.append(f"{rel_s}: contains home directory path")
                for tok in self.sensitive_tokens:
                    if tok in text:
                        violations.append(f"{rel_s}: contains real local username/project token (len={len(tok)})")
                        break
            elif p.suffix == ".py" and p.is_file():
                py_text = p.read_text(encoding="utf-8")
                for tok in self.sensitive_tokens:
                    if tok in py_text:
                        violations.append(f"{rel_s}: Python source contains real local username/project token (len={len(tok)})")
                        break
                from pipeline.redact import _IDENTIFIER_SLUG_RE, _scrub_hashed_proprietary_token

                if _IDENTIFIER_SLUG_RE.sub(_scrub_hashed_proprietary_token, py_text) != py_text:
                    violations.append(f"{rel_s}: Python source contains unredacted proprietary project/package slug")

        # Check decompressed rendered text & metadata across every PDF under `paper/latex/` and `paper/figures/`
        pdf_paths = sorted({*LATEX_DIR.glob("*.pdf"), *FIGURES_DIR.glob("*.pdf")})
        self.assertGreaterEqual(len(pdf_paths), 9)
        for pdf_path in pdf_paths:
            rel = pdf_path.relative_to(REPO_ROOT).as_posix()
            pdf_text = extract_decompressed_pdf_text(pdf_path)
            self.assertGreater(len(pdf_text.strip()), 200, f"Decompressed PDF text extraction empty on {rel}")
            if _HOME_PREFIX in pdf_text:
                violations.append(f"{rel} (decompressed PDF text): contains home directory path")
            if "agy-toc" in pdf_text:
                violations.append(f"{rel} (decompressed PDF text): contains `agy-toc`")
            for tok in self.sensitive_tokens:
                if tok in pdf_text:
                    violations.append(
                        f"{rel} (decompressed PDF text): contains real local username/project token (len={len(tok)})"
                    )
                    break
            expected_pdf = pdf_text
            if rel in {"paper/latex/main_en.pdf", "paper/latex/main_zh.pdf"} and not is_tex_anonymous_mode(
                (LATEX_DIR / ("main_en.tex" if rel.endswith("main_en.pdf") else "main_zh.tex")).read_text(
                    encoding="utf-8"
                )
            ):
                expected_pdf = scrub_published_byline_emails(pdf_text)
            if redact_text(pdf_text) != expected_pdf:
                violations.append(f"{rel} (decompressed PDF text): fails `redact_text` idempotence")

        self.assertEqual(
            violations,
            [],
            "Privacy / redaction gate violations:\n  " + "\n  ".join(violations),
        )

    def test_forbidden_terms_absent_from_manuscripts_and_companion_docs(self) -> None:
        """All manuscripts, LaTeX sections, figure SVGs, and companion docs must contain zero forbidden terms."""
        targets: list[Path] = []
        for rel in MANUSCRIPT_AND_DOC_RELPATHS:
            p = REPO_ROOT / rel
            self.assertTrue(p.is_file(), f"Missing required manuscript/doc: {rel}")
            targets.append(p)
        en_secs = sorted((LATEX_DIR / "sections_en").glob("*.tex"))
        zh_secs = sorted((LATEX_DIR / "sections_zh").glob("*.tex"))
        svgs = sorted(FIGURES_DIR.glob("*.svg"))
        asset_svgs = sorted((REPO_ROOT / "paper" / "assets").glob("*.svg"))
        self.assertGreaterEqual(len(en_secs), 10, "Missing English section `.tex` files.")
        self.assertGreaterEqual(len(zh_secs), 8, "Missing Chinese section `.tex` files.")
        self.assertEqual(len(svgs), 7, "Expected 7 publication SVG figures.")
        self.assertGreaterEqual(len(asset_svgs), 7, "Expected blog asset SVG figures under paper/assets/.")
        targets.extend([*en_secs, *zh_secs, *svgs, *asset_svgs])

        failures: list[str] = []
        for path in targets:
            rel = path.relative_to(REPO_ROOT).as_posix()
            hits = find_forbidden_term_violations(path.read_text(encoding="utf-8"))
            for h in hits:
                failures.append(f"{rel} ({h})")

        self.assertEqual(
            failures,
            [],
            "Forbidden terminology found in manuscripts/docs:\n  " + "\n  ".join(failures),
        )

    def test_headline_number_parity_across_json_and_bilingual_manuscripts(self) -> None:
        """All ~18 headline numbers from `unified_empirical_summary.json` must appear in EN/ZH MD and LaTeX."""
        en_md_path = REPO_ROOT / "paper" / "manuscript-en.md"
        zh_md_path = REPO_ROOT / "paper" / "manuscript-zh.md"
        main_en_path = LATEX_DIR / "main_en.tex"
        main_zh_path = LATEX_DIR / "main_zh.tex"
        for req in (en_md_path, zh_md_path, main_en_path, main_zh_path):
            self.assertTrue(req.is_file(), f"Missing manuscript file: {req.relative_to(REPO_ROOT)}")

        en_secs = sorted((LATEX_DIR / "sections_en").glob("*.tex"))
        zh_secs = sorted((LATEX_DIR / "sections_zh").glob("*.tex"))
        self.assertGreaterEqual(len(en_secs), 10)
        self.assertGreaterEqual(len(zh_secs), 8)

        corpora = {
            "paper/manuscript-en.md": en_md_path.read_text(encoding="utf-8"),
            "paper/manuscript-zh.md": zh_md_path.read_text(encoding="utf-8"),
            "paper/latex/main_en.tex + sections_en/*.tex": "\n".join(
                [main_en_path.read_text(encoding="utf-8"), *(p.read_text(encoding="utf-8") for p in en_secs)]
            ),
            "paper/latex/main_zh.tex + sections_zh/*.tex": "\n".join(
                [main_zh_path.read_text(encoding="utf-8"), *(p.read_text(encoding="utf-8") for p in zh_secs)]
            ),
        }
        self.assertIsNone(
            re.search(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]", corpora["paper/manuscript-en.md"]),
            "CJK character found in paper/manuscript-en.md",
        )
        self.assertIsNone(
            re.search(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]", corpora["paper/latex/main_en.tex + sections_en/*.tex"]),
            "CJK character found in English LaTeX sources",
        )

        specs = build_headline_parity_specs(self.summary)
        self.assertGreaterEqual(len(specs), 18)

        mismatches: list[str] = []
        for target_label, body in corpora.items():
            for metric_label, rx in specs:
                if not rx.search(body):
                    mismatches.append(f"{target_label}: missing headline metric {metric_label!r}")
            for stale in STALE_METRIC_TOKENS:
                if stale in body:
                    mismatches.append(f"{target_label}: contains stale pre-remediation value {stale!r}")

        self.assertEqual(
            mismatches,
            [],
            "Headline number parity mismatches:\n  " + "\n  ".join(mismatches),
        )

    def test_arxiv_bundle_structure_hygiene_and_00readme(self) -> None:
        """`arxiv_submission_en.tar.gz` must exist, match fresh build, include `00README.json`, and have no `\\else` author block."""
        self.assertTrue(
            ARXIV_TARBALL_PATH.is_file(),
            f"Missing arXiv submission bundle: {ARXIV_TARBALL_PATH.relative_to(REPO_ROOT)}",
        )
        self.assertGreater(ARXIV_TARBALL_PATH.stat().st_size, 100_000)

        with tempfile.TemporaryDirectory(prefix="arxiv_fresh_check_") as tmp:
            tmp_dir = Path(tmp)
            staging_dir = tmp_dir / "stage"
            staging_dir.mkdir()
            fresh_tar = tmp_dir / "fresh.tar.gz"
            rel_paths = collect_bundle_files(LATEX_DIR, FIGURES_DIR, staging_dir)
            write_deterministic_tar_gz(staging_dir, rel_paths, fresh_tar)
            committed_sha = hashlib.sha256(ARXIV_TARBALL_PATH.read_bytes()).hexdigest()
            fresh_sha = hashlib.sha256(fresh_tar.read_bytes()).hexdigest()
            self.assertEqual(
                committed_sha,
                fresh_sha,
                "Committed `paper/latex/arxiv_submission_en.tar.gz` is stale vs current `paper/latex/` & `paper/figures/` sources.",
            )

        with tarfile.open(ARXIV_TARBALL_PATH, mode="r:gz") as tf:
            names = tf.getnames()
            self.assertIn("00README.json", names)
            self.assertIn("main_en.tex", names)
            self.assertIn("main_en.bbl", names)
            self.assertIn("references.bib", names)
            for fig in REQUIRED_FIGURES:
                self.assertIn(f"figures/{fig}", names)

            for name in names:
                self.assertFalse(name.startswith("/") or ".." in Path(name).parts, f"Unsafe tar path: {name}")
                self.assertFalse(
                    any(name.endswith(suf) for suf in FORBIDDEN_SUFFIXES),
                    f"Forbidden auxiliary file in tar: {name}",
                )

            readme_obj = json.loads(tf.extractfile("00README.json").read().decode("utf-8"))  # type: ignore[union-attr]
            self.assertEqual(readme_obj, ARXIV_00README)

            anon_mode = is_tex_anonymous_mode((LATEX_DIR / "main_en.tex").read_text(encoding="utf-8"))
            for name in names:
                raw_member = tf.extractfile(name).read()  # type: ignore[union-attr]
                if name.endswith(".pdf"):
                    with tempfile.NamedTemporaryFile(suffix=".pdf") as tmp_pdf:
                        tmp_pdf.write(raw_member)
                        tmp_pdf.flush()
                        audit_pdf_embedded_fonts(Path(tmp_pdf.name))
                else:
                    txt = raw_member.decode("utf-8")
                    self.assertNotIn(_HOME_PREFIX, txt, name)
                    self.assertNotIn("agy-toc", txt, name)
                    self.assertNotIn("paper/reviews/", txt, name)
                    self.assertNotIn("../figures/", txt, name)
                    self.assertIsNone(
                        re.search(r"[\u3000-\u303f\u4e00-\u9fff\uff00-\uffef]", txt),
                        f"CJK character leaked into English arXiv archive member {name}",
                    )
                    if name.endswith(".bib"):
                        self.assertFalse(
                            any(ln.lstrip().startswith("%") for ln in txt.splitlines()),
                            f"Unstripped BibTeX comment line in {name}",
                        )
                    for tok in self.sensitive_tokens:
                        self.assertNotIn(tok, txt, f"Sensitive token leaked in tar member {name}")
                    expected_txt = (
                        scrub_published_byline_emails(txt)
                        if (not anon_mode and name == "main_en.tex")
                        else txt
                    )
                    self.assertEqual(redact_text(txt), expected_txt, f"redact_text not idempotent on tar member {name}")
                    if name.endswith(".tex"):
                        assert_resolved_author_hygiene(txt, name, anonymous=anon_mode)
                        self.assertEqual(find_raw_utf8_dashes_in_code(txt), [], name)
                        for os_font in ("Songti SC", "Noto Serif CJK"):
                            self.assertNotIn(os_font, txt, f"OS-only font {os_font!r} leaked into {name}")
                        if name == "main_en.tex" and not anon_mode:
                            for author_nm in PUBLISHED_AUTHOR_NAMES_EN:
                                self.assertIn(f"\\author{{{author_nm}}}", txt)

    def test_integration_arxiv_bundle_standalone_compilation(self) -> None:
        """Integration gate: extract `arxiv_submission_en.tar.gz` into `/tmp` and compile standalone."""
        self.assertTrue(
            ARXIV_TARBALL_PATH.is_file(),
            f"Missing arXiv submission bundle: {ARXIV_TARBALL_PATH.relative_to(REPO_ROOT)}",
        )
        found = find_tex_compiler()
        if found is None:
            msg = (
                "[RELEASE-GATE INTEGRATION SKIP] Neither `pdflatex` nor `tectonic` found on PATH; "
                "skipping standalone TeX compilation check."
            )
            print(msg, file=sys.stderr)
            self.skipTest(msg)

        with tempfile.TemporaryDirectory(prefix="arxiv_gate_compile_") as tmp_verify:
            out_pdf, compiler_used = verify_standalone_compile(ARXIV_TARBALL_PATH, Path(tmp_verify))
            self.assertIn(compiler_used, {"pdflatex", "tectonic"})
            self.assertTrue(out_pdf.is_file())
            self.assertGreater(out_pdf.stat().st_size, 100_000)

    def test_release_gate_helpers_unit_regressions(self) -> None:
        """Negative-control unit tests verifying gate detectors fail closed on synthetic defects."""
        # 1. Non-anonymous `\else` author block physical removal & detection
        sample_tex = (
            "% !TEX program = pdflatex\n"
            "% Internal author note: remove before camera-ready\n"
            "\\newif\\ifanonymous\n"
            "\\anonymoustrue\n"
            "\\ifanonymous\n"
            "\\author{Anonymous Author(s)}\n"
            "\\else\n"
            "\\author{Real Jane Doe}\n"
            "\\affiliation{\\institution{Secret Lab}}\n"
            "\\fi\n"
            "Rate is 54.05\\%\\ % inline note to strip\n"
        )
        with self.assertRaises(ValueError):
            assert_no_else_author_blocks(sample_tex, "synthetic.tex")

        cleaned = normalize_tex_for_arxiv(sample_tex, source_label="synthetic.tex")
        self.assertNotIn("Real Jane Doe", cleaned)
        self.assertNotIn("Secret Lab", cleaned)
        self.assertNotIn("Internal author note", cleaned)
        self.assertNotIn("inline note to strip", cleaned)
        self.assertIn("54.05\\%\\ %", cleaned)
        self.assertIn("\\author{Anonymous Author(s)}", cleaned)
        assert_no_else_author_blocks(cleaned, "cleaned.tex")

        named = normalize_tex_for_arxiv(
            sample_tex.replace("\\anonymoustrue", "\\anonymousfalse"),
            source_label="synthetic_named.tex",
        )
        self.assertIn("\\author{Real Jane Doe}", named)
        self.assertNotIn("Anonymous Author(s)", named)
        assert_resolved_author_hygiene(named, "named.tex", anonymous=False)

        sample_bib = (
            "% Verified against paper/reviews/bib_verification_ledger.md\n"
            "% [9] Agentless (Upgraded to PACMSE)\n"
            "@article{key2025,\n  title={Clean Entry}\n}\n"
        )
        cleaned_bib = strip_bibtex_comments(sample_bib)
        self.assertNotIn("paper/reviews/", cleaned_bib)
        self.assertNotIn("Upgraded to", cleaned_bib)
        self.assertIn("@article{key2025,", cleaned_bib)

        bad_acmart_aff = (
            "\\documentclass[acmsmall,nonacm]{acmart}\n"
            "\\author{Jane Doe}\n"
            "\\affiliation{\\institution{Acme Corp.}\\country{}}\n"
        )
        with self.assertRaises(ValueError):
            assert_acmart_affiliation_country_and_city(bad_acmart_aff, "bad_aff.tex")

        # 2. Disguised `\else` author block under non-standard `\if...` must fail closed
        disguised = "\\ifcamera\\author{Real Author}\\else\\author{Other Real}\\fi"
        with self.assertRaises(ValueError):
            assert_no_else_author_blocks(disguised, "disguised.tex")

        # 3. Raw UTF-8 en-dash inside `\code{}` must fail closed
        self.assertEqual(find_raw_utf8_dashes_in_code("Clean \\code{Case 01--04} text"), [])
        self.assertEqual(len(find_raw_utf8_dashes_in_code("Bad \\code{Case 01\u201304} text")), 1)
        with self.assertRaises(ValueError):
            normalize_tex_for_arxiv("Bad \\code{2\u20139}", source_label="dash.tex")

        # 4. Forbidden terms vs Necula 1997 operational analogy exemption
        self.assertEqual(
            find_forbidden_term_violations(
                "Trace-Bound Certificates (by operational analogy to proof-carrying code \\cite{necula1997pcc}).\n"
                "27. George C. Necula. 1997. Proof-Carrying Code. In POPL '97."
            ),
            [],
        )
        self.assertGreaterEqual(
            len(find_forbidden_term_violations("SK-01 enforces a proof-carrying witness on outputs.")),
            1,
        )
        self.assertGreaterEqual(
            len(find_forbidden_term_violations("We observe a sharp phase transition and Epistemic Closure.")),
            2,
        )

        # 6. Public replication packager excludes `paper/reviews/`, `.log`, and `raw_staging/` and fails closed on leaks
        from pipeline.build_replication_bundle import audit_public_file, is_excluded_relpath

        self.assertTrue(is_excluded_relpath(".git/"))
        self.assertTrue(is_excluded_relpath(".git/objects/pack/pack-123.pack"))
        self.assertTrue(is_excluded_relpath("./.git/config"))
        self.assertTrue(is_excluded_relpath("paper/reviews/ai_expert_audit_report.md"))
        self.assertTrue(is_excluded_relpath("corpus/raw_staging/local_env_map.json"))
        self.assertTrue(is_excluded_relpath("paper/latex/compile_submit_err.log"))
        self.assertTrue(is_excluded_relpath("dist/zenodo_replication_package_v1.zip"))
        self.assertFalse(is_excluded_relpath(".gitignore"))
        self.assertFalse(is_excluded_relpath(".zenodo.json"))
        self.assertFalse(is_excluded_relpath("README.md"))
        self.assertFalse(is_excluded_relpath("LICENSE"))
        with tempfile.TemporaryDirectory() as tmp_pub:
            bad_doc = Path(tmp_pub) / "leak.md"
            bad_doc.write_text("See `paper/reviews/secret.md`.\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                audit_public_file(bad_doc, "leak.md", set())

        # 5. Unembedded Base-14 PDF font detection (even when `/FontDescriptor` is omitted)
        bad_pdf_raw = (
            b"%PDF-1.4\n"
            b"1 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n"
            b"2 0 obj\n<< /Type /FontDescriptor /FontName /FakeFont >>\nendobj\n"
            b"%%EOF\n"
        )
        with tempfile.NamedTemporaryFile(suffix=".pdf") as tmp_bad_pdf:
            tmp_bad_pdf.write(bad_pdf_raw)
            tmp_bad_pdf.flush()
            with self.assertRaises(RuntimeError):
                audit_pdf_embedded_fonts(Path(tmp_bad_pdf.name))


class PublicUpstreamShaAllowlistTests(unittest.TestCase):
    """The redaction allowlist may contain only pinned SHAs of external public OSS benchmark repos."""

    def test_allowlist_equals_manifest_public_oss_pins_and_private_shas_still_scrubbed(self) -> None:
        sys.path.insert(0, str(REPO_ROOT))
        from pipeline.redact import PUBLIC_UPSTREAM_PINNED_SHAS, redact_text

        pinned: set[str] = set()
        for name in ("tasks_manifest.json", "tasks_manifest_v2.json"):
            manifest = json.loads((REPO_ROOT / "evals" / "ablation" / name).read_text(encoding="utf-8"))
            for repo in manifest.get("repositories", {}).values():
                if repo.get("kind") == "external_public_oss" and repo.get("pinned_commit_sha"):
                    pinned.add(str(repo["pinned_commit_sha"]).lower())
        self.assertTrue(pinned, "No external public OSS pins found in Tier-3 manifests.")
        self.assertEqual(set(PUBLIC_UPSTREAM_PINNED_SHAS), pinned)

        for sha in pinned:
            self.assertEqual(redact_text(f"pinned at {sha}"), f"pinned at {sha}")
            self.assertEqual(redact_text(f"git show {sha}"), f"git show {sha}")
        private_like = "0123456789abcdef0123456789abcdef01234567"
        self.assertNotIn(private_like, redact_text(f"pinned at {private_like}"))
        self.assertNotIn("1a2b3c4d", redact_text("commit 1a2b3c4d fixed it"))


class CaseBracketArithmeticTests(unittest.TestCase):
    """Every `[CASE-....]` list printed next to a `(k/n)` fraction must contain exactly k IDs."""

    def test_case_bracket_lengths_match_adjacent_fractions(self) -> None:
        pat = re.compile(r"\[CASE-(\d{4})((?:,\s*\d{4})*)\][^\[\n]{0,40}?\(\D{0,12}(\d+)/(\d+)\D{0,12}\)")
        files = [REPO_ROOT / "paper" / "manuscript-en.md", REPO_ROOT / "paper" / "manuscript-zh.md"]
        files += sorted((REPO_ROOT / "paper" / "latex").glob("sections_*/*.tex"))
        total = 0
        mismatches: list[str] = []
        for path in files:
            text = path.read_text(encoding="utf-8")
            for m in pat.finditer(text):
                total += 1
                n_ids = 1 + len([x for x in m.group(2).split(",") if x.strip()])
                if n_ids != int(m.group(3)):
                    mismatches.append(f"{path.relative_to(REPO_ROOT).as_posix()}: {m.group(0)[:100]}")
        self.assertGreater(total, 0, "No case-bracket lists found; regex or manuscripts changed.")
        self.assertEqual(mismatches, [], "Case-bracket length != adjacent k:\n  " + "\n  ".join(mismatches))


class PublicDatasetVerificationAndRedactionRegressionTests(unittest.TestCase):
    """Ensure GitHub CLI owner handles scrub cleanly and public microdata recomputes paper statistics."""

    def test_gh_cli_owner_handle_redaction_and_idempotence(self) -> None:
        cmd = "$ gh repo create acme-handle/Meta-G02 --public --source=. --push"
        scrubbed = redact_text(cmd)
        self.assertEqual(scrubbed, "$ gh repo create <gh-owner>/Meta-G02 --public --source=. --push")
        self.assertEqual(redact_text(scrubbed), scrubbed)
        # Public third-party OSS URLs must remain untouched
        oss_url = "https://github.com/jmespath/jmespath.py"
        self.assertEqual(redact_text(oss_url), oss_url)

    def test_public_dataset_statistical_recomputation_and_flat_tsv_export(self) -> None:
        from evals.verify_public_dataset import verify_and_optionally_export

        with tempfile.TemporaryDirectory() as tmp_dir:
            tsv_dir = Path(tmp_dir) / "tsv"
            report = verify_and_optionally_export(REPO_ROOT, export_tsv_dir=tsv_dir)
            self.assertEqual(report["status"], "VERIFIED")
            self.assertEqual(report["table_a2_bh_fdr_m21_verified"], 21)
            self.assertEqual(report["table_a2_significant_q_lt_0_05"], 3)
            self.assertEqual(report["tier3_authentic_cells_verified"], 210)
            self.assertEqual(len(report["exported_tsv_files"]), 8)
            expected_tsv_rows = {
                "n28_canonical_projects.tsv": 28,
                "fix_commit_ledger_n37.tsv": 37,
                "compaction_retention_ledger_n374.tsv": 374,
                "i6_interrogation_ledger_n120.tsv": 120,
                "i4_mechanized_rules_n14.tsv": 14,
                "i4_sequential_blocks_n15.tsv": 15,
                "tier2_field_adjudication_n168.tsv": 168,
                "tier3_ablation_cells_n210.tsv": 210,
            }
            for fname, exp_rows in expected_tsv_rows.items():
                fpath = tsv_dir / fname
                self.assertTrue(fpath.is_file(), f"Missing exported TSV: {fname}")
                lines = [ln for ln in fpath.read_text(encoding="utf-8").splitlines() if ln.strip()]
                self.assertEqual(len(lines) - 1, exp_rows, f"{fname}: expected {exp_rows} data rows")


if __name__ == "__main__":
    unittest.main()

"""Unit tests for deterministic SVG 1.1 + subset-embedded PDF 1.4 publication figure generation."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import struct
import tempfile
import unittest
import xml.etree.ElementTree as ET
import zlib
from pathlib import Path

from pipeline.generate_paper_figures import (
    CANVAS_WIDTH_PT,
    DEFAULT_METRICS_DIR,
    DEFAULT_OUTPUT_DIR,
    FIGURE_STEMS,
    MIN_TEXT_SIZE_PT,
    REPO_ROOT,
    VectorCanvas,
    generate_all_figures,
    load_empirical_bundle,
    main,
)
from pipeline.redact import redact_text

FORBIDDEN_TERMS: tuple[str, ...] = (
    "Single-S01..S23",
    "phase transition",
    "Epistemic Closure",
    "orthogonality",
    "Macro Law",
    "Proof-Carrying",
    "dark matter",
)

UNEMBEDDED_BASE14_NAMES: frozenset[str] = frozenset(
    {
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
    }
)


def _extract_pdf_objects(raw: bytes) -> dict[int, bytes]:
    objs: dict[int, bytes] = {}
    for m in re.finditer(rb"(?m)^(\d+)\s+0\s+obj\n(.*?)\nendobj\n", raw, re.S):
        objs[int(m.group(1))] = m.group(2)
    return objs


class PaperFigureGenerationTests(unittest.TestCase):
    def test_tracked_figures_exist_and_are_non_empty_vector_artifacts(self) -> None:
        self.assertEqual(len(FIGURE_STEMS), 7)
        self.assertIn("fig4_interrogation_and_closure", FIGURE_STEMS)
        self.assertEqual(
            FIGURE_STEMS,
            (
                "fig1_socio_technical_loop",
                "fig2_workspace_accumulation_and_orchestration",
                "fig3_fatigue_and_compaction",
                "fig4_interrogation_and_closure",
                "fig5_rule_crowding_and_chasm",
                "fig6_decidability_carriers",
                "fig7_skill_eval_and_field",
            ),
        )
        for stem in FIGURE_STEMS:
            svg_path = DEFAULT_OUTPUT_DIR / f"{stem}.svg"
            pdf_path = DEFAULT_OUTPUT_DIR / f"{stem}.pdf"
            self.assertTrue(svg_path.is_file(), f"Missing SVG figure: {svg_path}")
            self.assertTrue(pdf_path.is_file(), f"Missing PDF figure: {pdf_path}")
            self.assertGreater(svg_path.stat().st_size, 5_000)
            self.assertGreater(pdf_path.stat().st_size, 20_000)

    def test_svg_xml_validity_zero_raster_images_min_8pt_and_no_forbidden_labels(self) -> None:
        for stem in FIGURE_STEMS:
            svg_text = (DEFAULT_OUTPUT_DIR / f"{stem}.svg").read_text(encoding="utf-8")
            for bad in FORBIDDEN_TERMS:
                self.assertNotIn(bad.lower(), svg_text.lower(), f"Forbidden term {bad!r} in {stem}.svg")
            root = ET.fromstring(svg_text)
            self.assertTrue(root.tag.endswith("svg"), f"Unexpected root tag in {stem}.svg: {root.tag}")
            self.assertIn("viewBox", root.attrib)
            vb_parts = [float(v) for v in root.attrib["viewBox"].split()]
            self.assertEqual(len(vb_parts), 4)
            self.assertAlmostEqual(vb_parts[2], CANVAS_WIDTH_PT, places=1)
            self.assertLessEqual(vb_parts[2], 395.8225, f"{stem}.svg wider than TOSEM acmsmall textwidth")
            self.assertLessEqual(vb_parts[3], 520.0, f"{stem}.svg taller than single-page float budget")

            image_nodes = [elem for elem in root.iter() if elem.tag.endswith("image")]
            self.assertEqual(image_nodes, [], f"Raster <image> found inside vector {stem}.svg")
            text_nodes = [elem for elem in root.iter() if elem.tag.endswith("text")]
            self.assertGreaterEqual(len(text_nodes), 30, f"Too few vector text labels in {stem}.svg")
            for tnode in text_nodes:
                fsize = float(tnode.attrib["font-size"])
                self.assertGreaterEqual(
                    fsize,
                    MIN_TEXT_SIZE_PT,
                    f"Sub-8pt SVG font-size ({fsize}pt) on {tnode.text!r} in {stem}.svg",
                )

    def test_pdf_14_xref_100pct_embedded_truetype_subsets_via_zlib_and_min_8pt(self) -> None:
        xref_entry_re = re.compile(rb"^(\d{10}) (\d{5}) ([nf]) \n?$")
        subset_name_re = re.compile(r"^[A-Z]{6}\+[A-Za-z0-9_-]+$")
        for stem in FIGURE_STEMS:
            raw = (DEFAULT_OUTPUT_DIR / f"{stem}.pdf").read_bytes()
            self.assertTrue(raw.startswith(b"%PDF-1.4\n"), f"Invalid PDF 1.4 header in {stem}.pdf")
            self.assertTrue(raw.endswith(b"%%EOF\n"), f"Missing %%EOF trailer in {stem}.pdf")
            self.assertIn(b"/MediaBox [0 0 388.00 ", raw)
            self.assertNotIn(b"/Subtype /Image", raw, f"Raster image object found in {stem}.pdf")
            self.assertNotIn(b"/Subtype /Type1", raw, f"Unembedded Type-1 font found in {stem}.pdf")

            # Verify startxref pointer and every active xref byte offset
            startxref_idx = raw.rfind(b"startxref\n")
            self.assertGreater(startxref_idx, 0)
            tail_lines = raw[startxref_idx:].splitlines()
            xref_offset = int(tail_lines[1].decode("ascii"))
            self.assertEqual(raw[xref_offset : xref_offset + 5], b"xref\n")

            xref_lines = raw[xref_offset:].splitlines()
            header_parts = xref_lines[1].decode("ascii").split()
            self.assertEqual(header_parts[0], "0")
            obj_count = int(header_parts[1])
            for obj_id in range(1, obj_count):
                line = xref_lines[2 + obj_id]
                m = xref_entry_re.match(line)
                self.assertIsNotNone(m, f"Malformed xref row in {stem}.pdf: {line!r}")
                assert m is not None
                byte_off = int(m.group(1))
                expected_prefix = f"{obj_id} 0 obj\n".encode("ascii")
                self.assertEqual(
                    raw[byte_off : byte_off + len(expected_prefix)],
                    expected_prefix,
                    f"Broken xref offset for object {obj_id} in {stem}.pdf",
                )

            # Parse every PDF object, decompress streams with zlib, and verify 100% font subset embedding
            objs = _extract_pdf_objects(raw)
            font_objs = [body for body in objs.values() if re.search(rb"/Type\s*/Font\b", body)]
            desc_objs = {oid: body for oid, body in objs.items() if re.search(rb"/Type\s*/FontDescriptor\b", body)}
            self.assertGreaterEqual(len(font_objs), 2, f"Expected embedded fonts in {stem}.pdf")
            self.assertEqual(len(font_objs), len(desc_objs), f"Font vs FontDescriptor count mismatch in {stem}.pdf")

            for fbody in font_objs:
                self.assertIn(b"/Subtype /TrueType", fbody, stem)
                m_bf = re.search(rb"/BaseFont\s*/([A-Za-z0-9+_-]+)", fbody)
                self.assertIsNotNone(m_bf, f"Missing /BaseFont in {stem}.pdf")
                assert m_bf is not None
                bf_name = m_bf.group(1).decode("ascii")
                self.assertNotIn(bf_name, UNEMBEDDED_BASE14_NAMES, f"Unembedded Base-14 font {bf_name} in {stem}.pdf")
                self.assertRegex(bf_name, subset_name_re, f"Non-subset BaseFont {bf_name} in {stem}.pdf")

                m_fd = re.search(rb"/FontDescriptor\s+(\d+)\s+0\s+R", fbody)
                self.assertIsNotNone(m_fd, f"Missing /FontDescriptor ref on {bf_name} in {stem}.pdf")
                assert m_fd is not None
                fd_id = int(m_fd.group(1))
                self.assertIn(fd_id, desc_objs, f"Dangling /FontDescriptor {fd_id} in {stem}.pdf")
                fd_body = desc_objs[fd_id]

                m_ff = re.search(rb"/FontFile([23]?)\s+(\d+)\s+0\s+R", fd_body)
                self.assertIsNotNone(m_ff, f"FontDescriptor {fd_id} missing /FontFile* in {stem}.pdf")
                assert m_ff is not None
                ff_id = int(m_ff.group(2))
                self.assertIn(ff_id, objs, f"Dangling /FontFile2 {ff_id} in {stem}.pdf")
                ff_obj = objs[ff_id]
                self.assertIn(b"/Filter /FlateDecode", ff_obj, stem)
                m_len1 = re.search(rb"/Length1\s+(\d+)", ff_obj)
                self.assertIsNotNone(m_len1, stem)
                assert m_len1 is not None
                expected_ttf_len = int(m_len1.group(1))

                m_stream = re.search(rb"stream\n(.*)\nendstream$", ff_obj, re.S)
                self.assertIsNotNone(m_stream, f"Malformed FontFile2 stream in {stem}.pdf")
                assert m_stream is not None
                ttf_bytes = zlib.decompress(m_stream.group(1))
                self.assertEqual(len(ttf_bytes), expected_ttf_len, f"Length1 mismatch in {stem}.pdf")
                scaler, num_tables = struct.unpack(">IH", ttf_bytes[:6])
                self.assertEqual(scaler, 0x00010000, f"Invalid TrueType sfnt scaler in {stem}.pdf")
                tags = {
                    ttf_bytes[12 + i * 16 : 16 + i * 16].decode("latin-1")
                    for i in range(num_tables)
                }
                for req_tbl in ("head", "hhea", "maxp", "cmap", "hmtx", "loca", "glyf", "name", "post"):
                    self.assertIn(req_tbl, tags, f"Embedded subset missing {req_tbl!r} table in {stem}.pdf")

            # Verify every rendered PDF font size operator `/F* <size> Tf` is >= 8.0 pt
            tf_sizes = [float(s) for s in re.findall(rb"/F\d+\s+([0-9]+(?:\.[0-9]+)?)\s+Tf", raw)]
            self.assertGreaterEqual(len(tf_sizes), 30, f"Too few PDF text operators in {stem}.pdf")
            for sz in tf_sizes:
                self.assertGreaterEqual(sz, MIN_TEXT_SIZE_PT, f"Sub-8pt PDF text ({sz}pt) in {stem}.pdf")

    def test_committed_figures_equal_fresh_generation_and_zero_layout_collisions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp1, tempfile.TemporaryDirectory() as tmp2:
            dir1 = Path(tmp1)
            dir2 = Path(tmp2)
            m1 = generate_all_figures(metrics_dir=DEFAULT_METRICS_DIR, output_dir=dir1, strict_layout=True)
            m2 = generate_all_figures(metrics_dir=DEFAULT_METRICS_DIR, output_dir=dir2, strict_layout=True)

            for stem in FIGURE_STEMS:
                self.assertEqual(m1[stem]["layout_issues"], [])
                self.assertEqual(m2[stem]["layout_issues"], [])
                for ext in ("svg", "pdf"):
                    h_fresh1 = hashlib.sha256((dir1 / f"{stem}.{ext}").read_bytes()).hexdigest()
                    h_fresh2 = hashlib.sha256((dir2 / f"{stem}.{ext}").read_bytes()).hexdigest()
                    h_committed = hashlib.sha256((DEFAULT_OUTPUT_DIR / f"{stem}.{ext}").read_bytes()).hexdigest()
                    self.assertEqual(h_fresh1, h_fresh2, f"Non-deterministic {ext.upper()} output for {stem}")
                    self.assertEqual(
                        h_committed,
                        h_fresh1,
                        f"Committed paper/figures/{stem}.{ext} is stale vs unified_empirical_summary.json",
                    )

    def test_dynamic_json_provenance_drives_rendered_values(self) -> None:
        """Mutating unified_empirical_summary.json must dynamically update rendered SVG and PDF text."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            metrics_copy = base / "metrics"
            out_dir = base / "out"
            metrics_copy.mkdir(parents=True)
            shutil.copy2(
                DEFAULT_METRICS_DIR / "unified_empirical_summary.json",
                metrics_copy / "unified_empirical_summary.json",
            )

            unified_path = metrics_copy / "unified_empirical_summary.json"
            data = json.loads(unified_path.read_text(encoding="utf-8"))
            data["corpus_overview"]["files_total"] = 98765
            data["unique_insights"]["insight_1_sub_commit_dark_matter"]["surviving_commits"][
                "agent_era_non_merge_dev_commits"
            ] = 4321
            data["unique_insights"]["insight_5_source_grep_verification_theater"][
                "pseudo_assertions_total"
            ] = 777
            i6_blk = data["unique_insights"]["insight_6_premature_stopping_and_interrogation_tax"]
            i6_blk["corpus_totals"]["interrogation_turns_total"] = 912
            i6_blk["corpus_totals"]["bridged_episodes_total"] = 611
            i6_blk["review_topology_convergence"]["round_1_primary_comparison"][
                "verified_zero_edit_readonly_subagent"
            ]["post_round1_non_recurrence_rate_pct"] = 93.4
            data["tier3_v2_frozen"]["arm_summaries"]["arm4_enforced_cold_verifier"]["t_hid_passed"] = 13
            unified_path.write_text(json.dumps(data), encoding="utf-8")

            rc = main(["--metrics-dir", str(metrics_copy), "--output-dir", str(out_dir)])
            self.assertEqual(rc, 0)

            fig1_svg = (out_dir / "fig1_socio_technical_loop.svg").read_text(encoding="utf-8")
            fig1_pdf = (out_dir / "fig1_socio_technical_loop.pdf").read_bytes().decode("latin-1")
            self.assertIn("98,765 Trace Files", fig1_svg)
            self.assertIn("98,765 Trace Files", fig1_pdf)

            fig2_svg = (out_dir / "fig2_workspace_accumulation_and_orchestration.svg").read_text(encoding="utf-8")
            self.assertIn("4,321 (1.0x base)", fig2_svg)

            fig7_svg = (out_dir / "fig7_skill_eval_and_field.svg").read_text(encoding="utf-8")
            self.assertIn("777 source-grep pseudo-assertions", fig7_svg)
            self.assertIn("13/15", fig7_svg)

            fig4_svg = (out_dir / "fig4_interrogation_and_closure.svg").read_text(encoding="utf-8")
            fig4_pdf = (out_dir / "fig4_interrogation_and_closure.pdf").read_bytes().decode("latin-1")
            self.assertIn("n=912 turns / 611 chains", fig4_svg)
            self.assertIn("93.4%", fig4_pdf)

    def test_empirical_key_numbers_match_corpus_summary_across_all_7_figures(self) -> None:
        bundle = load_empirical_bundle(DEFAULT_METRICS_DIR)
        u = bundle["unified"]

        # Fig 1: N=28 canonical cohort, 15 active months, 14 Failure + 4 Control phenomena, Phase I/II/III
        fig1_svg = (DEFAULT_OUTPUT_DIR / "fig1_socio_technical_loop.svg").read_text(encoding="utf-8")
        self.assertIn("PHASE I", fig1_svg)
        self.assertIn("N=28 Canonical Projects", fig1_svg)
        self.assertIn("4 Mixed + 24 Single", fig1_svg)
        self.assertIn("15 Active Months", fig1_svg)
        self.assertIn("14 Failure + 4 Control Phenomena", fig1_svg)
        self.assertIn("85.3% Non-Overlap TP", fig1_svg)
        self.assertNotIn("Single-S01..S23", fig1_svg)

        # Fig 2: I1 & Codex 71.04B deduplicated tokens (21.6x rollout / 26.4x SQLite root)
        fig2_svg = (DEFAULT_OUTPUT_DIR / "fig2_workspace_accumulation_and_orchestration.svg").read_text(encoding="utf-8")
        self.assertIn("84,089", fig2_svg)
        self.assertIn("34,301", fig2_svg)
        self.assertIn("79.63% (14,001/17,582)", fig2_svg)
        self.assertIn("1,796", fig2_svg)
        self.assertNotIn("2,037", fig2_svg)
        self.assertIn("71.04B", fig2_svg)
        self.assertIn("58.27B", fig2_svg)
        self.assertIn("21.6x", fig2_svg)
        self.assertIn("26.4x", fig2_svg)
        self.assertIn("94.03% (1181/1256)", fig2_svg)
        self.assertIn("96.20%", fig2_svg)
        self.assertIn("n=377", fig2_svg)

        # Fig 3: I3a exact paired permutation p-values & I3b with session-equal 67.29%
        i3 = u["unique_insights"]["insight_3_supervisory_fatigue_and_compaction"]
        ge20_b = i3["claude_code_within_session_ge20"]["buckets"]
        fig3_svg = (DEFAULT_OUTPUT_DIR / "fig3_fatigue_and_compaction.svg").read_text(encoding="utf-8")
        self.assertIn(f"{ge20_b['turns_1_to_3']['bare_nudge_share_mean'] * 100:.2f}%", fig3_svg)
        self.assertIn(f"{ge20_b['turns_21_plus']['bare_nudge_share_mean'] * 100:.2f}%", fig3_svg)
        self.assertIn(f"{ge20_b['turns_21_plus']['mean_of_session_mean_chars']:.2f}", fig3_svg)
        self.assertIn("p=0.00125", fig3_svg)
        self.assertIn("p=0.00025", fig3_svg)
        self.assertIn("67.29%", fig3_svg)
        self.assertIn("52.94%", fig3_svg)
        self.assertIn("(46/61 | 27/51)", fig3_svg)

        # Fig 4 (renumbered from old Fig 7): I6 658 turns / 455 chains, 4-quadrant (n=120), de-confounded R/O subagent null
        fig4_svg = (DEFAULT_OUTPUT_DIR / "fig4_interrogation_and_closure.svg").read_text(encoding="utf-8")
        for tok4 in (
            "n=658 turns / 455 chains",
            "Q1 Surfaced Broken Inv.",
            "65.8% (79/120)",
            "19.2% (23/120)",
            "10.8% (13/120)",
            "4.2% (5/120)",
            "40.5% (17/42)",
            "42.8% (184/430)",
            "14.8% (4/27)",
            "3.8% (23/604)",
            "85.5% (277/324)",
            "83.3% (10/12)",
            "Parent-Framed R/O Sub",
            "p=0.9095",
        ):
            self.assertIn(tok4, fig4_svg)

        # Fig 5 (renumbered from old Fig 4): I4 Meta-G01 & 6.16x rule-cluster equal-weighted gap (zero "Prose gates")
        fig5_svg = (DEFAULT_OUTPUT_DIR / "fig5_rule_crowding_and_chasm.svg").read_text(encoding="utf-8")
        self.assertIn("Meta-G01", fig5_svg)
        self.assertIn("Stateless Artifact Scripts", fig5_svg)
        self.assertIn("Trace-Erased Provenance", fig5_svg)
        self.assertNotIn("Prose gates", fig5_svg)
        self.assertIn("6.16x", fig5_svg)
        self.assertIn("0.41", fig5_svg)
        self.assertIn("2.50", fig5_svg)
        self.assertIn("-64.5%", fig5_svg)
        self.assertIn("p=0.0017", fig5_svg)

        # Fig 6 (renumbered from old Fig 5): Observability-Precision Spectrum & script LOCs + Tier-2 Hard/Advisory precisions
        fig6_svg = (DEFAULT_OUTPUT_DIR / "fig6_decidability_carriers.svg").read_text(encoding="utf-8")
        fp = u["portable_hybrid_skills"]["footprint"]["per_skill"]
        self.assertIn(f"SK-07 ({fp['SK-07']['script_loc']} LOC)", fig6_svg)
        self.assertIn(f"SK-01, {fp['SK-01']['script_loc']} LOC", fig6_svg)
        self.assertIn("79.2% (61/77)", fig6_svg)
        self.assertIn("60.4%, 55/91", fig6_svg)

        # Fig 7 (renumbered from old Fig 6): Tier-1/Tier-2 vs Ruff 0.17.6 + Tier-3 5-arm Regime I null
        fig7_svg = (DEFAULT_OUTPUT_DIR / "fig7_skill_eval_and_field.svg").read_text(encoding="utf-8")
        for tok7 in (
            "79.2% (61/77)",
            "60.4% (55/91)",
            "69.0% (116/168)",
            "Non-Overlap TP vs Ruff",
            "85.3% (99/116)",
            "222 source-grep pseudo-assertions",
            "Regime I: Single-Session Clean Ceiling",
            "14/15",
            "15/15",
            "75.2K",
            "120.5K",
            "103.4K",
            "p_Holm=1.00",
            "0/15 tasks, 0/19 cold rej.",
            "AST-evasion rewrites 4/4 -&gt; 0/4",
        ):
            self.assertIn(tok7, fig7_svg)

    def test_layout_collision_detector_flags_overlaps_bounds_and_sub_8pt(self) -> None:
        c = VectorCanvas(200, 100)
        c.text(50, 50, "Overlapping Label Alpha", size=10.0)
        c.text(52, 50, "Overlapping Label Beta", size=10.0)
        c.text(180, 50, "Label Extending Past Right Margin", size=10.0)
        issues = c.check_layout_integrity()
        self.assertTrue(any("Text overlap" in msg for msg in issues))
        self.assertTrue(any("Out-of-bounds" in msg for msg in issues))
        with self.assertRaises(ValueError):
            c.text(20, 20, "Too Small", size=7.5)

    def test_zero_privacy_or_real_project_name_leaks(self) -> None:
        """All figure generator code, tests, SVGs, and PDFs must be invariant under redact_text()."""
        targets = [
            REPO_ROOT / "pipeline" / "generate_paper_figures.py",
            REPO_ROOT / "tests" / "test_paper_figures.py",
        ]
        for stem in FIGURE_STEMS:
            targets.append(DEFAULT_OUTPUT_DIR / f"{stem}.svg")
            targets.append(DEFAULT_OUTPUT_DIR / f"{stem}.pdf")

        for path in targets:
            if path.suffix == ".pdf":
                content = path.read_bytes().decode("latin-1")
            else:
                content = path.read_text(encoding="utf-8")
            scrubbed = redact_text(content, scrub_issue_refs=False)
            self.assertEqual(
                scrubbed,
                content,
                f"Privacy or unredacted project/volume token detected in {path.relative_to(REPO_ROOT)}",
            )


if __name__ == "__main__":
    unittest.main()

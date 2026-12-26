"""Unit tests for the P3-A Two-Author Blind Human-IRR Coding Kit (`evals/human_irr/`)."""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from evals.human_irr.build_blind_irr_kit import (
    ALLOWED_LABELS,
    FORBIDDEN_LEAK_KEYS,
    build_blind_sample,
    write_blind_kit,
)
from evals.human_irr.compute_human_irr import compute_cohens_kappa, evaluate_human_irr
from pipeline.redact import redact_text


class HumanIrrBlindKitTests(unittest.TestCase):
    def test_deterministic_sample_zero_verdict_leak_and_redaction_idempotence(self) -> None:
        s1 = build_blind_sample(seed=20261213)
        s2 = build_blind_sample(seed=20261213)
        self.assertEqual(s1, s2)
        self.assertEqual(len(s1), 180)

        by_c: dict[str, int] = {}
        for row in s1:
            by_c[row["construct"]] = by_c.get(row["construct"], 0) + 1
            for bad_key in FORBIDDEN_LEAK_KEYS:
                self.assertNotIn(bad_key, row)
            ctx = row["blinded_structural_context"]
            self.assertNotIn("verbal_defect_only=", ctx)
            self.assertNotIn("LLM-drafted", ctx)
            self.assertEqual(redact_text(ctx), ctx)

        self.assertEqual(
            by_c,
            {
                "C1_fix_commit": 37,
                "C2_compaction_retention": 40,
                "C3_i6_interrogation": 50,
                "C4_tier2_alert": 53,
            },
        )

    def test_write_kit_fail_closed_blank_rejection_and_kappa_ac1_scoring(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            meta = write_blind_kit(tdir, seed=20261213)
            self.assertEqual(meta["total_items"], 180)

            r1_p = Path(meta["rater1_sheet"])
            r2_p = Path(meta["rater2_sheet"])
            m_p = Path(meta["manifest_path"])

            # Blank sheets must fail closed when allow_partial=False
            with self.assertRaises(ValueError):
                evaluate_human_irr(r1_p, r2_p, manifest_path=m_p, allow_partial=False)

            # Populate valid synthetic labels with controlled disagreements and verify exact scoring
            with r1_p.open("r", encoding="utf-8") as f1:
                rows1 = list(csv.DictReader(f1, delimiter="\t"))
            with r2_p.open("r", encoding="utf-8") as f2:
                rows2 = list(csv.DictReader(f2, delimiter="\t"))
            fieldnames = list(rows1[0].keys())

            for idx, (a, b) in enumerate(zip(rows1, rows2)):
                allowed = ALLOWED_LABELS[a["construct"]]
                a["human_label"] = allowed[idx % len(allowed)]
                b["human_label"] = allowed[(idx + (1 if idx % 10 == 0 else 0)) % len(allowed)]

            with r1_p.open("w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=fieldnames, delimiter="\t", lineterminator="\n")
                w.writeheader()
                w.writerows(rows1)
            with r2_p.open("w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=fieldnames, delimiter="\t", lineterminator="\n")
                w.writeheader()
                w.writerows(rows2)

            arb_p = tdir / "arb.tsv"
            res = evaluate_human_irr(r1_p, r2_p, manifest_path=m_p, arbitration_out=arb_p)
            self.assertEqual(res["items_scored_total"], 180)
            self.assertEqual(res["disagreements_count"], 18)
            self.assertAlmostEqual(res["overall_exact_agreement"], 0.9, places=4)
            self.assertTrue(arb_p.is_file())

            # Substring / invalid enum must fail closed
            rows2[0]["human_label"] = "not_" + rows2[0]["human_label"]
            with r2_p.open("w", encoding="utf-8", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=fieldnames, delimiter="\t", lineterminator="\n")
                w.writeheader()
                w.writerows(rows2)
            with self.assertRaises(ValueError):
                evaluate_human_irr(r1_p, r2_p, manifest_path=m_p)

    def test_cohens_kappa_and_gwets_ac1_paradox_resistance(self) -> None:
        # High-prevalence agreement (19 TP/TP, 1 TP/FP) where Gwet's AC1 resists prevalence collapse
        pairs = [("true_positive", "true_positive")] * 19 + [("true_positive", "false_positive")]
        stats = compute_cohens_kappa(pairs, ("true_positive", "false_positive"))
        self.assertEqual(stats["observed_agreement"], 0.95)
        self.assertGreater(stats["gwets_ac1"], 0.90)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Compute two-author Human Inter-Rater Reliability (Cohen's kappa, Gwet's AC1, weighted kappa)
and calibrate LLM-drafted ledger labels against human consensus (`P3-A`).

Strictly enforces exact enum label validation (`label in ALLOWED_LABELS[construct]`, never substring `in`)
and fails closed (`exit=2`) on missing or invalid labels unless `--allow-partial` is specified.
"""

from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals.human_irr.build_blind_irr_kit import ALLOWED_LABELS, DEFAULT_OUT_DIR, INDEX_DIR  # noqa: E402


def wilson_ci95(k: int, n: int) -> list[float]:
    if n <= 0:
        return [0.0, 0.0]
    z = 1.959963984540054
    phat = k / float(n)
    denom = 1.0 + (z * z) / n
    center = (phat + (z * z) / (2.0 * n)) / denom
    half = (z * math.sqrt((phat * (1.0 - phat) + (z * z) / (4.0 * n)) / n)) / denom
    return [round(max(0.0, center - half), 4), round(min(1.0, center + half), 4)]


def compute_cohens_kappa(
    pairs: list[tuple[str, str]],
    categories: tuple[str, ...],
    weights: list[float] | None = None,
) -> dict[str, Any]:
    """Compute unweighted (or stratum-weighted) Cohen's kappa and Gwet's AC1."""
    if not pairs:
        return {
            "n": 0,
            "observed_agreement": 0.0,
            "expected_agreement_cohen": 0.0,
            "cohens_kappa": 0.0,
            "gwets_ac1": 0.0,
        }

    cat_set = set(categories)
    w_vec = weights if weights is not None else [1.0] * len(pairs)
    total_w = sum(w_vec)
    if total_w <= 0:
        raise ValueError("Total sample weight must be positive")

    agree_w = 0.0
    p1: dict[str, float] = {c: 0.0 for c in categories}
    p2: dict[str, float] = {c: 0.0 for c in categories}

    for (l1, l2), w in zip(pairs, w_vec):
        if l1 not in cat_set or l2 not in cat_set:
            raise ValueError(f"Label out of allowed set {categories}: {(l1, l2)}")
        if l1 == l2:
            agree_w += w
        p1[l1] += w / total_w
        p2[l2] += w / total_w

    po = agree_w / total_w
    pe_cohen = sum(p1[c] * p2[c] for c in categories)
    if abs(1.0 - pe_cohen) < 1e-12:
        kappa = 1.0 if abs(1.0 - po) < 1e-12 else 0.0
    else:
        kappa = (po - pe_cohen) / (1.0 - pe_cohen)

    q_cats = len(categories)
    if q_cats <= 1:
        ac1 = 1.0
    else:
        pi_bar = {c: 0.5 * (p1[c] + p2[c]) for c in categories}
        pe_gwet = sum(pi_bar[c] * (1.0 - pi_bar[c]) for c in categories) / float(q_cats - 1)
        ac1 = 1.0 if abs(1.0 - pe_gwet) < 1e-12 else (po - pe_gwet) / (1.0 - pe_gwet)

    exact_k = sum(1 for l1, l2 in pairs if l1 == l2)
    return {
        "n": len(pairs),
        "agreed_k": exact_k,
        "observed_agreement": round(po, 4),
        "unweighted_agreement_ci95": wilson_ci95(exact_k, len(pairs)),
        "expected_agreement_cohen": round(pe_cohen, 4),
        "cohens_kappa": round(kappa, 4),
        "gwets_ac1": round(ac1, 4),
    }


def _load_llm_ground_map(index_dir: Path = INDEX_DIR) -> dict[str, str]:
    """Load LLM-drafted labels from the 4 committed JSONL ledgers keyed by `C*::uid`."""
    mapping: dict[str, str] = {}

    for ln in (index_dir / "fix_commit_coding_ledger.jsonl").read_text(encoding="utf-8").splitlines():
        if ln.strip():
            r = json.loads(ln)
            mapping[f"C1::{r['commit_code']}"] = str(r["llm_drafted_adjudication"])

    for ln in (index_dir / "compaction_retention_ledger.jsonl").read_text(encoding="utf-8").splitlines():
        if ln.strip():
            r = json.loads(ln)
            val = bool(r["llm_drafted_adjudication"]) and not bool(r.get("polarity_inverted", False))
            mapping[f"C2::{r['row_id']}"] = "retained" if val else "dropped_or_inverted"

    for ln in (index_dir / "i6_interrogation_coding_ledger.jsonl").read_text(encoding="utf-8").splitlines():
        if ln.strip():
            r = json.loads(ln)
            mapping[f"C3::{r['row_id']}"] = str(r["llm_drafted_adjudication"])

    for ln in (index_dir / "field_adjudication_ledger.jsonl").read_text(encoding="utf-8").splitlines():
        if ln.strip():
            r = json.loads(ln)
            mapping[f"C4::{r['finding_uid']}"] = str(r["llm_drafted_verdict"])

    return mapping


def _read_rater_sheet(path: Path) -> dict[str, dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    with path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh, delimiter="\t")
        for row in reader:
            iid = str(row.get("item_id") or "").strip()
            if not iid:
                continue
            if iid in rows:
                raise ValueError(f"Duplicate item_id '{iid}' in {path}")
            rows[iid] = {k: (v or "").strip() for k, v in row.items()}
    return rows


def evaluate_human_irr(
    rater1_path: Path,
    rater2_path: Path,
    *,
    manifest_path: Path = DEFAULT_OUT_DIR / "blind_sample_manifest.jsonl",
    index_dir: Path = INDEX_DIR,
    allow_partial: bool = False,
    arbitration_out: Path | None = None,
) -> dict[str, Any]:
    manifest_rows = [
        json.loads(ln)
        for ln in manifest_path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    r1_map = _read_rater_sheet(rater1_path)
    r2_map = _read_rater_sheet(rater2_path)
    llm_map = _load_llm_ground_map(index_dir=index_dir)

    by_construct_pairs: dict[str, list[tuple[str, str]]] = {c: [] for c in ALLOWED_LABELS}
    by_construct_weights: dict[str, list[float]] = {c: [] for c in ALLOWED_LABELS}
    by_construct_llm_vs_human: dict[str, list[tuple[str, str]]] = {c: [] for c in ALLOWED_LABELS}
    disagreements: list[dict[str, Any]] = []
    missing_items: list[str] = []

    for mrow in manifest_rows:
        iid = mrow["item_id"]
        construct = mrow["construct"]
        allowed = ALLOWED_LABELS[construct]
        allowed_set = set(allowed)

        row1 = r1_map.get(iid)
        row2 = r2_map.get(iid)
        l1 = row1.get("human_label", "") if row1 else ""
        l2 = row2.get("human_label", "") if row2 else ""

        if not l1 or not l2:
            missing_items.append(iid)
            if not allow_partial:
                continue
            continue

        if l1 not in allowed_set:
            raise ValueError(f"Invalid Rater-1 label '{l1}' on {iid}; allowed={allowed}")
        if l2 not in allowed_set:
            raise ValueError(f"Invalid Rater-2 label '{l2}' on {iid}; allowed={allowed}")

        w = float(mrow.get("sampling_weight", 1.0))
        by_construct_pairs[construct].append((l1, l2))
        by_construct_weights[construct].append(w)

        if l1 == l2:
            if iid in llm_map:
                by_construct_llm_vs_human[construct].append((llm_map[iid], l1))
        else:
            disagreements.append(
                {
                    "blind_order": mrow["blind_order"],
                    "item_id": iid,
                    "construct": construct,
                    "canonical_project_id": mrow["canonical_project_id"],
                    "blinded_structural_context": mrow["blinded_structural_context"],
                    "rater1_label": l1,
                    "rater2_label": l2,
                    "arbitrated_consensus_label": "",
                    "arbitration_rationale": "",
                }
            )

    if missing_items and not allow_partial:
        raise ValueError(
            f"{len(missing_items)} item(s) have empty human_label (first 5: {missing_items[:5]}). "
            "Complete both TSV sheets or pass --allow-partial."
        )

    if arbitration_out is not None:
        arbitration_out.parent.mkdir(parents=True, exist_ok=True)
        fields = [
            "blind_order",
            "item_id",
            "construct",
            "canonical_project_id",
            "blinded_structural_context",
            "rater1_label",
            "rater2_label",
            "arbitrated_consensus_label",
            "arbitration_rationale",
        ]
        with arbitration_out.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=fields, delimiter="\t", lineterminator="\n")
            writer.writeheader()
            for d in disagreements:
                writer.writerow(d)

    per_construct_summary: dict[str, Any] = {}
    total_scored = 0
    total_agreed = 0
    total_llm_calibrated = 0
    total_llm_matched = 0

    for construct, allowed in ALLOWED_LABELS.items():
        pairs = by_construct_pairs[construct]
        weights = by_construct_weights[construct]
        unw = compute_cohens_kappa(pairs, allowed)
        wtd = compute_cohens_kappa(pairs, allowed, weights=weights)
        llm_pairs = by_construct_llm_vs_human[construct]
        llm_cal = compute_cohens_kappa(llm_pairs, allowed)

        total_scored += len(pairs)
        total_agreed += sum(1 for a, b in pairs if a == b)
        total_llm_calibrated += len(llm_pairs)
        total_llm_matched += sum(1 for a, b in llm_pairs if a == b)

        per_construct_summary[construct] = {
            "n_scored": len(pairs),
            "unweighted_human_irr": unw,
            "stratum_weighted_human_irr": {
                "observed_agreement": wtd["observed_agreement"],
                "cohens_kappa": wtd["cohens_kappa"],
                "gwets_ac1": wtd["gwets_ac1"],
            },
            "llm_vs_human_consensus": {
                "n_consensus_items": len(llm_pairs),
                "llm_accuracy_vs_human_consensus": llm_cal["observed_agreement"],
                "llm_accuracy_ci95": llm_cal["unweighted_agreement_ci95"] if llm_pairs else [0.0, 0.0],
                "kappa_llm_vs_human": llm_cal["cohens_kappa"],
                "gwets_ac1_llm_vs_human": llm_cal["gwets_ac1"],
            },
        }

    return {
        "schema_version": "human_irr_metrics/v1",
        "manifest_items_total": len(manifest_rows),
        "items_scored_total": total_scored,
        "missing_items_count": len(missing_items),
        "disagreements_count": len(disagreements),
        "overall_exact_agreement": round(total_agreed / float(total_scored), 4) if total_scored else 0.0,
        "overall_exact_agreement_ci95": wilson_ci95(total_agreed, total_scored),
        "overall_llm_vs_human_consensus_accuracy": (
            round(total_llm_matched / float(total_llm_calibrated), 4) if total_llm_calibrated else 0.0
        ),
        "overall_llm_vs_human_consensus_ci95": wilson_ci95(total_llm_matched, total_llm_calibrated),
        "per_construct": per_construct_summary,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rater1", required=True, help="Path to filled rater1_blind_sheet.tsv")
    ap.add_argument("--rater2", required=True, help="Path to filled rater2_blind_sheet.tsv")
    ap.add_argument(
        "--manifest",
        default=str(DEFAULT_OUT_DIR / "blind_sample_manifest.jsonl"),
        help="Path to blind_sample_manifest.jsonl",
    )
    ap.add_argument("--allow-partial", action="store_true", help="Score completed subset when sheets are partially filled")
    ap.add_argument("--output-json", default=None, help="Optional path to write JSON metrics")
    ap.add_argument("--arbitration-out", default=None, help="Optional TSV path for Rater-1 vs Rater-2 disagreements")
    args = ap.parse_args(argv)

    try:
        res = evaluate_human_irr(
            Path(args.rater1),
            Path(args.rater2),
            manifest_path=Path(args.manifest),
            allow_partial=args.allow_partial,
            arbitration_out=Path(args.arbitration_out) if args.arbitration_out else None,
        )
    except (FileNotFoundError, ValueError) as exc:
        print(f"[human-irr] ERROR (exit=2): {exc}", file=sys.stderr)
        return 2

    if args.output_json:
        out_p = Path(args.output_json)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())

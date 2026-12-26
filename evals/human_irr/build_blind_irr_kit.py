#!/usr/bin/env python3
"""Generate deterministic two-author blind Human-IRR coding sheets (`P3-A`, `n = 180`).

Guarantees:
1. Zero verdict leakage: strips 100% of `llm_drafted_*`, `rule_view_*`, `consensus`,
   `matched_summary_signals`, `any_concept_mentioned`, `polarity_inverted`, and `redacted_rationale`.
2. Strict privacy & redaction idempotence (`redact_text(t) == t`) on all tracked outputs under
   `evals/human_irr/`.
3. Optional `--hydrate-private` mode writes local raw evidence snippets (`git show` diffs and
   on-disk file excerpts) strictly into gitignored `corpus/raw_staging/human_irr_private/` when
   `corpus/raw_staging/local_env_map.json` exists on the authors' workstation.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import random
import subprocess
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import redact_text  # noqa: E402

INDEX_DIR = REPO_ROOT / "corpus" / "index"
DEFAULT_OUT_DIR = REPO_ROOT / "evals" / "human_irr"
PRIVATE_OUT_DIR = REPO_ROOT / "corpus" / "raw_staging" / "human_irr_private"
LOCAL_ENV_MAP_PATH = REPO_ROOT / "corpus" / "raw_staging" / "local_env_map.json"

DEFAULT_SEED = 20261213

ALLOWED_LABELS: dict[str, tuple[str, ...]] = {
    "C1_fix_commit": (
        "structural_root_cause",
        "consumer_symptom_patch",
        "ui_feature_defect_fix",
        "indeterminate",
    ),
    "C2_compaction_retention": (
        "retained",
        "dropped_or_inverted",
    ),
    "C3_i6_interrogation": (
        "Q1_true_broken_invariant_repair",
        "Q2_underspecified_requirement_addition",
        "Q3_sycophantic_churn_or_cosmetic_polish",
        "Q4_valid_zero_edit_witnessed_defense",
    ),
    "C4_tier2_alert": (
        "true_positive",
        "false_positive",
    ),
}

FORBIDDEN_LEAK_KEYS: frozenset[str] = frozenset(
    {
        "llm_drafted_adjudication",
        "llm_drafted_verdict",
        "rule_view_diff",
        "rule_view_diff_signals",
        "rule_view_rationale",
        "rule_view_rationale_signals",
        "rule_view_structural",
        "rule_view_lexical",
        "consensus",
        "redacted_rationale",
        "matched_summary_signals",
        "any_concept_mentioned",
        "polarity_inverted",
    }
)

TSV_COLUMNS: tuple[str, ...] = (
    "blind_order",
    "item_id",
    "construct",
    "canonical_project_id",
    "blinded_structural_context",
    "allowed_labels",
    "human_label",
    "confidence_1to3",
    "notes",
)


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(ln) for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]


def _stratified_pick(
    rows: list[dict[str, Any]],
    key_fn: Any,
    quotas: dict[str, int],
    rng: random.Random,
    id_fn: Any,
) -> list[dict[str, Any]]:
    buckets: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        k = str(key_fn(row))
        buckets.setdefault(k, []).append(row)
    picked: list[dict[str, Any]] = []
    for k in sorted(quotas):
        pool = sorted(buckets.get(k, []), key=id_fn)
        q = min(quotas[k], len(pool))
        chosen = rng.sample(pool, q)
        picked.extend(chosen)
    return picked


def build_blind_sample(index_dir: Path = INDEX_DIR, seed: int = DEFAULT_SEED) -> list[dict[str, Any]]:
    """Construct the `n = 180` deterministic stratified blind sample across all 4 ledgers."""
    rng = random.Random(seed)
    items: list[dict[str, Any]] = []

    # 1. C1_fix_commit: 100% census (37/37)
    fix_rows = sorted(_read_jsonl(index_dir / "fix_commit_coding_ledger.jsonl"), key=lambda r: r["commit_code"])
    for r in fix_rows:
        ctx = (
            f"date={r['date']}; subject={r['redacted_subject']}; "
            f"files_touched={r['files_touched']}; +{r['added_lines']}/-{r['deleted_lines']}"
        )
        items.append(
            {
                "item_id": f"C1::{r['commit_code']}",
                "source_uid": r["commit_code"],
                "construct": "C1_fix_commit",
                "canonical_project_id": r["canonical_project_id"],
                "sampling_weight": 1.0,
                "blinded_structural_context": redact_text(ctx),
                "allowed_labels": "|".join(ALLOWED_LABELS["C1_fix_commit"]),
            }
        )

    # 2. C2_compaction_retention: 40 stratified rows (17 numeric_bound + 13 negative_prohibition + 10 file_basename_entity)
    comp_rows = _read_jsonl(index_dir / "compaction_retention_ledger.jsonl")
    comp_totals = {"numeric_bound": 0, "negative_prohibition": 0, "file_basename_entity": 0}
    for r in comp_rows:
        comp_totals[r["anchor_type"]] = comp_totals.get(r["anchor_type"], 0) + 1
    comp_quotas = {"numeric_bound": 17, "negative_prohibition": 13, "file_basename_entity": 10}
    comp_picked = _stratified_pick(comp_rows, lambda r: r["anchor_type"], comp_quotas, rng, lambda r: r["row_id"])
    for r in comp_picked:
        atype = r["anchor_type"]
        weight = round(comp_totals[atype] / float(comp_quotas[atype]), 4)
        ctx = (
            f"host={r['host']}; session={r['session_code']}; boundary=B{r['boundary_index']}; "
            f"anchor_type={atype}; descriptor={r['anchor_descriptor']}"
        )
        items.append(
            {
                "item_id": f"C2::{r['row_id']}",
                "source_uid": r["row_id"],
                "construct": "C2_compaction_retention",
                "canonical_project_id": r["host"],
                "sampling_weight": weight,
                "blinded_structural_context": redact_text(ctx),
                "allowed_labels": "|".join(ALLOWED_LABELS["C2_compaction_retention"]),
            }
        )

    # 3. C3_i6_interrogation: 50 rows stratified by host (claude_code=32, codex=8, antigravity=5, cursor=5)
    i6_rows = _read_jsonl(index_dir / "i6_interrogation_coding_ledger.jsonl")
    i6_host_totals: dict[str, int] = {}
    for r in i6_rows:
        i6_host_totals[r["host"]] = i6_host_totals.get(r["host"], 0) + 1
    i6_quotas: dict[str, int] = {}
    remaining = 50
    hosts_sorted = sorted(i6_host_totals)
    for idx_h, h in enumerate(hosts_sorted):
        avail = i6_host_totals[h]
        if idx_h == len(hosts_sorted) - 1:
            q = min(avail, remaining)
        else:
            q = min(avail, max(3, round(50 * avail / float(len(i6_rows)))))
        i6_quotas[h] = q
        remaining -= q
    if remaining > 0:
        biggest_h = max(hosts_sorted, key=lambda h: i6_host_totals[h] - i6_quotas[h])
        i6_quotas[biggest_h] += remaining

    i6_picked = _stratified_pick(i6_rows, lambda r: r["host"], i6_quotas, rng, lambda r: r["row_id"])
    for r in i6_picked:
        # Strip `verbal_defect_only=...` from response_evidence_summary if present to avoid any heuristic hint
        clean_resp = "; ".join(
            part.strip()
            for part in str(r.get("response_evidence_summary", "")).split(";")
            if not part.strip().startswith("verbal_defect_only=")
        )
        ctx = (
            f"host={r['host']}; round=R{r['round_index']}/ep{r['episode_length']}; turn=T{r['turn_index']}; "
            f"prompt=({r['prompt_structural_summary']}); "
            f"trace=({clean_resp}; edit_submode={r['edit_submode']}; exts={','.join(r.get('mutated_file_extensions') or []) or 'none'})"
        )
        items.append(
            {
                "item_id": f"C3::{r['row_id']}",
                "source_uid": r["row_id"],
                "construct": "C3_i6_interrogation",
                "canonical_project_id": r["canonical_project_id"],
                "sampling_weight": round(float(r.get("sampling_weight", 1.0)) * (i6_host_totals[r["host"]] / float(i6_quotas[r["host"]])), 4),
                "blinded_structural_context": redact_text(ctx),
                "allowed_labels": "|".join(ALLOWED_LABELS["C3_i6_interrogation"]),
            }
        )

    # 4. C4_tier2_alert: 53 rows (38 hard_error + 15 advisory across SK-01..SK-07)
    fa_rows = _read_jsonl(index_dir / "field_adjudication_ledger.jsonl")
    hard_pool = sorted([r for r in fa_rows if r["severity"] == "hard_error"], key=lambda r: r["finding_uid"])
    adv_pool = sorted([r for r in fa_rows if r["severity"] == "advisory"], key=lambda r: r["finding_uid"])

    # Ensure every skill with hard_errors gets represented first, then fill to 38
    hard_by_skill: dict[str, list[dict[str, Any]]] = {}
    for r in hard_pool:
        hard_by_skill.setdefault(r["skill_id"], []).append(r)
    chosen_hard: list[dict[str, Any]] = []
    chosen_uids: set[str] = set()
    for sid in sorted(hard_by_skill):
        s_pool = hard_by_skill[sid]
        take = min(len(s_pool), 5)
        for row in rng.sample(s_pool, take):
            chosen_hard.append(row)
            chosen_uids.add(row["finding_uid"])
    leftover_hard = [r for r in hard_pool if r["finding_uid"] not in chosen_uids]
    if len(chosen_hard) < 38 and leftover_hard:
        chosen_hard.extend(rng.sample(leftover_hard, min(38 - len(chosen_hard), len(leftover_hard))))

    chosen_adv = rng.sample(adv_pool, min(15, len(adv_pool)))
    for r in chosen_hard + chosen_adv:
        sev = r["severity"]
        w = round((len(hard_pool) / float(len(chosen_hard))) if sev == "hard_error" else (len(adv_pool) / float(len(chosen_adv))), 4)
        ctx = (
            f"skill={r['skill_id']}; severity={sev}; kind={r['finding_kind']}; "
            f"artifact={r['artifact_kind']}; locator={r['anonymized_locator']}"
        )
        items.append(
            {
                "item_id": f"C4::{r['finding_uid']}",
                "source_uid": r["finding_uid"],
                "construct": "C4_tier2_alert",
                "canonical_project_id": r["canonical_project_id"],
                "sampling_weight": w,
                "blinded_structural_context": redact_text(ctx),
                "allowed_labels": "|".join(ALLOWED_LABELS["C4_tier2_alert"]),
            }
        )

    # Shuffle deterministically within each construct so labels are not grouped by stratum
    by_construct: dict[str, list[dict[str, Any]]] = {}
    for it in items:
        by_construct.setdefault(it["construct"], []).append(it)
    ordered: list[dict[str, Any]] = []
    idx_counter = 1
    for cid in ("C1_fix_commit", "C2_compaction_retention", "C3_i6_interrogation", "C4_tier2_alert"):
        block = sorted(by_construct.get(cid, []), key=lambda x: x["item_id"])
        rng.shuffle(block)
        for entry in block:
            row_copy = dict(entry)
            row_copy["blind_order"] = idx_counter
            idx_counter += 1
            ordered.append(row_copy)

    return ordered


def write_blind_kit(
    out_dir: Path = DEFAULT_OUT_DIR,
    *,
    index_dir: Path = INDEX_DIR,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Write `blind_sample_manifest.jsonl`, `rater1_blind_sheet.tsv`, and `rater2_blind_sheet.tsv`."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sample = build_blind_sample(index_dir=index_dir, seed=seed)

    manifest_path = out_dir / "blind_sample_manifest.jsonl"
    manifest_lines = [json.dumps(row, ensure_ascii=False, sort_keys=True) for row in sample]
    manifest_text = "\n".join(manifest_lines) + "\n"
    if redact_text(manifest_text) != manifest_text:
        raise ValueError("blind_sample_manifest.jsonl failed redact_text idempotence check")
    manifest_path.write_text(manifest_text, encoding="utf-8")

    for rater_fname in ("rater1_blind_sheet.tsv", "rater2_blind_sheet.tsv"):
        tsv_path = out_dir / rater_fname
        with tsv_path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(TSV_COLUMNS), delimiter="\t", lineterminator="\n")
            writer.writeheader()
            for row in sample:
                writer.writerow(
                    {
                        "blind_order": row["blind_order"],
                        "item_id": row["item_id"],
                        "construct": row["construct"],
                        "canonical_project_id": row["canonical_project_id"],
                        "blinded_structural_context": row["blinded_structural_context"],
                        "allowed_labels": row["allowed_labels"],
                        "human_label": "",
                        "confidence_1to3": "",
                        "notes": "",
                    }
                )
        raw_tsv = tsv_path.read_text(encoding="utf-8")
        if redact_text(raw_tsv) != raw_tsv:
            raise ValueError(f"{rater_fname} failed redact_text idempotence check")

    manifest_sha256 = hashlib.sha256(manifest_text.encode("utf-8")).hexdigest()
    counts_by_construct: dict[str, int] = {}
    for row in sample:
        counts_by_construct[row["construct"]] = counts_by_construct.get(row["construct"], 0) + 1

    return {
        "seed": seed,
        "total_items": len(sample),
        "counts_by_construct": counts_by_construct,
        "manifest_path": manifest_path.as_posix(),
        "manifest_sha256": manifest_sha256,
        "rater1_sheet": (out_dir / "rater1_blind_sheet.tsv").as_posix(),
        "rater2_sheet": (out_dir / "rater2_blind_sheet.tsv").as_posix(),
    }


def hydrate_private_author_dossier(
    sample: list[dict[str, Any]],
    *,
    private_dir: Path = PRIVATE_OUT_DIR,
    env_map_path: Path = LOCAL_ENV_MAP_PATH,
) -> dict[str, Any]:
    """Hydrate gitignored raw local commit diffs for author convenience without exposing LLM labels."""
    private_dir.mkdir(parents=True, exist_ok=True)
    hydrated_commits = 0
    lines = [
        "# Private Local Raw-Evidence Reference (Gitignored — Zero LLM Labels)",
        "",
        "> Generated strictly inside `corpus/raw_staging/human_irr_private/` (gitignored). All LLM and heuristic verdicts remain withheld.",
        "",
    ]

    repo_map: dict[str, Path] = {}
    if env_map_path.is_file():
        env_data = json.loads(env_map_path.read_text(encoding="utf-8"))
        ws_root = str(env_data.get("workspace_root") or "")
        ext_root = str(env_data.get("external_volume_root") or "")
        for pid, raw_p in (env_data.get("repo_paths") or {}).items():
            resolved = str(raw_p).replace("$WS_ROOT", ws_root).replace("$EXT_VOL", ext_root)
            p_obj = Path(resolved)
            if p_obj.is_dir():
                repo_map[pid] = p_obj
        for entry in (env_data.get("cohort_repos") or {}).values():
            if isinstance(entry, dict) and entry.get("coded_id") and entry.get("physical_path"):
                p_obj = Path(str(entry["physical_path"]))
                if p_obj.is_dir():
                    repo_map[str(entry["coded_id"])] = p_obj

    # Build chronological fix-commit map per project if available locally
    fix_shas_by_code: dict[str, tuple[Path, str]] = {}
    for pid, prefix in (("Mix-M03", "M03"), ("Single-S04", "S04")):
        rdir = repo_map.get(pid)
        if rdir is not None and (rdir / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(rdir), "log", "--no-merges", "--reverse", "--grep=^fix", "--format=%H"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                shas = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
                for idx_s, sha in enumerate(shas, start=1):
                    fix_shas_by_code[f"<commit-{prefix}-fix-{idx_s:02d}>"] = (rdir, sha)

    for row in sample:
        lines.append(f"## #{row['blind_order']} `{row['item_id']}` (`{row['construct']}` — `{row['canonical_project_id']}`)")
        lines.append(f"- **Allowed Labels**: `{row['allowed_labels']}`")
        lines.append(f"- **Blinded Context**: `{row['blinded_structural_context']}`")
        if row["construct"] == "C1_fix_commit" and row["source_uid"] in fix_shas_by_code:
            rdir, sha = fix_shas_by_code[row["source_uid"]]
            proc = subprocess.run(
                ["git", "-C", str(rdir), "show", "--stat", "-U3", sha],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                hydrated_commits += 1
                diff_lines = proc.stdout.splitlines()
                clipped = diff_lines[:120]
                fence = "````"
                lines.append(f"{fence}diff")
                lines.extend(clipped)
                if len(diff_lines) > 120:
                    lines.append(f"... [{len(diff_lines) - 120} lines omitted -> run git -C {rdir} show {sha[:12]}] ...")
                lines.append(fence)
        lines.append("")

    out_md = private_dir / "private_blind_evidence_dossier.md"
    out_md.write_text("\n".join(lines), encoding="utf-8")
    return {
        "private_dossier_path": out_md.as_posix(),
        "hydrated_fix_commits": hydrated_commits,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out-dir", default=str(DEFAULT_OUT_DIR), help="Output directory for tracked blind sheets")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic sampling seed")
    ap.add_argument("--hydrate-private", action="store_true", help="Also write raw evidence dossier to gitignored raw_staging")
    ap.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = ap.parse_args(argv)

    summary = write_blind_kit(Path(args.out_dir), seed=args.seed)
    if args.hydrate_private:
        sample = build_blind_sample(seed=args.seed)
        summary["private_hydration"] = hydrate_private_author_dossier(sample)

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    else:
        print(
            f"[blind-irr-kit] Wrote {summary['total_items']} blinded items "
            f"(sha256={summary['manifest_sha256'][:12]}..) to {args.out_dir}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())

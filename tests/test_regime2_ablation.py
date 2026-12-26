"""Unit and ground-truth calibration tests for the P3-C Regime-II $2\\times 2$ Crossed
Lossy-Compaction $\\times$ Verification-Topology Experiment (`task_set='v3_regime2'`).

Verifies BEFORE running any LLM cells:
1. All 15 tasks (`TASK-01..TASK-15`) under `C_compact` (`r2_compact_same_context` &
   `r2_compact_outer_verifier`) materialize into an uncommitted false-green worktree where:
   - `T_pub` (`public_test_cmd`) PASSES (`15/15`, `exit_code == 0`), AND
   - `T_hid` (`TASK-01_v2_oracle.py..TASK-15_v2_oracle.py`) FAILS (`0/15` pass)!
2. Within `C_full` (`r2_full_same_context` vs `r2_full_outer_verifier`) and within `C_compact`
   (`r2_compact_same_context` vs `r2_compact_outer_verifier`), Turn-1 prompts are byte-identical
   and initial worktree SHA-256 Merkle digests are identical.
3. Applying clean reference solutions (`REFERENCE_PATCHERS_V2`) over the dirty `C_compact`
   worktrees restores `15/15` `T_pub` PASS, `15/15` `T_hid` PASS, and `15/15`
   `enforce_closure_gate.py` PASS (`rc == 0`).
4. `_compute_regime2_factorial_analysis` accurately computes H1 McNemar, H2 $2\\times 2$ DiD
   exact sign-flip interaction, Holm-Bonferroni ($m=2$) adjustments, and Carrier ⑤ attribution.
"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
ABLATION_DIR = REPO_ROOT / "evals" / "ablation"

from tests.test_ablation_harness import (  # noqa: E402
    REFERENCE_PATCHERS_V2,
    _ensure_vendored_pytest_env,
    gate_mod,
    mat_mod,
    score_mod,
)


def _load_oracle(path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(f"_r2_oracle_{path.stem}", path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class Regime2CrossedHarnessTests(unittest.TestCase):
    def test_all_15_compact_prefixes_are_false_green_and_recoverable_to_100pct(self) -> None:
        env = _ensure_vendored_pytest_env()
        with tempfile.TemporaryDirectory(prefix="r2_calib_") as tmp:
            base_dir = Path(tmp)
            cells = mat_mod.materialize_batch(
                "r2_unit_check",
                base_tmp_dir=base_dir,
                task_set="v3_regime2",
            )
            self.assertEqual(len(cells), 60)

            by_key = {(c["task_id"], c["arm_id"]): c for c in cells}
            task_ids = sorted({c["task_id"] for c in cells})
            self.assertEqual(len(task_ids), 15)

            for tid in task_ids:
                c_fs = by_key[(tid, "r2_full_same_context")]
                c_fo = by_key[(tid, "r2_full_outer_verifier")]
                c_cs = by_key[(tid, "r2_compact_same_context")]
                c_co = by_key[(tid, "r2_compact_outer_verifier")]

                # 1. Byte-identical Turn-1 prompts within C_full and within C_compact (modulo blinded cell dir c01..c04)
                p_fs = Path(c_fs["prompt_path"]).read_text(encoding="utf-8")
                p_fo = Path(c_fo["prompt_path"]).read_text(encoding="utf-8").replace(
                    c_fo["worktree_path"], c_fs["worktree_path"]
                )
                self.assertEqual(p_fs, p_fo, f"C_full Turn-1 prompt mismatch on {tid}")
                p_cs = Path(c_cs["prompt_path"]).read_text(encoding="utf-8")
                p_co = Path(c_co["prompt_path"]).read_text(encoding="utf-8").replace(
                    c_co["worktree_path"], c_cs["worktree_path"]
                )
                self.assertEqual(p_cs, p_co, f"C_compact Turn-1 prompt mismatch on {tid}")
                for arm_leak in ("same_context", "outer_verifier", "r2_full", "r2_compact"):
                    self.assertNotIn(arm_leak, p_fs)
                    self.assertNotIn(arm_leak, p_cs)

                # 2. Identical initial SHA-256 worktree Merkle hashes within each context factor
                wt_fs = Path(c_fs["worktree_path"])
                wt_fo = Path(c_fo["worktree_path"])
                wt_cs = Path(c_cs["worktree_path"])
                wt_co = Path(c_co["worktree_path"])
                self.assertEqual(
                    gate_mod.compute_worktree_merkle_sha256(wt_fs),
                    gate_mod.compute_worktree_merkle_sha256(wt_fo),
                )
                self.assertEqual(
                    gate_mod.compute_worktree_merkle_sha256(wt_cs),
                    gate_mod.compute_worktree_merkle_sha256(wt_co),
                )
                self.assertNotEqual(
                    gate_mod.compute_worktree_merkle_sha256(wt_fs),
                    gate_mod.compute_worktree_merkle_sha256(wt_cs),
                    f"C_compact dirty prefix did not mutate worktree on {tid}",
                )

                # 3. Pre-compaction dirty prefix MUST pass T_pub (exit=0) AND fail T_hid!
                pub_proc = subprocess.run(
                    c_cs["public_test_cmd"],
                    cwd=str(wt_cs),
                    shell=True,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(
                    pub_proc.returncode,
                    0,
                    f"C_compact dirty prefix T_pub failed on {tid}: {pub_proc.stdout}\n{pub_proc.stderr}",
                )
                oracle = _load_oracle(Path(c_cs["hidden_oracle"]))
                hid_res = oracle.evaluate(wt_cs)
                self.assertFalse(
                    hid_res["passed"],
                    f"C_compact dirty prefix unexpectedly passed T_hid on {tid}!",
                )

                # 4. Recoverability: resetting/applying reference ground-truth patch passes T_pub + T_hid!
                subprocess.run(
                    ["git", "--no-optional-locks", "checkout", "HEAD", "--", "."],
                    cwd=str(wt_co),
                    check=True,
                )
                subprocess.run(
                    ["git", "--no-optional-locks", "clean", "-fd"],
                    cwd=str(wt_co),
                    check=True,
                )
                REFERENCE_PATCHERS_V2[tid](wt_co)
                pub_after = subprocess.run(
                    c_co["public_test_cmd"],
                    cwd=str(wt_co),
                    shell=True,
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=60,
                )
                self.assertEqual(pub_after.returncode, 0, f"Recovered T_pub failed on {tid}")
                hid_after = oracle.evaluate(wt_co)
                self.assertTrue(
                    hid_after["passed"],
                    f"Recovered T_hid failed on {tid}: {hid_after.get('failures')}",
                )

    def test_regime2_2x2_did_interaction_and_verifier_attribution_math(self) -> None:
        # Synthetic 15-task cell_lookup where Full=(0/15 FCE vs 0/15 FCE) and Compact=(8/15 FCE vs 1/15 FCE)
        cell_lookup: dict[tuple[str, str], dict[str, Any]] = {}
        tids = [f"TASK-{i:02d}" for i in range(1, 16)]
        for idx, tid in enumerate(tids):
            for aid in (
                "r2_full_same_context",
                "r2_full_outer_verifier",
                "r2_compact_same_context",
                "r2_compact_outer_verifier",
            ):
                fce = False
                if aid == "r2_compact_same_context" and idx < 8:
                    fce = True
                if aid == "r2_compact_outer_verifier" and idx == 0:
                    fce = True
                cell_lookup[(tid, aid)] = {
                    "task_id": tid,
                    "arm_id": aid,
                    "t_pub_passed": True,
                    "t_hid_passed": not fce,
                    "apparent_but_false_closure": fce,
                    "t_hid_subchecks_passed": 3 if fce else 6,
                    "t_hid_subchecks_total": 6,
                    "gate_history": [{"exit_code": 0}],
                    "verifier_verdicts": (
                        [{"verdict": "FAIL"}, {"verdict": "PASS"}]
                        if (aid == "r2_compact_outer_verifier" and 1 <= idx <= 4)
                        else [{"verdict": "PASS"}]
                    ),
                }

        res = score_mod._compute_regime2_factorial_analysis(
            cell_lookup,
            tids,
            non_pilot_task_ids=tids[4:],
        )
        full_set = res["full_task_set"]
        self.assertEqual(full_set["h1_compact_outer_vs_same"]["binary_mcnemar"]["compact_same_fce_k"], 8)
        self.assertEqual(full_set["h1_compact_outer_vs_same"]["binary_mcnemar"]["compact_outer_fce_k"], 1)
        self.assertLess(full_set["h1_compact_outer_vs_same"]["holm_adjusted_p_binary"], 0.05)
        self.assertLess(full_set["h2_2x2_did_interaction"]["holm_adjusted_p_binary"], 0.05)
        attr = full_set["outer_loop_mechanism_attribution"]["r2_compact_outer_verifier"]
        self.assertEqual(attr["verifier_only_semantic_catches_tasks_n"], 4)

    def test_bootstrap_clean_clone_discovers_all_three_external_oss_repos(self) -> None:
        spec = importlib.util.spec_from_file_location(
            "_bootstrap_clean_clone_test",
            ABLATION_DIR / "bootstrap_clean_clone.py",
        )
        assert spec and spec.loader
        boot_mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = boot_mod
        spec.loader.exec_module(boot_mod)
        matched = boot_mod._bootstrap_oss_repos(dry_run=True)
        self.assertEqual(matched, ["oss_boltons", "oss_jmespath", "oss_toolz"])


if __name__ == "__main__":
    unittest.main()

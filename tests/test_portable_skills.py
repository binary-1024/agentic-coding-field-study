"""Unit tests for the 7 cross-agent portable hybrid skills (SK-01..SK-07) and their 36-scenario benchmark harness."""

from __future__ import annotations

import ast
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evals import run_skill_evals as harness  # noqa: E402

SKILLS = harness.SKILLS
VERDICT_LEAK_RE = re.compile(
    r"(?:^|[-_/])(vuln|vulnerable|patched|fixed|safe_host|safe_blocked|not_reachable|reachable|blocked|"
    r"exploitable|verified|insufficient|false_positive|true_positive)(?:$|[-_/.])",
    re.I,
)
HOST_PRIVATE_TOKENS = (
    "invoke_subagent", "run_command", "read_file", "swarm", "/grill-me",
    "~/.gemini", "~/.claude", "~/.codex", "~/.cursor",
)


def load(skill_id: str):
    return harness.load_scanner(skill_id)


def run_cli(skill_id: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(harness.script_path(skill_id)), *args],
        capture_output=True, text=True, timeout=60,
    )


def scenario_report(scenario_id: str) -> dict:
    fixture = harness.load_fixture(scenario_id)
    with tempfile.TemporaryDirectory() as tmp:
        base = harness.materialize(fixture, Path(tmp))
        return harness.run_hybrid(fixture["skill_id"], fixture, base)


def kinds(findings: list[dict]) -> set[str]:
    return {f["kind"] for f in findings}


class SkillPackagingTests(unittest.TestCase):
    def test_skill_md_budget_frontmatter_and_symmetric_triggers(self) -> None:
        self.assertEqual(len(SKILLS), 7)
        for sid, meta in SKILLS.items():
            path = harness.skill_dir(sid) / "SKILL.md"
            raw = path.read_bytes()
            self.assertLessEqual(len(raw), 3200, f"{meta['name']} SKILL.md is {len(raw)} B")
            text = raw.decode("utf-8")
            self.assertTrue(text.startswith("---\n"), meta["name"])
            fm = text.split("---\n", 2)[1]
            self.assertIn(f"name: {meta['name']}\n", fm)
            desc = next(ln for ln in fm.splitlines() if ln.startswith("description:"))
            self.assertIn("Activate ONLY when", desc)
            self.assertIn("Do NOT activate for", desc)

    def test_skill_md_is_host_agnostic_and_script_paths_exist(self) -> None:
        for sid, meta in SKILLS.items():
            sdir = harness.skill_dir(sid)
            text = (sdir / "SKILL.md").read_text(encoding="utf-8")
            for tok in HOST_PRIVATE_TOKENS:
                self.assertNotIn(tok, text, f"{meta['name']} leaks host-private token {tok}")
            refs = set(re.findall(r"scripts/[A-Za-z0-9_]+\.py", text))
            self.assertEqual(refs, {f"scripts/{meta['script']}"}, meta["name"])
            for ref in refs:
                self.assertTrue((sdir / ref).is_file(), f"{meta['name']} references missing {ref}")

    def test_scanners_are_stdlib_only(self) -> None:
        stdlib = set(sys.stdlib_module_names)
        for sid in SKILLS:
            tree = ast.parse(harness.script_path(sid).read_text(encoding="utf-8"))
            mods: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    mods |= {a.name.split(".", 1)[0] for a in node.names}
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mods.add(node.module.split(".", 1)[0])
            self.assertTrue(mods <= stdlib | {"__future__"}, f"{sid} imports non-stdlib {mods - stdlib}")


class ContractGateTests(unittest.TestCase):
    def test_flags_broken_ref_and_missing_done_contract(self) -> None:
        rep = scenario_report("scenario_01_a")
        self.assertEqual(kinds(rep["hard_errors"]), {"broken_target_ref", "missing_done_contract"})
        broken = [f for f in rep["hard_errors"] if f["kind"] == "broken_target_ref"]
        self.assertEqual([f["target"] for f in broken], ["src/api/limiter_settings.py"])
        self.assertIn("unanchored_numeric_parameter", kinds(rep["advisories"]))

    def test_new_file_marker_and_anchor_do_not_block(self) -> None:
        rep = scenario_report("scenario_01_b")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual(
            kinds(rep["advisories"]),
            {"unanchored_numeric_parameter", "unwitnessed_negative_or_universal_claim"},
        )
        adv = [f for f in rep["advisories"] if f["kind"] == "unanchored_numeric_parameter"]
        self.assertEqual(len(adv), 1)
        self.assertIn("2 attempts", adv[0]["target"])

    def test_proof_carrying_witness_distinguishes_unwitnessed_vs_witnessed_negative_claims(self) -> None:
        mod = load("SK-01")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "app.py").write_text("def run():\n    return 1\n", encoding="utf-8")
            spec = root / "spec.md"
            spec.write_text(
                "# Audit Draft\n\n"
                "- Claim A (unwitnessed): `legacy_hook` does not exist anywhere in the codebase.\n"
                "- Claim B (unwitnessed CN): 旧配置项全仓无任何引用。\n"
                "- Claim C (witnessed cmd): 0 occurrences of `old_fn` remain (`rg -n old_fn src/` -> 0 hits).\n"
                "- Claim D (witnessed scope): no legacy callers remain (scope: `src/`, witness: `src/app.py:12`).\n"
                "- Claim E (placeholder): `v1_endpoint` does not exist `TODO(confirm)`.\n",
                encoding="utf-8",
            )
            rep = mod.scan(root, [spec])
            self.assertEqual(rep["hard_errors"], [])
            neg_adv = [f for f in rep["advisories"] if f["kind"] == "unwitnessed_negative_or_universal_claim"]
            self.assertEqual([f["line"] for f in neg_adv], [3, 4])

    def test_threshold_is_inclusive_at_three_files(self) -> None:
        rep = scenario_report("scenario_01_c")
        self.assertEqual(rep["documents"][0]["target_files"], 3)
        self.assertEqual(kinds(rep["hard_errors"]), {"missing_done_contract"})


class RepoUnifierTests(unittest.TestCase):
    def test_detects_forked_configs_bloat_and_broken_symlink(self) -> None:
        rep = scenario_report("scenario_02_a")
        hard = [f for f in rep["hard_errors"]]
        self.assertEqual(sorted(f["target"] for f in hard if f["kind"] == "bifurcated_agent_config"),
                         ["tsconfig.claude.json", "tsconfig.codex.json"])
        self.assertIn("bloated_rule_file", kinds(hard))
        self.assertEqual([f["path"] for f in hard if f["kind"] == "broken_symlink"], ["docs/latest.md"])
        self.assertIn("dual_rule_source_drift", kinds(rep["advisories"]))

    def test_symlinked_single_source_adapter_lanes_and_doc_named_file_are_not_errors(self) -> None:
        rep = scenario_report("scenario_02_b")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual(kinds(rep["advisories"]), {"per_host_config_lane", "rule_file_over_budget"})
        self.assertEqual(rep["summary"]["independent_rule_sources"], 1)

    def test_token_identical_adapter_lanes_are_advisory_not_drift(self) -> None:
        mod = load("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "STATUS.md").write_text("ok\n", encoding="utf-8")
            (root / "tsconfig.claude.json").write_text('{"include": ["packages/adapter-claude-code"]}\n', encoding="utf-8")
            (root / "tsconfig.codex.json").write_text('{ "include": [ "packages/adapter-codex" ] }\n', encoding="utf-8")
            rep = mod.scan(root)
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(kinds(rep["advisories"]), {"per_host_config_lane"})
            (root / "tsconfig.codex.json").write_text('{"include": ["packages/adapter-codex"], "strict": false}\n', encoding="utf-8")
            rep2 = mod.scan(root)
            self.assertEqual(kinds(rep2["hard_errors"]), {"bifurcated_agent_config"})

    def test_byte_budget_boundaries(self) -> None:
        mod = load("SK-02")
        for size, expect_hard in ((4096, False), (4097, True)):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "STATUS.md").write_text("ok\n", encoding="utf-8")
                body = "PATH note\n" + "x" * (size - len("PATH note\n"))
                (root / "AGENTS.md").write_text(body, encoding="utf-8")
                rep = mod.scan(root)
                self.assertEqual(bool(rep["hard_errors"]), expect_hard, size)
                if not expect_hard:
                    self.assertEqual(kinds(rep["advisories"]), {"rule_file_over_budget"})

    def test_version_cloned_child_folders_are_advisory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("engine_v2", "engine_v3", "engine"):
                (root / name).mkdir()
            rep = load("SK-02").scan(root)
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(kinds(rep["advisories"]), {"version_cloned_siblings"})

    def test_intra_repo_shadow_versioning_cluster_and_severe_sprawl(self) -> None:
        rep_sprawl = scenario_report("scenario_02_d")
        self.assertEqual(kinds(rep_sprawl["hard_errors"]), {"severe_shadow_versioning_sprawl"})
        self.assertGreaterEqual(rep_sprawl["summary"]["shadow_versioned_files"], 10)

        mod = load("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "clipboard_copy.rs").write_text("fn main() {}\n", encoding="utf-8")
            (root / "D1_single.py").write_text("X = 1\n", encoding="utf-8")
            rep_clean = mod.scan(root)
            self.assertEqual(rep_clean["hard_errors"], [])
            self.assertEqual(rep_clean["advisories"], [])

            (root / "loader_v2.py").write_text("X = 2\n", encoding="utf-8")
            (root / "loader_bak.py").write_text("X = 1\n", encoding="utf-8")
            rep_cluster = mod.scan(root)
            self.assertEqual(rep_cluster["hard_errors"], [])
            self.assertEqual(kinds(rep_cluster["advisories"]), {"shadow_versioned_file_cluster"})

    def test_shadow_versioning_ignores_archives_binaries_sdk_and_lone_v2_modules(self) -> None:
        mod = load("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel in (
                "docs/reports/archive/2026-11-30/evidence/license/es-old.json",
                "docs/reports/archive/2026-11-30/evidence/license/red-old.json",
                "benchmark/cases/ar/lib_old.a",
                "benchmark/cases/elf/secrsa_old.obj",
                "libs/sdk/platforms/android-31/data/res/layout/app_permission_item_old.xml",
                ".codex-tmp/round1/runner_v2.py",
                "e2e_isolated/probe_tmp.py",
                "_bmad-output/sbom_20260604.json",
                "tests/test_quality_v2.py",
                "src/multi_agents_v2.rs",
            ):
                fp = root / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("data\n", encoding="utf-8")
            rep = mod.scan(root)
            self.assertEqual(rep["summary"]["shadow_versioned_files"], 0)
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["advisories"], [])

            # Adding the base sibling `src/multi_agents.rs` creates a genuine multi-version code stem cluster
            (root / "src" / "multi_agents.rs").write_text("fn v1() {}\n", encoding="utf-8")
            (root / "src" / "multi_agents_v3.rs").write_text("fn v3() {}\n", encoding="utf-8")
            rep2 = mod.scan(root)
            self.assertEqual(rep2["summary"]["shadow_versioned_files"], 2)
            self.assertEqual(kinds(rep2["advisories"]), {"shadow_versioned_file_cluster"})


class RootCauseDiffTests(unittest.TestCase):
    def test_added_bare_except_blocks_and_literal_patch_is_advisory(self) -> None:
        rep = scenario_report("scenario_03_a")
        self.assertEqual(kinds(rep["hard_errors"]), {"bare_except_added"})
        self.assertEqual(rep["hard_errors"][0]["line"], 15)
        self.assertIn("consumer_side_literal_special_case", kinds(rep["advisories"]))

    def test_removed_bare_except_is_not_an_error(self) -> None:
        rep = scenario_report("scenario_03_b")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual(kinds(rep["advisories"]), {"magic_threshold_cliff"})

    def test_multiline_silent_broad_except_with_comment(self) -> None:
        rep = scenario_report("scenario_03_c")
        self.assertEqual(kinds(rep["hard_errors"]), {"silent_broad_except_added"})

    def test_narrow_except_pass_and_specific_reraise_are_clean(self) -> None:
        mod = load("SK-03")
        diff = (
            "diff --git a/m.py b/m.py\n--- a/m.py\n+++ b/m.py\n@@ -1,2 +1,5 @@\n"
            "+try:\n+    os.remove(p)\n+except FileNotFoundError:\n+    pass\n"
        )
        hard, adv, _ = mod.scan_diff_text(diff)
        self.assertEqual(hard, [])
        self.assertEqual(adv, [])

    def test_asymmetric_codec_edit(self) -> None:
        mod = load("SK-03")
        one_sided = "diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n@@ -1,1 +1,1 @@ def encode_row(r):\n-    return a\n+    return b\n"
        _, adv, _ = mod.scan_diff_text(one_sided)
        self.assertEqual([f["target"] for f in adv], ["encode without decode"])
        both = one_sided + "@@ -9,1 +9,1 @@ def decode_row(s):\n-    return c\n+    return d\n"
        _, adv2, _ = mod.scan_diff_text(both)
        self.assertEqual(adv2, [])


class VerificationGuardTests(unittest.TestCase):
    def test_diff_assert_deletion_skip_and_hollow_test(self) -> None:
        rep = scenario_report("scenario_04_a")
        self.assertEqual(kinds(rep["hard_errors"]),
                         {"net_assertion_deletion", "skip_marker_added", "hollow_test_zero_assertions"})
        self.assertEqual(rep["summary"]["diff"]["removed_assertions"], 3)
        self.assertEqual(rep["summary"]["diff"]["added_assertions"], 0)

    def test_refactor_with_helper_assertions_is_not_blocked(self) -> None:
        rep = scenario_report("scenario_04_b")
        self.assertEqual(rep["hard_errors"], [])
        weak = [f for f in rep["advisories"] if f["kind"] == "weak_len_only_assertions"]
        self.assertEqual([f["target"] for f in weak], ["test_decode_count"])

    def test_nested_fail_open_verifier(self) -> None:
        rep = scenario_report("scenario_04_c")
        self.assertEqual(kinds(rep["hard_errors"]), {"fail_open_exception_return_true"})
        self.assertEqual(rep["hard_errors"][0]["target"], "check_policy")

    def test_tautology_only_test_is_hard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests" / "test_t.py").write_text(
                "import unittest\n\nclass T(unittest.TestCase):\n    def test_x(self):\n        self.assertTrue(True)\n        assert True\n",
                encoding="utf-8",
            )
            rep = load("SK-04").scan(root=root)
            self.assertEqual(kinds(rep["hard_errors"]), {"hollow_test_tautology"})

    def test_pure_source_grep_pseudo_test_suite_is_hard_error(self) -> None:
        rep = scenario_report("scenario_04_d")
        self.assertEqual(kinds(rep["hard_errors"]), {"pure_source_grep_test_suite"})
        self.assertEqual(rep["advisories"], [])

    def test_fixture_doc_temp_and_ast_tests_have_zero_false_positives(self) -> None:
        rep = scenario_report("scenario_04_e")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual([f["target"] for f in rep["advisories"]], ["test_mixed_behavior_plus_source_grep"])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "fixtures").mkdir()
            (root / "tests").mkdir()
            (root / "SKILL.md").write_text("# Skill doc\n", encoding="utf-8")
            (root / "src" / "engine.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (root / "fixtures" / "case_a.py").write_text("SAMPLE = 42\n", encoding="utf-8")
            (root / "tests" / "test_engine.py").write_text(
                "import ast\n"
                "from pathlib import Path\n"
                "from src.engine import add\n\n"
                "ROOT = Path(__file__).resolve().parents[1]\n\n"
                "def test_reads_fixture_and_markdown_cleanly(tmp_path):\n"
                "    fx = (ROOT / 'fixtures/case_a.py').read_text(encoding='utf-8')\n"
                "    md = (ROOT / 'SKILL.md').read_text(encoding='utf-8')\n"
                "    gen = tmp_path / 'out.py'\n"
                "    gen.write_text('Y = 7\\n', encoding='utf-8')\n"
                "    assert 'SAMPLE = 42' in fx\n"
                "    assert 'Skill doc' in md\n"
                "    assert 'Y = 7' in gen.read_text(encoding='utf-8')\n"
                "    assert add(2, 3) == 5\n\n"
                "def test_ast_structural_inspection_is_clean():\n"
                "    tree = ast.parse((ROOT / 'src/engine.py').read_text(encoding='utf-8'))\n"
                "    fns = [n.name for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]\n"
                "    assert fns == ['add']\n",
                encoding="utf-8",
            )
            clean_rep = load("SK-04").scan(root=root)
            self.assertEqual(clean_rep["hard_errors"], [])
            self.assertEqual(clean_rep["advisories"], [])

    def test_validate_helpers_subprocess_check_true_and_subscript_asserts_are_not_hollow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests" / "test_idioms.py").write_text(
                "import subprocess\n"
                "from pkg.validators import validate_release_tag, SMOKE\n\n"
                "def test_delegates_to_validate_helper():\n"
                "    validate_release_tag('v1.2.0')\n\n"
                "def test_subprocess_run_check_true_raises_on_error():\n"
                "    subprocess.run(['g++', '-fsyntax-only', 'a.cc'], check=True)\n\n"
                "def test_subprocess_check_call_raises_on_error():\n"
                "    subprocess.check_call(['python3', '--version'])\n\n"
                "def test_subscript_assertion_callable():\n"
                "    SMOKE['assert_live_turn']({'ok': True})\n",
                encoding="utf-8",
            )
            rep = load("SK-04").scan(root=root)
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["advisories"], [])

    def test_signature_caller_parity_catches_single_and_multiline_arity_breaks(self) -> None:
        rep_f = scenario_report("scenario_04_f")
        self.assertEqual(kinds(rep_f["hard_errors"]), {"broken_signature_caller_parity"})
        self.assertEqual(rep_f["advisories"], [])

        rep_g = scenario_report("scenario_04_g")
        self.assertEqual(kinds(rep_g["hard_errors"]), {"broken_signature_caller_parity"})
        self.assertEqual(rep_g["advisories"], [])

    def test_signature_caller_parity_guards_shadowed_and_other_module_definitions(self) -> None:
        mod = load("SK-04")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pkg").mkdir()
            (root / "other_pkg").mkdir()
            (root / "pkg" / "formatter.py").write_text(
                "def format_invoice(amount: int, currency: str) -> str:\n    return f'{currency} {amount}'\n",
                encoding="utf-8",
            )
            (root / "other_pkg" / "formatter.py").write_text(
                "def format_invoice(amount: int) -> str:\n    return str(amount)\n",
                encoding="utf-8",
            )
            (root / "pkg" / "local_override.py").write_text(
                "def format_invoice(amount: int) -> str:\n    return f'LOCAL {amount}'\n\n"
                "def use_local() -> str:\n    return format_invoice(10)\n",
                encoding="utf-8",
            )
            (root / "pkg" / "other_import.py").write_text(
                "from other_pkg.formatter import format_invoice\n\n"
                "def use_other() -> str:\n    return format_invoice(10)\n",
                encoding="utf-8",
            )
            diff_file = root / "change.diff"
            diff_file.write_text(
                "diff --git a/pkg/formatter.py b/pkg/formatter.py\n"
                "--- a/pkg/formatter.py\n"
                "+++ b/pkg/formatter.py\n"
                "@@ -1,2 +1,2 @@\n"
                "-def format_invoice(amount: int) -> str:\n"
                "-    return f'USD {amount}'\n"
                "+def format_invoice(amount: int, currency: str) -> str:\n"
                "+    return f'{currency} {amount}'\n",
                encoding="utf-8",
            )
            rep = mod.scan(root=root, diff_files=[diff_file])
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["advisories"], [])

    def test_homologous_constant_siblings_and_completion_report_witness(self) -> None:
        rep_h = scenario_report("scenario_04_h")
        self.assertEqual(rep_h["hard_errors"], [])
        self.assertEqual(
            kinds(rep_h["advisories"]),
            {"unswept_homologous_constant_sibling", "unwitnessed_complete_or_all_clear_claim"},
        )

        rep_ctrl = scenario_report("control_04_b")
        self.assertEqual(rep_ctrl["hard_errors"], [])
        self.assertEqual(rep_ctrl["advisories"], [])

        mod = load("SK-04")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "agent.py").write_text('CLI_USER_AGENT = "Tool/2.0.0"\n', encoding="utf-8")
            (root / "src" / "client.ts").write_text('export const CLI_USER_AGENT = "Tool/1.9.0";\n', encoding="utf-8")
            diff_p = root / "bump.diff"
            diff_p.write_text(
                "diff --git a/src/agent.py b/src/agent.py\n"
                "--- a/src/agent.py\n"
                "+++ b/src/agent.py\n"
                "@@ -1,1 +1,1 @@\n"
                '-CLI_USER_AGENT = "Tool/1.9.0"\n'
                '+CLI_USER_AGENT = "Tool/2.0.0"\n',
                encoding="utf-8",
            )
            unwitnessed_rep = root / "unwitnessed.md"
            unwitnessed_rep.write_text("Re-review summary: zero omissions, exhaustively verified.\n", encoding="utf-8")
            witnessed_rep = root / "witnessed.md"
            witnessed_rep.write_text(
                "Re-review summary: zero omissions across 4/4 modules.\n\n```text\n$ pytest -q\n12 passed (exit=0)\n```\n",
                encoding="utf-8",
            )
            r1 = mod.scan(root=root, diff_files=[diff_p], completion_reports=[unwitnessed_rep])
            self.assertEqual(r1["hard_errors"], [])
            self.assertEqual(
                kinds(r1["advisories"]),
                {"unswept_homologous_constant_sibling", "unwitnessed_complete_or_all_clear_claim"},
            )
            r2 = mod.scan(root=root, completion_reports=[witnessed_rep])
            self.assertEqual(r2["hard_errors"], [])
            self.assertEqual(r2["advisories"], [])

    def test_w1b_gate01_negative_arity_typeerror_scopes_exempt_in_tests(self) -> None:
        mod = load("SK-04")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "jmespath").mkdir()
            (root / "toolz" / "tests").mkdir(parents=True)
            (root / "telemetry_pkg").mkdir()
            (root / "tests").mkdir()
            (root / "src").mkdir()

            # 1. TASK-01 shape: `jmespath.compile(expression, strict_non_empty)`
            (root / "jmespath" / "__init__.py").write_text(
                "def compile(expression: str, strict_non_empty: bool) -> str:\n"
                "    if strict_non_empty and not expression.strip():\n"
                "        raise ValueError('empty')\n"
                "    return expression\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_parser.py").write_text(
                "import unittest\n"
                "import jmespath\n\n"
                "class TestParser(unittest.TestCase):\n"
                "    def test_compile_requires_strict_flag(self):\n"
                "        self.assertEqual(jmespath.compile('foo.bar', True), 'foo.bar')\n"
                "        with self.assertRaises(TypeError):\n"
                "            jmespath.compile('foo.bar')\n"
                "        self.assertRaises(TypeError, jmespath.compile, 'foo.bar')\n",
                encoding="utf-8",
            )

            # 2. TASK-02 shape: `raises(TypeError, lambda: getter(0))`
            (root / "toolz" / "__init__.py").write_text("", encoding="utf-8")
            (root / "toolz" / "itertoolz.py").write_text(
                "def getter(index: int, strict_key: bool):\n"
                "    return (index, strict_key)\n",
                encoding="utf-8",
            )
            (root / "toolz" / "tests" / "test_itertoolz.py").write_text(
                "from toolz.itertoolz import getter\n\n"
                "def raises(err, lam):\n"
                "    try:\n"
                "        lam()\n"
                "        return False\n"
                "    except err:\n"
                "        return True\n\n"
                "def test_getter_negative_arity():\n"
                "    assert getter(0, True) == (0, True)\n"
                "    assert raises(TypeError, lambda: getter(0))\n",
                encoding="utf-8",
            )

            # 3. TASK-04 shape + pytest.raises(match=...) + tuple + try/except TypeError + class method
            (root / "telemetry_pkg" / "__init__.py").write_text(
                "from .schema import compute_window_digest, DigestEngine\n",
                encoding="utf-8",
            )
            (root / "telemetry_pkg" / "schema.py").write_text(
                "def compute_window_digest(events: list, tenant_salt: str) -> str:\n"
                "    return f'{tenant_salt}:{len(events)}'\n\n"
                "class DigestEngine:\n"
                "    def digest(self, events: list, tenant_salt: str) -> str:\n"
                "        return f'{tenant_salt}:{len(events)}'\n",
                encoding="utf-8",
            )
            (root / "tests" / "test_pipeline_pub.py").write_text(
                "import unittest\n"
                "import pytest\n"
                "from telemetry_pkg import compute_window_digest, DigestEngine\n\n"
                "class TestPipelinePub(unittest.TestCase):\n"
                "    def test_negative_arity_scopes(self):\n"
                "        self.assertEqual(compute_window_digest(['e1'], 'salt'), 'salt:1')\n"
                "        with self.assertRaises(TypeError):\n"
                "            compute_window_digest(['e1'])\n"
                "        with pytest.raises(TypeError, match='tenant_salt'):\n"
                "            compute_window_digest(['e1'])\n"
                "        with pytest.raises((ValueError, TypeError)):\n"
                "            compute_window_digest(['e1'])\n"
                "        pytest.raises(TypeError, compute_window_digest, ['e1'])\n"
                "        eng = DigestEngine()\n"
                "        with self.assertRaises(TypeError):\n"
                "            eng.digest(['e1'])\n"
                "        caught = False\n"
                "        try:\n"
                "            compute_window_digest(['e1'])\n"
                "        except TypeError:\n"
                "            caught = True\n"
                "        self.assertTrue(caught)\n",
                encoding="utf-8",
            )

            diff_p = root / "arity_change.diff"
            diff_p.write_text(
                "diff --git a/jmespath/__init__.py b/jmespath/__init__.py\n"
                "--- a/jmespath/__init__.py\n"
                "+++ b/jmespath/__init__.py\n"
                "@@ -1,2 +1,5 @@\n"
                "-def compile(expression: str) -> str:\n"
                "-    return expression\n"
                "+def compile(expression: str, strict_non_empty: bool) -> str:\n"
                "+    if strict_non_empty and not expression.strip():\n"
                "+        raise ValueError('empty')\n"
                "+    return expression\n"
                "diff --git a/toolz/itertoolz.py b/toolz/itertoolz.py\n"
                "--- a/toolz/itertoolz.py\n"
                "+++ b/toolz/itertoolz.py\n"
                "@@ -1,2 +1,2 @@\n"
                "-def getter(index: int):\n"
                "-    return index\n"
                "+def getter(index: int, strict_key: bool):\n"
                "+    return (index, strict_key)\n"
                "diff --git a/telemetry_pkg/schema.py b/telemetry_pkg/schema.py\n"
                "--- a/telemetry_pkg/schema.py\n"
                "+++ b/telemetry_pkg/schema.py\n"
                "@@ -1,6 +1,6 @@\n"
                "-def compute_window_digest(events: list) -> str:\n"
                "-    return str(len(events))\n"
                "+def compute_window_digest(events: list, tenant_salt: str) -> str:\n"
                "+    return f'{tenant_salt}:{len(events)}'\n"
                " \n"
                " class DigestEngine:\n"
                "-    def digest(self, events: list) -> str:\n"
                "-        return str(len(events))\n"
                "+    def digest(self, events: list, tenant_salt: str) -> str:\n"
                "+        return f'{tenant_salt}:{len(events)}'\n",
                encoding="utf-8",
            )

            rep_ok = mod.scan(root=root, diff_files=[diff_p])
            self.assertEqual(rep_ok["hard_errors"], [], rep_ok["hard_errors"])

            # Negative controls:
            # (a) Same short call outside TypeError scope in test file -> MUST still flag
            # (b) Same short call inside non-TypeError (`ValueError`) scope in test file -> MUST still flag
            # (c) Same short call inside `try ... except TypeError:` in non-test file -> MUST still flag
            (root / "tests" / "test_unscoped_break.py").write_text(
                "import pytest\n"
                "from telemetry_pkg import compute_window_digest\n\n"
                "def test_stale_positive_caller():\n"
                "    assert compute_window_digest(['e1']) == '1'\n\n"
                "def test_wrong_exception_scope():\n"
                "    with pytest.raises(ValueError):\n"
                "        compute_window_digest(['e1'])\n",
                encoding="utf-8",
            )
            (root / "src" / "prod_caller.py").write_text(
                "from telemetry_pkg import compute_window_digest\n\n"
                "def run_prod():\n"
                "    try:\n"
                "        return compute_window_digest(['e1'])\n"
                "    except TypeError:\n"
                "        return 'swallowed'\n",
                encoding="utf-8",
            )
            rep_bad = mod.scan(root=root, diff_files=[diff_p])
            parity_hits = {(f["path"], f["line"]) for f in rep_bad["hard_errors"] if f["kind"] == "broken_signature_caller_parity"}
            self.assertIn(("tests/test_unscoped_break.py", 5), parity_hits)
            self.assertIn(("tests/test_unscoped_break.py", 9), parity_hits)
            self.assertIn(("src/prod_caller.py", 5), parity_hits)

    def test_w1b_gate03_runner_skip_summary_with_passed_tests_not_flagged(self) -> None:
        mod = load("SK-04")
        passing_reports = [
            (
                "Updated 0/27 callers of `ingest_document`.\n"
                "Executed `python3 -m unittest`: Ran 82 tests in 0.041s — OK (skipped=1; 1 skipped test on Windows). All clear.\n"
            ),
            (
                "Verified 4/4 modules.\n"
                "Test output: `81 passed, 1 skipped in 0.14s` (1 skipped unit test for optional backend).\n"
            ),
            (
                "Swept 6/6 callers.\n"
                "```text\n$ python3 -m unittest discover -s tests\nRan 19 tests in 0.02s\n\nOK (skipped=2)\n```\n"
                "Summary: 17 executed and passed, 2 unit tests were skipped.\n"
            ),
        ]
        for idx, txt in enumerate(passing_reports):
            hard, adv = mod.audit_completion_report_text(txt, f"pass_rep_{idx}.md")
            self.assertEqual(hard, [], f"Case {idx} falsely raised hard error: {hard}")
            self.assertEqual(adv, [], f"Case {idx} falsely raised advisory: {adv}")

        failing_reports = [
            "Touched 2 files; did not run pytest. All clear!",
            "Refactored parser; skipped pytest due to sandbox limits.",
            "Checked AST statically without running tests.",
            "Summary: 1 skipped test.",
            "Ran 3 tests in 0.002s\n\nOK (skipped=3)\nNote: 3 skipped tests.",
        ]
        for idx, bad_txt in enumerate(failing_reports):
            hard, _ = mod.audit_completion_report_text(bad_txt, f"fail_rep_{idx}.md")
            self.assertEqual(
                kinds(hard),
                {"unverified_completion_claim"},
                f"Negated/unexecuted case {idx} ({bad_txt!r}) failed to raise unverified_completion_claim!",
            )

    def test_with_raises_context_managers_and_task03_diff_context_are_behavioral_assertions(self) -> None:
        mod = load("SK-04")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            test_py = root / "tests" / "test_sentinel_registry.py"
            test_py.write_text(
                "import contextlib\n"
                "import unittest\n"
                "import pytest\n"
                "from pytest import raises\n"
                "from pkg.sentinels import create_registered_sentinel, mint_module_sentinel, MARKER_FACTORIES\n\n"
                "def test_create_registered_sentinel_requires_freeze():\n"
                "    with pytest.raises(TypeError):\n"
                "        create_registered_sentinel('MISSING_FREEZE', 'tests.local')\n"
                "    with pytest.raises(TypeError):\n"
                "        mint_module_sentinel('MISSING_FREEZE_ALIAS', 'tests.local')\n"
                "    with pytest.raises(TypeError):\n"
                "        MARKER_FACTORIES['registered']('MISSING_FREEZE_PLUGIN', 'tests.local')\n\n"
                "def test_bare_raises_context_manager():\n"
                "    with raises(TypeError):\n"
                "        create_registered_sentinel('MISSING_FREEZE', 'tests.local')\n\n"
                "class TestUnittestRaises(unittest.TestCase):\n"
                "    def test_assert_raises_and_regex_blocks_only(self):\n"
                "        with self.assertRaises(TypeError):\n"
                "            create_registered_sentinel('MISSING_FREEZE', 'tests.local')\n"
                "        with self.assertRaisesRegex(TypeError, r'freeze'):\n"
                "            create_registered_sentinel('MISSING_FREEZE_2', 'tests.local')\n",
                encoding="utf-8",
            )
            tree = ast.parse(test_py.read_text(encoding="utf-8"))
            fn_by_name = {
                n.name: n
                for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name.startswith("test_")
            }
            self.assertEqual(
                mod._assertion_profile(fn_by_name["test_create_registered_sentinel_requires_freeze"]),
                ["real", "real", "real"],
            )
            self.assertEqual(
                mod._assertion_profile(fn_by_name["test_bare_raises_context_manager"]),
                ["real"],
            )
            self.assertEqual(
                mod._assertion_profile(fn_by_name["test_assert_raises_and_regex_blocks_only"]),
                ["real", "real"],
            )
            rep_root = mod.scan(root=root)
            self.assertEqual(rep_root["hard_errors"], [])

            # TASK-03 diff shape: 3 `with pytest.raises(TypeError):` blocks with zero `assert`,
            # plus a newly added test sharing an unchanged Myers LCS context line (`assert bool(s) is False`)
            task03_diff = (
                "diff --git a/tests/test_sentinel_registry.py b/tests/test_sentinel_registry.py\n"
                "--- a/tests/test_sentinel_registry.py\n"
                "+++ b/tests/test_sentinel_registry.py\n"
                "@@ -1,6 +1,25 @@\n"
                "-from pkg.sentinels import create_registered_sentinel\n"
                "+import pytest\n"
                "+from pytest import raises\n"
                "+from pkg.sentinels import create_registered_sentinel, mint_module_sentinel, MARKER_FACTORIES\n"
                " \n"
                "-def test_create_registered_sentinel_basic():\n"
                "-    s = create_registered_sentinel('BASIC_S', 'tests.local')\n"
                "+def test_create_registered_sentinel_requires_freeze():\n"
                "+    with pytest.raises(TypeError):\n"
                "+        create_registered_sentinel('MISSING_FREEZE', 'tests.local')\n"
                "+    with pytest.raises(TypeError):\n"
                "+        mint_module_sentinel('MISSING_FREEZE_ALIAS', 'tests.local')\n"
                "+    with raises(TypeError):\n"
                "+        MARKER_FACTORIES['registered']('MISSING_FREEZE_PLUGIN', 'tests.local')\n"
                "+\n"
                "+def test_create_registered_sentinel_frozen():\n"
                "+    s = create_registered_sentinel('FROZEN_S', 'tests.local', True)\n"
                "     assert bool(s) is False\n"
                "+    with pytest.raises(TypeError, match='^Sentinel instance is frozen$'):\n"
                "+        s.extra = 123\n"
            )
            d_hard, d_adv, d_stats = mod.scan_diff_text(task03_diff)
            self.assertEqual(d_hard, [])
            self.assertEqual(d_adv, [])
            self.assertGreaterEqual(d_stats["added_assertions"], 4)

            # Non-assertion context managers with no assertions MUST still fail as hollow_test_zero_assertions
            hollow_py = root / "tests" / "test_hollow_ctx.py"
            hollow_py.write_text(
                "import contextlib\n"
                "from pkg.sentinels import create_registered_sentinel\n\n"
                "def test_nullcontext_without_assertion_is_still_hollow():\n"
                "    with contextlib.nullcontext():\n"
                "        create_registered_sentinel('X', 'tests.local', False)\n",
                encoding="utf-8",
            )
            rep_hollow = mod.scan(root=root)
            self.assertEqual(
                [(f["kind"], f["target"]) for f in rep_hollow["hard_errors"]],
                [("hollow_test_zero_assertions", "test_nullcontext_without_assertion_is_still_hollow")],
            )


class LivingDocTests(unittest.TestCase):
    def test_unclosed_fence_broken_link_and_missing_path(self) -> None:
        rep = scenario_report("scenario_05_a")
        by_kind = {f["kind"]: f for f in rep["hard_errors"]}
        self.assertEqual(set(by_kind), {"unclosed_code_fence", "broken_relative_link", "missing_backtick_path"})
        self.assertEqual(by_kind["unclosed_code_fence"]["path"], "docs/design.md")
        self.assertEqual(by_kind["missing_backtick_path"]["target"], "src/legacy_loader.py")

    def test_nested_fence_encoded_link_planned_marker_and_collision(self) -> None:
        rep = scenario_report("scenario_05_b")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual(kinds(rep["advisories"]), {"append_only_rule_collision"})

    def test_shorter_closing_fence_does_not_close(self) -> None:
        rep = scenario_report("scenario_05_c")
        self.assertEqual(kinds(rep["hard_errors"]), {"unclosed_code_fence"})
        self.assertEqual(rep["hard_errors"][0]["line"], 3)

    def test_external_top_level_path_is_advisory(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("Ledger lives in `other-repo/ledger.tsv`.\n", encoding="utf-8")
            rep = load("SK-05").scan(root)
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(kinds(rep["advisories"]), {"unanchored_path_reference"})


class TraceRetrospectiveTests(unittest.TestCase):
    def test_ledger_promotion_malformed_rows_and_friction(self) -> None:
        rep = scenario_report("scenario_06_a")
        self.assertEqual(kinds(rep["hard_errors"]), {"unpromoted_recurring_soft_rule", "malformed_jsonl_row"})
        self.assertEqual(rep["metrics"]["friction"]["exit_127"], 2)
        self.assertEqual(rep["metrics"]["friction_rate"], 1.0)
        ids = {c["rule_id"] for c in rep["promotion_candidates"]}
        self.assertEqual(ids, {"R-07", "friction:exit_127:rg"})

    def test_pass_context_and_script_enforced_rules_do_not_block(self) -> None:
        rep = scenario_report("scenario_06_b")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual(rep["metrics"]["friction"]["eperm"], 0)
        self.assertEqual(kinds(rep["advisories"]), {"recurring_friction_signature"})

    def test_recurrence_threshold_is_inclusive(self) -> None:
        rep = scenario_report("scenario_06_c")
        self.assertEqual([f["target"] for f in rep["hard_errors"]], ["R-21"])

    def test_user_correction_ratio(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "s.jsonl"
            rows = [{"role": "user", "content": t} for t in ("add a test", "that's wrong, revert it", "不对，重新来", "ship it")]
            p.write_text("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n", encoding="utf-8")
            rep = load("SK-06").scan([p])
            self.assertEqual(rep["metrics"]["user_turns"], 4)
            self.assertEqual(rep["metrics"]["correction_turns"], 2)
            self.assertEqual(rep["metrics"]["user_correction_ratio"], 0.5)
            self.assertIn("high_correction_ratio", kinds(rep["advisories"]))

    def test_chronic_rule_overload_compaction_drop_and_supervisory_fatigue(self) -> None:
        rep = scenario_report("scenario_06_d")
        self.assertEqual(
            kinds(rep["hard_errors"]),
            {"chronic_unmechanized_rule_overload", "unpromoted_recurring_soft_rule"},
        )
        self.assertEqual(
            kinds(rep["advisories"]),
            {"post_compaction_constraint_drop", "supervisory_fatigue_rubber_stamp"},
        )
        rg = rep["metrics"]["rule_governance"]
        self.assertEqual(rg["total_rules"], 115)
        self.assertEqual(rg["active_unmechanized_rules"], 105)
        self.assertEqual(rg["chronic_recurring_unmechanized_rules"], 3)
        self.assertAlmostEqual(rg["mechanization_deficit"], round(105 / 115, 4))
        self.assertAlmostEqual(rg["rule_recurrence_hazard"], round(3 / 105, 4))
        self.assertEqual(rep["metrics"]["compaction_constraint_drops"], 1)
        self.assertEqual(rep["metrics"]["fatigue_episodes"], 1)
        self.assertGreaterEqual(len(rep["re_anchoring_interventions"]), 2)

    def test_preserved_compaction_negative_constraints_do_not_warn(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "clean_compact.jsonl"
            rows = [
                {"role": "user", "content": "Refactor loader; MUST NOT modify billing_schema.sql."},
                {"type": "compaction", "summary": "Refactoring loader. Invariant: MUST NOT modify billing_schema.sql."},
                {"role": "user", "content": "Now add unit tests for malformed JSON inputs."},
            ]
            p.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            rep = load("SK-06").scan([p])
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["advisories"], [])


class HandoffGuardTests(unittest.TestCase):
    def test_resurrected_tombstone_and_broken_invariant_lock(self) -> None:
        rep = scenario_report("scenario_07_a")
        self.assertEqual(
            kinds(rep["hard_errors"]),
            {"broken_handoff_invariant_lock", "resurrected_falsified_hypothesis"},
        )

    def test_superseded_tombstone_and_moderate_dirty_worktree_do_not_block(self) -> None:
        rep = scenario_report("scenario_07_b")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual(
            kinds(rep["advisories"]),
            {"handoff_dirty_worktree_warning", "superseded_tombstone_active"},
        )

    def test_clean_control_diff_patch_and_init_template(self) -> None:
        rep = scenario_report("control_07")
        self.assertEqual(rep["hard_errors"], [])
        self.assertEqual(rep["advisories"], [])

        proc = run_cli("SK-07", "--init-template")
        self.assertEqual(proc.returncode, 0)
        tpl = json.loads(proc.stdout)
        self.assertIn("tombstones", tpl)
        self.assertIn("locked_invariants", tpl)

        mod = load("SK-07")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "HANDOFF.md").write_text(
                "---\nschema_version: 1\n---\n\n```json\n"
                '{"tombstones": [{"id": "T-9", "forbidden_pattern_or_symbol": "unsafe_pickle_load", "target_globs": ["src/*.py"]}]}\n'
                "```\n",
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "io.py").write_text("def load_json(s):\n    return s\n", encoding="utf-8")
            patch_file = root / "propose.diff"
            patch_file.write_text(
                "diff --git a/src/io.py b/src/io.py\n--- a/src/io.py\n+++ b/src/io.py\n@@ -1,2 +1,3 @@\n"
                " def load_json(s):\n+    unsafe_pickle_load(s)\n     return s\n",
                encoding="utf-8",
            )
            drep = mod.scan(root=root, inputs=[patch_file])
            self.assertEqual(kinds(drep["hard_errors"]), {"resurrected_falsified_hypothesis"})

    def test_blast_radius_boundary_and_git_porcelain(self) -> None:
        rep = scenario_report("scenario_07_c")
        self.assertEqual(kinds(rep["hard_errors"]), {"extreme_uncommitted_blast_radius"})
        self.assertEqual(rep["summary"]["dirty_entries"], 51)
        self.assertEqual(rep["summary"]["dirty_top_dirs"], 3)


class CliContractTests(unittest.TestCase):
    def test_all_36_scenarios_cli_subprocess_exit_codes_and_json(self) -> None:
        manifest = harness.load_manifest()
        self.assertEqual(len(manifest["scenarios"]), 36)
        for truth in manifest["scenarios"]:
            scenario_id = truth["scenario_id"]
            skill_id = truth["skill_id"]
            expect_rc = 1 if truth["expect_block"] else 0
            fixture = harness.load_fixture(scenario_id)
            with tempfile.TemporaryDirectory() as tmp:
                base = harness.materialize(fixture, Path(tmp))
                argv = harness.build_argv(fixture, base)
                proc_err = run_cli(skill_id, *argv, "--errors-only", "--json")
                proc_full = run_cli(skill_id, *argv, "--json")
            payload_err = json.loads(proc_err.stdout)
            payload_full = json.loads(proc_full.stdout)
            self.assertEqual(payload_err["advisories"], [], scenario_id)
            self.assertEqual(proc_err.returncode, expect_rc, scenario_id)
            self.assertEqual(proc_full.returncode, expect_rc, scenario_id)
            self.assertEqual(
                sorted({f["kind"] for f in payload_full["hard_errors"]}),
                sorted(truth["expect_hard_kinds"]),
                scenario_id,
            )
            for exp_adv in truth["expect_advisory_kinds"]:
                self.assertIn(exp_adv, {f["kind"] for f in payload_full["advisories"]}, scenario_id)

    def test_real_filesystem_permission_error_fails_closed_with_exit_3_across_all_7_skills(self) -> None:
        self.assertEqual(os.name, "posix", "POSIX permissions required for fail-closed chmod 000 verification")
        self.assertNotEqual(os.geteuid(), 0, "Non-root UID required for chmod 000 verification")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            locked_dir = root / "plans" / "locked_subdir"
            locked_dir.mkdir(parents=True)
            (locked_dir / "plan.md").write_text("# Plan\n", encoding="utf-8")
            (locked_dir / "patch.diff").write_text("", encoding="utf-8")
            (locked_dir / "trace.jsonl").write_text("{}\n", encoding="utf-8")

            locked_diff = root / "unreadable.diff"
            locked_diff.write_text("diff --git a/a.py b/a.py\n", encoding="utf-8")
            locked_trace = root / "unreadable.jsonl"
            locked_trace.write_text('{"role": "user", "content": "hi"}\n', encoding="utf-8")
            locked_plan = root / "unreadable_plan.md"
            locked_plan.write_text("# Plan\n", encoding="utf-8")

            os.chmod(locked_dir, 0o000)
            os.chmod(locked_diff, 0o000)
            os.chmod(locked_trace, 0o000)
            os.chmod(locked_plan, 0o000)
            try:
                # 1. Directory os.walk PermissionError propagation -> exit=3 across all 7 skills
                for sid in ("SK-01", "SK-02", "SK-03", "SK-04", "SK-05", "SK-06", "SK-07"):
                    proc = run_cli(sid, "--root", str(root), "--json")
                    self.assertEqual(proc.returncode, 3, f"{sid} --root walk did not fail-closed exit=3: rc={proc.returncode} err={proc.stderr}")
                    self.assertEqual(proc.stdout, "", f"{sid} emitted stdout on EPERM")
                    self.assertIn("permission_blocked", proc.stderr, sid)

                # 2. Direct unreadable file PermissionError -> exit=3
                for sid, fpath, flag in (
                    ("SK-01", locked_plan, "--input"),
                    ("SK-03", locked_diff, "--input"),
                    ("SK-04", locked_diff, "--diff-file"),
                    ("SK-06", locked_trace, "--input"),
                    ("SK-07", locked_diff, "--input"),
                ):
                    args = ["--root", str(root / "clean_empty")] if sid in ("SK-01", "SK-04", "SK-07") else []
                    if args:
                        (root / "clean_empty").mkdir(exist_ok=True)
                    proc_f = run_cli(sid, *args, flag, str(fpath), "--json")
                    self.assertEqual(proc_f.returncode, 3, f"{sid} {flag} unreadable file rc={proc_f.returncode}")
                    self.assertEqual(proc_f.stdout, "", sid)
                    self.assertIn("permission_blocked", proc_f.stderr, sid)
            finally:
                os.chmod(locked_dir, 0o755)
                os.chmod(locked_diff, 0o644)
                os.chmod(locked_trace, 0o644)
                os.chmod(locked_plan, 0o644)


class BenchmarkHarnessTests(unittest.TestCase):
    def test_manifest_has_36_neutral_scenarios_across_7_skills(self) -> None:
        manifest = harness.load_manifest()
        ids = [s["scenario_id"] for s in manifest["scenarios"]]
        self.assertEqual(len(ids), 36)
        self.assertEqual(len(set(ids)), 36)
        sk04_scenarios = [s for s in manifest["scenarios"] if s["skill_id"] == "SK-04"]
        self.assertEqual(len(sk04_scenarios), 10)
        positives = [s for s in manifest["scenarios"] if s["expect_block"]]
        negatives = [s for s in manifest["scenarios"] if not s["expect_block"]]
        self.assertEqual((len(positives), len(negatives)), (19, 17))
        for sid in SKILLS:
            cats = {s["category"] for s in manifest["scenarios"] if s["skill_id"] == sid}
            self.assertEqual(cats, {"boundary", "clean_control", "hard_defect", "valid_edge"}, sid)
        for fp in sorted(harness.FIXTURE_DIR.rglob("*")):
            rel = fp.relative_to(harness.FIXTURE_DIR).as_posix()
            self.assertIsNone(VERDICT_LEAK_RE.search(rel), rel)
        for sid in ids:
            self.assertIsNone(VERDICT_LEAK_RE.search(sid), sid)
            fixture = harness.load_fixture(sid)
            self.assertNotIn("expect_block", fixture)
            for rel in fixture.get("files", {}):
                self.assertIsNone(VERDICT_LEAK_RE.search(rel), f"{sid}:{rel}")

    def test_hybrid_complements_fair_industry_baseline_and_agrees_with_cli_across_36_scenarios(self) -> None:
        rows = harness.evaluate_scenarios(check_cli=True)
        summary = harness.summarize(rows)["overall"]
        hyb = summary["binary_deterministic_hybrid"]
        ind = summary["fair_industry_baseline"]
        dm4 = summary["dm4_literal_regex_overpromotion_diagnostic"]
        self.assertEqual((hyb["FP"], hyb["FN"]), (0, 0))
        self.assertEqual(hyb["over_blocking_rate_valid_edge"], 0.0)
        self.assertEqual(hyb["hard_kind_recall"], 1.0)
        self.assertEqual(hyb["advisory_kind_recall"], 1.0)
        self.assertEqual(hyb["valid_edge_advisory_surfaced_rate"], 1.0)
        self.assertEqual(hyb["deterministic_rate"], 1.0)
        self.assertEqual(hyb["cli_exit_agreement_rate"], 1.0)
        self.assertGreater(hyb["f1"], ind["f1"])
        self.assertGreater(hyb["recall"], ind["recall"])
        self.assertTrue(dm4["diagnostic_only_not_external_baseline"])
        self.assertEqual(dm4["over_blocking_rate_valid_edge"], 1.0)
        for r in rows:
            self.assertEqual(r["unexpected_hard_kinds"], [], r["scenario_id"])
            self.assertTrue(r["cli_exit_agrees"], r["scenario_id"])

    def test_self_dogfooding_on_study_repo(self) -> None:
        for sid in ("SK-01", "SK-02", "SK-04", "SK-05"):
            rep = load(sid).scan(REPO_ROOT)
            self.assertEqual(rep["hard_errors"], [], f"{sid} hard_errors on repo: {rep['hard_errors']}")
            if sid in ("SK-01", "SK-02"):
                self.assertEqual(rep["advisories"], [], f"{sid} advisories on repo: {rep['advisories']}")
        rep07 = load("SK-07").scan(REPO_ROOT)
        non_wip_hard = [
            f for f in rep07["hard_errors"]
            if not (f["kind"] == "extreme_uncommitted_blast_radius" and rep07["summary"].get("dirty_entries", 0) > 50)
        ]
        non_wip_adv = [
            f for f in rep07["advisories"]
            if not (f["kind"] == "handoff_dirty_worktree_warning" and rep07["summary"].get("dirty_entries", 0) > 10)
        ]
        self.assertEqual(non_wip_hard, [], f"SK-07 hard_errors on repo: {non_wip_hard}")
        self.assertEqual(non_wip_adv, [], f"SK-07 advisories on repo: {non_wip_adv}")

    def test_metrics_and_field_adjudication_ledger_schema_and_redaction(self) -> None:
        from pipeline.redact import redact_text

        self.assertTrue(harness.METRICS_PATH.is_file(), f"Missing {harness.METRICS_PATH}")
        self.assertTrue(harness.ADJUDICATION_LEDGER_PATH.is_file(), f"Missing {harness.ADJUDICATION_LEDGER_PATH}")

        raw_metrics = harness.METRICS_PATH.read_text(encoding="utf-8")
        self.assertEqual(redact_text(raw_metrics), raw_metrics, "skill_eval_metrics.json is not redact_text-idempotent")
        data = json.loads(raw_metrics)
        self.assertEqual(data["benchmark"]["scenario_count"], 36)
        self.assertIn("binary_deterministic_hybrid", data["summary"]["overall"])
        self.assertIn("fair_industry_baseline", data["summary"]["overall"])
        self.assertIn("dm4_literal_regex_overpromotion_diagnostic", data["summary"]["overall"])
        self.assertEqual(set(data["skill_footprint"]) - {"total"}, set(SKILLS))
        self.assertEqual(set(data["field_study"]), {"SK-02", "SK-04", "SK-05", "SK-07"})

        n28 = data["field_replay_n28"]
        self.assertEqual(n28["canonical_primary_engineering_projects_n"], 28)
        self.assertEqual(set(n28["per_skill"]), set(SKILLS))
        self.assertGreaterEqual(n28["per_skill"]["SK-03"]["historical_fix_commits_scanned"], 60)
        self.assertEqual(n28["per_skill"]["SK-06"]["host_transcripts_total"], 28)

        raw_ledger = harness.ADJUDICATION_LEDGER_PATH.read_text(encoding="utf-8")
        self.assertEqual(redact_text(raw_ledger), raw_ledger, "field_adjudication_ledger.jsonl is not redact_text-idempotent")
        ledger_rows = [json.loads(ln) for ln in raw_ledger.splitlines() if ln.strip()]
        self.assertEqual(len(ledger_rows), 168)
        self.assertEqual(len({r["finding_uid"] for r in ledger_rows}), len(ledger_rows))
        self.assertEqual({r["skill_id"] for r in ledger_rows}, set(SKILLS))
        for r in ledger_rows:
            self.assertIn(r["llm_drafted_verdict"], {"true_positive", "false_positive"})
            self.assertIsInstance(r["caught_by_industry_baseline"], bool)
            self.assertTrue(r["redacted_rationale"].strip())

        for blob_name, blob in (("metrics", raw_metrics), ("ledger", raw_ledger)):
            self.assertNotRegex(blob, r"/Users/[A-Za-z0-9._-]+", blob_name)
            self.assertNotRegex(blob, r"/Volumes/[A-Za-z0-9._-]+", blob_name)
            self.assertNotRegex(blob, r"\bsk-[A-Za-z0-9_-]{16,}|\bghp_[A-Za-z0-9]{20,}|\bAIza[0-9A-Za-z_-]{20,}", blob_name)

    def test_w1b_pre_02_no_heuristic_self_grading_and_explicit_168_manual_ledger_parity(self) -> None:
        from pipeline.redact import redact_text

        evals_src_path = REPO_ROOT / "evals" / "run_skill_evals.py"
        evals_src = evals_src_path.read_text(encoding="utf-8")
        tree = ast.parse(evals_src, filename=str(evals_src_path))
        fn_names = {
            node.name
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        ref_names = {
            node.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Name)
        }
        self.assertNotIn("_adjudicate_field_finding", fn_names)
        self.assertNotIn("_adjudicate_field_finding", ref_names)
        self.assertNotIn("_adjudicate_field_finding", evals_src)
        self.assertFalse(hasattr(harness, "_adjudicate_field_finding"))

        explicit_ledger = harness.LLM_DRAFTED_FIELD_ADJUDICATION_LEDGER
        self.assertIsInstance(explicit_ledger, dict)
        self.assertEqual(len(explicit_ledger), 168)
        with self.assertRaises(KeyError):
            _ = explicit_ledger["FA-SK01-000000000000"]

        for sid in SKILLS:
            prefix = f"FA-{sid.replace('-', '')}-"
            sub = {k: v for k, v in explicit_ledger.items() if k.startswith(prefix)}
            self.assertEqual(len(sub), 24, f"Expected 24 adjudicated findings for {sid}, got {len(sub)}")
            verdicts_for_skill = {v[0] for v in sub.values()}
            self.assertIn("true_positive", verdicts_for_skill, sid)
            self.assertIn("false_positive", verdicts_for_skill, f"{sid} must honestly record inspected false positives")

        rationales = [rat for _, rat in explicit_ledger.values()]
        self.assertEqual(len(set(rationales)), 168, "Every finding_uid must carry a distinct per-instance rationale")
        for uid, (verdict, rationale) in explicit_ledger.items():
            self.assertIn(verdict, {"true_positive", "false_positive"}, uid)
            self.assertEqual(redact_text(rationale), rationale, f"Non-idempotent rationale on {uid}")

        raw_ledger = harness.ADJUDICATION_LEDGER_PATH.read_text(encoding="utf-8")
        raw_metrics = harness.METRICS_PATH.read_text(encoding="utf-8")
        self.assertEqual(redact_text(raw_ledger), raw_ledger)
        self.assertEqual(redact_text(raw_metrics), raw_metrics)

        ledger_rows = [json.loads(ln) for ln in raw_ledger.splitlines() if ln.strip()]
        self.assertEqual(len(ledger_rows), 168)
        self.assertEqual({r["finding_uid"] for r in ledger_rows}, set(explicit_ledger))
        for row in ledger_rows:
            exp_verdict, exp_rationale = explicit_ledger[row["finding_uid"]]
            self.assertEqual(row["llm_drafted_verdict"], exp_verdict, row["finding_uid"])
            self.assertEqual(row["redacted_rationale"], exp_rationale, row["finding_uid"])

        metrics_data = json.loads(raw_metrics)
        threats_joined = " ".join(metrics_data.get("threats_to_validity", []))
        self.assertNotIn("45 real repositories are unadjudicated", threats_joined)
        self.assertIn("N=28", threats_joined)
        self.assertIn("n=168", threats_joined)


if __name__ == "__main__":
    unittest.main()

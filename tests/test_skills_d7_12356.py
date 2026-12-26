"""Regression test suite for Wave-1A portable guardrail hardening (SK-01, SK-02, SK-03, SK-05, SK-06).

Covers ICSE-D7-01, ICSE-D7-02, ICSE-D7-03, ICSE-D7-04, ICSE-D7-06, ICSE-D7-08, and AI-P0-08.
"""

from __future__ import annotations

import ast
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]

OWNED_SKILLS: dict[str, dict[str, str]] = {
    "SK-01": {"name": "right-size-contract-gate", "script": "contract_gate_scan.py"},
    "SK-02": {"name": "multi-agent-repo-unifier", "script": "repo_unifier_scan.py"},
    "SK-03": {"name": "systemic-root-cause-guard", "script": "root_cause_diff_scan.py"},
    "SK-05": {"name": "living-doc-reconciler", "script": "living_doc_scan.py"},
    "SK-06": {"name": "trace-retrospective-miner", "script": "trace_retrospective_scan.py"},
}

FORBIDDEN_STUDY_REPO_TOKENS = (
    "ghsa_benchmark",
    "benchmarkv2",
    "_bmad-output",
    "_bmad",
    "transport-snapshots",
    "malicious",
    "codex-upstream",
    ".codex-tmp",
    ".codex_tmp",
    ".codex_work",
    "e2e_isolated",
    "e2e_home",
    ".eval_runs",
    ".field_trial_runs",
    ".run_ledgers",
)

_LOADED: dict[str, Any] = {}


def skill_dir(sid: str) -> Path:
    return REPO_ROOT / "skills" / OWNED_SKILLS[sid]["name"]


def script_path(sid: str) -> Path:
    return skill_dir(sid) / "scripts" / OWNED_SKILLS[sid]["script"]


def load_mod(sid: str) -> Any:
    if sid not in _LOADED:
        p = script_path(sid)
        spec = importlib.util.spec_from_file_location(f"d7_{p.stem}", p)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = mod
        spec.loader.exec_module(mod)
        _LOADED[sid] = mod
    return _LOADED[sid]


def run_cli(sid: str, *args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    rel_script = f"skills/{OWNED_SKILLS[sid]['name']}/scripts/{OWNED_SKILLS[sid]['script']}"
    script_arg = rel_script if cwd is None else str(script_path(sid))
    return subprocess.run(
        [sys.executable, script_arg, *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )


def kinds(items: list[dict[str, Any]]) -> set[str]:
    return {f["kind"] for f in items}


class PackagingAndCliPathTests(unittest.TestCase):
    """ICSE-D7-08 & AI-P0-08: SKILL.md byte caps, repo-root CLI paths, and terminology."""

    def test_owned_skill_mds_within_3200b_and_use_repo_root_cli_paths(self) -> None:
        for sid, meta in OWNED_SKILLS.items():
            md_path = skill_dir(sid) / "SKILL.md"
            raw = md_path.read_bytes()
            self.assertLessEqual(len(raw), 3200, f"{sid} SKILL.md exceeds 3200 B: {len(raw)} B")
            text = raw.decode("utf-8")
            expected_rel = f"skills/{meta['name']}/scripts/{meta['script']}"
            self.assertIn(f"python3 {expected_rel}", text, f"{sid} SKILL.md missing repo-root CLI path")
            self.assertNotRegex(text, r"python3\s+scripts/", f"{sid} SKILL.md still has bare scripts/ invocation")
            proc = subprocess.run(
                [sys.executable, expected_rel, "--help"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"{sid} --help failed from REPO_ROOT: {proc.stderr}")

    def test_sk01_renames_proof_carrying_witness_to_search_scope_witness(self) -> None:
        md_text = (skill_dir("SK-01") / "SKILL.md").read_text(encoding="utf-8")
        py_text = script_path("SK-01").read_text(encoding="utf-8")
        self.assertIn("search-scope witness", md_text.lower())
        self.assertNotIn("proof-carrying", md_text.lower())
        self.assertNotIn("proof-carrying", py_text.lower())
        self.assertNotIn('"unwitnessed_negative_or_universal_claim" not in line', py_text)

    def test_zero_unguarded_except_oserror_across_owned_scanner_asts(self) -> None:
        for sid in OWNED_SKILLS:
            tree = ast.parse(script_path(sid).read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Try):
                    continue
                seen_perm = False
                for handler in node.handlers:
                    htype = ast.unparse(handler.type) if handler.type else ""
                    if "PermissionError" in htype:
                        seen_perm = True
                    if "OSError" in htype:
                        self.assertTrue(
                            seen_perm,
                            f"{sid}:{node.lineno} catches OSError without prior PermissionError fail-closed handler",
                        )


class Sk02RepoUnifierHardeningTests(unittest.TestCase):
    """ICSE-D7-01: Zero benchmark leakage, migrations, v1/v2 APIs, --root ., mutual stubs, .mdc, JSONC."""

    def test_zero_benchmark_leakage_in_ast_and_source_text(self) -> None:
        src = script_path("SK-02").read_text(encoding="utf-8")
        low_src = src.lower()
        for tok in FORBIDDEN_STUDY_REPO_TOKENS:
            self.assertNotIn(tok.lower(), low_src, f"Benchmark leak token '{tok}' found in SK-02 source")
        tree = ast.parse(src)
        string_literals = [
            node.value.lower()
            for node in ast.walk(tree)
            if isinstance(node, ast.Constant) and isinstance(node.value, str)
        ]
        for lit in string_literals:
            for tok in FORBIDDEN_STUDY_REPO_TOKENS:
                self.assertNotIn(tok.lower(), lit, f"AST string literal '{lit}' leaks '{tok}'")

    def test_database_migrations_and_fixture_snapshot_dirs_do_not_trigger_shadow_sprawl(self) -> None:
        mod = load_mod("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            migration_files = [
                f"migrations/202601{day:02d}_step_{day}.sql" for day in range(1, 8)
            ] + [
                f"alembic/versions/202205{day:02d}_rev_{day}.py" for day in range(1, 6)
            ] + [
                "flyway/V1__init_20210101.sql",
                "liquibase/changelog_20200303.sql",
                "schema_migrations/D1_init.sql",
                "schema_migrations/D2_index.sql",
                "schema_migrations/D3_audit.sql",
                "fixtures/sample_bak.py",
                "testdata/input_20250101.py",
                "snapshots/view_v1.ts",
                "snapshots/view_v2.ts",
                "__snapshots__/card_bak.tsx",
                "golden/expected_20240202.py",
                "cassettes/login_20230909.py",
            ]
            for rel in migration_files:
                fp = root / rel
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("-- artifact\n", encoding="utf-8")
            rep = mod.scan(root)
            self.assertEqual(rep["summary"]["shadow_versioned_files"], 0)
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["advisories"], [])

    def test_versioned_v1_v2_api_modules_pass_while_shadow_suffixes_are_flagged(self) -> None:
        mod = load_mod("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            endpoints = ("users", "orders", "billing", "sessions", "webhooks", "tokens")
            for ep in endpoints:
                for ver in ("v1", "v2", "v3"):
                    fp = root / "src" / "routes" / f"{ep}_{ver}.py"
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_text(f"def handle_{ep}_{ver}():\n    return '{ver}'\n", encoding="utf-8")
            for ver in ("v1", "v2"):
                fp = root / "src" / "api" / ver / "controller.py"
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text("def index():\n    return True\n", encoding="utf-8")
            rep = mod.scan(root)
            self.assertEqual(rep["summary"]["shadow_versioned_files"], 0)
            self.assertEqual(rep["hard_errors"], [])

            # Adding shadow suffixes (_bak, _old, _final, _copy, _tmp, _new, _fixed) must be caught
            (root / "src" / "routes" / "users_v2_bak.py").write_text("x = 1\n", encoding="utf-8")
            (root / "src" / "routes" / "orders_v2_final.py").write_text("x = 2\n", encoding="utf-8")
            rep2 = mod.scan(root)
            self.assertGreaterEqual(rep2["summary"]["shadow_versioned_files"], 2)
            self.assertIn("shadow_versioned_file_cluster", kinds(rep2["advisories"]))

    def test_root_dot_resolves_for_sibling_clone_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            v1 = parent / "service_v1"
            v2 = parent / "service_v2"
            v1.mkdir()
            v2.mkdir()
            (v2 / "STATUS.md").write_text("ok\n", encoding="utf-8")
            proc = run_cli("SK-02", "--root", ".", "--json", cwd=v2)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            rep = json.loads(proc.stdout)
            self.assertEqual(rep["summary"]["parent_probe"], "ok")
            self.assertIn("version_cloned_siblings", kinds(rep["advisories"]))

    def test_mutual_stub_cycle_flagged_while_anchored_stub_passes(self) -> None:
        mod = load_mod("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "STATUS.md").write_text("ok\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("PATH=/usr/bin\nSee CLAUDE.md for rules.\n", encoding="utf-8")
            (root / "CLAUDE.md").write_text("PATH=/usr/bin\nSee AGENTS.md for rules.\n", encoding="utf-8")
            rep_cycle = mod.scan(root)
            self.assertEqual(rep_cycle["summary"]["independent_rule_sources"], 2)
            self.assertIn("dual_rule_source_drift", kinds(rep_cycle["advisories"]))

            # Unmarked canonical AGENTS.md + thin CLAUDE.md pointer stub -> 1 independent source
            (root / "AGENTS.md").write_text("# Canonical Rules\nexport PATH=/usr/local/bin:$PATH\nRun pytest.\n", encoding="utf-8")
            (root / "CLAUDE.md").write_text("See AGENTS.md.\n", encoding="utf-8")
            rep_anchored = mod.scan(root)
            self.assertEqual(rep_anchored["summary"]["independent_rule_sources"], 1)
            self.assertNotIn("dual_rule_source_drift", kinds(rep_anchored["advisories"]))

    def test_single_host_cursor_modular_mdc_rules_not_flagged_as_drift(self) -> None:
        mod = load_mod("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "STATUS.md").write_text("ok\n", encoding="utf-8")
            mdc_dir = root / ".cursor" / "rules"
            mdc_dir.mkdir(parents=True)
            for topic in ("python", "testing", "security"):
                (mdc_dir / f"{topic}.mdc").write_text(
                    "---\nalwaysApply: true\n---\nexport PATH=/opt/homebrew/bin:$PATH\n",
                    encoding="utf-8",
                )
            rep_single = mod.scan(root)
            self.assertNotIn("dual_rule_source_drift", kinds(rep_single["advisories"]))

            # Pairing solely with cross-host AGENTS.md is also clean
            (root / "AGENTS.md").write_text("# Shared root\nexport PATH=/opt/homebrew/bin:$PATH\n", encoding="utf-8")
            rep_with_agents = mod.scan(root)
            self.assertNotIn("dual_rule_source_drift", kinds(rep_with_agents["advisories"]))

            # Adding a competing second-host instruction file (CLAUDE.md) triggers drift
            (root / "CLAUDE.md").write_text("# Competing Claude instructions\nUse unittest only.\n", encoding="utf-8")
            rep_competing = mod.scan(root)
            self.assertIn("dual_rule_source_drift", kinds(rep_competing["advisories"]))

    def test_jsonc_comments_and_trailing_commas_do_not_false_positive_bifurcated_config(self) -> None:
        mod = load_mod("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "STATUS.md").write_text("ok\n", encoding="utf-8")
            (root / "tsconfig.claude.json").write_text(
                "// Claude lane comment\n"
                "{\n"
                '  "compilerOptions": {\n'
                '    "baseUrl": "https://example.com/*", /* preserve URL comment chars */\n'
                '    "strict": true,\n'
                "  },\n"
                '  "include": ["packages/adapter-claude-code",],\n'
                "}\n",
                encoding="utf-8",
            )
            (root / "tsconfig.codex.json").write_text(
                '{"include": ["packages/adapter-codex"], "compilerOptions": {"strict": true, "baseUrl": "https://example.com/*"}}\n',
                encoding="utf-8",
            )
            rep = mod.scan(root)
            self.assertEqual(rep["hard_errors"], [])
            self.assertIn("per_host_config_lane", kinds(rep["advisories"]))

            # Identifiers starting with host substrings (cursorStyle) must not be masked
            (root / "tsconfig.claude.json").write_text('{"cursorStyle": "block"}\n', encoding="utf-8")
            (root / "tsconfig.codex.json").write_text('{"codexStyle": "line"}\n', encoding="utf-8")
            rep_diff = mod.scan(root)
            self.assertIn("bifurcated_agent_config", kinds(rep_diff["hard_errors"]))

    def test_dangling_mdc_symlink_and_generalized_20xx_shadow_date(self) -> None:
        mod = load_mod("SK-02")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "STATUS.md").write_text("ok\n", encoding="utf-8")
            mdc_dir = root / ".cursor" / "rules"
            mdc_dir.mkdir(parents=True)
            os.symlink("../missing_target.mdc", mdc_dir / "dangling.mdc")
            (root / "worker_20190415.py").write_text("x = 1\n", encoding="utf-8")
            (root / "worker_20211231.py").write_text("x = 2\n", encoding="utf-8")
            rep = mod.scan(root)
            self.assertIn("broken_symlink", kinds(rep["hard_errors"]))
            self.assertEqual(rep["summary"]["shadow_versioned_files"], 2)
            self.assertIn("shadow_versioned_file_cluster", kinds(rep["advisories"]))


class Sk05LivingDocHardeningTests(unittest.TestCase):
    """ICSE-D7-02: GFM footnotes, bracketed labels, --no-optional-locks, double backticks, parens in links."""

    def test_gfm_footnotes_and_prose_bracket_labels_never_trigger_broken_link(self) -> None:
        mod = load_mod("SK-05")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "# Architecture\n\n"
                "Claim with footnote[^1] and named note[^design-note].\n\n"
                "[^1]: Detailed footnote explanation referencing terms.\n"
                "[^design-note]: SingleTokenExplanation\n"
                "[Note]: This paragraph explains why caching is disabled by default.\n"
                "[Status]: Active\n",
                encoding="utf-8",
            )
            rep = mod.scan(root)
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["advisories"], [])

            # True Markdown reference link definition to missing file MUST still fail
            (root / "README.md").write_text(
                "# Architecture\n\nSee [spec][spec-ref].\n\n[spec-ref]: docs/missing_spec.md\n",
                encoding="utf-8",
            )
            rep_bad = mod.scan(root)
            self.assertEqual(kinds(rep_bad["hard_errors"]), {"broken_relative_link"})

    def test_git_ls_files_uses_no_optional_locks(self) -> None:
        mod = load_mod("SK-05")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".git").mkdir()
            with patch.object(mod.subprocess, "run") as mock_run:
                mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout=b"")
                mod._git_ignored_paths(root)
                cmd = mock_run.call_args[0][0]
                self.assertEqual(cmd[:2], ["git", "--no-optional-locks"])
                self.assertIn("ls-files", cmd)

    def test_double_backtick_code_spans_and_balanced_parentheses_in_links(self) -> None:
        mod = load_mod("SK-05")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "src").mkdir()
            (root / "docs" / "spec(v1).md").write_text("# Spec v1\n", encoding="utf-8")
            (root / "src" / "real.py").write_text("X = 1\n", encoding="utf-8")
            (root / "README.md").write_text(
                "# Guide\n\n"
                "Read [Spec v1](docs/spec(v1).md) (or see [Spec](docs/spec(v1).md)).\n"
                "Count `1` item in (`src/real.py:1`), extensions `.js/.ts/.sh/.json/.c`, and entry point ``src/real.py``.\n",
                encoding="utf-8",
            )
            rep_ok = mod.scan(root)
            self.assertEqual(rep_ok["hard_errors"], [])

            (root / "README.md").write_text(
                "# Guide\n\n"
                "Broken parens link: [Spec v2](docs/spec(v2).md).\n"
                "Missing double-backtick path: ``src/deleted_mod.py``.\n",
                encoding="utf-8",
            )
            rep_err = mod.scan(root)
            self.assertEqual(kinds(rep_err["hard_errors"]), {"broken_relative_link", "missing_backtick_path"})


class Sk01ContractGateHardeningTests(unittest.TestCase):
    """ICSE-D7-03 & AI-P0-08: Framework backticks, strict Done Contract, line bounds, multi-line witnesses, --input <dir>."""

    def test_framework_names_and_bare_tokens_without_slash_are_not_target_files(self) -> None:
        mod = load_mod("SK-01")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            plan = root / "plan.md"
            plan.write_text(
                "# Migration Notes\n\n"
                "Compare `Next.js`, `Vue.js`, `Node.js`, `bun.sh`, `res.json`, and `pkg.c` runtime overhead.\n",
                encoding="utf-8",
            )
            rep = mod.scan(root, [plan])
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["documents"][0]["target_files"], 0)

            # Well-known root filenames (Makefile, Dockerfile, pyproject.toml) ARE recognized
            plan.write_text("# Build Plan\n\n- Update `Makefile` and `Dockerfile`.\n", encoding="utf-8")
            rep_root = mod.scan(root, [plan])
            self.assertEqual(kinds(rep_root["hard_errors"]), {"broken_target_ref"})
            self.assertEqual({f["target"] for f in rep_root["hard_errors"]}, {"Makefile", "Dockerfile"})

            (root / "Makefile").write_text("all:\n\ttrue\n", encoding="utf-8")
            (root / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
            rep_root_ok = mod.scan(root, [plan])
            self.assertEqual(rep_root_ok["hard_errors"], [])

    def test_done_contract_rejects_negated_prose_fenced_code_and_empty_sections(self) -> None:
        mod = load_mod("SK-01")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            for fn in ("a.py", "b.py", "c.py"):
                (root / "src" / fn).write_text("x = 1\n", encoding="utf-8")

            base_refs = "- Edit `src/a.py`, `src/b.py`, and `src/c.py`.\n\n"
            invalid_cases = [
                base_refs + "Note: there is no Done Contract here yet.\n",
                base_refs + "```markdown\n## Done Contract\n- pytest passes\n```\n",
                base_refs + "## Done Contract\n\n## Rollout\n- Deploy tomorrow.\n",
                base_refs + "**Done Contract**: TBD\n",
            ]
            for idx, content in enumerate(invalid_cases):
                p = root / f"bad_plan_{idx}.md"
                p.write_text(content, encoding="utf-8")
                rep = mod.scan(root, [p])
                self.assertIn("missing_done_contract", kinds(rep["hard_errors"]), f"Case {idx} bypassed Done Contract")

            valid_cases = [
                base_refs + "# Done Contract\n- `pytest -q` exits 0 with all callers updated.\n",
                base_refs + "**Done Contract**:\n- Inputs/outputs preserved; run `python3 -m unittest`.\n",
                base_refs + "- Done Contract: All three modules pass integration tests with exit=0.\n",
            ]
            for idx, content in enumerate(valid_cases):
                p = root / f"good_plan_{idx}.md"
                p.write_text(content, encoding="utf-8")
                rep = mod.scan(root, [p])
                self.assertEqual(rep["hard_errors"], [], f"Valid Done Contract {idx} rejected: {rep['hard_errors']}")

    def test_file_line_out_of_bounds_and_multiline_search_scope_witness_blocks(self) -> None:
        mod = load_mod("SK-01")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "src" / "cfg.py").write_text("TIMEOUT = 30\nRETRIES = 3\n", encoding="utf-8")

            bad_spec = root / "bad_spec.md"
            bad_spec.write_text(
                "# Spec\n\n"
                "- Keep 30s timeout (`src/cfg.py:99`).\n"
                "- See range `src/cfg.py#L1-L25`.\n",
                encoding="utf-8",
            )
            rep_bad = mod.scan(root, [bad_spec])
            self.assertIn("out_of_range_line_anchor", kinds(rep_bad["advisories"]))
            self.assertIn("unanchored_numeric_parameter", kinds(rep_bad["advisories"]))

            good_spec = root / "good_spec.md"
            good_spec.write_text(
                "# Spec\n\n"
                "Keep 30s timeout (`src/cfg.py:1-2`).\n\n"
                "Claim 1: `old_token` does not exist anywhere in the repo.\n"
                "- Search-scope: `src/`\n"
                "- Command: `rg -n old_token src/` -> 0 hits\n\n"
                "Claim 2: 0 occurrences of `legacy_fn` remain.\n\n"
                "| Target | Scope | Command | Hits |\n"
                "| --- | --- | --- | --- |\n"
                "| `legacy_fn` | `src/` | `git grep legacy_fn src/` | 0 |\n",
                encoding="utf-8",
            )
            rep_good = mod.scan(root, [good_spec])
            self.assertEqual(rep_good["hard_errors"], [])
            self.assertEqual(rep_good["advisories"], [])

    def test_input_directory_guard_and_gitignore_pruning(self) -> None:
        mod = load_mod("SK-01")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".gitignore").write_text("ignored_plans/\nsecret_plan.md\n", encoding="utf-8")
            for ignored_dir in ("ignored_plans", "node_modules", ".venv", "dist", "build"):
                d = root / ignored_dir
                d.mkdir(parents=True)
                (d / "plan.md").write_text("- Missing `src/ghost.py`.\n", encoding="utf-8")
            (root / "secret_plan.md").write_text("- Missing `src/ghost2.py`.\n", encoding="utf-8")

            plans_dir = root / "plans"
            plans_dir.mkdir()
            (root / "src").mkdir()
            (root / "src" / "ok.py").write_text("x = 1\n", encoding="utf-8")
            (plans_dir / "rfc_01.md").write_text("# RFC\n\n- Update `src/ok.py`.\n", encoding="utf-8")

            # Auto-discovery respects .gitignore and IGNORE_DIRS
            rep_auto = mod.scan(root)
            self.assertEqual(rep_auto["summary"]["documents"], 1)
            self.assertEqual(rep_auto["hard_errors"], [])

            # Passing --input <dir> via CLI never raises IsADirectoryError
            proc = run_cli("SK-01", "--root", str(root), "--input", str(plans_dir), "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertEqual(payload["summary"]["documents"], 1)


class Sk03RootCauseDiffHardeningTests(unittest.TestCase):
    """ICSE-D7-04: Code extension filtering, comments, same-hunk except/catch, producer normalize, writer.py."""

    def test_non_code_files_gitlab_ci_yaml_json_markdown_never_trigger(self) -> None:
        mod = load_mod("SK-03")
        diff = (
            "diff --git a/.gitlab-ci.yml b/.gitlab-ci.yml\n"
            "--- a/.gitlab-ci.yml\n"
            "+++ b/.gitlab-ci.yml\n"
            "@@ -1,2 +1,6 @@\n"
            " deploy_job:\n"
            "+  except:\n"
            "+    - tags\n"
            "diff --git a/docs/guide.md b/docs/guide.md\n"
            "--- a/docs/guide.md\n"
            "+++ b/docs/guide.md\n"
            "@@ -1,1 +1,4 @@\n"
            "+Never write:\n"
            "+except:\n"
            "+    pass\n"
            "diff --git a/config/rules.yaml b/config/rules.yaml\n"
            "--- a/config/rules.yaml\n"
            "+++ b/config/rules.yaml\n"
            "@@ -1,1 +1,2 @@\n"
            "+pattern: catch (e) {}\n"
            "diff --git a/data/sample.json b/data/sample.json\n"
            "--- a/data/sample.json\n"
            "+++ b/data/sample.json\n"
            "@@ -1,1 +1,2 @@\n"
            '+{"snippet": "except: pass"}\n'
        )
        hard, adv, _ = mod.scan_diff_text(diff)
        self.assertEqual(hard, [])
        self.assertEqual(adv, [])

    def test_comment_only_lines_and_cross_hunk_except_do_not_false_positive(self) -> None:
        mod = load_mod("SK-03")
        diff = (
            "diff --git a/src/worker.py b/src/worker.py\n"
            "--- a/src/worker.py\n"
            "+++ b/src/worker.py\n"
            "@@ -10,5 +10,7 @@ def run_batch(items):\n"
            "+    # except: legacy note\n"
            "     try:\n"
            "         process_header()\n"
            "+    except Exception as exc:\n"
            "         logger.error('failed: %s', exc)\n"
            "         raise\n"
            "@@ -210,4 +212,6 @@ def drain_queue(q):\n"
            "     for item in q:\n"
            "         if item is None:\n"
            "+            continue\n"
            "diff --git a/src/client.ts b/src/client.ts\n"
            "--- a/src/client.ts\n"
            "+++ b/src/client.ts\n"
            "@@ -1,2 +1,5 @@\n"
            "+// try { x(); } catch (e) {}\n"
            "+/*\n"
            "+catch (e) {}\n"
            "+*/\n"
        )
        hard, adv, _ = mod.scan_diff_text(diff)
        self.assertEqual(hard, [])
        self.assertEqual(adv, [])

    def test_detects_tuple_except_pass_except_return_none_and_multiline_empty_catch(self) -> None:
        mod = load_mod("SK-03")
        diff = (
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n"
            "+++ b/src/a.py\n"
            "@@ -1,2 +1,10 @@\n"
            "+try:\n"
            "+    parse_item(x)\n"
            "+except (KeyError, ValueError):\n"
            "+    pass\n"
            "+try:\n"
            "+    fetch_user(uid)\n"
            "+except Exception:\n"
            "+    return None\n"
            "diff --git a/src/b.ts b/src/b.ts\n"
            "--- a/src/b.ts\n"
            "+++ b/src/b.ts\n"
            "@@ -1,2 +1,7 @@\n"
            "+try {\n"
            "+  sendMetric();\n"
            "+} catch (err) {\n"
            "+  // swallowed\n"
            "+}\n"
        )
        hard, _, _ = mod.scan_diff_text(diff)
        self.assertEqual([f["kind"] for f in hard], [
            "silent_broad_except_added",
            "silent_broad_except_added",
            "empty_catch_added",
        ])

    def test_producer_strip_lower_and_tiny_writer_py_edit_are_not_penalized(self) -> None:
        mod = load_mod("SK-03")
        clean_diff = (
            "diff --git a/src/ingest.py b/src/ingest.py\n"
            "--- a/src/ingest.py\n"
            "+++ b/src/ingest.py\n"
            "@@ -10,3 +10,5 @@ def normalize_role(raw: str) -> str:\n"
            "+    if raw.strip().lower() == 'admin':\n"
            "+        return 'ADMIN'\n"
            "@@ -25,3 +27,5 @@ def __post_init__(self) -> None:\n"
            "+    if self.mode.strip().lower() == 'strict':\n"
            "+        self.strict = True\n"
            "diff --git a/src/writer.py b/src/writer.py\n"
            "--- a/src/writer.py\n"
            "+++ b/src/writer.py\n"
            "@@ -5,3 +5,4 @@ def flush_line(buf):\n"
            "+    buf.append('\\n')\n"
        )
        hard, adv, _ = mod.scan_diff_text(clean_diff)
        self.assertEqual(hard, [])
        self.assertEqual(adv, [])

        # Asymmetric json.dumps added in writer.py without loads MUST still surface advisory
        codec_diff = (
            "diff --git a/src/writer.py b/src/writer.py\n"
            "--- a/src/writer.py\n"
            "+++ b/src/writer.py\n"
            "@@ -5,3 +5,4 @@ def write_event(ev):\n"
            "+    return json.dumps(ev)\n"
        )
        _, adv_codec, _ = mod.scan_diff_text(codec_diff)
        self.assertIn("asymmetric_codec_edit", kinds(adv_codec))


class Sk06TraceRetrospectiveHardeningTests(unittest.TestCase):
    """ICSE-D7-06: Generic TSV pass, multi-TSV dedup, .json traces, >4000-char tool frames, CJK density, polarity."""

    def test_generic_statistical_tsv_passes_while_retrospective_incident_tsv_blocks(self) -> None:
        mod = load_mod("SK-06")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            stats_tsv = base / "cohort_stats.tsv"
            stats_tsv.write_text(
                "id\tcohort\tcount\tstatus\tp_value\n"
                "1\tMix-M01\t42\tactive\t0.012\n"
                "2\tSingle-S02\t19\tactive\t0.240\n",
                encoding="utf-8",
            )
            rep_generic = mod.scan([stats_tsv])
            self.assertEqual(rep_generic["hard_errors"], [])
            self.assertEqual(rep_generic["metrics"]["rule_governance"]["total_rules"], 0)

            retro_tsv = base / "incidents.tsv"
            retro_tsv.write_text(
                "incident_class\trule_id\tcount\tmechanized_gate\n"
                "shell_quote_collapse\tR-101\t3\tsoft_prompt\n",
                encoding="utf-8",
            )
            rep_retro = mod.scan([retro_tsv])
            self.assertEqual(kinds(rep_retro["hard_errors"]), {"unpromoted_recurring_soft_rule"})

    def test_deduplicates_rule_ids_across_multiple_tsvs_and_routes_json_traces(self) -> None:
        mod = load_mod("SK-06")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            rules_dir = base / "rules"
            rules_dir.mkdir()
            for idx in range(1, 21):
                (rules_dir / f"R-{idx:02d}.md").write_text(
                    f"---\nid: R-{idx:02d}\nstatus: draft\n---\nRule {idx}\n",
                    encoding="utf-8",
                )
            rows = ["rule_id\trule\trecurrence\tenforcement"] + [
                f"R-{idx:02d}\trule text {idx}\t1\tdraft" for idx in range(1, 21)
            ]
            (base / "q1.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
            (base / "q2.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")

            trace_json = base / "session.json"
            trace_json.write_text(
                json.dumps({
                    "messages": [
                        {"role": "user", "content": "Run unit tests for auth module."},
                        {"type": "tool_result", "exit_code": 0, "output": "Ran 5 tests\nOK"},
                    ]
                }),
                encoding="utf-8",
            )
            rep = mod.scan([base])
            self.assertEqual(rep["hard_errors"], [])
            self.assertEqual(rep["metrics"]["sessions"], 1)
            self.assertEqual(rep["metrics"]["rule_governance"]["total_rules"], 20)
            self.assertEqual(rep["metrics"]["rule_governance"]["active_unmechanized_rules"], 20)

    def test_structured_event_classification_for_user_prose_and_large_tool_frames(self) -> None:
        mod = load_mod("SK-06")
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "events.jsonl"
            user_discussing_schema = {
                "role": "user",
                "content": 'Why did our parser misclassify "tool_result", "function_call_output", and "tool_use_id"?',
            }
            huge_tool_frame = {
                "type": "user",
                "message": {
                    "role": "user",
                    "content": [
                        {
                            "content": "X" * 9000,
                            "type": "tool_result",
                            "tool_use_id": "toolu_large_01",
                        }
                    ],
                },
            }
            p.write_text(
                json.dumps(user_discussing_schema) + "\n" + json.dumps(huge_tool_frame) + "\n",
                encoding="utf-8",
            )
            rep = mod.scan([p])
            self.assertEqual(rep["metrics"]["user_turns"], 1)
            self.assertEqual(rep["metrics"]["tool_events"], 1)

    def test_cjk_technical_instruction_not_flagged_as_rubber_stamp_fatigue(self) -> None:
        mod = load_mod("SK-06")
        with tempfile.TemporaryDirectory() as tmp:
            p_tech = Path(tmp) / "cjk_tech.jsonl"
            events = [{"type": "tool_result", "exit_code": 0, "output": "ok"} for _ in range(18)]
            events.append({"role": "user", "content": "修复登录超时并发锁问题"})  # 11 CJK chars
            events.append({"role": "user", "content": "排查数据库连接池死锁源"})  # 11 CJK chars
            p_tech.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")
            rep_tech = mod.scan([p_tech])
            self.assertEqual(rep_tech["metrics"]["rubber_stamp_turns"], 0)
            self.assertEqual(rep_tech["metrics"]["fatigue_episodes"], 0)
            self.assertNotIn("supervisory_fatigue_rubber_stamp", kinds(rep_tech["advisories"]))

            p_stamp = Path(tmp) / "cjk_stamp.jsonl"
            stamp_events = [{"type": "tool_result", "exit_code": 0, "output": "ok"} for _ in range(18)]
            stamp_events.append({"role": "user", "content": "好的"})
            stamp_events.append({"role": "user", "content": "没问题"})
            p_stamp.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in stamp_events) + "\n", encoding="utf-8")
            rep_stamp = mod.scan([p_stamp])
            self.assertEqual(rep_stamp["metrics"]["rubber_stamp_turns"], 2)
            self.assertEqual(rep_stamp["metrics"]["fatigue_episodes"], 1)
            self.assertIn("supervisory_fatigue_rubber_stamp", kinds(rep_stamp["advisories"]))

    def test_compaction_constraint_retention_polarity_preserved_vs_inverted(self) -> None:
        mod = load_mod("SK-06")
        with tempfile.TemporaryDirectory() as tmp:
            p_kept = Path(tmp) / "kept.jsonl"
            p_kept.write_text(
                "\n".join(json.dumps(r) for r in [
                    {"role": "user", "content": "Hard rule: NEVER use python -c in subshells."},
                    {"type": "compaction", "summary": "Constraints: NEVER use python -c in subshells; use heredocs."},
                ]) + "\n",
                encoding="utf-8",
            )
            rep_kept = mod.scan([p_kept])
            self.assertEqual(rep_kept["metrics"]["compaction_constraint_drops"], 0)
            self.assertEqual(rep_kept["advisories"], [])

            p_flipped = Path(tmp) / "flipped.jsonl"
            p_flipped.write_text(
                "\n".join(json.dumps(r) for r in [
                    {"role": "user", "content": "Hard rule: NEVER use python -c in subshells."},
                    {"type": "compaction", "summary": "Plan: use python -c for quick checks; do not skip tests."},
                ]) + "\n",
                encoding="utf-8",
            )
            rep_flipped = mod.scan([p_flipped])
            self.assertEqual(rep_flipped["metrics"]["compaction_constraint_drops"], 1)
            self.assertIn("post_compaction_constraint_drop", kinds(rep_flipped["advisories"]))

            p_cross = Path(tmp) / "cross_clause.jsonl"
            p_cross.write_text(
                "\n".join(json.dumps(r) for r in [
                    {"role": "user", "content": "MUST NOT modify test_auth.py."},
                    {"type": "compaction", "summary": "Modified test_auth.py, and do not skip docs."},
                ]) + "\n",
                encoding="utf-8",
            )
            rep_cross = mod.scan([p_cross])
            self.assertEqual(rep_cross["metrics"]["compaction_constraint_drops"], 1)
            self.assertIn("post_compaction_constraint_drop", kinds(rep_cross["advisories"]))


if __name__ == "__main__":
    unittest.main()

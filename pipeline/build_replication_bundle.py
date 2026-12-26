#!/usr/bin/env python3
"""Build and verify clean public replication artifacts for Zenodo (`.zip`) and GitHub.

Produces two publication-ready outputs under `dist/` (gitignored):
1. `dist/github_public_repo/`: Clean, history-free public repository tree excluding
   internal working notes (`paper/reviews/`), raw local staging (`corpus/raw_staging/`),
   `.git/`, transient TeX/Python caches, and local logs.
2. `dist/zenodo_replication_package_v1.zip`: Deterministic, reproducible ZIP archive
   (top-level folder `agentic-se-replication-v1/`) ready for direct upload to Zenodo
   or journal/conference artifact evaluation portals, accompanied by
   `dist/MANIFEST_SHA256.json`.

Exit codes (tri-state contract):
- `0`: Clean build and verification passed.
- `1`: Hygiene, redaction, symlink, or living-doc verification failure.
- `3`: Fail-closed stop on `PermissionError` (`EPERM` / `EACCES`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from paper.latex.build_arxiv_bundle import (  # noqa: E402
    extract_sensitive_env_tokens,
    scrub_published_byline_emails,
)
from pipeline.redact import _IDENTIFIER_SLUG_RE, _scrub_hashed_proprietary_token, redact_text  # noqa: E402

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_EPERM = 3

DETERMINISTIC_ZIP_DT = (2026, 1, 1, 0, 0, 0)
DEFAULT_ZIP_PREFIX = "agentic-se-replication-v1"

EXCLUDED_DIR_NAMES: frozenset[str] = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "venv",
    ".idea",
    ".vscode",
    "dist",
})

EXCLUDED_REL_PREFIXES: tuple[str, ...] = (
    "paper/reviews/",
    "corpus/raw_staging/",
    "dist/",
)

EXCLUDED_FILE_NAMES: frozenset[str] = frozenset({
    ".DS_Store",
})

EXCLUDED_SUFFIXES: frozenset[str] = frozenset({
    ".pyc",
    ".pyo",
    ".pyd",
    ".tmp",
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
})

STRICT_REDACT_EXTS: frozenset[str] = frozenset({
    ".md",
    ".tex",
    ".json",
    ".jsonl",
    ".svg",
    ".bib",
})

BYLINE_EMAIL_ALLOWLIST: frozenset[str] = frozenset({
    "paper/manuscript-en.md",
    "paper/manuscript-zh.md",
    "paper/latex/main_en.tex",
    "paper/latex/main_zh.tex",
})

REQUIRED_PUBLIC_FILES: tuple[str, ...] = (
    "LICENSE",
    "CITATION.cff",
    ".zenodo.json",
    "README.md",
    "README_zh.md",
    "AGENTS.md",
    "STATUS.md",
    "corpus/README.md",
    "corpus/metrics/unified_empirical_summary.json",
    "paper/manuscript-en.md",
    "paper/manuscript-zh.md",
    "paper/latex/main_en.pdf",
    "paper/latex/main_zh.pdf",
    "paper/latex/arxiv_submission_en.tar.gz",
    "skills/enforce_closure_gate.py",
    "evals/run_skill_evals.py",
    "evals/verify_public_dataset.py",
    "evals/ablation/bootstrap_clean_clone.py",
    "evals/human_irr/compute_human_irr.py",
)

_HOME_PREFIX = "/" + "Users/"
_VOLUMES_PREFIX = "/" + "Volumes/"
_RFC2606_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9-]+\.)*example\.(?:com|net|org)\b",
    flags=re.IGNORECASE,
)


def is_excluded_relpath(rel_posix: str) -> bool:
    """Return True if a repo-relative POSIX path must be excluded from public release."""
    norm = rel_posix
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    if not norm:
        return True
    for pref in EXCLUDED_REL_PREFIXES:
        if norm == pref.rstrip("/") or norm.startswith(pref):
            return True
    parts = [seg for seg in norm.split("/") if seg]
    if not parts:
        return True
    if any(seg in EXCLUDED_DIR_NAMES for seg in parts):
        return True
    fname = parts[-1]
    if fname in EXCLUDED_FILE_NAMES:
        return True
    if any(fname.endswith(suf) for suf in EXCLUDED_SUFFIXES):
        return True
    return False


def discover_public_files(source_root: Path) -> list[str]:
    """Walk `source_root` deterministically, reject external symlinks, and return public relative paths."""
    root_resolved = source_root.resolve()
    discovered: list[str] = []

    def _on_walk_err(err: OSError) -> None:
        if isinstance(err, PermissionError):
            raise err
        raise err

    for cur_dir, dirs, files in os.walk(root_resolved, topdown=True, followlinks=False, onerror=_on_walk_err):
        cur_path = Path(cur_dir)
        rel_dir = cur_path.relative_to(root_resolved).as_posix()
        rel_dir_prefix = "" if rel_dir == "." else f"{rel_dir}/"

        kept_dirs: list[str] = []
        for d in sorted(dirs):
            cand_rel = f"{rel_dir_prefix}{d}"
            full_d = cur_path / d
            if is_excluded_relpath(f"{cand_rel}/"):
                continue
            if full_d.is_symlink():
                target = full_d.resolve()
                if not target.is_relative_to(root_resolved):
                    raise ValueError(f"External directory symlink forbidden in public bundle: {cand_rel} -> {target}")
                raise ValueError(f"Directory symlink forbidden in public bundle: {cand_rel}")
            kept_dirs.append(d)
        dirs[:] = kept_dirs

        for f in sorted(files):
            cand_rel = f"{rel_dir_prefix}{f}"
            if is_excluded_relpath(cand_rel):
                continue
            full_f = cur_path / f
            if full_f.is_symlink():
                target = full_f.resolve()
                if not target.is_relative_to(root_resolved):
                    raise ValueError(f"External file symlink forbidden in public bundle: {cand_rel} -> {target}")
                raise ValueError(f"Symlink file forbidden in public bundle: {cand_rel}")
            if full_f.is_file():
                discovered.append(cand_rel)

    return sorted(discovered)


def audit_public_file(full_path: Path, rel_posix: str, sensitive_tokens: set[str]) -> None:
    """Enforce privacy, redaction idempotence, and zero internal-review leaks on a public candidate."""
    suffix = full_path.suffix.lower()
    is_text_like = suffix in STRICT_REDACT_EXTS or suffix in {
        ".py",
        ".cff",
        ".tsv",
        ".txt",
        ".sh",
        ".toml",
        ".yaml",
        ".yml",
    } or full_path.name in {"LICENSE", "Makefile", ".gitignore"}

    if not is_text_like:
        return

    text = full_path.read_text(encoding="utf-8")
    for tok in sensitive_tokens:
        if tok in text:
            raise ValueError(f"{rel_posix}: contains sensitive local username/project token (len={len(tok)})")

    if suffix != ".py":
        if _HOME_PREFIX in text:
            raise ValueError(f"{rel_posix}: contains local home directory path")
        if _VOLUMES_PREFIX in text:
            raise ValueError(f"{rel_posix}: contains external volume path")

    if suffix in STRICT_REDACT_EXTS:
        if "agy-toc" in text:
            raise ValueError(f"{rel_posix}: contains internal `agy-toc` marker")
        if "paper/reviews/" in text:
            raise ValueError(f"{rel_posix}: references excluded internal `paper/reviews/` directory")
        expected = text
        if rel_posix in BYLINE_EMAIL_ALLOWLIST:
            expected = scrub_published_byline_emails(text)
        elif rel_posix.startswith("evals/ablation/"):
            expected = _RFC2606_EMAIL_RE.sub("<REDACTED_EMAIL>", text)
        if redact_text(text) != expected:
            raise ValueError(f"{rel_posix}: fails `redact_text` idempotence check")
    elif suffix == ".py":
        if _IDENTIFIER_SLUG_RE.sub(_scrub_hashed_proprietary_token, text) != text:
            raise ValueError(f"{rel_posix}: Python source contains unredacted proprietary slug")


def build_public_replication_artifacts(
    source_root: Path,
    output_dir: Path,
    *,
    zip_name: str = "zenodo_replication_package_v1.zip",
    github_dir_name: str = "github_public_repo",
    zip_prefix: str = DEFAULT_ZIP_PREFIX,
    sensitive_tokens: set[str] | None = None,
) -> dict[str, Any]:
    """Materialize `github_public_repo/`, deterministic `zenodo_replication_package_v1.zip`, and SHA-256 manifest."""
    tokens = extract_sensitive_env_tokens() if sensitive_tokens is None else sensitive_tokens
    rel_files = discover_public_files(source_root)

    rel_set = set(rel_files)
    for req in REQUIRED_PUBLIC_FILES:
        if req not in rel_set:
            raise ValueError(f"Missing required public replication artifact: {req}")
    for rel in rel_files:
        if (
            rel == ".git"
            or rel.startswith(".git/")
            or "/.git/" in f"/{rel}/"
            or rel.startswith("paper/reviews/")
            or rel.startswith("corpus/raw_staging/")
        ):
            raise ValueError(f"Forbidden internal path entered public file list: {rel}")
        audit_public_file(source_root / rel, rel, tokens)

    output_dir.mkdir(parents=True, exist_ok=True)
    gh_root = output_dir / github_dir_name
    if gh_root.exists():
        shutil.rmtree(gh_root)
    gh_root.mkdir(parents=True, exist_ok=True)

    file_digests: dict[str, dict[str, Any]] = {}
    total_bytes = 0

    zip_path = output_dir / zip_name
    if zip_path.exists():
        zip_path.unlink()

    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in rel_files:
            src_file = source_root / rel
            data = src_file.read_bytes()
            sha = hashlib.sha256(data).hexdigest()
            is_exec = bool(src_file.stat().st_mode & stat.S_IXUSR)

            dst_file = gh_root / rel
            dst_file.parent.mkdir(parents=True, exist_ok=True)
            dst_file.write_bytes(data)
            dst_file.chmod(0o755 if is_exec else 0o644)

            arcname = f"{zip_prefix}/{rel}" if zip_prefix else rel
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=DETERMINISTIC_ZIP_DT)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.create_system = 3  # UNIX
            unix_mode = 0o100755 if is_exec else 0o100644
            zinfo.external_attr = unix_mode << 16
            zf.writestr(zinfo, data)

            file_digests[rel] = {
                "bytes": len(data),
                "sha256": sha,
                "executable": is_exec,
            }
            total_bytes += len(data)

    zip_bytes = zip_path.read_bytes()
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()

    manifest: dict[str, Any] = {
        "schema_version": 1,
        "package_version": "1.0.0",
        "zip_archive": zip_path.name,
        "zip_prefix": zip_prefix,
        "zip_bytes": len(zip_bytes),
        "zip_sha256": zip_sha256,
        "github_snapshot_dir": github_dir_name,
        "files_total": len(rel_files),
        "uncompressed_bytes_total": total_bytes,
        "excluded_prefixes": list(EXCLUDED_REL_PREFIXES),
        "files": file_digests,
    }
    manifest_path = output_dir / "MANIFEST_SHA256.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    return manifest


def _purge_bytecode_caches(root: Path) -> None:
    """Remove any transient `__pycache__` folders or `.pyc`/`.pyo` files under `root`."""
    for p in sorted(root.rglob("*"), reverse=True):
        if p.is_file() and p.suffix in {".pyc", ".pyo"}:
            p.unlink(missing_ok=True)
        elif p.is_dir() and p.name == "__pycache__":
            shutil.rmtree(p, ignore_errors=True)


def verify_exported_snapshot(gh_root: Path) -> dict[str, Any]:
    """Run `living_doc_scan.py` and `run_skill_evals.py` inside `gh_root` without leaving `.pyc` host-path leaks."""
    clean_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        doc_scanner = gh_root / "skills" / "living-doc-reconciler" / "scripts" / "living_doc_scan.py"
        proc_doc = subprocess.run(
            [sys.executable, "-B", str(doc_scanner), "--root", str(gh_root), "--json"],
            cwd=gh_root,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc_doc.returncode == EXIT_EPERM:
            raise PermissionError(proc_doc.stderr or "living_doc_scan returned exit=3 (EPERM)")
        if proc_doc.returncode != 0:
            raise ValueError(
                f"living_doc_scan failed on exported snapshot (rc={proc_doc.returncode}):\n{proc_doc.stdout}\n{proc_doc.stderr}"
            )
        doc_report = json.loads(proc_doc.stdout)
        if doc_report["summary"]["hard_errors"] != 0 or doc_report["summary"]["advisories"] != 0:
            raise ValueError(f"Exported snapshot has living-doc findings: {doc_report}")

        skill_eval = gh_root / "evals" / "run_skill_evals.py"
        proc_eval = subprocess.run(
            [sys.executable, "-B", str(skill_eval), "--json"],
            cwd=gh_root,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc_eval.returncode == EXIT_EPERM:
            raise PermissionError(proc_eval.stderr or "run_skill_evals returned exit=3 (EPERM)")
        if proc_eval.returncode != 0:
            raise ValueError(f"run_skill_evals failed on exported snapshot (rc={proc_eval.returncode}):\n{proc_eval.stderr}")
        eval_report = json.loads(proc_eval.stdout)
        hyb = eval_report["summary"]["overall"]["binary_deterministic_hybrid"]
        if hyb["f1"] != 1.0 or hyb["over_blocking_rate_valid_edge"] != 0.0:
            raise ValueError(f"Unexpected Tier-1 conformance result in exported snapshot: {hyb}")

        dataset_verifier = gh_root / "evals" / "verify_public_dataset.py"
        proc_ds = subprocess.run(
            [sys.executable, "-B", str(dataset_verifier), "--root", str(gh_root), "--json"],
            cwd=gh_root,
            env=clean_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc_ds.returncode == EXIT_EPERM:
            raise PermissionError(proc_ds.stderr or "verify_public_dataset returned exit=3 (EPERM)")
        if proc_ds.returncode != 0:
            raise ValueError(
                f"verify_public_dataset failed on exported snapshot (rc={proc_ds.returncode}):\n{proc_ds.stdout}\n{proc_ds.stderr}"
            )
        ds_report = json.loads(proc_ds.stdout)
        if ds_report.get("status") != "VERIFIED":
            raise ValueError(f"Unexpected dataset verification status: {ds_report}")
    finally:
        _purge_bytecode_caches(gh_root)

    leftover_pyc = [p.relative_to(gh_root).as_posix() for p in gh_root.rglob("*.py[co]")]
    if leftover_pyc:
        raise ValueError(f"Bytecode files leaked into exported snapshot: {leftover_pyc}")

    return {
        "living_doc_markdown_docs": doc_report["summary"]["markdown_docs"],
        "living_doc_hard_errors": doc_report["summary"]["hard_errors"],
        "living_doc_advisories": doc_report["summary"]["advisories"],
        "tier1_hybrid_f1": hyb["f1"],
        "tier1_valid_edge_overblocking": hyb["over_blocking_rate_valid_edge"],
        "dataset_statistical_parity": ds_report["status"],
        "leftover_bytecode_files": 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build Zenodo (.zip) and GitHub public replication artifacts.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="Source repository root.")
    parser.add_argument("--output-dir", type=Path, default=REPO_ROOT / "dist", help="Destination directory.")
    parser.add_argument("--verify", action="store_true", help="Run living-doc and Tier-1 skill checks on exported snapshot.")
    args = parser.parse_args(argv)

    try:
        manifest = build_public_replication_artifacts(args.root, args.output_dir)
        summary: dict[str, Any] = {
            "files_total": manifest["files_total"],
            "uncompressed_mib": round(manifest["uncompressed_bytes_total"] / (1024 * 1024), 2),
            "zenodo_zip": str(args.output_dir / manifest["zip_archive"]),
            "zenodo_zip_mib": round(manifest["zip_bytes"] / (1024 * 1024), 2),
            "zenodo_zip_sha256": manifest["zip_sha256"],
            "github_snapshot_dir": str(args.output_dir / manifest["github_snapshot_dir"]),
        }
        if args.verify:
            summary["verification"] = verify_exported_snapshot(args.output_dir / manifest["github_snapshot_dir"])
        print(json.dumps(summary, indent=2))
        return EXIT_OK
    except PermissionError as exc:
        print(f"[build_replication_bundle] ERROR (exit=3): Permission denied ({exc}). Fail-closed.", file=sys.stderr)
        return EXIT_EPERM
    except Exception as exc:  # noqa: BLE001
        print(f"[build_replication_bundle] ERROR (exit=1): {exc}", file=sys.stderr)
        return EXIT_VIOLATION


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Bootstrap public OSS fixtures, vendored `pytest`, and template env mapping on a clean clone.

Run once after `git clone` so the entire 245-test `unittest` suite and Tier-3 ablation materializer
execute reproducibly without requiring any private host transcripts:

    python3 evals/ablation/bootstrap_clean_clone.py
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = REPO_ROOT / "evals" / "ablation" / "tasks_manifest.json"
RAW_STAGING = REPO_ROOT / "corpus" / "raw_staging"
OSS_DIR = RAW_STAGING / "tier3_oss_repos"
PYTEST_SITE = RAW_STAGING / "_pytest_site"
ENV_MAP_EXAMPLE = REPO_ROOT / "corpus" / "local_env_map.example.json"
ENV_MAP_TARGET = RAW_STAGING / "local_env_map.json"


def _bootstrap_env_map(dry_run: bool = False) -> None:
    if ENV_MAP_TARGET.is_file():
        print(f"[ok] local_env_map already present: {ENV_MAP_TARGET.relative_to(REPO_ROOT)}")
        return
    if dry_run:
        print(f"[dry-run] would copy {ENV_MAP_EXAMPLE.relative_to(REPO_ROOT)} -> {ENV_MAP_TARGET.relative_to(REPO_ROOT)}")
        return
    RAW_STAGING.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ENV_MAP_EXAMPLE, ENV_MAP_TARGET)
    print(f"[ok] initialized {ENV_MAP_TARGET.relative_to(REPO_ROOT)} from anonymized template")


def _bootstrap_pytest_site(dry_run: bool = False) -> None:
    if (PYTEST_SITE / "pytest").is_dir():
        print(f"[ok] vendored pytest already present: {PYTEST_SITE.relative_to(REPO_ROOT)}")
        return
    try:
        import pytest as _pt  # noqa: F401
        print("[ok] pytest already importable in active Python environment")
    except ImportError:
        pass
    if dry_run:
        print(f"[dry-run] would install pytest==8.3.4 into {PYTEST_SITE.relative_to(REPO_ROOT)}")
        return
    PYTEST_SITE.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [sys.executable, "-m", "pip", "install", "--quiet", "--target", str(PYTEST_SITE), "pytest>=8.0,<9.0"],
        check=True,
    )
    print(f"[ok] installed vendored pytest into {PYTEST_SITE.relative_to(REPO_ROOT)}")


def _bootstrap_oss_repos(dry_run: bool = False) -> list[str]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    matched: list[str] = []
    for repo_id, cfg in sorted((manifest.get("repositories") or {}).items()):
        is_oss = cfg.get("kind") == "external_public_oss" or bool(cfg.get("is_external_oss"))
        if not is_oss:
            continue
        url = str(cfg.get("github_url") or cfg["upstream_url"])
        sha = str(cfg.get("pinned_commit_sha") or cfg["pinned_sha"])
        rel_dest = str(cfg.get("source_rel_path") or cfg["local_staging_path"])
        matched.append(repo_id)
        dest = REPO_ROOT / rel_dest
        if (dest / ".git").exists():
            head = subprocess.run(
                ["git", "--no-optional-locks", "-C", str(dest), "rev-parse", "HEAD"],
                capture_output=True,
                text=True,
                check=False,
            ).stdout.strip()
            if head == sha:
                print(f"[ok] {repo_id} already pinned at {sha[:12]} ({rel_dest})")
                continue
        if dry_run:
            print(f"[dry-run] would clone {url} @ {sha} -> {rel_dest}")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if not (dest / ".git").exists():
            subprocess.run(["git", "clone", "--quiet", url, str(dest)], check=True)
        subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", sha], check=True)
        print(f"[ok] {repo_id} checked out at pinned SHA {sha[:12]} ({rel_dest})")
    if len(matched) < 3:
        raise RuntimeError(f"Expected >= 3 external OSS repositories in {MANIFEST_PATH}, found {matched!r}")
    return matched


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Bootstrap public OSS repos and pytest fixture site for clean clones.")
    ap.add_argument("--dry-run", action="store_true", help="Print actions without modifying disk.")
    args = ap.parse_args(argv)
    _bootstrap_env_map(dry_run=args.dry_run)
    _bootstrap_pytest_site(dry_run=args.dry_run)
    _bootstrap_oss_repos(dry_run=args.dry_run)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

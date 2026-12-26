#!/usr/bin/env python3
"""Incremental multi-agent trace inventory & repository cohort collector.

Features:
- Surveys all 4 local Agent families (Claude Code, Codex, Cursor, Antigravity) and
  3 human-labeled meta-governance repositories (`Meta-G01`, `Meta-G02`, `Meta-G03`).
- Classifies project workspaces into `single_agent`, `mixed_agent`, `meta_governance`,
  and `generic_agent_config` using canonical academic coded IDs from gitignored
  `corpus/raw_staging/local_env_map.json` (zero hardcoded real project or volume names).
- Fail-closed (`exit=3`) on `PermissionError` (`EPERM`/`EACCES`): never emits false-zero
  digests and never advances `.watermark.json` when sandboxed away from trace stores.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from pipeline.redact import (
    anonymize_cohort_entry,
    load_local_env_map,
    redact_text,
    render_case_markdown,
    snapshot_cutoff_for,
    write_jsonl_atomic,
)

EXIT_SANDBOX_BLOCKED = 3

HOME_DIR = Path.home()

BASE_AGENT_TRACE_SOURCES: list[dict[str, Any]] = [
    {
        "source_id": "claude_code:projects",
        "agent_family": "claude_code",
        "role": "raw_trace_store",
        "path": HOME_DIR / ".claude/projects",
        "exts": {".jsonl", ".json", ".md"},
        "required": True,
    },
    {
        "source_id": "codex:sessions",
        "agent_family": "codex",
        "role": "raw_trace_store",
        "path": HOME_DIR / ".codex/sessions",
        "exts": {".zst", ".jsonl", ".json"},
        "required": True,
    },
    {
        "source_id": "codex:archived_sessions",
        "agent_family": "codex",
        "role": "raw_trace_archive",
        "path": HOME_DIR / ".codex/archived_sessions",
        "exts": {".zst", ".jsonl"},
        "required": False,
    },
    {
        "source_id": "cursor:dot_cursor",
        "agent_family": "cursor",
        "role": "raw_trace_store",
        "path": HOME_DIR / ".cursor",
        "exts": {".jsonl", ".json", ".md", ".txt", ".db"},
        "required": True,
    },
    {
        "source_id": "cursor:global_storage",
        "agent_family": "cursor",
        "role": "ide_state_db",
        "path": HOME_DIR / "Library/Application Support/Cursor/User/globalStorage",
        "exts": {".vscdb", ".sqlite", ".db", ".json"},
        "required": False,
    },
    {
        "source_id": "cursor:workspace_storage",
        "agent_family": "cursor",
        "role": "ide_workspace_db",
        "path": HOME_DIR / "Library/Application Support/Cursor/User/workspaceStorage",
        "exts": {".vscdb", ".sqlite", ".db", ".json"},
        "required": False,
    },
    {
        "source_id": "antigravity:brain",
        "agent_family": "antigravity",
        "role": "raw_trace_store",
        "path": HOME_DIR / ".gemini/antigravity/brain",
        "exts": {".jsonl", ".json", ".md"},
        "required": True,
    },
    {
        "source_id": "antigravity:ide_brain",
        "agent_family": "antigravity",
        "role": "raw_trace_store",
        "path": HOME_DIR / ".gemini/antigravity-ide/brain",
        "exts": {".jsonl", ".json", ".md"},
        "required": False,
    },
]

SKIP_SUBDIRS = {
    "node_modules",
    "cache",
    "extensions",
    "plugins",
    "bin",
    "downloads",
    ".git",
    "__pycache__",
    ".venv",
}

DEFAULT_META_CODED_NAMES = {"Meta-G01", "Meta-G02", "Meta-G03", "Meta-G04"}
DEFAULT_STUDY_SELF_NAMES = {"Meta-G04"}
DEFAULT_EXCLUDED_DIRS = {"tmp", "scratch"}
ACTIVE_DIALOGUE_EARLIEST_DATE = "2025-09-13"
STATIC_CONFIG_EARLIEST_DATE = "2025-01-28"
POST_CUTOFF_BYTE_GROWTH_NOTE = (
    "Live os.scandir walks filter file creation by st_birthtime <= cutoff_ts; append-only SQLite/.jsonl "
    "stores born prior to cutoff_ts reflect live st_size unless read from the frozen trace_sources.jsonl snapshot."
)


def corpus_temporal_span_metadata(trace_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Separate static config mtime floor (`2025-01-28`, 24m) from active dialogue floor (`2025-09-13`, 15m)."""
    dates = [
        str(r.get("earliest_date"))
        for r in trace_rows
        if r.get("status") == "readable" and str(r.get("earliest_date") or "") not in ("", "N/A")
    ]
    latest = [
        str(r.get("latest_date"))
        for r in trace_rows
        if r.get("status") == "readable" and str(r.get("latest_date") or "") not in ("", "N/A")
    ]
    static_floor = min(dates) if dates else STATIC_CONFIG_EARLIEST_DATE
    end_date = max(latest) if latest else "2026-12-09"

    def _inclusive_calendar_months(d0: str, d1: str) -> int:
        y0, m0, _ = (int(x) for x in d0.split("-"))
        y1, m1, _ = (int(x) for x in d1.split("-"))
        return (y1 - y0) * 12 + (m1 - m0) + 1

    def _elapsed_months(d0: str, d1: str) -> int:
        t0 = datetime.strptime(d0, "%Y-%m-%d")
        t1 = datetime.strptime(d1, "%Y-%m-%d")
        return max(1, int(round((t1 - t0).days / 30.4375)))

    active_floor = ACTIVE_DIALOGUE_EARLIEST_DATE if ACTIVE_DIALOGUE_EARLIEST_DATE <= end_date else static_floor
    return {
        "static_config_earliest_date": static_floor,
        "calendar_mtime_months": _inclusive_calendar_months(static_floor, end_date),
        "active_dialogue_earliest_date": active_floor,
        "active_dialogue_months": _elapsed_months(active_floor, end_date),
        "latest_date": end_date,
        "post_cutoff_byte_growth_note": POST_CUTOFF_BYTE_GROWTH_NOTE,
    }
PREFERRED_CANONICAL_REPRESENTATIVES: dict[str, str] = {
    "Mix-M04": "Mix-M04A",
    "Clone-C00": "Clone-C02",
    "Proto-P03": "Proto-P03",
}


def compute_dir_sha1_jaccard(root_a: Path, root_b: Path) -> tuple[float, float]:
    """Return `(relpath_sha1_jaccard, relpath_jaccard)` across regular non-ignored files."""
    def _collect(root: Path) -> dict[str, str]:
        mapping: dict[str, str] = {}
        if not root.is_dir():
            return mapping
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_SUBDIRS)
            for fn in sorted(filenames):
                if fn == ".DS_Store":
                    continue
                fp = Path(dirpath) / fn
                try:
                    if fp.is_symlink() or not fp.is_file():
                        continue
                    rel = str(fp.relative_to(root))
                    mapping[rel] = hashlib.sha1(fp.read_bytes()).hexdigest()
                except OSError:
                    continue
        return mapping

    map_a = _collect(root_a)
    map_b = _collect(root_b)
    if not map_a and not map_b:
        return (0.0, 0.0)
    pairs_a = set(map_a.items())
    pairs_b = set(map_b.items())
    rels_a = set(map_a.keys())
    rels_b = set(map_b.keys())
    sha_jacc = round(len(pairs_a & pairs_b) / max(1, len(pairs_a | pairs_b)), 4)
    rel_jacc = round(len(rels_a & rels_b) / max(1, len(rels_a | rels_b)), 4)
    return (sha_jacc, rel_jacc)


def enrich_canonical_cohort_fields(
    cohorts: list[dict[str, Any]],
    resolved_by_repo_id: dict[str, Path] | None = None,
) -> list[dict[str, Any]]:
    """Enrich cohort rows deterministically with `canonical_project_id` and `N=28` stratum flags."""
    resolved_map = resolved_by_repo_id or {}
    p03_row = next((r for r in cohorts if r.get("repo_name") == "Proto-P03"), None)
    p04_row = next((r for r in cohorts if r.get("repo_name") == "Proto-P04"), None)
    p03_p04_sha1_jacc: float | None = None
    p03_p04_rel_jacc: float | None = None
    p04_is_clone_of_p03 = False
    if p03_row and p04_row:
        p03_phys = resolved_map.get(p03_row["repo_id"])
        p04_phys = resolved_map.get(p04_row["repo_id"])
        if p03_phys and p04_phys and p03_phys.is_dir() and p04_phys.is_dir():
            p03_p04_sha1_jacc, p03_p04_rel_jacc = compute_dir_sha1_jaccard(p03_phys, p04_phys)
            # Identical or branched prototype clone (100% identical relative file layout or >=0.50 SHA-1 Jaccard)
            p04_is_clone_of_p03 = (p03_p04_sha1_jacc >= 0.5) or (p03_p04_rel_jacc >= 0.95)

    by_canon: dict[str, list[dict[str, Any]]] = {}
    for row in cohorts:
        name = str(row["repo_name"])
        ctype = str(row["cohort_type"])
        if name in DEFAULT_STUDY_SELF_NAMES:
            stratum = "study_self"
            canon_id = name
        elif ctype == "meta_governance" or name in DEFAULT_META_CODED_NAMES:
            stratum = "meta_governance"
            canon_id = name
        elif ctype == "generic_agent_config" or name.startswith("Proto-P"):
            stratum = "auxiliary_config_proto"
            canon_id = "Proto-P03" if (name == "Proto-P04" and p04_is_clone_of_p03) else name
        else:
            stratum = "primary_engineering"
            if name in ("Mix-M04A", "Mix-M04B"):
                canon_id = "Mix-M04"
            elif name.startswith("Clone-C"):
                canon_id = "Clone-C00"
            else:
                canon_id = name

        row["canonical_project_id"] = canon_id
        row["project_stratum"] = stratum
        row["is_primary_engineering_project"] = stratum == "primary_engineering"
        row["is_canonical_representative"] = False
        if name == "Proto-P04" and p03_p04_sha1_jacc is not None:
            row["proto_clone_of"] = "Proto-P03" if p04_is_clone_of_p03 else None
            row["proto_sha1_jaccard"] = p03_p04_sha1_jacc
            row["proto_relpath_jaccard"] = p03_p04_rel_jacc
        else:
            row["proto_clone_of"] = None
            row["proto_sha1_jaccard"] = p03_p04_sha1_jacc if name == "Proto-P03" else None
            row["proto_relpath_jaccard"] = p03_p04_rel_jacc if name == "Proto-P03" else None
        by_canon.setdefault(canon_id, []).append(row)

    for canon_id, group in by_canon.items():
        pref_name = PREFERRED_CANONICAL_REPRESENTATIVES.get(canon_id)
        rep = next((r for r in group if r["repo_name"] == pref_name), None) if pref_name else None
        if rep is None:
            rep = sorted(group, key=lambda r: (r["research_priority"], r["repo_id"]))[0]
        rep["is_canonical_representative"] = True

    return cohorts


def _parse_iso_ts(iso_utc: str | None) -> float | None:
    if not iso_utc or iso_utc.lower() == "none":
        return None
    s = iso_utc.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    return datetime.fromisoformat(s).timestamp()


def default_trace_sources() -> list[dict[str, Any]]:
    """Build trace source list dynamically from base agent stores + private env map."""
    specs = [dict(item) for item in BASE_AGENT_TRACE_SOURCES]
    env_map = load_local_env_map()
    for meta in env_map.get("meta_trace_sources", []):
        specs.append(
            {
                "source_id": str(meta["source_id"]),
                "agent_family": str(meta["agent_family"]),
                "role": str(meta["role"]),
                "path": Path(str(meta["path"])),
                "display_path": str(meta.get("display_path") or ""),
                "exts": set(meta.get("exts") or []),
                "required": bool(meta.get("required", False)),
            }
        )
    return specs


def default_workspace_roots() -> list[tuple[str, Path]]:
    """Build workspace root scan tuples from `local_env_map.json`."""
    env_map = load_local_env_map()
    roots = env_map.get("workspace_scan_roots") or []
    if roots:
        return [(str(item["bucket"]), Path(str(item["path"]))) for item in roots]
    return [("ws", HOME_DIR / "workspace")]


class SandboxBlockedError(RuntimeError):
    """Raised when OS/terminal sandbox denies listing a required trace directory."""


def scan_trace_source(
    spec: dict[str, Any],
    sampled_at_utc: str,
    max_depth: int = 6,
    cutoff_ts: float | None = None,
) -> dict[str, Any]:
    """Summarize one trace store without mutating it; fail-closed on required EPERM."""
    root: Path = spec["path"]
    exts: set[str] | None = spec.get("exts")
    required: bool = bool(spec.get("required", False))
    disp = str(spec.get("display_path") or redact_text(str(root)))

    try:
        exists = root.exists()
    except PermissionError as exc:
        if required:
            raise SandboxBlockedError(
                f"Permission denied probing required source '{spec['source_id']}': {exc}"
            ) from exc
        exists = False

    if not exists:
        return {
            "source_id": spec["source_id"],
            "agent_family": spec["agent_family"],
            "role": spec["role"],
            "display_path": disp,
            "status": "missing",
            "file_count": 0,
            "total_bytes": 0,
            "total_mb": 0.0,
            "earliest_date": "N/A",
            "latest_date": "N/A",
            "primary_formats": [],
            "sampled_at_utc": sampled_at_utc,
        }

    # Verify top-level directory listing permission immediately (0 retries on EPERM)
    try:
        top_entries = list(os.scandir(root))
    except PermissionError as exc:
        if required:
            raise SandboxBlockedError(
                f"Permission denied listing required source '{spec['source_id']}': {exc}"
            ) from exc
        return {
            "source_id": spec["source_id"],
            "agent_family": spec["agent_family"],
            "role": spec["role"],
            "display_path": disp,
            "status": "blocked_eperm",
            "file_count": 0,
            "total_bytes": 0,
            "total_mb": 0.0,
            "earliest_date": "N/A",
            "latest_date": "N/A",
            "primary_formats": [],
            "sampled_at_utc": sampled_at_utc,
        }

    file_count = 0
    total_bytes = 0
    pre_cutoff_unmodified_bytes = 0
    post_cutoff_modified_files = 0
    min_ts: float | None = None
    max_ts: float | None = None
    by_ext: dict[str, int] = {}

    def _walk(entries: list[os.DirEntry[str]], depth: int) -> None:
        nonlocal file_count, total_bytes, pre_cutoff_unmodified_bytes, post_cutoff_modified_files, min_ts, max_ts
        if depth > max_depth:
            return
        for entry in entries:
            try:
                if entry.is_symlink():
                    continue
                if entry.is_dir(follow_symlinks=False):
                    if entry.name in SKIP_SUBDIRS:
                        continue
                    sub_entries = list(os.scandir(entry.path))
                    _walk(sub_entries, depth + 1)
                elif entry.is_file(follow_symlinks=False):
                    ext = Path(entry.name).suffix.lower() or "<none>"
                    if exts and ext not in exts:
                        continue
                    st = entry.stat(follow_symlinks=False)
                    birth = getattr(st, "st_birthtime", st.st_mtime)
                    if cutoff_ts is not None and birth > cutoff_ts:
                        continue
                    if cutoff_ts is None or st.st_mtime <= cutoff_ts:
                        pre_cutoff_unmodified_bytes += st.st_size
                    else:
                        post_cutoff_modified_files += 1
                    eff_mtime = min(st.st_mtime, cutoff_ts) if cutoff_ts is not None else st.st_mtime
                    file_count += 1
                    total_bytes += st.st_size
                    by_ext[ext] = by_ext.get(ext, 0) + 1
                    if eff_mtime > 0:
                        min_ts = eff_mtime if min_ts is None else min(min_ts, eff_mtime)
                        max_ts = eff_mtime if max_ts is None else max(max_ts, eff_mtime)
            except PermissionError as exc:
                raise SandboxBlockedError(
                    f"Permission denied scanning '{spec['source_id']}' sub-entry: {redact_text(str(exc))}"
                ) from exc
            except OSError:
                continue

    _walk(top_entries, 1)
    fmt_ts = (
        lambda ts: datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
        if ts is not None
        else "N/A"
    )
    top_formats = [ext for ext, _ in sorted(by_ext.items(), key=lambda kv: (-kv[1], kv[0]))[:4]]

    return {
        "source_id": spec["source_id"],
        "agent_family": spec["agent_family"],
        "role": spec["role"],
        "display_path": disp,
        "status": "readable",
        "file_count": file_count,
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "pre_cutoff_unmodified_bytes": pre_cutoff_unmodified_bytes,
        "pre_cutoff_unmodified_mb": round(pre_cutoff_unmodified_bytes / (1024 * 1024), 2),
        "post_cutoff_appended_files": post_cutoff_modified_files,
        "earliest_date": fmt_ts(min_ts),
        "latest_date": fmt_ts(max_ts),
        "primary_formats": top_formats,
        "sampled_at_utc": sampled_at_utc,
    }


def _detect_repo_agents(
    bucket: str,
    markers: list[str],
    extra_files: list[str],
    git_mentions: list[str],
) -> list[str]:
    agents: set[str] = set()
    joined_extra = " ".join(extra_files).lower()

    if any(m in markers for m in ("CLAUDE.md", ".claude", ".superpowers")) or "claude" in joined_extra or "claude" in git_mentions:
        agents.add("claude_code")
    if any(m in markers for m in ("CODEX.md", ".codex")) or "codex" in joined_extra or "codex" in git_mentions:
        agents.add("codex")
    if any(m in markers for m in (".cursor", ".cursorrules")) or "cursor" in joined_extra or "cursor" in git_mentions:
        agents.add("cursor")
    if (
        any(m in markers for m in ("GEMINI.md", ".gemini", "docs/STATUS.md"))
        or "gemini" in git_mentions
        or "antigravity" in git_mentions
        or bucket == "ext_agy"
    ):
        agents.add("antigravity")
    return sorted(agents)


def scan_repo_cohorts(
    workspace_roots: list[tuple[str, Path]],
    include_git: bool = True,
    cutoff_utc: str | None = None,
) -> list[dict[str, Any]]:
    """Discover repositories across roots with collision-safe coded `repo:<bucket>:<id>` IDs."""
    env_map = load_local_env_map()
    meta_names = set(env_map.get("meta_repo_raw_names") or []) | DEFAULT_META_CODED_NAMES
    nested_containers = set(env_map.get("nested_containers") or [])
    excluded_dirs = set(env_map.get("excluded_non_project_dirs") or []) | DEFAULT_EXCLUDED_DIRS

    marker_candidates = [
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "CODEX.md",
        "SKILL.md",
        ".claude",
        ".cursor",
        ".cursorrules",
        ".codex",
        ".gemini",
        ".agents",
        ".superpowers",
        "STATUS.md",
        "docs/STATUS.md",
    ]
    cohorts: list[dict[str, Any]] = []
    resolved_by_repo_id: dict[str, Path] = {}
    seen_realpaths: set[tuple[str, str]] = set()

    for bucket, root in workspace_roots:
        try:
            if not root.exists():
                continue
            entries = sorted(os.scandir(root), key=lambda e: e.name)
        except PermissionError as exc:
            raise SandboxBlockedError(
                f"Permission denied scanning workspace root '{bucket}': {redact_text(str(exc))}"
            ) from exc
        except OSError:
            continue

        for entry in entries:
            if (
                entry.name.startswith(".")
                or entry.name in nested_containers
                or entry.name in excluded_dirs
                or ".bak-" in entry.name
                or entry.name.startswith("_TRASH")
            ):
                continue
            try:
                if not entry.is_dir():
                    continue
                resolved = Path(entry.path).resolve()
            except PermissionError as exc:
                raise SandboxBlockedError(
                    f"Permission denied probing workspace entry '{bucket}:{redact_text(entry.name)}': {redact_text(str(exc))}"
                ) from exc
            except OSError:
                continue

            # Skip pure symlink aliases pointing into another configured workspace root,
            # while preserving distinct physical copies with the same folder name across roots.
            if entry.is_symlink() and any(
                other_root != root and resolved.is_relative_to(other_root.resolve())
                for _, other_root in workspace_roots
                if other_root.exists()
            ):
                continue
            dedup_key = (str(resolved), entry.name)
            if dedup_key in seen_realpaths:
                continue
            seen_realpaths.add(dedup_key)

            found_markers: list[str] = []
            for marker in marker_candidates:
                try:
                    if (resolved / marker).exists():
                        found_markers.append(marker)
                except OSError:
                    continue

            extra_notables: list[str] = []
            try:
                for sub in os.scandir(resolved):
                    nl = sub.name.lower()
                    if any(
                        kw in nl
                        for kw in ("claude", "codex", "cursor", "gemini", "antigravity", "ledger.tsv", "checkpoints.md")
                    ):
                        extra_notables.append(sub.name)
            except OSError:
                pass

            repo_id, coded_name, norm_bucket, disp_path = anonymize_cohort_entry(bucket, entry.name, resolved)

            commit_count = 0
            git_mentions: list[str] = []
            if include_git and (resolved / ".git").exists():
                try:
                    repo_git_cutoff = (
                        cutoff_utc
                        if coded_name == "Meta-G04"
                        else (
                            f"{cutoff_utc[:10]}T16:00:00Z"
                            if cutoff_utc and cutoff_utc.startswith("2026-12-09T04:")
                            else cutoff_utc
                        )
                    )
                    rev_cmd = ["git", "--no-optional-locks", "-C", str(resolved), "rev-list", "--count"]
                    if repo_git_cutoff:
                        rev_cmd.append(f"--before={repo_git_cutoff}")
                    rev_cmd.append("HEAD")
                    cnt = subprocess.run(rev_cmd, capture_output=True, text=True, timeout=2)
                    if cnt.returncode == 0 and cnt.stdout.strip().isdigit():
                        commit_count = int(cnt.stdout.strip())
                    if commit_count > 0:
                        log_cmd = ["git", "--no-optional-locks", "-C", str(resolved), "log", "-n", "500"]
                        if repo_git_cutoff:
                            log_cmd.append(f"--before={repo_git_cutoff}")
                        log_cmd.append("--format=%an %ae %s %b")
                        log_res = subprocess.run(log_cmd, capture_output=True, text=True, timeout=3)
                        if log_res.returncode == 0:
                            low = log_res.stdout.lower()
                            for ag in ("claude", "codex", "cursor", "gemini", "antigravity"):
                                if ag in low:
                                    git_mentions.append(ag)
                except Exception:
                    pass

            detected_agents = _detect_repo_agents(norm_bucket, found_markers, extra_notables, git_mentions)
            if not found_markers and not detected_agents:
                continue

            if entry.name in meta_names or coded_name in DEFAULT_META_CODED_NAMES:
                cohort_type = "meta_governance"
            elif len(detected_agents) >= 2:
                cohort_type = "mixed_agent"
            elif len(detected_agents) == 1:
                cohort_type = "single_agent"
            else:
                cohort_type = "generic_agent_config"

            if cohort_type in ("mixed_agent", "meta_governance") or commit_count >= 50:
                priority = "tier_1_primary"
            elif commit_count >= 10 or len(found_markers) >= 2:
                priority = "tier_2_secondary"
            else:
                priority = "tier_3_long_tail"

            resolved_by_repo_id[repo_id] = resolved
            cohorts.append(
                {
                    "repo_id": repo_id,
                    "repo_name": coded_name,
                    "root_bucket": norm_bucket,
                    "display_path": disp_path,
                    "cohort_type": cohort_type,
                    "detected_agents": detected_agents,
                    "markers": sorted(found_markers),
                    "commit_count": commit_count,
                    "git_agent_mentions": sorted(git_mentions),
                    "research_priority": priority,
                }
            )

    ordered = sorted(cohorts, key=lambda r: (r["research_priority"], r["repo_id"]))
    return enrich_canonical_cohort_fields(ordered, resolved_by_repo_id=resolved_by_repo_id)


def build_seed_case_0001(sampled_at_utc: str) -> tuple[dict[str, Any], str]:
    """Create CASE-0001 pilot dossier anchoring the dual-layer JSONL + Frontmatter contract."""
    record: dict[str, Any] = {
        "case_id": "CASE-0001",
        "title": "Pure-Skill Compliance Ceiling vs. Multi-Agent Toolchain Bifurcation",
        "agent_families": ["claude_code", "codex", "cursor", "antigravity"],
        "cohort_type": "cross_cohort_synthesis",
        "agent_failure_dimension": "AF-2_Instruction_Decay_and_Soft_Gate_Bypass",
        "developer_misuse_dimension": "DM-3_Prompt_Only_Guardrail_Overreliance",
        "coupled_loop": "CL-1_Soft_Rule_Accumulation_Spiral",
        "target_skill_id": "SK-06_trace-retrospective-miner",
        "evidence_status": "verified_baseline",
        "recorded_at_utc": sampled_at_utc,
    }
    sections = [
        (
            "1. Empirical Phenomenon & Cross-Repo Evidence",
            "\n".join(
                [
                    "- **Soft-Skill Compliance Ceiling & Decidability Chasm (`Meta-G01`)**: Across `2026-09-05` to `2026-12-09`, the developer accumulated `127` rule cards (`112` draft / `1` verified / `14` mechanized; **zero IDE/CLI lifecycle hooks** across all `127` rules) and `749` event rows (`748` at Wave-1 freeze; `52.1%` `recur` share = `390` events; `23` rules recurred `>=3` times while remaining unmechanized). Native paired trials confirmed that pure prompt-level skills skipped mandatory startup notifications (`startup_notice_generated_but_unsent = true`, `CASE-0101`), while post-mechanization recurrence split across a **`4.898x` decidability chasm** (`p = 2.23e-12`): Closed-World Artifact Decidability (`n=7`, `-64.5%` rate drop) vs. Open-World Epistemic/Provenance Undecidability under post-hoc voluntary checkers (`n=7`, `-38.65%`, `97` leaked recurrences, `CASE-0405`).",
                    "- **Mixed-Agent Config Lanes vs. Cross-Branch Relay (`Mix-M01`)**: Across `295` Git commits (`294` non-merge), token-normalized archaeology revealed that `tsconfig.claude.json` vs `tsconfig.codex.json` and `vitest.claude.config.ts` vs `vitest.codex.config.ts` are symmetric per-adapter acceptance lanes born `44.7` minutes apart with `0` post-birth divergence (`CASE-0301`), whereas actual mixed-agent friction manifested as `85.3%` (`8,605/10,086`) of branch-tagged Claude Code turns executing directly on `codex/*` branches without a shared `STATUS.md` handoff ledger (`CASE-0302`).",
                    "- **Point-Fix Recurrence (`Mix-M03`)**: Even with macro anti-bandaid instructions in `AGENTS.md`, `66.7%` (`14/21` decidable; `51.9%` `14/27` overall, with `88.9%` fix-chain concentration) of `fix:` commits under mixed Claude Code + Codex development remained consumer-side symptom patches (`CASE-0303`).",
                ]
            ),
        ),
        (
            "2. Dual-Sided Root-Cause Attribution",
            "\n".join(
                [
                    "- **Developer Side (`DM-3`)**: Treating natural-language markdown checklists and unhooked voluntary prose checkers as hard execution guarantees across context compactions and cross-agent handoffs, accumulating `127` soft rules that compete for attention budget.",
                    "- **Agent Side (`AF-2`)**: Autoregressive local optimization biases the model toward fast symptom suppression and silent step-skipping whenever compliance is not enforced by a closed-world exit-code invariant or search-scope witness.",
                ]
            ),
        ),
        (
            "3. Higher-Dimensional SE Principle & Portable Skill Implication",
            "\n".join(
                [
                    "- **Design Proposition**: Natural-language instructions exhibit sub-100% stochastic compliance that decays multiplicatively over horizon length $T$ and agent handoffs $K$; closed-world artifact invariants requiring 100% reliability must be externalized into zero-dependency deterministic pre/post-scanners (`hard_errors`), while open-world epistemic/negative assertions require search-scope witnesses (`SK-01` non-blocking `advisories`).",
                    "- **Skill Output (`SK-06_trace-retrospective-miner` + `SK-01_right-size-contract-gate`)**: Mine session logs and pitfall ledgers deterministically to nominate recurring soft rules (`recur >= 2`) for script promotion (`SK-06`), require search-scope witnesses on universal negative claims (`SK-01`), and enforce a `<2.5 KB` single-source repo contract (`SK-02`) tracking cross-agent branch relays in `STATUS.md`.",
                ]
            ),
        ),
    ]
    md = render_case_markdown(record, sections)
    return record, md


def collect_all(
    trace_specs: list[dict[str, Any]] | None = None,
    workspace_roots: list[tuple[str, Path]] | None = None,
    include_git: bool = True,
    snapshot_cutoff_utc: str | None = "auto",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], str]:
    """Run full non-destructive scan; raises `SandboxBlockedError` on required EPERM."""
    use_default = trace_specs is None and workspace_roots is None
    eff_cutoff_utc = (
        snapshot_cutoff_for("collect_inventory")
        if snapshot_cutoff_utc == "auto" and use_default
        else (None if snapshot_cutoff_utc in ("auto", "none") else snapshot_cutoff_utc)
    )
    cutoff_ts = _parse_iso_ts(eff_cutoff_utc)
    sampled_at_utc = eff_cutoff_utc or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    specs = trace_specs if trace_specs is not None else default_trace_sources()
    roots = workspace_roots if workspace_roots is not None else default_workspace_roots()

    trace_rows = [scan_trace_source(spec, sampled_at_utc, cutoff_ts=cutoff_ts) for spec in specs]
    cohort_rows = scan_repo_cohorts(roots, include_git=include_git, cutoff_utc=eff_cutoff_utc)
    return trace_rows, cohort_rows, sampled_at_utc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Collect multi-agent trace & cohort inventory.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Print summary without writing files.")
    mode.add_argument("--write", action="store_true", help="Write corpus/index/*.jsonl and watermark.")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=REPO_ROOT / "corpus",
        help="Target corpus directory (defaults to <repo>/corpus).",
    )
    parser.add_argument(
        "--seed-pilot-case",
        action="store_true",
        help="Also write/refresh CASE-0001 dual-layer pilot dossier.",
    )
    parser.add_argument(
        "--snapshot-cutoff-utc",
        default="auto",
        help="ISO-8601 UTC freeze cutoff (default: auto from local_env_map.json; pass 'none' for live).",
    )
    parser.add_argument(
        "--cohorts-only",
        action="store_true",
        help="Only refresh repo_cohorts.jsonl, leaving trace_sources.jsonl and .watermark.json untouched.",
    )
    args = parser.parse_args(argv)

    try:
        trace_rows, cohort_rows, sampled_at_utc = collect_all(snapshot_cutoff_utc=args.snapshot_cutoff_utc)
    except SandboxBlockedError as exc:
        print(
            f"[collect_inventory] ERROR (exit={EXIT_SANDBOX_BLOCKED}): {exc}. "
            "Refusing to emit false-zero inventory or advance watermark.",
            file=sys.stderr,
        )
        return EXIT_SANDBOX_BLOCKED

    readable_mb = round(sum(r["total_mb"] for r in trace_rows if r["status"] == "readable"), 2)
    by_cohort: dict[str, int] = {}
    for row in cohort_rows:
        ct = row["cohort_type"]
        by_cohort[ct] = by_cohort.get(ct, 0) + 1

    by_stratum: dict[str, int] = {}
    primary_canonical_ids: set[str] = set()
    for row in cohort_rows:
        st = str(row.get("project_stratum") or "")
        by_stratum[st] = by_stratum.get(st, 0) + 1
        if row.get("is_primary_engineering_project"):
            primary_canonical_ids.add(str(row["canonical_project_id"]))

    temporal_span = corpus_temporal_span_metadata(trace_rows)

    if args.dry_run:
        print(
            json.dumps(
                {
                    "sampled_at_utc": sampled_at_utc,
                    "trace_sources_total": len(trace_rows),
                    "readable_corpus_mb": readable_mb,
                    "active_dialogue_earliest_date": temporal_span["active_dialogue_earliest_date"],
                    "active_dialogue_months": temporal_span["active_dialogue_months"],
                    "static_config_earliest_date": temporal_span["static_config_earliest_date"],
                    "calendar_mtime_months": temporal_span["calendar_mtime_months"],
                    "post_cutoff_byte_growth_note": temporal_span["post_cutoff_byte_growth_note"],
                    "repo_cohorts_total": len(cohort_rows),
                    "primary_engineering_canonical_projects": len(primary_canonical_ids),
                    "cohorts_breakdown": by_cohort,
                    "strata_breakdown": by_stratum,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
        return 0

    index_dir = args.output_dir / "index"
    if args.cohorts_only:
        write_jsonl_atomic(index_dir / "repo_cohorts.jsonl", cohort_rows)
        print(
            f"[collect_inventory] Wrote {len(cohort_rows)} repo cohorts "
            f"({len(primary_canonical_ids)} canonical primary engineering projects) to {index_dir / 'repo_cohorts.jsonl'}"
        )
        return 0

    write_jsonl_atomic(index_dir / "trace_sources.jsonl", trace_rows)
    write_jsonl_atomic(index_dir / "repo_cohorts.jsonl", cohort_rows)

    if args.seed_pilot_case:
        case_rec, case_md = build_seed_case_0001(sampled_at_utc)
        write_jsonl_atomic(index_dir / "cases.jsonl", [case_rec])
        cases_dir = args.output_dir / "cases"
        cases_dir.mkdir(parents=True, exist_ok=True)
        case_path = cases_dir / f"{case_rec['case_id']}.md"
        if case_path.is_symlink():
            raise RuntimeError(f"Refusing to write through symlink: {case_path}")
        case_path.write_text(case_md, encoding="utf-8")

    watermark_path = index_dir / ".watermark.json"
    if watermark_path.is_symlink():
        raise RuntimeError(f"Refusing to write through symlink: {watermark_path}")
    tmp_wm = watermark_path.with_suffix(".json.tmp")
    tmp_wm.write_text(
        json.dumps(
            {
                "last_sampled_at_utc": sampled_at_utc,
                "trace_sources_count": len(trace_rows),
                "readable_corpus_mb": readable_mb,
                "repo_cohorts_count": len(cohort_rows),
                "cohorts_breakdown": by_cohort,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    tmp_wm.replace(watermark_path)

    print(
        f"[collect_inventory] Wrote {len(trace_rows)} trace sources ({readable_mb} MB) "
        f"and {len(cohort_rows)} repo cohorts to {index_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

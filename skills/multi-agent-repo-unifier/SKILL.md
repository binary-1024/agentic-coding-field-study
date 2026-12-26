---
name: multi-agent-repo-unifier
description: Unifies repositories that are developed with several coding agents (Claude Code, Codex, Cursor, Antigravity) into one contract. Activate ONLY when a repo has more than one agent rule file or agent config folder, host-specific build/test configs, version-cloned folders, shadow-versioned script sprawl, or when switching agents mid-project. Do NOT activate for single-agent repos with one rule file, feature work, or general code review.
---

# Multi-Agent Repo Unifier (SK-02)

Breaks loop CL-4: the developer hops between agents (DM-5), each agent reads its own rule file, forks build configs, or appends date/version-suffixed files instead of Git commits (AF-7), and subshell PATH friction compounds (AF-6).

## Layer 1: deterministic scan (run first)

```bash
python3 skills/multi-agent-repo-unifier/scripts/repo_unifier_scan.py --root . --json
```

- Run from repo root; Python 3.10+ stdlib only, read-only.
- `--errors-only` hides advisories. Exit `0` = clean/advisories, `1` = hard errors, `3` = permission blocked (stop and report; never retry sibling paths).

## Layer 2: decision protocol

**`hard_errors`: fix immediately.**

| Kind | Required action |
| --- | --- |
| `bifurcated_agent_config` | Host variants of a build/test config differ after JSONC comments, host tokens and whitespace are stripped. Merge into one shared config. |
| `bloated_rule_file` | Always-on rule file > 4,096 B: move procedures to on-demand skills/docs; keep only repo facts and red lines. |
| `broken_symlink` | Re-point or delete the dangling link (never link to private home folders). |
| `severe_shadow_versioning_sprawl` | 10+ shadow-versioned files (`*_v2.py`, `*_bak*`, `*_YYYYMMDD*`, `D1..D99`; DB migrations and `v1`/`v2` API modules excluded) replace Git history. Consolidate in VCS. |

**`advisories`: judge in context.**

| Kind | Judgment |
| --- | --- |
| `rule_file_over_budget` | 2,500-4,096 B: trim duplicated host prompts; fine if every line is repo-specific. |
| `per_host_config_lane` / `host_specific_config` | Host variants identical after masking, or a lone host config, are per-adapter lanes: keep or generate from one template. |
| `dual_rule_source_drift` | Pick one primary source (usually `AGENTS.md`) and turn competing host rules into symlinks or anchored stubs (no mutual `<1 KB` cycles). |
| `missing_status_md` | Add an in-place-overwritten status file as the cross-agent hand-off state. |
| `missing_subshell_path_note` | Document the PATH export that non-login subshells need. |
| `version_cloned_siblings` | Replace folder clones with branches/tags; confirm with the user before deleting anything. |
| `shadow_versioned_file_cluster` | 2-9 date/version/backup-suffixed files: overwrite in place and rely on Git history instead of filename suffixes. |

## Rules

- One source of truth for rules, one shared build/test config, one status file, history in Git (not filenames).
- Never delete a clone folder, shadow script, or rule file without explicit user confirmation.

## Portability

No host-specific tools or home-directory paths; identical behavior in Claude Code, Codex, Cursor and Antigravity.

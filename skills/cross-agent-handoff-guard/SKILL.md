---
name: cross-agent-handoff-guard
description: Preserves falsified hypotheses (tombstones), locked negative invariants, and working-tree blast-radius limits across agent switches and context compactions. Activate ONLY when handing a repository between coding agents, resuming after context compaction, editing files governed by a handoff contract, or before ending an uncheckpointed multi-file session. Do NOT activate for greenfield single-file scratch scripts, pure Q&A, or read-only exploration.
---

# Cross-Agent Handoff Guard (SK-07)

Prevents **Cross-Agent Amnesiac Reverts** (Agent B resurrecting a dead-end approach that Agent A already falsified, or mutating a load-bearing negative invariant) and **VCS Evaporation** (uncommitted files accumulating across sessions).

## Layer 1: deterministic handoff & blast-radius scan (run first)

```bash
python3 skills/cross-agent-handoff-guard/scripts/handoff_tombstone_scan.py --root . --json
python3 skills/cross-agent-handoff-guard/scripts/handoff_tombstone_scan.py --init-template > .agent-handoff.json
```

- Run from repo root (or `scripts/handoff_tombstone_scan.py` in skill dir); Python 3.10+ stdlib, read-only (`git --no-optional-locks`).
- Pass `--diff change.patch` (or `--input change.patch`) to audit a patch against `.agent-handoff.json` / `HANDOFF.md` whole-file & slice locks.
- `--errors-only` hides advisories. Exit `0` = clean/advisories, `1` = hard errors, `3` = EPERM fail-closed.

## Layer 2: decision protocol

**`hard_errors` (`exit=1`): block handoff or revert edit immediately.**

| Kind | Required action |
| --- | --- |
| `resurrected_falsified_hypothesis` | Re-introduces a tombstoned pattern without structured `superseded_by_evidence` (`test:<cmd>:exit=0`, `sha256:<64hex>`, `commit:<hex>`, or verified test path). |
| `broken_handoff_invariant_lock` / `tombstone_lock_violated` | Whole-file `expected_sha256`, slice lock, or anchored invariant mutated on disk or in `--diff` without valid reopen evidence. |
| `extreme_uncommitted_blast_radius` | >50 dirty/untracked files (or exceeding contract blast radius) without a VCS checkpoint. Create an atomic commit first. |
| `malformed_handoff_contract` | Repair invalid JSON/schema in `.agent-handoff.json` or `HANDOFF.md`. |

**`advisories` (`exit=0`): judge in context before switching agents.**

| Kind | Judgment |
| --- | --- |
| `handoff_dirty_worktree_warning` | Moderate dirty tree (>10 uncommitted entries) or stale `updated_at_utc` (>7d): checkpoint or refresh `STATUS.md`. |
| `no_vcs_untracked_workspace` | Workspace lies outside any Git worktree without a contract: `git init` before handoff. |
| `superseded_tombstone_active` | Tombstone carries verified `superseded_by_evidence`: retire entry once merged. |

## Handoff discipline & portability

1. Record empirically falsified approaches as tombstones (`forbidden_pattern_or_symbol` + `falsified_by_evidence`).
2. Hash-lock negative invariants (`expected_sha256` or `line_anchor_regex`) alongside `negative_constraint`.
3. No host-specific tools or home paths; identical in Claude Code, Codex, Cursor, and Antigravity.

---
name: trace-retrospective-miner
description: Mines exported coding-agent session logs (JSONL) and pitfall ledgers (TSV) to measure friction, rule-hoarding overload, supervisory fatigue, and compaction constraint drops. Activate ONLY when running a retrospective over agent sessions, auditing a pitfall/rule ledger, or deciding which rules to evict or promote into scripts. Do NOT activate for live debugging of a single error, ordinary code changes, or editing rule text without trace evidence.
---

# Trace Retrospective Miner (SK-06)

Turns co-degradation loops (CL-1..CL-4) into measurable signals and breaks instruction decay (AF-2): recurring soft rules must be promoted into deterministic scripts or evicted before attention overload, supervisory fatigue, and lossy compactions erase negative constraints.

## Layer 1: deterministic scan (run first)

```bash
python3 skills/trace-retrospective-miner/scripts/trace_retrospective_scan.py --input exported_traces --json
```

- Run from repo root; Python 3.10+ stdlib only, read-only.
- `--input` takes a JSONL/JSON/TSV/digest file or directory (repeatable). Export traces into the workspace first; never point at private home folders.
- `--errors-only` hides advisories. Exit `0` = clean or advisories only, `1` = hard errors, `3` = permission blocked (stop and report).
- Reports `metrics` (friction, user correction ratio, `rule_recurrence_hazard`, `mechanization_deficit`, rubber-stamp & compaction drops) and `re_anchoring_interventions`.

## Layer 2: decision protocol

**`hard_errors`: decidable from structured data; resolve first.**

| Kind | Required action |
| --- | --- |
| `malformed_jsonl_row` / `tsv_column_mismatch` | Quarantine or fix broken rows; never report metrics over silently truncated logs. |
| `unpromoted_recurring_soft_rule` | Recurrence >= 2 under soft enforcement: implement a deterministic script/hook/test check and set enforcement to `script`. |
| `chronic_unmechanized_rule_overload` | Active unmechanized rules > 30 (or checkpoint digest > 4 KB) with recurring unmechanized rules: freeze prose additions, promote top recurring rules to scripts, and evict/retire stale draft cards. |

**`advisories`: human/agent re-anchoring triggers.**

| Kind | Judgment |
| --- | --- |
| `post_compaction_constraint_drop` | Opening negative constraints (`MUST NOT` / `NEVER`) dropped or polarity-inverted in a compaction summary: re-inject dropped constraints from `re_anchoring_interventions`. |
| `supervisory_fatigue_rubber_stamp` | Consecutive low-entropy rubber-stamp turns (`<12` ASCII or `<=4` CJK chars, e.g. `"继续"` / `"continue"`) after 15+ tool steps or post-compaction drift: pause edits and present a diff checkpoint. |
| `recurring_friction_signature` / `eperm_retry_loop` | Repeated binary/PATH failure or sandbox EPERM: add a preflight probe and fail-closed stop rule. |
| `high_correction_ratio` | >= 30% of user turns are corrections: audit for whack-a-mole or vague-delegation loops. |

## Portability

No host-specific tools or home-directory paths; identical behavior in Claude Code, Codex, Cursor and Antigravity.

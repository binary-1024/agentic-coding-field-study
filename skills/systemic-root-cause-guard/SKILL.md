---
name: systemic-root-cause-guard
description: Guards bug fixes against consumer-side point patches and silent error swallowing. Activate ONLY when fixing a reported bug, error message, stack trace or failing case, or when reviewing a fix diff before commit. Do NOT activate for new feature design, documentation-only edits, formatting, or dependency bumps.
---

# Systemic Root-Cause Guard (SK-03)

Breaks loop CL-2: the developer pastes one error and asks for a quick fix (DM-2), the agent adds a downstream `if` special case (AF-3), and heuristic gates get misused as hard blockers (DM-4).

## Layer 1: deterministic scan of the diff (run first)

```bash
git diff > change.diff
python3 skills/systemic-root-cause-guard/scripts/root_cause_diff_scan.py --input change.diff --json
```

- Run from repo root; Python 3.10+ standard library only, read-only.
- Only ADDED non-comment lines in programming source files are gated. `--errors-only` hides advisories. Exit `0` = clean or advisories only, `1` = hard errors, `3` = permission blocked (stop and report).

## Layer 2: decision protocol

**`hard_errors`: fix immediately.**

| Kind | Required action |
| --- | --- |
| `bare_except_added` / `silent_broad_except_added` / `empty_catch_added` | Catch the narrowest exception, log or re-raise, and fail closed. Never hide the symptom. |

**`advisories`: run the six-gate check before accepting the patch.**

1. Classify the change: one-off typo vs. a whole equivalence class of inputs.
2. Put the invariant at the producer/contract boundary, not in the consumer.
3. Sweep sibling call sites and the reverse path (serializer and parser, encoder and decoder).
4. Keep 100% invariants as hard checks; anything below 100% stays a warning.
5. Reduce branch entropy and check second-order effects (billing, retries, caches).
6. Add equivalence-class tests: normal, boundary, and adversarial.

| Kind | Judgment |
| --- | --- |
| `consumer_side_literal_special_case` | Typo/case variants special-cased downstream: normalize at the producer instead. |
| `magic_threshold_cliff` | Bare or re-tuned numeric threshold: derive it from a named invariant and test both sides of the cliff. |
| `asymmetric_codec_edit` | One side of a codec pair changed: update and test the sibling, or explain why it is unaffected. |

Accept an advisory only with a one-line written justification in the fix summary.

## Portability

No host-specific tools or home-directory paths; identical behavior in Claude Code, Codex, Cursor and Antigravity.

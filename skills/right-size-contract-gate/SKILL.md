---
name: right-size-contract-gate
description: Right-sizes multi-file task plans and spec/RFC/audit drafts before code is edited or claims ship. Activate ONLY when a request or plan touches 3 or more files, when a spec/RFC/design/audit draft is written or reviewed, or when timeouts, retries, SLAs or universal negative claims are being specified. Do NOT activate for explicit 1-2 file edits, typo fixes, pure Q&A, or plans that already carry an approved Done Contract.
---

# Right-Size Contract Gate (SK-01)

Stops two coupled failures: agents blind-editing or asserting unverified universal negatives from vague requests (AF-5 / AF-2) and developers delegating without a contract (DM-1).

## Layer 1: deterministic scan (run first)

```bash
python3 skills/right-size-contract-gate/scripts/contract_gate_scan.py --root . --input plan.md --json
```

- Run from repo root; Python 3.10+ standard library only, read-only.
- `--errors-only` hides advisories. Exit `0` = clean or advisories only, `1` = hard errors, `3` = permission blocked (stop, report the sandbox boundary, do not retry sibling paths).
- `--input` accepts a plan/spec Markdown file or directory (repeatable); without `--input` it discovers non-ignored plan/spec/RFC/design Markdown under `--root`.

## Layer 2: decision protocol

**`hard_errors` are 100% decidable: fix them before touching code.**

| Kind | Required action |
| --- | --- |
| `broken_target_ref` | Correct the path, or mark the line `(new)`, `[Planned]` or `TODO(confirm)` if the file is intentionally new. |
| `missing_done_contract` | Freeze code edits. Ask ONE blocking question with a `(Recommended)` option, then write a Done Contract: inputs/outputs, invariants, edge cases, exact verification command. |

**`advisories` are heuristics: judge each one, never "fix" just to silence the scanner.**

| Kind | Judgment |
| --- | --- |
| `unanchored_numeric_parameter` / `out_of_range_line_anchor` | Cite an in-bounds `file:line` anchor for the number, or replace it with `TODO(confirm)`. Never invent defaults such as retry intervals or SLAs. |
| `unwitnessed_negative_or_universal_claim` | Attach a search-scope witness (backticked search command + scope/count, valid `file:line` anchor, or `TODO(confirm)`) before asserting `"0 occurrences"` or `"does not exist"`. |

Re-run the scanner until `hard_errors` is `0`, then start editing.

## Right-sizing rules

- 1-2 file explicit edits: skip the scanner entirely (zero-script passthrough).
- 3+ files or a vague cross-module goal: the Done Contract comes before code.
- Unknown parameters stay as placeholders; universal negative assertions carry explicit search-scope witnesses.

## Portability

No host-specific tools or home-directory paths. Works the same in Claude Code, Codex, Cursor and Antigravity: copy this folder into any skills directory and call the script with the host's shell tool.

---
name: living-doc-reconciler
description: Reconciles repository Markdown docs with the files actually on disk and stops append-only documentation rot. Activate ONLY when editing or reviewing design docs, READMEs, rule files or status files, after renaming/moving/deleting files, or when a doc may be stale. Do NOT activate for code-only changes with no doc impact, changelog-only entries, or prose copy-editing.
---

# Living Doc Reconciler (SK-05)

Breaks loop CL-1: rules and notes are only ever appended (DM-3), so documents contradict themselves and stale text misleads later planning (AF-1).

## Layer 1: deterministic scan (run first)

```bash
python3 skills/living-doc-reconciler/scripts/living_doc_scan.py --root . --json
```

- Run from repo root; Python 3.10+ standard library only, read-only.
- `--errors-only` hides advisories. Exit `0` = clean or advisories only, `1` = hard errors, `3` = permission blocked (stop and report).

## Layer 2: decision protocol

**`hard_errors`: fix immediately.**

| Kind | Required action |
| --- | --- |
| `unclosed_code_fence` | Close the fence with the same character and at least the same length. |
| `broken_relative_link` | Re-point the link to the real file, or remove it when the target was deliberately deleted. |
| `missing_backtick_path` | Apply the three-way triage below. |

**Three-way triage for missing paths and stale text:**

1. Superseded design: overwrite the paragraph in place. Do not append a correction at the end of the file.
2. Future plan: keep the text and mark it `[设计预留 / 待实装]` or `[Planned]`.
3. Looks like missing implementation: never silently delete or downgrade it. List it for a human decision.

**`advisories`: judge in context.**

| Kind | Judgment |
| --- | --- |
| `append_only_rule_collision` | An "Update" or "补充" section restates or contradicts an earlier rule: merge it into the original rule and delete the appended copy. |
| `unanchored_path_reference` | The path's top-level folder is absent, so it is probably a cross-repo reference: confirm it, or label it as external. |

## Rules

- Body text is overwritten in place. History belongs in version control, not in tail sections.
- Never edit stable, correct sections just to silence an advisory.

## Portability

No host-specific tools or home-directory paths; identical behavior in Claude Code, Codex, Cursor and Antigravity.

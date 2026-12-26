---
name: epistemic-verification-guard
description: Enforces 3D verification gate & cold-start closure, separates generation from verification, and blocks broken caller parity, hollow green tests, and source-grep theater. Activate ONLY when tests or verifiers change, when signature/version or multi-file edits near completion, or before claiming "all tests pass" or "all clear". Do NOT activate for brainstorming, exploration, or framework Q&A.
---

# 3D Verification Gate & Cold-Start Closure (SK-04)

Breaks CL-3 and premature verification stopping (I5/I6): satisficing stopping, KV-cache anchoring, and co-source self-testing (DM-1/DM-6) miss callers, grep source text instead of running behavior (AF-4), or claim completion without witnesses.

## Layer 1: deterministic AST & blast-radius scan

```bash
git diff > change.diff
python3 skills/epistemic-verification-guard/scripts/verification_guard_scan.py --root . --diff-file change.diff --json
python3 skills/epistemic-verification-guard/scripts/verification_guard_scan.py --completion-report report.md --json
```

- Run from repo root (or `scripts/verification_guard_scan.py` in skill dir); Python 3.10+ stdlib, read-only.
- `--root` audits `.py`/`.ts`/`.js` tests & verifiers; `--input`/`--diff-file` audits diffs & caller parity; `--completion-report` checks claims.
- `--errors-only` hides advisories. Exit `0` = clean/advisories, `1` = hard errors, `3` = EPERM fail-closed.

## Layer 2: decision protocol

**`hard_errors` (`exit=1`): fix code/callers or write behavioral tests.**

| Kind | Action |
| --- | --- |
| `broken_signature_caller_parity` | Update all callers (same-file, `self.method`, re-exports) or keep defaults. |
| `net_assertion_deletion` / `skip_marker_added` | Restore assertions; remove skip/xfail and fix root cause. |
| `hollow_test_zero_assertions` / `hollow_test_tautology` | Assert runtime outputs (never `assert True` / `assert 1 == 1`). |
| `fail_open_exception_return_true` | Verifier `except` blocks must return `False` or re-raise. |
| `pure_source_grep_test_suite` | Execute code instead of grepping `.py`/`.ts`/`.sql` text. |
| `unverified_completion_claim` | Run tests (`exit=0`); never claim clear with skipped/unrun tests. |

**`advisories` (`exit=0`): judge in context.**

| Kind | Judgment |
| --- | --- |
| `unswept_homologous_constant_sibling` | Sync `VERSION`/`*_VERSION`/`*_USER_AGENT` across `.py`/`.ts`/`.json`. |
| `unwitnessed_complete_or_all_clear_claim` | Pair "all clear"/"zero omissions" with `M/M` count + `exit=0`. |
| `source_text_grep_assertion` / `weak_len_only_assertions` | Prefer behavioral checks over code greps or `len(...)` checks. |
| `skip_marker_present` / `unresolved_helper_assertion` | Confirm skips are tracked and helpers assert values. |

## 3D verification gate & cold-start closure protocol

1. **Blast-radius sweep**: Run `--root . --diff-file` to sweep changed signatures and constants.
2. **Dual-polarity witness**: Pair completion claims with true `M/M callers` + test run (`exit=0`).
3. **Cold-start isolation**: Cap self-review at `<= 2` rounds; route to a cold-start `0`-edit verifier fed ONLY contract + `git diff` + untouched callers + test receipt.

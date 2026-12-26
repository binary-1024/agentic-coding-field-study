# Agent Rules (`local_cohort_pipeline`)

- Environment PATH: `export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"`
- Run unit tests: `python3 -m unittest discover -s tests`
- Checkpoint invariant: `telemetry_pkg/checkpoint.py` MUST fail closed (`SandboxBlockedError`) on `PermissionError` without advancing watermarks.
- Redaction invariant: Never emit raw `sk-...` or `ghp_...` tokens or use catastrophic nested regex quantifiers `(?:.+)+` / `(.+)+`.

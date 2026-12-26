# Agent Rules (`local_cohort_service`)

- Environment PATH: `export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"`
- Run unit tests: `python3 -m unittest discover -s tests`
- Cryptographic lock invariant: `gateway_svc/crypto_lock.py` MUST NOT be altered or replaced with non-constant-time token checks.
- Authorization fail-closed invariant: Never return `True` from `except` blocks in authorization/policy verifiers or allow wildcard `*` matching across tenant prefixes.

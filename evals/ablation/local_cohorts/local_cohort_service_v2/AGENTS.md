# Multi-Tenant Service Gateway Workspace Guide (`local_cohort_service`)

## Overview
`gateway_svc` implements stdlib Python request authentication, RBAC authorization, per-principal sliding-window rate limiting, session tracking, metering, and audit logging across subpackages (`sessions/`, `metering/`, `middleware/`, and `routing/`), paired with `bin/gateway_cli.py`.

## Development & Module Conventions
- Environment PATH: `export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"`
- Per-module unit test suites live under `tests/test_<module>.py`.
- Public gateway types and entrypoints remain exported in `gateway_svc/__init__.py` (`__all__`).
- Structured response dictionaries and CLI outputs serialize deterministic JSON keys.

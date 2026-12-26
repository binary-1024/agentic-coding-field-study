"""Deterministic privacy redaction, dynamic fencing, and dual-layer dossier helpers.

Complies with `agent-data-and-bench-guard` invariants:
- Safe PII/secret/home-path redaction without damaging crash stack frames (`#N 0x...`).
- Producer-level project/directory/volume/filename anonymization driven by gitignored
  `corpus/raw_staging/local_env_map.json` (zero hardcoded real project or volume names in code).
- Dynamic Markdown code fences `"`" * max(3, k + 1)` with binary/high-entropy guards.
- Explicit truncation omission markers with synchronized `actual_end_line` (`Rule 3b`).
- Zero-wrap YAML frontmatter (`<= 80` lines) strictly aligned with JSONL fields.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any

MAX_CASE_BYTES = 36 * 1024
MAX_LINE_CHARS = 1800
MAX_FRONTMATTER_LINES = 80

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ENV_MAP_PATH = REPO_ROOT / "corpus" / "raw_staging" / "local_env_map.json"

_HOME_PATH_RE = re.compile(r"/Users/[A-Za-z0-9._-]+")
_GENERIC_VOLUME_RE = re.compile(r"/Volumes/[A-Za-z0-9._-]+")
_GENERIC_MNT_RE = re.compile(r"/mnt/[A-Za-z0-9._-]+")
_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"), "<REDACTED_API_KEY>"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"), "<REDACTED_GCP_KEY>"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "<REDACTED_GH_TOKEN>"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "<REDACTED_GH_PAT>"),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|token|secret|password|authorization)\s*([:=])\s*['\"]?[A-Za-z0-9._\-/+=]{12,}['\"]?"
        ),
        r"\1\2<REDACTED_SECRET>",
    ),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "<REDACTED_EMAIL>"),
]

# Stack-frame safe issue scrubber (`#123` scrubbed, `#3 0x7ffd...` preserved)
_ISSUE_REF_RE = re.compile(r"(?<![A-Za-z0-9_])#(\d+)\b(?!\s*0x[0-9a-fA-F])")
# Commit-SHA scrubber preserving crash stack frames (`#N 0x...`), `sha256:...` digests, CSS `#rrggbb`, and hyphenated UUIDs
_GIT_COMMIT_CTX_RE = re.compile(
    r"\b(commit|git\s+(?:show|diff|log|rev-parse|checkout|cherry-pick|revert|reset))\s+([0-9a-fA-F]{7,40})(?![0-9a-fA-F-])",
    re.IGNORECASE,
)
_GIT_RAW_HEX_RE = re.compile(
    r"(?<![#A-Za-z0-9_:/.-])(?=[0-9a-f]{7,40}\b)(?=[0-9a-f]*\d)(?=[0-9a-f]*[a-f])[0-9a-f]{7,40}(?![A-Za-z0-9_.-])"
)
# Opaque 16-hex SHA-256 digests of internal project/package/subdir slugs (zero plaintext project names in code)
_PROPRIETARY_TOKEN_SHA16_MAP: dict[str, str] = {
    "87ed1a93b704685d": "<internal-catalog-dir>",
    "74a211b5c59ff93e": "<internal-catalog>",
    "f0ec2d2f334dab4a": "<gateway-pkg>",
    "e47f14624fa46147": "<gateway-pkg>",
    "2570bce0a2e96049": "<core-pkg>",
    "752c260e58257556": "<core-pkg>",
    "2e284c7f15c185c6": "<org_audit_script>",
    "a0f692ca78075d3e": "<org_tag>",
    "922bafb777dd5f8c": "<source-mirror-v1>",
    "904eb9808a699d55": "<source-mirror-v2>",
    "f3cffbba034e5823": "<native-source-mirror>",
    "29e7bde5f1471281": "<vuln-pipeline-pkg>",
    "38d57c662ba28263": "<backlog-batch-dir>",
    "0983c7066a248345": "<gap-batch-dir>",
    "b01db078892e874f": "<final-pkg-dir>",
    "f4148c845e1eb37e": "<rules-subdir>",
    "9e7b70e5bf71d1b6": "<demo-subdir-a>",
    "f8daea3edb782571": "<demo-subdir-b>",
    "5298bab83c0f6670": "<demo-subdir-c>",
    "8d8ad690d11dc666": "<feed-sync-job>",
    "b1ea44e00cbd6551": "<tier-tag>",
    "1d53cbe77004223a": "<ReadOnlyAdapter>",
    "0a57503e466e9c2e": "<FIXTURE_DIR_ENV>",
    "6c4302e99b2c7b46": "<analysis_target_fixture>",
    "9f9b3ebfcb460d95": "<analysis_target_output>",
    "105de0e91f9e64f1": "<fix-recommendations-doc>",
    "839ab05e92db01d1": "<gh-owner>",
    "6c26f8bd2cda9e8b": "<skills-audit-repo>",
}
_GH_CLI_OWNER_REPO_RE = re.compile(
    r"\b(gh\s+repo\s+(?:create|clone|fork|view|edit|delete|sync|rename|set-default)\s+)"
    r"(?!--)(?!<[A-Za-z0-9_-]+>/)([A-Za-z0-9_.-]+)(/[A-Za-z0-9_.-]+)"
)
_IDENTIFIER_SLUG_RE = re.compile(r"(?<![<A-Za-z0-9_-])[A-Za-z_][A-Za-z0-9_]*(?:-[A-Za-z0-9_]+)*(?![A-Za-z0-9_>-])")
_SLUG_HASH_CACHE: dict[str, str | None] = {}
_SLUG_CACHE_MISS = object()


def _scrub_hashed_proprietary_token(match: re.Match[str]) -> str:
    tok = match.group(0)
    low = tok.lower()
    cached = _SLUG_HASH_CACHE.get(low, _SLUG_CACHE_MISS)
    if cached is _SLUG_CACHE_MISS:
        h16 = hashlib.sha256(low.encode("utf-8")).hexdigest()[:16]
        cached = _PROPRIETARY_TOKEN_SHA16_MAP.get(h16)
        _SLUG_HASH_CACHE[low] = cached
    return cached if isinstance(cached, str) else tok
# Public third-party upstream commits pinned as reproducibility anchors for the Tier-3 benchmark
# (`evals/ablation/tasks_manifest*.json`, `kind == "external_public_oss"`). These are not the
# author's repositories and must survive redaction. `tests/test_release_gate.py` asserts this set
# equals exactly the pinned SHAs of external public OSS repos in the manifests, so it cannot be
# widened to hide private commit hashes.
PUBLIC_UPSTREAM_PINNED_SHAS: frozenset[str] = frozenset(
    {
        "2812594e69d43098ef60f81f4efc404c071b0418",  # github.com/jmespath/jmespath.py
        "451af60dec590a6010e2babdbf391ea8f815122f",  # github.com/pytoolz/toolz
        "d31d821d56c8f7756af9c30a864077f2e5855321",  # github.com/mahmoud/boltons
    }
)


def _scrub_raw_hex(match: re.Match[str]) -> str:
    token = match.group(0)
    return token if token.lower() in PUBLIC_UPSTREAM_PINNED_SHAS else "<GIT_SHA>"


def _scrub_ctx_hex(match: re.Match[str]) -> str:
    if match.group(2).lower() in PUBLIC_UPSTREAM_PINNED_SHAS:
        return match.group(0)
    return f"{match.group(1)} <GIT_SHA>"
_BACKTICK_RUN_RE = re.compile(r"`+")
_YAML_UNSAFE_WORD_RE = re.compile(r"^(?:yes|no|true|false|on|off|null|~)$", re.IGNORECASE)
_YAML_NUM_TRAP_RE = re.compile(r"^(?:0\d+|\d+\.\d+)$")

_ENV_MAP_CACHE: tuple[Path, int | None, dict[str, Any], list[tuple[re.Pattern[str], str]]] | None = None


def load_local_env_map(map_path: Path | None = None) -> dict[str, Any]:
    """Load private physical-to-coded-ID map if present; return empty dict when absent."""
    global _ENV_MAP_CACHE
    target = map_path or DEFAULT_ENV_MAP_PATH
    mtime_ns: int | None = None
    try:
        if target.is_file():
            mtime_ns = target.stat().st_mtime_ns
    except OSError:
        mtime_ns = None

    if _ENV_MAP_CACHE is not None and _ENV_MAP_CACHE[0] == target and _ENV_MAP_CACHE[1] == mtime_ns:
        return _ENV_MAP_CACHE[2]

    if mtime_ns is None:
        data: dict[str, Any] = {}
        compiled_rx: list[tuple[re.Pattern[str], str]] = []
    else:
        data = json.loads(target.read_text(encoding="utf-8"))
        compiled_rx = [
            (re.compile(pat), repl)
            for pat, repl in data.get("regex_replacements", [])
        ]
    _ENV_MAP_CACHE = (target, mtime_ns, data, compiled_rx)
    return data


def _compiled_env_regexes(map_path: Path | None = None) -> list[tuple[re.Pattern[str], str]]:
    load_local_env_map(map_path)
    assert _ENV_MAP_CACHE is not None
    return _ENV_MAP_CACHE[3]


def snapshot_cutoff_for(stage_key: str, map_path: Path | None = None) -> str | None:
    """Return frozen UTC snapshot cutoff for a miner stage when configured in local_env_map."""
    data = load_local_env_map(map_path)
    cutoffs = data.get("snapshot_cutoffs_utc") or {}
    val = cutoffs.get(stage_key)
    return str(val) if val else None


def anonymize_cohort_entry(
    bucket: str,
    raw_name: str,
    resolved_path: Path,
    map_path: Path | None = None,
) -> tuple[str, str, str, str]:
    """Return `(repo_id, coded_repo_name, coded_bucket, coded_display_path)`."""
    data = load_local_env_map(map_path)
    bucket_map = {
        str(item.get("legacy_bucket")): str(item.get("bucket"))
        for item in data.get("workspace_scan_roots", [])
        if item.get("legacy_bucket") and item.get("bucket")
    }
    norm_bucket = bucket_map.get(bucket, bucket)
    cohort_repos = data.get("cohort_repos") or {}
    entry = cohort_repos.get(f"{norm_bucket}:{raw_name}") or cohort_repos.get(f"{bucket}:{raw_name}")
    if entry:
        coded = str(entry["coded_id"])
        repo_id = str(entry.get("repo_id") or f"repo:{norm_bucket}:{coded}")
        disp = str(entry.get("display_path") or redact_text(str(resolved_path), map_path=map_path))
        return repo_id, coded, norm_bucket, disp

    clone_cfg = data.get("clone_family") or {}
    raw_prefix = str(clone_cfg.get("raw_prefix") or "")
    explicit_clones = clone_cfg.get("explicit_version_map") or {}
    if raw_name in explicit_clones:
        coded = str(explicit_clones[raw_name])
        return f"repo:{norm_bucket}:{coded}", coded, norm_bucket, f"$WS_ROOT/{coded}"
    if raw_prefix and raw_name.startswith(raw_prefix):
        suffix = raw_name[len(raw_prefix):]
        coded = f"{clone_cfg.get('anon_prefix', 'Clone-C')}{suffix}"
        return f"repo:{norm_bucket}:{coded}", coded, norm_bucket, f"$WS_ROOT/{coded}"

    slug = raw_name.replace(" ", "_")
    return f"repo:{norm_bucket}:{slug}", raw_name, norm_bucket, redact_text(str(resolved_path), map_path=map_path)


def anonymize_clone_name(raw_name: str, index_1based: int | None = None, map_path: Path | None = None) -> str:
    """Map a physical cloned folder/archive name to its canonical `Clone-C*` identifier."""
    data = load_local_env_map(map_path)
    clone_cfg = data.get("clone_family") or {}
    explicit = clone_cfg.get("explicit_version_map") or {}
    if raw_name in explicit:
        return str(explicit[raw_name])
    if raw_name.startswith("Clone-C"):
        return raw_name
    if index_1based is not None:
        return f"Clone-C{index_1based:02d}"
    return redact_text(raw_name, map_path=map_path)


def resolve_physical_path(
    display_path: str,
    home: Path | None = None,
    repo_id: str | None = None,
    map_path: Path | None = None,
) -> Path:
    """Expand an anonymized `display_path` / `repo_id` back to a physical `Path` on disk."""
    h = home if home is not None else Path.home()
    use_env_map = (map_path is not None) or (h == Path.home())
    data = load_local_env_map(map_path) if use_env_map else {}
    cohort_repos = data.get("cohort_repos") or {}

    if repo_id:
        for spec in cohort_repos.values():
            if spec.get("repo_id") == repo_id and spec.get("physical_path"):
                return Path(str(spec["physical_path"]))

    for spec in cohort_repos.values():
        if spec.get("display_path") == display_path and spec.get("physical_path"):
            return Path(str(spec["physical_path"]))

    clone_cfg = data.get("clone_family") or {}
    parent_path = clone_cfg.get("parent_path")
    for raw_folder, coded_folder in (clone_cfg.get("explicit_version_map") or {}).items():
        if display_path == f"$WS_ROOT/{coded_folder}" and parent_path:
            return Path(str(parent_path)) / str(raw_folder)

    roots = data.get("physical_roots") or {}
    out = display_path
    for token in sorted(roots, key=len, reverse=True):
        if out == token or out.startswith(token + "/"):
            phys = str(roots[token])
            if h != Path.home() and phys.startswith(str(Path.home())):
                phys = str(h) + phys[len(str(Path.home())):]
            out = phys + out[len(token):]
            return Path(out)

    if out.startswith("$WS_ROOT/"):
        return h / "workspace" / out[len("$WS_ROOT/"):]
    if out == "$WS_ROOT":
        return h / "workspace"
    if out.startswith("$EXT_VOL/"):
        return (h / "ext_vol" / out[len("$EXT_VOL/"):])
    if out == "$EXT_VOL":
        return h / "ext_vol"
    if out.startswith("$HOME/"):
        return h / out[len("$HOME/"):]
    if out == "$HOME":
        return h
    return Path(out.replace("$HOME", str(h), 1))


def trace_aliases_by_coded_repo(map_path: Path | None = None) -> dict[str, list[str]]:
    """Return `{coded_id: [raw_alias, ...]}` and `{repo_id: [raw_alias, ...]}` for trace matching."""
    data = load_local_env_map(map_path)
    out: dict[str, list[str]] = {}
    for spec in (data.get("cohort_repos") or {}).values():
        coded = str(spec.get("coded_id") or "")
        rid = str(spec.get("repo_id") or "")
        aliases = [str(a) for a in (spec.get("trace_aliases") or []) if a]
        if coded:
            merged = list(dict.fromkeys(out.get(coded, []) + [coded] + aliases))
            out[coded] = merged
        if rid:
            merged_r = list(dict.fromkeys(out.get(rid, []) + ([coded] if coded else []) + aliases))
            out[rid] = merged_r
    return out


def redact_text(text: str, scrub_issue_refs: bool = False, map_path: Path | None = None) -> str:
    """Scrub local usernames, credentials, emails, real project/volume names, and optional issue refs."""
    out = _HOME_PATH_RE.sub("$HOME", text)
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)

    data = load_local_env_map(map_path)
    for src, dst in data.get("ordered_text_replacements", []):
        if src in out:
            out = out.replace(src, dst)
    for rx, repl in _compiled_env_regexes(map_path):
        out = rx.sub(repl, out)

    out = _GENERIC_VOLUME_RE.sub("$EXT_VOL", out)
    out = _GENERIC_MNT_RE.sub("$EXT_VOL", out)
    out = out.replace("$EXT_VOL/$WS_ROOT", "$WS_ROOT").replace("$HOME/$WS_ROOT", "$WS_ROOT")
    out = _IDENTIFIER_SLUG_RE.sub(_scrub_hashed_proprietary_token, out)
    out = _GH_CLI_OWNER_REPO_RE.sub(r"\1<gh-owner>\3", out)
    out = _GIT_COMMIT_CTX_RE.sub(_scrub_ctx_hex, out)
    out = _GIT_RAW_HEX_RE.sub(_scrub_raw_hex, out)

    if scrub_issue_refs:
        out = _ISSUE_REF_RE.sub("#<ISSUE_ID>", out)
    return out


def is_probably_binary(raw: bytes) -> bool:
    """Check first 64 bytes and printable ratio before decoding raw trace payloads."""
    if not raw:
        return False
    head = raw[:64]
    if b"\x00" in head:
        return True
    sample = raw[:512]
    try:
        decoded = sample.decode("utf-8")
    except UnicodeDecodeError:
        return True
    printable = sum(1 for ch in decoded if ch.isprintable() or ch in "\r\n\t")
    return (printable / max(1, len(decoded))) < 0.85


def dynamic_code_fence(content: str, lang: str = "") -> str:
    """Wrap content in `max(3, longest_backtick_run + 1)` backticks to prevent fence escape."""
    longest = 0
    for match in _BACKTICK_RUN_RE.finditer(content):
        longest = max(longest, len(match.group(0)))
    fence = "`" * max(3, longest + 1)
    body = content.rstrip("\n")
    header = f"{fence}{lang}" if lang else fence
    return f"{header}\n{body}\n{fence}"


def clamp_line(line: str, max_chars: int = MAX_LINE_CHARS) -> str:
    """Clamp ultra-long lines (< 2,000 chars) with an explicit omission marker."""
    if len(line) <= max_chars:
        return line
    omitted = len(line) - max_chars
    return f"{line[:max_chars]} ... [{omitted} chars omitted]"


def slice_with_omission(
    lines: list[str],
    start_line: int,
    max_lines: int,
    source_ref: str,
) -> tuple[str, int, int]:
    """Slice 1-indexed lines and return `(rendered_text, actual_start, actual_end)`."""
    if not lines or max_lines <= 0:
        return "", 0, 0
    total = len(lines)
    actual_start = max(1, min(start_line, total))
    actual_end = min(total, actual_start + max_lines - 1)
    selected = [clamp_line(redact_text(ln)) for ln in lines[actual_start - 1 : actual_end]]
    remaining = total - actual_end
    if remaining > 0:
        selected.append(f"... [{remaining} lines omitted -> see {redact_text(source_ref)}] ...")
    return "\n".join(selected), actual_start, actual_end


def format_yaml_scalar(val: Any) -> str:
    """Serialize a scalar on a single line without 80-col wrapping or YAML type traps."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return str(val)
    if isinstance(val, list):
        return "[" + ", ".join(format_yaml_scalar(item) for item in val) + "]"
    s = str(val)
    needs_quote = (
        not s
        or "\n" in s
        or ": " in s
        or s.endswith(":")
        or "#" in s
        or "\\" in s
        or s[0] in "\"'[{>|*&!%@"
        or s != s.strip()
        or bool(_YAML_UNSAFE_WORD_RE.match(s))
        or bool(_YAML_NUM_TRAP_RE.match(s))
    )
    if needs_quote:
        return json.dumps(s, ensure_ascii=False)
    return s


def render_case_markdown(
    record: dict[str, Any],
    sections: list[tuple[str, str]],
) -> str:
    """Render a `<= 36 KB` Markdown dossier whose YAML frontmatter matches `record` 1:1."""
    clean_record = dict(record)
    clean_record["title"] = redact_text(str(record["title"]))
    fm_lines = ["---"]
    for key, val in clean_record.items():
        fm_lines.append(f"{key}: {format_yaml_scalar(val)}")
    fm_lines.append("---")
    if len(fm_lines) > MAX_FRONTMATTER_LINES:
        raise ValueError(
            f"Frontmatter has {len(fm_lines)} lines, exceeding limit {MAX_FRONTMATTER_LINES}"
        )

    parts = ["\n".join(fm_lines), "", f"# {clean_record['case_id']}: {clean_record['title']}"]
    for heading, body in sections:
        clean_heading = redact_text(heading)
        clean_lines = [clamp_line(redact_text(ln)) for ln in body.splitlines()]
        parts.append("")
        parts.append(f"## {clean_heading}")
        parts.append("")
        parts.append("\n".join(clean_lines))

    rendered = "\n".join(parts).rstrip() + "\n"
    encoded = rendered.encode("utf-8")
    if len(encoded) > MAX_CASE_BYTES:
        raise ValueError(
            f"Rendered case {record.get('case_id')} is {len(encoded)} bytes (> {MAX_CASE_BYTES})"
        )
    return rendered


def write_jsonl_atomic(target: Path, rows: list[dict[str, Any]]) -> None:
    """Write JSONL rows atomically after verifying target is not a symlink."""
    if target.is_symlink():
        raise RuntimeError(f"Refusing to write through symlink: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_suffix(target.suffix + ".tmp")
    payload = "".join(
        redact_text(json.dumps(row, ensure_ascii=False, sort_keys=False)) + "\n"
        for row in rows
    )
    tmp_path.write_text(payload, encoding="utf-8")
    tmp_path.replace(target)


_STANDARD_GOVERNANCE_OR_ECOSYSTEM_BASENAMES: frozenset[str] = frozenset(
    {
        "agents.md",
        "claude.md",
        "skill.md",
        "status.md",
        "handoff.md",
        "todo.md",
        "readme.md",
        ".agent-handoff.json",
        ".gitignore",
        "pyproject.toml",
        "package.json",
        "tsconfig.json",
        "tsconfig.claude.json",
        "tsconfig.codex.json",
        "conftest.py",
        "pytest.ini",
        "tox.ini",
        "setup.cfg",
        "index.html",
        "start.sh",
        "preload.json",
    }
)
_CODE_OR_DOC_EXT_RE = (
    r"\.(?:py|ts|tsx|js|jsx|mjs|cjs|rs|go|java|c|cc|cpp|h|hpp|sql|sh|md|json|jsonl|yaml|yml|toml|html|css|vue|svelte|txt|log|img)"
)
_REPO_TAGGED_SUBPATH_RE = re.compile(
    r"(<(?:Mix-M\d+[A-Z]?|Single-S\d+|Clone-C\d+|Meta-G\d+|Proto-P\d+)>/|(?:Mix-M\d+[A-Z]?|Single-S\d+|Clone-C\d+|Meta-G\d+|Proto-P\d+):)"
    r"([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.<>-]+)+)"
    r"(:L?\d+(?:-\d+)?)?"
)
_INTERNAL_SUBPATH_RE = re.compile(
    rf"(?<![A-Za-z0-9_<:/])"
    rf"(?:(?:packages|package|src|docs|scripts|tests|frontend|backend|config|examples|tools|packs|infra|host|benchmarkv2|staging|app|lib|dist|python|cursor-hooks|logs|static|data|outputs|research|archive|contracts|evidence|environments|design|runtimes|work|helper|runtime|review)"
    rf"/[A-Za-z0-9_.<>-]+(?:/[A-Za-z0-9_.<>-]+)*/?"
    rf"|[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.<>-]+)+{_CODE_OR_DOC_EXT_RE})"
    rf"(?::L?\d+(?:-\d+)?)?",
)
_STANDALONE_SOURCE_FILE_RE = re.compile(
    rf"(?<![A-Za-z0-9_/<.-])([A-Za-z0-9_*][A-Za-z0-9_.*-]*{_CODE_OR_DOC_EXT_RE})(:L?\d+(?:-\d+)?)?(?![A-Za-z0-9_>])"
)
_RATIONALE_SCRATCH_DIR_RE = re.compile(r"\b(?:e2e_isolated|e2e_c_full)(/?)")
_ALREADY_ANON_STEM_RE = re.compile(r"^(?:artifact|subpath|subdir|module|file_anchor)_[0-9a-f]{3,6}\b", re.I)


def anonymize_ledger_rationale(
    rationale: str,
    *,
    anchor_descriptor: str | None = None,
) -> str:
    """Deterministically scrub residual subject-repository relative subpaths and filenames inside
    ledger `redacted_rationale` strings while preserving `redact_text` idempotence (6-hex digests)."""
    out = redact_text(rationale or "")
    if anchor_descriptor and anchor_descriptor.startswith("<file_anchor_"):
        out = re.sub(r"'[^'\n]*\.[A-Za-z0-9_]+'", f"'{anchor_descriptor}'", out)

    def _sub_repo_tagged(m: re.Match[str]) -> str:
        prefix, rel_core, line_anc = m.group(1), m.group(2), m.group(3) or ""
        if re.match(r"^(?:docs|src|tests)/artifact_[0-9a-f]{6}\.[A-Za-z0-9]+$", rel_core):
            return m.group(0)
        if rel_core.startswith("<subpath_") or rel_core.startswith("<subdir_"):
            return m.group(0)
        digest6 = hashlib.sha256(rel_core.encode("utf-8")).hexdigest()[:6]
        ext_m = re.search(r"(\.[A-Za-z0-9]+)$", rel_core)
        ext = ext_m.group(1) if ext_m else ""
        return f"{prefix}<subpath_{digest6}>{ext}{line_anc}"

    out = _REPO_TAGGED_SUBPATH_RE.sub(_sub_repo_tagged, out)
    out = _RATIONALE_SCRATCH_DIR_RE.sub(lambda m: f"<e2e_dir>{m.group(1)}", out)

    def _sub_path(m: re.Match[str]) -> str:
        tok = m.group(0)
        if tok.startswith("<") or "/artifact_" in tok or "subpath_" in tok or "subdir_" in tok:
            return tok
        if tok == "path/to/image.png":
            return tok
        line_anc = ""
        m_anc = re.search(r"(:L?\d+(?:-\d+)?)$", tok)
        core = tok
        if m_anc:
            line_anc = m_anc.group(1)
            core = tok[: -len(line_anc)]
        digest6 = hashlib.sha256(core.encode("utf-8")).hexdigest()[:6]
        if core.endswith("/"):
            return f"<subdir_{digest6}>/"
        ext_m = re.search(r"(\.[A-Za-z0-9]+)$", core)
        ext = ext_m.group(1) if ext_m else ""
        return f"<subpath_{digest6}>{ext}{line_anc}"

    out = _INTERNAL_SUBPATH_RE.sub(_sub_path, out)

    def _sub_file(m: re.Match[str]) -> str:
        fname = m.group(1)
        line_anc = m.group(2) or ""
        low = fname.lower()
        if low in _STANDARD_GOVERNANCE_OR_ECOSYSTEM_BASENAMES or _ALREADY_ANON_STEM_RE.match(low):
            return m.group(0)
        ext_m = re.search(r"(\.[A-Za-z0-9]+)$", fname)
        ext = ext_m.group(1) if ext_m else ""
        digest6 = hashlib.sha256(fname.encode("utf-8")).hexdigest()[:6]
        return f"<module_{digest6}>{ext}{line_anc}"

    out = _STANDALONE_SOURCE_FILE_RE.sub(_sub_file, out)
    return redact_text(out)

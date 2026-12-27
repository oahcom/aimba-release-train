"""Fail-Closed declarative multi-repo profile loader and schema validator."""

from __future__ import annotations

import json
import os
import re
import stat
import sys
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Any, Mapping, Sequence

_MOD = sys.modules[__name__]
for _k in ("repo_profile", "scripts.ci.repo_profile"):
    sys.modules.setdefault(_k, _MOD)

try:
    from scripts.ci._release_train_state_io import StateIOError, locked_state_file, read_json_object_nofollow, write_json_atomic
except ImportError:
    from _release_train_state_io import StateIOError, locked_state_file, read_json_object_nofollow, write_json_atomic  # type: ignore[no-redef]

try:
    from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env
except ImportError:
    from _release_train_turbo_runtime import parse_bounded_int_env  # type: ignore[no-redef]

_REPO_ROOT_DIR = Path(__file__).resolve().parents[2]
DEFAULT_REPO_PROFILES_DIR = Path(__file__).resolve().parent / "config" / "repo-profiles"
SCHEMA_VERSION = 1
MAX_REPO_PROFILE_BYTES = 256 * 1024
REPO_PATTERN = re.compile(r"^(?!\.\.?/)[A-Za-z0-9_.-]+/(?!\.\.?$)[A-Za-z0-9_.-]+$")
DEPLOY_SERVICE_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]*$")
SYNC_LABEL_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}$")
_BARE_ISSUE_REF_RE = re.compile(r"(?<![A-Za-z0-9_])#[1-9][0-9]*\b")
_CONFLICT_MARKER_RE = re.compile(r"^(<{7}\s|={7}\s*$|>{7}\s)", re.MULTILINE)
_RELEASE_BRANCH_DATE_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
_FORBIDDEN_AUDIT_PREFIXES = ("crates/", "scripts/", ".github/", "src/", "deploy/", ".git/", "cargo.toml", "cargo.lock")
FORBIDDEN_AUTO_MERGE_REPOS = frozenset({"oahcom/vm43-ops"})

MERGE_MODES = frozenset({"daily_batch_ff", "single_pr_squash"})
REVIEW_PROVIDERS = frozenset({"owner_gate_and_review_evidence", "gemini_receipts"})
BASELINE_MODES = frozenset({"repo_baseline", "aimba_digest"})
REQUIRED_CI_SOURCES = frozenset({"repo_origin_main_file", "inline_checks"})

SYNC_PR_COMPLIANCE_ENV = "AIMBA_SYNC_PR_COMPLIANCE"
SYNC_PR_COMPLIANCE_MAX_FILES_ENV = "AIMBA_SYNC_PR_COMPLIANCE_MAX_FILES"
SYNC_PR_COMPLIANCE_MAX_FILE_BYTES_ENV = "AIMBA_SYNC_PR_COMPLIANCE_MAX_FILE_BYTES"
SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS_ENV = "AIMBA_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS"
DEFAULT_SYNC_PR_COMPLIANCE_MAX_FILES = 6
DEFAULT_SYNC_PR_COMPLIANCE_MAX_FILE_BYTES = 16384
DEFAULT_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS = 2


class RepoProfileError(ValueError):
    """Raised when a repo profile fails Fail-Closed schema or security validation."""


@dataclass(frozen=True)
class MergeStrategy:
    mode: str
    target_branch_pattern: str
    max_diff_bytes: int | None
    max_commits_per_batch: int | None
    require_linked_issue: bool


@dataclass(frozen=True)
class ReviewGate:
    provider: str
    owners_config_path: str | None
    eval_provider: str | None
    require_review_evidence: bool
    clean_review_rounds: int
    reviews_per_round: int
    gemini_hmac_key_path: str | None
    baseline_mode: str | None
    trusted_logins: tuple[str, ...]
    allow_chatgpt_fallback: bool = False


@dataclass(frozen=True)
class RequiredCheck:
    context: str
    app_id: int


@dataclass(frozen=True)
class RequiredCI:
    source: str
    file_path: str | None
    checks: tuple[RequiredCheck, ...]


@dataclass(frozen=True)
class BranchProtection:
    lock_main: bool
    watchdog_enabled: bool
    strict_status_checks: bool
    enforce_admins: bool
    allow_force_pushes: bool
    allow_deletions: bool
    required_linear_history: bool
    required_conversation_resolution: bool
    reconcile_daily_release_branches: bool


@dataclass(frozen=True)
class PostMergeDeploy:
    deploy_service: str | None
    circuit_breaker_path: str | None
    deploy_unit_globs: tuple[str, ...]
    lockfile_globs: tuple[str, ...]


@dataclass(frozen=True)
class StateIsolation:
    lock_file: str
    status_file: str
    attempt_state_file: str


@dataclass(frozen=True)
class HotfixPriority:
    enabled: bool
    label: str
    trusted_only: bool


@dataclass(frozen=True)
class ZeroDiffAuditFile:
    path_template: str
    template_source_path: str
    allowed_path_prefix: str


@dataclass(frozen=True)
class SyncPrCompliance:
    enabled: bool
    labels: tuple[str, ...]
    body_required_lines: tuple[str, ...]
    zero_diff_audit_files: tuple[ZeroDiffAuditFile, ...]
    zero_diff_body_required_lines: tuple[str, ...] = ()


@dataclass(frozen=True)
class RepoProfile:
    schema_version: int
    repo: str
    enabled: bool
    default_branch: str
    merge_strategy: MergeStrategy
    review_gate: ReviewGate
    required_ci: RequiredCI
    branch_protection: BranchProtection
    post_merge_deploy: PostMergeDeploy
    state_isolation: StateIsolation
    hotfix_priority: HotfixPriority
    sync_pr_compliance: SyncPrCompliance | None = None
    source_path: Path | None = None


def _keys(cls: type, exclude: frozenset[str] = frozenset()) -> frozenset[str]:
    return frozenset(f.name for f in fields(cls)) - exclude


_TOP_OPT_KEYS = frozenset({"sync_pr_compliance"})
_TOP_KEYS = _keys(RepoProfile, frozenset({"source_path", "sync_pr_compliance"}))
_MERGE_KEYS = _keys(MergeStrategy)
_REVIEW_OPT_KEYS = frozenset({"allow_chatgpt_fallback"})
_REVIEW_KEYS = _keys(ReviewGate, _REVIEW_OPT_KEYS)
_CI_KEYS = _keys(RequiredCI)
_CHECK_KEYS = _keys(RequiredCheck)
_BP_KEYS = _keys(BranchProtection)
_DEPLOY_KEYS = _keys(PostMergeDeploy)
_STATE_KEYS = _keys(StateIsolation)
_HOTFIX_KEYS = _keys(HotfixPriority)
_COMPLIANCE_OPT_KEYS = frozenset({"enabled", "zero_diff_body_required_lines"})
_COMPLIANCE_KEYS = _keys(SyncPrCompliance, _COMPLIANCE_OPT_KEYS)
_AUDIT_FILE_KEYS = _keys(ZeroDiffAuditFile)


def _reject_symlink(path: Path, label: str) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise RepoProfileError(f"{label} missing or unreadable: {path}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise RepoProfileError(f"symlink rejected for {label}: {path}")
    return st


def _obj(val: Any, keys: frozenset[str], ctx: str, *, opt_keys: frozenset[str] = frozenset()) -> dict[str, Any]:
    if not isinstance(val, dict):
        raise RepoProfileError(f"{ctx}: expected object")
    extra = sorted(set(val) - (keys | opt_keys))
    if extra:
        raise RepoProfileError(f"{ctx}: unknown properties: {', '.join(extra)}")
    missing = sorted(keys - set(val))
    if missing:
        raise RepoProfileError(f"{ctx}: missing required properties: {', '.join(missing)}")
    return val


def _bool(val: Any, ctx: str) -> bool:
    if not isinstance(val, bool):
        raise RepoProfileError(f"{ctx}: expected boolean")
    return val


def _int(val: Any, ctx: str, lo: int | None = None) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise RepoProfileError(f"{ctx}: expected integer")
    if lo is not None and val < lo:
        raise RepoProfileError(f"{ctx}: must be >= {lo}")
    return val


def _opt_int(val: Any, ctx: str, lo: int | None = None) -> int | None:
    return None if val is None else _int(val, ctx, lo)


def _str(val: Any, ctx: str, min_len: int = 0) -> str:
    if not isinstance(val, str):
        raise RepoProfileError(f"{ctx}: expected string")
    if len(val) < min_len or (min_len > 0 and not val.strip()):
        raise RepoProfileError(f"{ctx}: expected non-empty string")
    return val


def _opt_str(val: Any, ctx: str) -> str | None:
    return None if val is None else _str(val, ctx, 1)


def _abs_path(val: Any, ctx: str) -> str:
    s = _str(val, ctx, 1)
    if not os.path.isabs(s) or s.startswith("-"):
        raise RepoProfileError(f"{ctx}: must be an absolute path not starting with '-': {s!r}")
    return s


def _enum(val: Any, allowed: frozenset[str], ctx: str) -> str:
    s = _str(val, ctx, 1)
    if s not in allowed:
        raise RepoProfileError(f"{ctx}: invalid value {s!r}; allowed: {sorted(allowed)}")
    return s


def _str_list(val: Any, ctx: str, min_len: int = 0) -> tuple[str, ...]:
    if not isinstance(val, list):
        raise RepoProfileError(f"{ctx}: expected array of strings")
    return tuple(_str(v, f"{ctx}[{i}]", min_len) for i, v in enumerate(val))


def has_bare_issue_reference(text: str) -> bool:
    return bool(_BARE_ISSUE_REF_RE.search(text or ""))


def is_sync_pr_compliance_enabled(env: Mapping[str, str] | None = None) -> bool:
    try:
        from scripts.ci.release_train_common import parse_bool_env
    except ImportError:  # pragma: no cover
        from release_train_common import parse_bool_env  # type: ignore[no-redef]
    return parse_bool_env(
        SYNC_PR_COMPLIANCE_ENV,
        default=True,
        env=env,
        allowed_true=frozenset({"1", "true"}),
        allowed_false=frozenset({"0", "false"}),
        on_invalid="raise",
    )


def resolve_sync_pr_compliance_limits(env: Mapping[str, str] | None = None) -> tuple[int, int, int]:
    max_files = parse_bounded_int_env(
        SYNC_PR_COMPLIANCE_MAX_FILES_ENV, DEFAULT_SYNC_PR_COMPLIANCE_MAX_FILES, min_value=1, max_value=16, env=env,
    )
    max_bytes = parse_bounded_int_env(
        SYNC_PR_COMPLIANCE_MAX_FILE_BYTES_ENV, DEFAULT_SYNC_PR_COMPLIANCE_MAX_FILE_BYTES, min_value=512, max_value=65536, env=env,
    )
    max_repairs = parse_bounded_int_env(
        SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS_ENV, DEFAULT_SYNC_PR_COMPLIANCE_MAX_REPAIR_ATTEMPTS, min_value=0, max_value=5, env=env,
    )
    return max_files, max_bytes, max_repairs


def _validate_safe_rel_posix_path(raw: str, ctx: str, *, check_forbidden_code: bool = False) -> str:
    s = _str(raw, ctx, 1).strip()
    if s.startswith("/") or "\\" in s or any(ord(ch) < 32 for ch in s):
        raise RepoProfileError(f"{ctx}: unsafe relative path: {raw!r}")
    parts = Path(s).parts
    if not parts or any(p in {".", "..", ""} for p in parts):
        raise RepoProfileError(f"{ctx}: path traversal rejected: {raw!r}")
    if check_forbidden_code:
        low = s.lower()
        if any(low == pref or low.startswith(pref) for pref in _FORBIDDEN_AUDIT_PREFIXES):
            raise RepoProfileError(f"{ctx}: forbidden code path prefix: {raw!r}")
    return s


def resolve_safe_template_path(template_source_path: str, *, repo_root: Path | None = None) -> Path:
    rel = _validate_safe_rel_posix_path(template_source_path, "template_source_path")
    base = (_REPO_ROOT_DIR if repo_root is None else Path(repo_root)).resolve()
    cur = base
    for part in Path(rel).parts:
        cur = cur / part
        _reject_symlink(cur, f"template path component {part!r}")
    st = _reject_symlink(cur, "template_source_path")
    if not stat.S_ISREG(st.st_mode):
        raise RepoProfileError(f"template_source_path is not a regular file: {rel!r}")
    resolved = cur.resolve()
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise RepoProfileError(f"template_source_path escapes repository root: {rel!r}") from exc
    return resolved


def _parse_audit_file_entry(item: Any, ctx: str, *, verify_template_exists: bool, repo_root: Path | None) -> ZeroDiffAuditFile:
    obj = _obj(item, _AUDIT_FILE_KEYS, ctx)
    path_tpl = _validate_safe_rel_posix_path(obj["path_template"], f"{ctx}.path_template", check_forbidden_code=True)
    prefix = _validate_safe_rel_posix_path(obj["allowed_path_prefix"], f"{ctx}.allowed_path_prefix", check_forbidden_code=True)
    if not path_tpl.startswith(prefix):
        raise RepoProfileError(f"{ctx}.path_template must start with allowed_path_prefix {prefix!r}")
    tpl_src = _validate_safe_rel_posix_path(obj["template_source_path"], f"{ctx}.template_source_path")
    base = _REPO_ROOT_DIR if repo_root is None else repo_root
    cand = base / tpl_src
    if verify_template_exists or cand.is_symlink() or cand.exists():
        resolve_safe_template_path(tpl_src, repo_root=base)
    return ZeroDiffAuditFile(path_template=path_tpl, template_source_path=tpl_src, allowed_path_prefix=prefix)


def _parse_body_lines(raw: Any, ctx: str) -> tuple[str, ...]:
    lines_raw = _str_list(raw, ctx, 1)
    lines: list[str] = []
    for i, ln in enumerate(lines_raw):
        if "\n" in ln or "\r" in ln:
            raise RepoProfileError(f"{ctx}[{i}]: newline rejected")
        if has_bare_issue_reference(ln):
            raise RepoProfileError(f"{ctx}[{i}]: bare #NNN issue reference rejected")
        lines.append(ln)
    return tuple(lines)


def _parse_sync_pr_compliance(raw: Any, ctx: str, *, source_path: Path | None = None) -> SyncPrCompliance | None:
    if raw is None:
        return None
    obj = _obj(raw, _COMPLIANCE_KEYS, ctx, opt_keys=_COMPLIANCE_OPT_KEYS)
    enabled = _bool(obj["enabled"], f"{ctx}.enabled") if "enabled" in obj else True
    labels_raw = _str_list(obj["labels"], f"{ctx}.labels", 1)
    seen_lbl: set[str] = set()
    labels: list[str] = []
    for i, lbl in enumerate(labels_raw):
        clean = lbl.strip()
        if not SYNC_LABEL_PATTERN.fullmatch(clean):
            raise RepoProfileError(f"{ctx}.labels[{i}]: invalid label {lbl!r}")
        if clean.lower() not in seen_lbl:
            seen_lbl.add(clean.lower())
            labels.append(clean)
    lines = _parse_body_lines(obj["body_required_lines"], f"{ctx}.body_required_lines")
    zero_diff_lines = (
        _parse_body_lines(obj["zero_diff_body_required_lines"], f"{ctx}.zero_diff_body_required_lines")
        if "zero_diff_body_required_lines" in obj
        else ()
    )
    files_raw = obj["zero_diff_audit_files"]
    if not isinstance(files_raw, list):
        raise RepoProfileError(f"{ctx}.zero_diff_audit_files: expected array")
    repo_root = source_path.resolve().parents[3] if (source_path is not None and len(source_path.resolve().parents) >= 4) else _REPO_ROOT_DIR
    if not (repo_root / "scripts" / "ci").is_dir():
        repo_root = _REPO_ROOT_DIR
    audit_files = tuple(
        _parse_audit_file_entry(item, f"{ctx}.zero_diff_audit_files[{i}]", verify_template_exists=source_path is not None, repo_root=repo_root)
        for i, item in enumerate(files_raw)
    )
    return SyncPrCompliance(
        enabled=enabled,
        labels=tuple(labels),
        body_required_lines=lines,
        zero_diff_audit_files=audit_files,
        zero_diff_body_required_lines=zero_diff_lines,
    )


def resolve_sync_pr_compliance(
    repo: str,
    *,
    profile: RepoProfile | None = None,
    profiles_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
    explicit_compliance: SyncPrCompliance | None = None,
) -> SyncPrCompliance | None:
    if not is_sync_pr_compliance_enabled(env=env):
        return None
    if explicit_compliance is not None:
        return explicit_compliance if explicit_compliance.enabled else None
    prof = profile
    if prof is None and repo and repo.strip():
        target = repo.strip().lower()
        prof = next((c for c in load_all_repo_profiles(profiles_dir or DEFAULT_REPO_PROFILES_DIR) if c.repo.lower() == target), None)
    if prof is None or prof.sync_pr_compliance is None or not prof.sync_pr_compliance.enabled:
        return None
    return prof.sync_pr_compliance


def compliance_desired_labels(compliance: SyncPrCompliance | None, default_label: str = "sync-main-to-release") -> tuple[str, ...]:
    out: list[str] = [default_label]
    seen = {default_label.lower()}
    for lbl in (compliance.labels if compliance is not None else ()):
        if lbl.lower() not in seen:
            seen.add(lbl.lower())
            out.append(lbl)
    return tuple(out)


def _audit_path_pattern(path_template: str) -> re.Pattern[str]:
    parts = re.split(r"(\{main_short\}|\{release_slug\}|\{release_date\})", path_template)
    mapping = {
        "{main_short}": r"[0-9a-f]{12}",
        "{release_slug}": r"release-\d{4}-\d{2}-\d{2}",
        "{release_date}": r"\d{4}-\d{2}-\d{2}",
    }
    return re.compile("^" + "".join(mapping.get(p, re.escape(p)) for p in parts) + "$")


def matches_compliance_audit_paths(changed_paths: Sequence[str], compliance: SyncPrCompliance | None) -> bool:
    if not changed_paths:
        return True
    if compliance is None or not compliance.enabled or not compliance.zero_diff_audit_files:
        return False
    rules = [(entry.allowed_path_prefix, _audit_path_pattern(entry.path_template)) for entry in compliance.zero_diff_audit_files]
    for raw in changed_paths:
        path = str(raw or "").strip()
        low = path.lower()
        if not path or path.startswith("/") or "\\" in path or ".." in Path(path).parts:
            return False
        if any(low == pref or low.startswith(pref) for pref in _FORBIDDEN_AUDIT_PREFIXES):
            return False
        if not any(path.startswith(pref) and pat.fullmatch(path) for pref, pat in rules):
            return False
    return True


def filter_compliance_audit_paths(paths: Sequence[str], compliance: SyncPrCompliance | None) -> tuple[str, ...]:
    if not paths or compliance is None or not compliance.enabled or not compliance.zero_diff_audit_files:
        return ()
    return tuple(p for p in paths if matches_compliance_audit_paths((p,), compliance))


def render_zero_diff_audit_files(
    compliance: SyncPrCompliance,
    *,
    main_sha: str,
    release_branch: str,
    release_sha: str,
    repo_root: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> list[tuple[str, str]]:
    max_files, max_bytes, _ = resolve_sync_pr_compliance_limits(env=env)
    entries = compliance.zero_diff_audit_files
    if len(entries) > max_files:
        raise ValueError(f"zero_diff_audit_files count {len(entries)} exceeds {SYNC_PR_COMPLIANCE_MAX_FILES_ENV}={max_files}")
    m = _RELEASE_BRANCH_DATE_RE.fullmatch(release_branch.strip())
    release_date = m.group(1) if m else release_branch.strip().removeprefix("release/")
    tokens = {
        "main_sha": main_sha.strip().lower(),
        "main_short": main_sha.strip().lower()[:12],
        "release_branch": release_branch.strip(),
        "release_slug": release_branch.strip().replace("/", "-"),
        "release_date": release_date,
        "release_sha": release_sha.strip().lower(),
        "release_short": release_sha.strip().lower()[:12],
    }
    rendered: list[tuple[str, str]] = []
    for entry in entries:
        tpl_path = resolve_safe_template_path(entry.template_source_path, repo_root=repo_root)
        if tpl_path.stat().st_size > max_bytes:
            raise ValueError(f"template {entry.template_source_path!r} exceeds {max_bytes} bytes")
        raw_text = tpl_path.read_text(encoding="utf-8")
        out_path = entry.path_template
        out_text = raw_text
        for k, v in tokens.items():
            out_path = out_path.replace("{" + k + "}", v)
            out_text = out_text.replace("{" + k + "}", v)
        out_path = _validate_safe_rel_posix_path(out_path, "rendered_audit_path", check_forbidden_code=True)
        if not out_path.startswith(entry.allowed_path_prefix):
            raise RepoProfileError(f"rendered audit path {out_path!r} violates allowed_path_prefix {entry.allowed_path_prefix!r}")
        out_text = out_text.replace("\r\n", "\n").replace("\r", "\n")
        if len(out_text.encode("utf-8")) > max_bytes:
            raise ValueError(f"rendered audit file {out_path!r} exceeds {max_bytes} bytes")
        if _CONFLICT_MARKER_RE.search(out_text):
            raise ValueError(f"rendered audit file {out_path!r} contains conflict markers")
        rendered.append((out_path, out_text))
    return rendered


def build_sync_pr_body(
    active_release_branch: str,
    main_sha: str,
    had_conflicts: bool,
    compliance: SyncPrCompliance | None,
    audit_paths: Sequence[str] = (),
) -> str:
    note = "Resolved merge conflicts via AI conflict resolver (preserving main hotfix logic)." if had_conflicts else "Clean merge with zero conflicts."
    base = (
        f"Automated back-sync of `main` (`{main_sha[:12]}`) into `{active_release_branch}`.\n\n"
        f"- Mode: {note}\n- Linear history safe: merge via `--squash` after required PR Gate checks pass.\n"
    )
    if compliance is None:
        return f"{base}\nSynced-Main-SHA: {main_sha}\n"
    has_audit_files = bool(audit_paths) and matches_compliance_audit_paths(audit_paths, compliance)
    lines: list[str] = [base.rstrip("\n"), ""]
    if has_audit_files:
        src_paths = [p for p in audit_paths if not p.startswith(("docs/en/", "docs/zh-CN/"))]
        pairs_str = ", ".join(f"{p} (en/zh-CN)" for p in src_paths) if src_paths else ", ".join(audit_paths)
        lines.append(f"- Audit record files: {', '.join(f'`{p}`' for p in audit_paths)}")
        lines.append("")
        has_manifest = False
        for req in compliance.zero_diff_body_required_lines:
            lines.append(req)
            if req.strip().startswith("BILINGUAL-MANIFEST:"):
                has_manifest = True
            elif has_manifest and req.strip().startswith("- Semantic parity reviewed by:") and pairs_str:
                lines.append(f"- Pairs covered: {pairs_str}")
                has_manifest = False
        if has_manifest and pairs_str:
            lines.append(f"- Pairs covered: {pairs_str}")
    for req in compliance.body_required_lines:
        lines.append(req)
    lines.extend(["", f"Synced-Main-SHA: {main_sha}", ""])
    body = "\n".join(lines).replace("\r\n", "\n").replace("\r", "\n")
    if has_bare_issue_reference(body):
        raise ValueError("sync PR body must not contain bare #NNN issue references")
    return body


def extract_pr_label_names(pr: Mapping[str, Any]) -> tuple[str, ...]:
    raw = pr.get("labels")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return ()
    out: list[str] = []
    for item in raw:
        if isinstance(item, Mapping):
            name = str(item.get("name") or "").strip()
        else:
            name = str(item or "").strip()
        if name:
            out.append(name)
    return tuple(out)


def _body_needs_compliance_repair(
    body: str, compliance: SyncPrCompliance, *, has_audit_files: bool,
) -> bool:
    if has_bare_issue_reference(body):
        return True
    body_lines = {ln.strip() for ln in body.splitlines()}
    required_lines = list(compliance.body_required_lines)
    if has_audit_files:
        required_lines.extend(compliance.zero_diff_body_required_lines)
    if any(req.strip() not in body_lines for req in required_lines):
        return True
    has_manifest_line = any(ln.startswith("BILINGUAL-MANIFEST:") for ln in body_lines)
    has_pairs_line = any(ln.startswith("- Pairs covered:") for ln in body_lines)
    if has_audit_files and any(ln.strip().startswith("BILINGUAL-MANIFEST:") for ln in compliance.zero_diff_body_required_lines):
        return not has_pairs_line
    return not has_audit_files and has_manifest_line and not has_pairs_line


def open_sync_pr_needs_compliance_repair(
    pr: Mapping[str, Any], *, compliance: SyncPrCompliance | None,
) -> tuple[bool, bool]:
    """Return (needs_metadata_repair, needs_commit_repair) for an open sync PR."""
    if compliance is None or not compliance.enabled:
        return False, False
    needs_meta = False
    if "labels" in pr:
        present_labels = {lbl.lower() for lbl in extract_pr_label_names(pr)}
        desired = compliance_desired_labels(compliance)
        if any(lbl.lower() not in present_labels for lbl in desired):
            needs_meta = True
    body = str(pr.get("body") or "")
    pr_files = extract_pr_file_paths(pr)
    has_audit_files = bool(pr_files) and matches_compliance_audit_paths(pr_files, compliance)
    if _body_needs_compliance_repair(body, compliance, has_audit_files=has_audit_files):
        needs_meta = True
    files = pr.get("files")
    needs_commit = (
        isinstance(files, Sequence)
        and not isinstance(files, (str, bytes))
        and len(files) == 0
        and bool(compliance.zero_diff_audit_files)
    )
    return needs_meta, needs_commit


def _read_sync_repair_state(
    state_path: Path, *, repo: str, pr_number: int, main_sha: str,
) -> tuple[dict[str, Any], str, int]:
    data: dict[str, Any] = {}
    if state_path.exists() or state_path.is_symlink():
        loaded = read_json_object_nofollow(state_path, max_bytes=65536)
        if isinstance(loaded, dict):
            data = dict(loaded)
    key = f"{repo.strip().lower()}#{int(pr_number)}@{main_sha.strip().lower()}"
    raw_count = data.get(key, 0)
    count = int(raw_count) if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count >= 0 else 0
    return data, key, count


def has_sync_repair_attempt_remaining(
    state_path: Path, *, repo: str, pr_number: int, main_sha: str, max_attempts: int,
) -> bool:
    if max_attempts <= 0:
        return False
    with locked_state_file(state_path, shared=True):
        _, _, count = _read_sync_repair_state(state_path, repo=repo, pr_number=pr_number, main_sha=main_sha)
    return count < max_attempts


def try_consume_sync_repair_attempt(
    state_path: Path, *, repo: str, pr_number: int, main_sha: str, max_attempts: int,
) -> bool:
    """Persistently consume one compliance repair attempt for (repo, pr_number, main_sha)."""
    if max_attempts <= 0:
        return False
    with locked_state_file(state_path, shared=False):
        data, key, count = _read_sync_repair_state(state_path, repo=repo, pr_number=pr_number, main_sha=main_sha)
        if count >= max_attempts:
            return False
        data[key] = count + 1
        if len(data) > 128:
            for old_key in list(data.keys())[:-128]:
                data.pop(old_key, None)
        write_json_atomic(state_path, data, indent=2, sort_keys=False)
        return True


def extract_pr_file_paths(pr: Mapping[str, Any]) -> tuple[str, ...]:
    raw = pr.get("files")
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
        return ()
    out: list[str] = []
    for f in raw:
        p = str(f.get("path") if isinstance(f, Mapping) else f).strip()
        if p:
            out.append(p)
    return tuple(out)


def stage_zero_diff_compliance_files(
    wt_dir: Path,
    *,
    release_sha: str,
    main_sha: str,
    active_release_branch: str,
    compliance: SyncPrCompliance | None,
    run_git_fn: Any,
) -> list[str]:
    if compliance is None or not compliance.zero_diff_audit_files:
        return []
    cur_tree = run_git_fn(["write-tree"], cwd=wt_dir)
    rel_tree = run_git_fn(["rev-parse", "--verify", f"{release_sha}^{{tree}}"], cwd=wt_dir)
    if cur_tree.returncode != 0 or rel_tree.returncode != 0:
        raise RuntimeError("failed to compare worktree tree against release tree")
    if cur_tree.stdout.strip().lower() != rel_tree.stdout.strip().lower():
        return []
    rendered = render_zero_diff_audit_files(compliance, main_sha=main_sha, release_branch=active_release_branch, release_sha=release_sha)
    wt_root = wt_dir.resolve()
    staged: list[str] = []
    for rel_path, content in rendered:
        target = wt_dir / rel_path
        if target.is_symlink():
            raise RuntimeError(f"refusing to overwrite symlink in worktree: {rel_path}")
        target.resolve().relative_to(wt_root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content.encode("utf-8"))
        staged.append(rel_path)
    if staged:
        if run_git_fn(["add", "--", *staged], cwd=wt_dir).returncode != 0:
            raise RuntimeError("git add compliance audit files failed")
        chk = run_git_fn(["diff", "--cached", "--check"], cwd=wt_dir)
        if chk.returncode != 0:
            raise RuntimeError(f"git diff --cached --check failed on compliance audit files: {chk.stdout.strip()[:200]}")
    return staged


def validate_single_pr_squash_profile(
    profile: RepoProfile,
    *,
    source: str | None = None,
    enforce_active_review_gate: bool = False,
) -> None:
    """Enforce fail-closed invariants for single_pr_squash profiles (single source of truth)."""
    if profile.merge_strategy.mode != "single_pr_squash":
        return
    src = source or (str(profile.source_path) if profile.source_path is not None else profile.repo)
    if (profile.enabled or profile.branch_protection.lock_main or enforce_active_review_gate) and (
        profile.required_ci.source != "inline_checks" or not profile.required_ci.checks
    ):
        raise RepoProfileError(
            f"{src}.required_ci: single_pr_squash requires required_ci.source='inline_checks' with non-empty checks"
        )
    if profile.merge_strategy.require_linked_issue:
        raise RepoProfileError(
            f"{src}.merge_strategy.require_linked_issue: single_pr_squash does not support require_linked_issue=true"
        )
    rg = profile.review_gate
    if rg.provider != "gemini_receipts":
        raise RepoProfileError(
            f"{src}.review_gate.provider: single_pr_squash requires provider='gemini_receipts', got {rg.provider!r}"
        )
    if rg.allow_chatgpt_fallback and rg.eval_provider != "gemini_with_chatgpt_fallback":
        raise RepoProfileError(
            f"{src}.review_gate.eval_provider: allow_chatgpt_fallback=true requires eval_provider='gemini_with_chatgpt_fallback', got {rg.eval_provider!r}"
        )
    if profile.enabled or enforce_active_review_gate:
        if not rg.require_review_evidence:
            raise RepoProfileError(
                f"{src}.review_gate.require_review_evidence: single_pr_squash requires require_review_evidence=true"
            )
        if rg.clean_review_rounds < 1 or rg.reviews_per_round < 1:
            raise RepoProfileError(
                f"{src}.review_gate: single_pr_squash requires clean_review_rounds >= 1 and reviews_per_round >= 1, got {rg.clean_review_rounds}x{rg.reviews_per_round}"
            )


def validate_repo_profile_dict(
    data: Any, *, source: str = "<memory>", source_path: Path | None = None
) -> RepoProfile:
    """Validate a raw parsed JSON object against the Fail-Closed Repo Profile schema."""
    root = _obj(data, _TOP_KEYS, source, opt_keys=_TOP_OPT_KEYS)
    ver = _int(root["schema_version"], f"{source}.schema_version")
    if ver != SCHEMA_VERSION:
        raise RepoProfileError(f"{source}.schema_version: expected {SCHEMA_VERSION}, got {ver}")
    repo = _str(root["repo"], f"{source}.repo", 3)
    if not REPO_PATTERN.fullmatch(repo) or any(seg in {".", ".."} for seg in repo.split("/")):
        raise RepoProfileError(f"{source}.repo: invalid owner/repo format: {repo!r}")
    enabled = _bool(root["enabled"], f"{source}.enabled")
    if repo.lower() in FORBIDDEN_AUTO_MERGE_REPOS and enabled:
        raise RepoProfileError(f"{source}: security invariant violation: {repo!r} cannot set enabled=true")

    p = f"{source}.merge_strategy"
    ms = _obj(root["merge_strategy"], _MERGE_KEYS, p)
    pat = _str(ms["target_branch_pattern"], f"{p}.target_branch_pattern", 1)
    try:
        re.compile(pat)
    except re.error as exc:
        raise RepoProfileError(f"{p}.target_branch_pattern: invalid regex: {exc}") from exc
    merge_strategy = MergeStrategy(
        mode=_enum(ms["mode"], MERGE_MODES, f"{p}.mode"),
        target_branch_pattern=pat,
        max_diff_bytes=_opt_int(ms["max_diff_bytes"], f"{p}.max_diff_bytes", 1),
        max_commits_per_batch=_opt_int(ms["max_commits_per_batch"], f"{p}.max_commits_per_batch", 1),
        require_linked_issue=_bool(ms["require_linked_issue"], f"{p}.require_linked_issue"),
    )

    p = f"{source}.review_gate"
    rg = _obj(root["review_gate"], _REVIEW_KEYS, p, opt_keys=_REVIEW_OPT_KEYS)
    bm = rg["baseline_mode"]
    review_gate = ReviewGate(
        provider=_enum(rg["provider"], REVIEW_PROVIDERS, f"{p}.provider"),
        owners_config_path=_opt_str(rg["owners_config_path"], f"{p}.owners_config_path"),
        eval_provider=_opt_str(rg["eval_provider"], f"{p}.eval_provider"),
        require_review_evidence=_bool(rg["require_review_evidence"], f"{p}.require_review_evidence"),
        clean_review_rounds=_int(rg["clean_review_rounds"], f"{p}.clean_review_rounds", 0),
        reviews_per_round=_int(rg["reviews_per_round"], f"{p}.reviews_per_round", 0),
        gemini_hmac_key_path=_opt_str(rg["gemini_hmac_key_path"], f"{p}.gemini_hmac_key_path"),
        baseline_mode=None if bm is None else _enum(bm, BASELINE_MODES, f"{p}.baseline_mode"),
        trusted_logins=_str_list(rg["trusted_logins"], f"{p}.trusted_logins", 1),
        allow_chatgpt_fallback=(
            _bool(rg["allow_chatgpt_fallback"], f"{p}.allow_chatgpt_fallback")
            if "allow_chatgpt_fallback" in rg
            else False
        ),
    )

    p = f"{source}.required_ci"
    ci = _obj(root["required_ci"], _CI_KEYS, p)
    ci_src = _enum(ci["source"], REQUIRED_CI_SOURCES, f"{p}.source")
    ci_fp = _opt_str(ci["file_path"], f"{p}.file_path")
    if ci_src == "repo_origin_main_file" and (not ci_fp or not ci_fp.strip()):
        raise RepoProfileError(f"{p}.file_path: required when source='repo_origin_main_file'")
    if not isinstance(ci["checks"], list):
        raise RepoProfileError(f"{p}.checks: expected array")
    checks = tuple(
        RequiredCheck(_str(c["context"], f"{p}.checks[{i}].context", 1), _int(c["app_id"], f"{p}.checks[{i}].app_id", 1))
        for i, item in enumerate(ci["checks"])
        for c in (_obj(item, _CHECK_KEYS, f"{p}.checks[{i}]"),)
    )

    p_bp = f"{source}.branch_protection"
    bp = _obj(root["branch_protection"], _BP_KEYS, p_bp)
    branch_protection = BranchProtection(**{k: _bool(bp[k], f"{p_bp}.{k}") for k in _BP_KEYS})
    if repo.lower() in FORBIDDEN_AUTO_MERGE_REPOS and branch_protection.watchdog_enabled:
        raise RepoProfileError(
            f"{source}: security invariant violation: {repo!r} cannot set watchdog_enabled=true"
        )
    if ci_src == "inline_checks" and (enabled or branch_protection.lock_main) and not checks:
        raise RepoProfileError(
            f"{source}.required_ci.checks: must be non-empty when source='inline_checks' and enabled or lock_main is true"
        )

    p_dp = f"{source}.post_merge_deploy"
    dp = _obj(root["post_merge_deploy"], _DEPLOY_KEYS, p_dp)
    deploy_service = _opt_str(dp["deploy_service"], f"{p_dp}.deploy_service")
    if deploy_service is not None and not DEPLOY_SERVICE_PATTERN.fullmatch(deploy_service):
        raise RepoProfileError(
            f"{p_dp}.deploy_service: invalid service name {deploy_service!r}"
        )
    cb_path = _opt_str(dp["circuit_breaker_path"], f"{p_dp}.circuit_breaker_path")
    if deploy_service is not None and cb_path is None:
        raise RepoProfileError(f"{p_dp}.circuit_breaker_path: required when deploy_service is set")
    if cb_path is not None:
        cb_path = _abs_path(cb_path, f"{p_dp}.circuit_breaker_path")
    p_si = f"{source}.state_isolation"
    si = _obj(root["state_isolation"], _STATE_KEYS, p_si)
    p_hp = f"{source}.hotfix_priority"
    hp = _obj(root["hotfix_priority"], _HOTFIX_KEYS, p_hp)

    profile = RepoProfile(
        schema_version=ver,
        repo=repo,
        enabled=enabled,
        default_branch=_str(root["default_branch"], f"{source}.default_branch", 1),
        merge_strategy=merge_strategy,
        review_gate=review_gate,
        required_ci=RequiredCI(ci_src, ci_fp, checks),
        branch_protection=branch_protection,
        post_merge_deploy=PostMergeDeploy(
            deploy_service,
            cb_path,
            _str_list(dp["deploy_unit_globs"], f"{p_dp}.deploy_unit_globs"),
            _str_list(dp["lockfile_globs"], f"{p_dp}.lockfile_globs"),
        ),
        state_isolation=StateIsolation(**{k: _abs_path(si[k], f"{p_si}.{k}") for k in _STATE_KEYS}),
        hotfix_priority=HotfixPriority(
            _bool(hp["enabled"], f"{p_hp}.enabled"),
            _str(hp["label"], f"{p_hp}.label", 1),
            _bool(hp["trusted_only"], f"{p_hp}.trusted_only"),
        ),
        sync_pr_compliance=_parse_sync_pr_compliance(root.get("sync_pr_compliance"), f"{source}.sync_pr_compliance", source_path=source_path),
        source_path=source_path,
    )
    validate_single_pr_squash_profile(profile, source=source)
    return profile


def load_repo_profile(path: str | Path) -> RepoProfile:
    """Load and validate a single Repo Profile JSON file (Fail-Closed, no symlinks)."""
    p = Path(path)
    _reject_symlink(p.parent, "profile directory")
    if not stat.S_ISREG(_reject_symlink(p, "profile file").st_mode):
        raise RepoProfileError(f"profile path is not a regular file: {p}")
    try:
        raw = read_json_object_nofollow(p, max_bytes=MAX_REPO_PROFILE_BYTES)
    except (OSError, StateIOError) as exc:
        raise RepoProfileError(f"failed to load profile {p}: {exc}") from exc
    if raw is None:
        raise RepoProfileError(f"profile file missing: {p}")
    return validate_repo_profile_dict(raw, source=str(p), source_path=p)


def load_all_repo_profiles(profiles_dir: str | Path = DEFAULT_REPO_PROFILES_DIR) -> list[RepoProfile]:
    """Load all *.json profiles in profiles_dir and enforce cross-profile uniqueness invariants."""
    directory = Path(profiles_dir)
    if not stat.S_ISDIR(_reject_symlink(directory, "profiles_dir").st_mode):
        raise RepoProfileError(f"profiles_dir is not a directory: {directory}")

    profiles: list[RepoProfile] = []
    seen_repos: dict[str, Path] = {}
    seen_state: dict[str, dict[str, str]] = {k: {} for k in _STATE_KEYS}
    seen_cb: dict[str, str] = {}

    for entry in sorted(directory.iterdir(), key=lambda p: p.name):
        if entry.suffix != ".json":
            continue
        profile = load_repo_profile(entry)
        key = profile.repo.lower()
        if key in seen_repos:
            raise RepoProfileError(f"duplicate repo profile {profile.repo!r}: {seen_repos[key]} and {entry}")
        seen_repos[key] = entry
        if profile.enabled or profile.branch_protection.watchdog_enabled:
            for field in ("lock_file", "status_file", "attempt_state_file"):
                norm = os.path.normpath(getattr(profile.state_isolation, field))
                if norm in seen_state[field]:
                    raise RepoProfileError(
                        f"state_isolation.{field} collision ({norm!r}) between {seen_state[field][norm]!r} and {profile.repo!r}"
                    )
                seen_state[field][norm] = profile.repo
        cb = profile.post_merge_deploy.circuit_breaker_path
        if cb is not None:
            norm_cb = os.path.normpath(cb)
            if norm_cb in seen_cb:
                raise RepoProfileError(
                    f"post_merge_deploy.circuit_breaker_path collision ({norm_cb!r}) between {seen_cb[norm_cb]!r} and {profile.repo!r}"
                )
            seen_cb[norm_cb] = profile.repo
        profiles.append(profile)
    return profiles


def get_repo_profile(repo: str, profiles_dir: str | Path = DEFAULT_REPO_PROFILES_DIR) -> RepoProfile:
    target = repo.strip().lower()
    for profile in load_all_repo_profiles(profiles_dir):
        if profile.repo.lower() == target:
            return profile
    raise RepoProfileError(f"repo profile not found: {repo!r}")


def list_watchdog_profiles(profiles_dir: str | Path = DEFAULT_REPO_PROFILES_DIR) -> list[RepoProfile]:
    return [p for p in load_all_repo_profiles(profiles_dir) if p.branch_protection.watchdog_enabled]


def list_enabled_profiles(profiles_dir: str | Path = DEFAULT_REPO_PROFILES_DIR) -> list[RepoProfile]:
    return [p for p in load_all_repo_profiles(profiles_dir) if p.enabled]

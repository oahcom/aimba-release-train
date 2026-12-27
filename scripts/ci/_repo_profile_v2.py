"""Fail-Closed RepoProfile Schema v2 validation, token routing, and cross-repo isolation checks."""

from __future__ import annotations

import hmac
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

try:
    from scripts.ci.repo_profile import (
        FORBIDDEN_AUTO_MERGE_REPOS,
        BranchProtection,
        RepoProfile,
        RepoProfileError,
        RequiredCI,
        ReviewGate,
    )
except ImportError:
    from repo_profile import (  # type: ignore[no-redef]
        FORBIDDEN_AUTO_MERGE_REPOS,
        BranchProtection,
        RepoProfile,
        RepoProfileError,
        RequiredCI,
        ReviewGate,
    )

SCHEMA_VERSION_V2 = 2
SUPPORTED_APP_ID_PHASE1A = 15368
GITHUB_AUTH_MODES = frozenset({"default", "readonly_comment_only"})
OWNERS_CONFIG_SOURCES = frozenset({"target_origin_main", "control_plane"})
PRE_REVIEW_ONLY_TOKEN_ENV = "AIMBA_PRE_REVIEW_ONLY_GH_TOKEN"
DEFAULT_BASELINE_MAX_AGE_SECONDS = 3600
BASELINE_MAX_AGE_BOUNDS = (60, 86400)
_REUSABLE_WF_PREFIX_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@$"
)
_CALLER_WF_PATH_RE = re.compile(r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$")

V2_ONLY_TOP_KEYS = frozenset({"pre_review_only", "github_auth_mode", "oidc_trigger", "governance_flags"})
V2_ONLY_REVIEW_KEYS = frozenset(
    {"owners_config_source", "non_blocking_baseline_noise", "baseline_digest_path", "baseline_max_age_seconds"}
)
V2_ONLY_STATE_KEYS = frozenset(
    {"integrated_conflict_state_file", "git_mirror_path", "sync_repo_dir", "pending_cleanup_dir"}
)
ALL_STATE_ISOLATION_KEYS = (
    "lock_file",
    "status_file",
    "attempt_state_file",
    "integrated_conflict_state_file",
    "git_mirror_path",
    "sync_repo_dir",
    "pending_cleanup_dir",
)
DEFAULT_PROTECTED_GOVERNANCE_PATHS = (
    ".github/workflows/**",
    "scripts/ci/config/release-owners.json",
    "scripts/ci/config/main-required-contexts.json",
    ".ai/owners/**",
)


@dataclass(frozen=True)
class GovernanceFlags:
    require_eleven_questions: bool
    auto_squash_merge: bool


@dataclass(frozen=True)
class OidcTriggerConfig:
    enabled: bool
    caller_workflow_path: str
    reusable_workflow_ref_prefix: str


@dataclass(frozen=True)
class RepoProfileV2Ext:
    github_auth_mode: str
    pre_review_only: bool
    owners_config_source: str
    non_blocking_baseline_noise: tuple[str, ...]
    baseline_digest_path: str | None
    baseline_max_age_seconds: int | None
    oidc_trigger: OidcTriggerConfig
    governance_flags: GovernanceFlags
    integrated_conflict_state_file: str
    git_mirror_path: str
    sync_repo_dir: str
    pending_cleanup_dir: str
    protected_governance_paths: tuple[str, ...] = DEFAULT_PROTECTED_GOVERNANCE_PATHS


def _require_bool(val: Any, ctx: str) -> bool:
    if not isinstance(val, bool):
        raise RepoProfileError(f"{ctx}: expected boolean")
    return val


def _require_str(val: Any, ctx: str, *, min_len: int = 1) -> str:
    if not isinstance(val, str) or len(val) < min_len or (min_len > 0 and not val.strip()):
        raise RepoProfileError(f"{ctx}: expected non-empty string")
    if "\x00" in val or "\r" in val or "\n" in val:
        raise RepoProfileError(f"{ctx}: control characters forbidden")
    return val


def _require_bounded_int(val: Any, ctx: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < lo or val > hi:
        raise RepoProfileError(f"{ctx}: expected int in [{lo}, {hi}], got {val!r}")
    return val


def _require_safe_abs_path(val: Any, ctx: str) -> str:
    s = _require_str(val, ctx, min_len=1)
    if not os.path.isabs(s) or s.startswith("-") or ".." in Path(s).parts:
        raise RepoProfileError(f"{ctx}: unsafe absolute path {s!r}")
    if _has_symlink_component(Path(s)):
        raise RepoProfileError(f"{ctx}: symlink rejected in path {s!r}")
    return s


def _has_symlink_component(path: Path) -> bool:
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                return False
            cur = parent
            continue
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            return True
        parent = cur.parent
        if parent == cur:
            return False
        cur = parent


def _resolve_canonical_path(raw_path: str) -> str:
    p = Path(raw_path)
    missing: list[str] = []
    cur = p
    while not cur.exists() and cur != cur.parent:
        missing.append(cur.name)
        cur = cur.parent
    base = Path(os.path.realpath(cur))
    for seg in reversed(missing):
        base = base / seg
    return os.path.normcase(os.path.normpath(str(base)))


def reject_v2_keys_in_v1(raw: Mapping[str, Any], ctx: str) -> None:
    """Fail-Closed: reject any v2-only key appearing inside a schema_version=1 profile."""
    found = sorted(set(raw) & V2_ONLY_TOP_KEYS)
    rg = raw.get("review_gate")
    if isinstance(rg, Mapping):
        found.extend(f"review_gate.{k}" for k in sorted(set(rg) & V2_ONLY_REVIEW_KEYS))
    si = raw.get("state_isolation")
    if isinstance(si, Mapping):
        found.extend(f"state_isolation.{k}" for k in sorted(set(si) & V2_ONLY_STATE_KEYS))
    if found:
        raise RepoProfileError(f"{ctx}: schema_version=1 forbids v2 keys: {', '.join(found)}")


def _parse_oidc_trigger(raw: Any, ctx: str) -> OidcTriggerConfig:
    if not isinstance(raw, Mapping):
        raise RepoProfileError(f"{ctx}: expected object")
    req = {"enabled", "caller_workflow_path", "reusable_workflow_ref_prefix"}
    if set(raw) != req:
        raise RepoProfileError(f"{ctx}: keys must be exactly {sorted(req)}")
    enabled = _require_bool(raw["enabled"], f"{ctx}.enabled")
    caller = _require_str(raw["caller_workflow_path"], f"{ctx}.caller_workflow_path")
    prefix = _require_str(raw["reusable_workflow_ref_prefix"], f"{ctx}.reusable_workflow_ref_prefix")
    if not _CALLER_WF_PATH_RE.fullmatch(caller):
        raise RepoProfileError(f"{ctx}.caller_workflow_path: invalid workflow path {caller!r}")
    if not _REUSABLE_WF_PREFIX_RE.fullmatch(prefix):
        raise RepoProfileError(f"{ctx}.reusable_workflow_ref_prefix: invalid prefix {prefix!r}")
    return OidcTriggerConfig(enabled=enabled, caller_workflow_path=caller, reusable_workflow_ref_prefix=prefix)


def _parse_governance_flags(raw: Any, ctx: str) -> GovernanceFlags:
    if not isinstance(raw, Mapping):
        raise RepoProfileError(f"{ctx}: expected object")
    req = {"require_eleven_questions", "auto_squash_merge"}
    if set(raw) != req:
        raise RepoProfileError(f"{ctx}: keys must be exactly {sorted(req)}")
    return GovernanceFlags(
        require_eleven_questions=_require_bool(raw["require_eleven_questions"], f"{ctx}.require_eleven_questions"),
        auto_squash_merge=_require_bool(raw["auto_squash_merge"], f"{ctx}.auto_squash_merge"),
    )


def _parse_review_v2_fields(rg: Mapping[str, Any], ctx: str) -> tuple[str, tuple[str, ...], str | None, int | None]:
    src_raw = rg.get("owners_config_source", "target_origin_main")
    src = _require_str(src_raw, f"{ctx}.owners_config_source")
    if src not in OWNERS_CONFIG_SOURCES:
        raise RepoProfileError(f"{ctx}.owners_config_source: invalid {src!r}")
    noise_raw = rg.get("non_blocking_baseline_noise", [])
    if not isinstance(noise_raw, list) or not all(isinstance(x, str) and x.strip() for x in noise_raw):
        raise RepoProfileError(f"{ctx}.non_blocking_baseline_noise: expected array of non-empty strings")
    digest_raw = rg.get("baseline_digest_path")
    digest_path = None if digest_raw is None else _require_safe_abs_path(digest_raw, f"{ctx}.baseline_digest_path")
    age_raw = rg.get("baseline_max_age_seconds")
    lo, hi = BASELINE_MAX_AGE_BOUNDS
    max_age = None if age_raw is None else _require_bounded_int(age_raw, f"{ctx}.baseline_max_age_seconds", lo, hi)
    return src, tuple(noise_raw), digest_path, max_age


def _enforce_v2_permission_matrix(
    *,
    repo: str,
    enabled: bool,
    pre_review_only: bool,
    github_auth_mode: str,
    governance_flags: GovernanceFlags,
    branch_protection: BranchProtection,
    review_gate: ReviewGate | None,
    required_ci: RequiredCI | None,
    ctx: str,
) -> None:
    if pre_review_only:
        if enabled or github_auth_mode != "readonly_comment_only" or governance_flags.auto_squash_merge:
            raise RepoProfileError(
                f"{ctx}: pre_review_only=true requires enabled=false, github_auth_mode='readonly_comment_only', auto_squash_merge=false"
            )
    if github_auth_mode == "readonly_comment_only":
        if governance_flags.auto_squash_merge or branch_protection.lock_main:
            raise RepoProfileError(
                f"{ctx}: readonly_comment_only requires auto_squash_merge=false and branch_protection.lock_main=false"
            )
    if repo.strip().lower() in FORBIDDEN_AUTO_MERGE_REPOS and (
        enabled or governance_flags.auto_squash_merge or branch_protection.watchdog_enabled
    ):
        raise RepoProfileError(f"{ctx}: security invariant forbids auto-merge/enabled/watchdog on {repo!r}")
    if review_gate is not None and review_gate.provider == "owner_gate_and_review_evidence":
        if review_gate.clean_review_rounds != 0 or review_gate.reviews_per_round != 0 or review_gate.gemini_hmac_key_path is not None:
            raise RepoProfileError(
                f"{ctx}.review_gate: owner_gate_and_review_evidence requires clean_review_rounds=0, reviews_per_round=0, gemini_hmac_key_path=null"
            )
    if required_ci is not None and required_ci.source == "inline_checks":
        bad = [c.app_id for c in required_ci.checks if c.app_id != SUPPORTED_APP_ID_PHASE1A]
        if bad:
            raise RepoProfileError(
                f"{ctx}.required_ci.checks: unsupported app_id {bad!r} (Phase 1A only supports {SUPPORTED_APP_ID_PHASE1A})"
            )


def _parse_protected_paths(raw: Any, ctx: str) -> tuple[str, ...]:
    if raw is None:
        return DEFAULT_PROTECTED_GOVERNANCE_PATHS
    if not isinstance(raw, list) or not raw or not all(isinstance(x, str) and x.strip() for x in raw):
        raise RepoProfileError(f"{ctx}: expected non-empty array of glob patterns")
    return tuple(x.strip() for x in raw)


def parse_v2_extensions(
    raw: Mapping[str, Any],
    *,
    repo: str,
    branch_protection: BranchProtection,
    review_gate: ReviewGate | None = None,
    required_ci: RequiredCI | None = None,
    ctx: str = "<memory>",
) -> RepoProfileV2Ext:
    """Validate and parse Schema v2 extension fields with Fail-Closed cross-field invariants."""
    if raw.get("schema_version") != SCHEMA_VERSION_V2:
        raise RepoProfileError(f"{ctx}.schema_version: expected {SCHEMA_VERSION_V2}")
    enabled = _require_bool(raw.get("enabled"), f"{ctx}.enabled")
    pre_review_only = _require_bool(raw.get("pre_review_only"), f"{ctx}.pre_review_only")
    auth_mode = _require_str(raw.get("github_auth_mode"), f"{ctx}.github_auth_mode")
    if auth_mode not in GITHUB_AUTH_MODES:
        raise RepoProfileError(f"{ctx}.github_auth_mode: invalid {auth_mode!r}; allowed: {sorted(GITHUB_AUTH_MODES)}")
    oidc = _parse_oidc_trigger(raw.get("oidc_trigger"), f"{ctx}.oidc_trigger")
    gov = _parse_governance_flags(raw.get("governance_flags"), f"{ctx}.governance_flags")
    rg = raw.get("review_gate")
    if not isinstance(rg, Mapping):
        raise RepoProfileError(f"{ctx}.review_gate: expected object")
    src, noise, digest_path, max_age = _parse_review_v2_fields(rg, f"{ctx}.review_gate")
    si = raw.get("state_isolation")
    if not isinstance(si, Mapping):
        raise RepoProfileError(f"{ctx}.state_isolation: expected object")
    si_paths = {k: _require_safe_abs_path(si.get(k), f"{ctx}.state_isolation.{k}") for k in V2_ONLY_STATE_KEYS}
    _enforce_v2_permission_matrix(
        repo=repo,
        enabled=enabled,
        pre_review_only=pre_review_only,
        github_auth_mode=auth_mode,
        governance_flags=gov,
        branch_protection=branch_protection,
        review_gate=review_gate,
        required_ci=required_ci,
        ctx=ctx,
    )
    return RepoProfileV2Ext(
        github_auth_mode=auth_mode,
        pre_review_only=pre_review_only,
        owners_config_source=src,
        non_blocking_baseline_noise=noise,
        baseline_digest_path=digest_path,
        baseline_max_age_seconds=max_age,
        oidc_trigger=oidc,
        governance_flags=gov,
        integrated_conflict_state_file=si_paths["integrated_conflict_state_file"],
        git_mirror_path=si_paths["git_mirror_path"],
        sync_repo_dir=si_paths["sync_repo_dir"],
        pending_cleanup_dir=si_paths["pending_cleanup_dir"],
        protected_governance_paths=_parse_protected_paths(raw.get("protected_governance_paths"), f"{ctx}.protected_governance_paths"),
    )


def resolve_repo_github_token(
    repo: str,
    profile: RepoProfile,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve the GitHub token for repo enforcing strict readonly_comment_only isolation."""
    if profile is None:
        raise RepoProfileError("profile is required for GitHub token resolution")
    norm_repo = _require_str(repo, "repo").strip().lower()
    if profile.repo.strip().lower() != norm_repo:
        raise RepoProfileError(f"profile repo mismatch: expected {norm_repo!r}, got {profile.repo!r}")
    source_env = os.environ if env is None else env
    auth_mode = str(getattr(profile, "github_auth_mode", "default") or "default")
    if auth_mode == "readonly_comment_only":
        raw_ro = source_env.get(PRE_REVIEW_ONLY_TOKEN_ENV)
        if not isinstance(raw_ro, str) or not raw_ro.strip():
            raise RepoProfileError(f"{PRE_REVIEW_ONLY_TOKEN_ENV} is required for readonly_comment_only repo {norm_repo!r}")
        ro_tok = raw_ro.strip()
        if "\r" in ro_tok or "\n" in ro_tok or "\x00" in ro_tok:
            raise RepoProfileError(f"{PRE_REVIEW_ONLY_TOKEN_ENV} contains forbidden control characters")
        for primary_var in ("GH_TOKEN", "GITHUB_TOKEN"):
            primary_val = source_env.get(primary_var)
            if isinstance(primary_val, str) and primary_val.strip():
                if hmac.compare_digest(ro_tok.encode("utf-8"), primary_val.strip().encode("utf-8")):
                    raise RepoProfileError(
                        f"{PRE_REVIEW_ONLY_TOKEN_ENV} must differ from {primary_var} for readonly_comment_only repo {norm_repo!r}"
                    )
        return ro_tok
    if auth_mode != "default":
        raise RepoProfileError(f"unsupported github_auth_mode {auth_mode!r} for repo {norm_repo!r}")
    for var in ("GH_TOKEN", "GITHUB_TOKEN"):
        val = source_env.get(var)
        if isinstance(val, str) and val.strip():
            tok = val.strip()
            if "\r" in tok or "\n" in tok or "\x00" in tok:
                raise RepoProfileError(f"{var} contains forbidden control characters")
            return tok
    raise RepoProfileError(f"missing GitHub token for repo {norm_repo!r}")


def _paths_collide_or_nest(a: str, b: str) -> bool:
    if a == b:
        return True
    pa = Path(a)
    pb = Path(b)
    return pa in pb.parents or pb in pa.parents


def validate_cross_repo_state_isolation(profiles: Sequence[RepoProfile | Mapping[str, Any]]) -> None:
    """Reject equal or parent/child nested state_isolation and circuit_breaker paths across repos."""
    records: list[tuple[str, str, str]] = []
    for item in profiles:
        if isinstance(item, Mapping):
            repo = str(item["repo"])
            si = item["state_isolation"]
            dp = item.get("post_merge_deploy") or {}
            cb = dp.get("circuit_breaker_path")
            for k in ALL_STATE_ISOLATION_KEYS:
                if k in si and si[k] is not None:
                    records.append((repo, f"state_isolation.{k}", _resolve_canonical_path(_require_safe_abs_path(si[k], f"{repo}.state_isolation.{k}"))))
            if cb is not None:
                records.append((repo, "post_merge_deploy.circuit_breaker_path", _resolve_canonical_path(_require_safe_abs_path(cb, f"{repo}.circuit_breaker_path"))))
        else:
            repo = item.repo
            for k in ALL_STATE_ISOLATION_KEYS:
                val = getattr(item.state_isolation, k, None)
                if val is not None:
                    records.append((repo, f"state_isolation.{k}", _resolve_canonical_path(_require_safe_abs_path(val, f"{repo}.state_isolation.{k}"))))
            cb = item.post_merge_deploy.circuit_breaker_path
            if cb is not None:
                records.append((repo, "post_merge_deploy.circuit_breaker_path", _resolve_canonical_path(_require_safe_abs_path(cb, f"{repo}.circuit_breaker_path"))))
    for i, (repo_a, field_a, path_a) in enumerate(records):
        for repo_b, field_b, path_b in records[i + 1 :]:
            if repo_a.lower() == repo_b.lower():
                continue
            if _paths_collide_or_nest(path_a, path_b):
                raise RepoProfileError(
                    f"cross-repo path collision/nesting: {repo_a} ({field_a}={path_a!r}) vs {repo_b} ({field_b}={path_b!r})"
                )

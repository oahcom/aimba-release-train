"""Fail-Closed RepoProfile Schema v2 validation, token routing, and cross-repo isolation checks."""

from __future__ import annotations
import base64, errno, hmac, json, os, re, stat, subprocess
import urllib.parse, urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

try:
    from scripts.ci._governance_path_guard import compile_governance_glob
    from scripts.ci.repo_profile import FORBIDDEN_AUTO_MERGE_REPOS, REPO_PATTERN, BranchProtection, RepoProfile, RepoProfileError, RequiredCI, ReviewGate
except ImportError:
    from _governance_path_guard import compile_governance_glob  # type: ignore[no-redef]
    from repo_profile import FORBIDDEN_AUTO_MERGE_REPOS, REPO_PATTERN, BranchProtection, RepoProfile, RepoProfileError, RequiredCI, ReviewGate  # type: ignore[no-redef]

SCHEMA_VERSION_V2 = 2
SUPPORTED_APP_ID_PHASE1A = 15368
GITHUB_AUTH_MODES = frozenset({"default", "readonly_comment_only"})
OWNERS_CONFIG_SOURCES = frozenset({"target_origin_main", "control_plane"})
PRE_REVIEW_ONLY_TOKEN_ENV = "AIMBA_PRE_REVIEW_ONLY_GH_TOKEN"
BASELINE_MAX_AGE_BOUNDS = (60, 86400)
_FORBIDDEN_CLASSIC_OAUTH_SCOPE_PREFIXES = ("repo", "public_repo", "workflow", "delete_repo", "write:", "admin:")
_UNSET = object()
_REUSABLE_WF_PREFIX_RE = re.compile(
    r"^(?!\.\.?/)[A-Za-z0-9_.-]+/(?!\.\.?/)[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@$"
)
_CALLER_WF_PATH_RE = re.compile(r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$")

V2_ONLY_TOP_KEYS = frozenset(
    {"pre_review_only", "github_auth_mode", "oidc_trigger", "governance_flags", "protected_governance_paths"}
)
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


def _has_control_chars(val: str) -> bool:
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in val)


def _require_str(val: Any, ctx: str, *, min_len: int = 1) -> str:
    if not isinstance(val, str) or len(val) < min_len or (min_len > 0 and not val.strip()):
        raise RepoProfileError(f"{ctx}: expected non-empty string")
    if _has_control_chars(val):
        raise RepoProfileError(f"{ctx}: control characters forbidden")
    return val


def _require_bounded_int(val: Any, ctx: str, lo: int, hi: int) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < lo or val > hi:
        raise RepoProfileError(f"{ctx}: expected int in [{lo}, {hi}], got {val!r}")
    return val


def _is_safe_abs(s: str) -> bool:
    return Path(s).is_absolute() if os.name == "nt" else os.path.isabs(s)


def _require_safe_abs_path(val: Any, ctx: str) -> str:
    s = _require_str(val, ctx, min_len=1)
    if not _is_safe_abs(s) or s.startswith("-") or ".." in Path(s).parts or len(Path(s).parts) <= 1:
        raise RepoProfileError(f"{ctx}: unsafe absolute path {s!r}")
    if _has_symlink_component(Path(s)):
        raise RepoProfileError(f"{ctx}: symlink rejected in path {s!r}")
    return s


def _has_symlink_component(path: Path) -> bool:
    cur = path
    descended = False
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            parent = cur.parent
            if parent == cur:
                return False
            descended = True
            cur = parent
            continue
        except PermissionError:
            parent = cur.parent
            if parent == cur:
                return False
            descended = True
            cur = parent
            continue
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                parent = cur.parent
                if parent == cur:
                    return False
                descended = True
                cur = parent
                continue
            return True
        if stat.S_ISLNK(st.st_mode) or (descended and not stat.S_ISDIR(st.st_mode)):
            return True
        parent = cur.parent
        if parent == cur:
            return False
        descended = True
        cur = parent


def _resolve_canonical_path(raw_path: str) -> str:
    p = Path(raw_path)
    missing: list[str] = []
    cur = p
    while not os.path.lexists(cur) and cur != cur.parent:
        missing.append(cur.name)
        cur = cur.parent
    try:
        base = Path(os.path.realpath(cur))
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EPERM):
            base = cur
        else:
            raise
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
    if not isinstance(noise_raw, list):
        raise RepoProfileError(f"{ctx}.non_blocking_baseline_noise: expected array of non-empty strings")
    noise = tuple(_require_str(x, f"{ctx}.non_blocking_baseline_noise[{i}]") for i, x in enumerate(noise_raw))
    digest_raw = rg.get("baseline_digest_path")
    digest_path = None if digest_raw is None else _require_safe_abs_path(digest_raw, f"{ctx}.baseline_digest_path")
    age_raw = rg.get("baseline_max_age_seconds")
    lo, hi = BASELINE_MAX_AGE_BOUNDS
    max_age = None if age_raw is None else _require_bounded_int(age_raw, f"{ctx}.baseline_max_age_seconds", lo, hi)
    return src, noise, digest_path, max_age


def _validate_forbidden_repo_invariants(
    repo: str,
    enabled: bool,
    github_auth_mode: str,
    governance_flags: GovernanceFlags,
    branch_protection: BranchProtection,
    ctx: str,
) -> None:
    if repo.strip().lower() not in FORBIDDEN_AUTO_MERGE_REPOS:
        return
    if (
        enabled
        or governance_flags.auto_squash_merge
        or branch_protection.watchdog_enabled
        or branch_protection.lock_main
        or github_auth_mode != "readonly_comment_only"
    ):
        raise RepoProfileError(
            f"{ctx}: security invariant requires readonly_comment_only and forbids enabled/auto_squash_merge/watchdog/lock_main on {repo!r}"
        )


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
    if pre_review_only and (
        enabled
        or github_auth_mode != "readonly_comment_only"
        or governance_flags.auto_squash_merge
        or branch_protection.watchdog_enabled
    ):
        raise RepoProfileError(
            f"{ctx}: pre_review_only=true requires enabled=false, github_auth_mode='readonly_comment_only', auto_squash_merge=false, watchdog_enabled=false"
        )
    if github_auth_mode == "readonly_comment_only" and (
        enabled or governance_flags.auto_squash_merge or branch_protection.lock_main or branch_protection.watchdog_enabled
    ):
        raise RepoProfileError(
            f"{ctx}: readonly_comment_only requires enabled=false, auto_squash_merge=false, lock_main=false, and watchdog_enabled=false"
        )
    _validate_forbidden_repo_invariants(repo, enabled, github_auth_mode, governance_flags, branch_protection, ctx)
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
    if not isinstance(raw, list) or not raw:
        raise RepoProfileError(f"{ctx}: expected non-empty array of glob patterns")
    validated: list[str] = []
    for i, item in enumerate(raw):
        pat_str = _require_str(item, f"{ctx}[{i}]")
        try:
            compiled_pat, _ = compile_governance_glob(pat_str)
        except ValueError as exc:
            raise RepoProfileError(f"{ctx}[{i}]: {exc}") from exc
        validated.append(compiled_pat)
    return tuple(validated)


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


def _validate_token_string(raw: Any, var_name: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise RepoProfileError(f"{var_name} is missing or empty")
    if _has_control_chars(raw):
        raise RepoProfileError(f"{var_name} contains forbidden control characters")
    return raw.strip()


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _default_fetch_repo_metadata(repo: str, token: str) -> tuple[Mapping[str, Any], Mapping[str, str]]:
    url = f"https://api.github.com/repos/{repo}"
    req = urllib.request.Request(
        url,
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "aimba-release-train"},
    )
    with urllib.request.build_opener(_NoRedirectHandler()).open(req, timeout=15) as resp:
        if resp.geturl() != url:
            raise RepoProfileError(f"readonly token permission probe redirect refused for {repo!r}")
        data = json.loads(resp.read().decode("utf-8"))
        headers = {k.lower(): v for k, v in resp.headers.items()}
    return data, headers


def assert_readonly_comment_token_permissions(
    repo: str,
    token: str,
    *,
    fetch_repo_fn: Callable[[str, str], tuple[Mapping[str, Any], Mapping[str, str]]] | None = None,
) -> None:
    """Verify server-side GitHub permissions refuse write/admin Classic PAT scopes, redirects, and push/admin/maintain/triage grants."""
    norm_repo = _require_str(repo, "repo").strip().lower()
    if not REPO_PATTERN.fullmatch(norm_repo):
        raise RepoProfileError(f"invalid repo slug for permission probe: {repo!r}")
    fetcher = fetch_repo_fn or _default_fetch_repo_metadata
    try:
        data, headers = fetcher(norm_repo, token)
    except Exception as exc:
        raise RepoProfileError(f"readonly token permission probe failed for {norm_repo!r}: {type(exc).__name__}") from exc
    if not isinstance(data, Mapping) or not isinstance(headers, Mapping):
        raise RepoProfileError(f"readonly token permission probe returned malformed payload for {norm_repo!r}")
    resp_full = str(data.get("full_name") or "").strip().lower()
    if resp_full != norm_repo:
        raise RepoProfileError(f"readonly token permission probe repo mismatch/redirect: expected {norm_repo!r}, got {resp_full!r}")
    lower_headers = {str(k).lower(): str(v) for k, v in headers.items()}
    oauth_scopes = lower_headers.get("x-oauth-scopes", "")
    for raw_scope in oauth_scopes.split(","):
        sc = raw_scope.strip().lower()
        if sc and any(sc == p or sc.startswith(p) for p in _FORBIDDEN_CLASSIC_OAUTH_SCOPE_PREFIXES):
            raise RepoProfileError(f"readonly token rejected for {norm_repo!r}: forbidden OAuth scope {sc!r}")
    perms = data.get("permissions")
    if not isinstance(perms, Mapping):
        raise RepoProfileError(f"readonly token permission probe missing permissions dict for {norm_repo!r}")
    for key in ("push", "admin", "maintain", "triage"):
        if perms.get(key) is not False:
            raise RepoProfileError(f"readonly token rejected for {norm_repo!r}: permissions.{key}={perms.get(key)!r} (must be False)")


def _resolve_profile_auth_mode(profile: Any, norm_repo: str) -> str:
    v2_ext = getattr(profile, "v2_ext", None)
    raw_mode = getattr(profile, "github_auth_mode", _UNSET)
    if raw_mode is _UNSET and v2_ext is not None:
        raw_mode = getattr(v2_ext, "github_auth_mode", _UNSET)
    if raw_mode is _UNSET:
        sv = getattr(profile, "schema_version", 1)
        if isinstance(sv, bool) or not isinstance(sv, int):
            raise RepoProfileError(f"invalid schema_version {sv!r} for repo {norm_repo!r}")
        if sv >= SCHEMA_VERSION_V2:
            raise RepoProfileError(f"schema_version>=2 profile for {norm_repo!r} missing github_auth_mode")
        auth_mode = "default"
    else:
        auth_mode = raw_mode
    if not isinstance(auth_mode, str) or auth_mode not in GITHUB_AUTH_MODES:
        raise RepoProfileError(f"unsupported github_auth_mode {auth_mode!r} for repo {norm_repo!r}")
    pre_review = getattr(profile, "pre_review_only", getattr(v2_ext, "pre_review_only", False) if v2_ext is not None else False)
    if pre_review is True and auth_mode != "readonly_comment_only":
        raise RepoProfileError(f"pre_review_only repo {norm_repo!r} requires github_auth_mode='readonly_comment_only'")
    if norm_repo in FORBIDDEN_AUTO_MERGE_REPOS and auth_mode != "readonly_comment_only":
        raise RepoProfileError(f"forbidden repo {norm_repo!r} requires github_auth_mode='readonly_comment_only'")
    return auth_mode


def resolve_repo_github_token(
    repo: str,
    profile: RepoProfile,
    env: Mapping[str, str] | None = None,
    *,
    permission_verifier: Callable[[str, str], None] | None = None,
) -> str:
    """Resolve the GitHub token for repo enforcing strict readonly_comment_only isolation & permission probe."""
    if profile is None:
        raise RepoProfileError("profile is required for GitHub token resolution")
    norm_repo = _require_str(repo, "repo").strip().lower()
    if profile.repo.strip().lower() != norm_repo:
        raise RepoProfileError(f"profile repo mismatch: expected {norm_repo!r}, got {profile.repo!r}")
    source_env = os.environ if env is None else env
    auth_mode = _resolve_profile_auth_mode(profile, norm_repo)
    if auth_mode == "readonly_comment_only":
        ro_tok = _validate_token_string(source_env.get(PRE_REVIEW_ONLY_TOKEN_ENV), PRE_REVIEW_ONLY_TOKEN_ENV)
        for primary_var in ("GH_TOKEN", "GITHUB_TOKEN"):
            primary_val = source_env.get(primary_var)
            if isinstance(primary_val, str) and primary_val.strip():
                if hmac.compare_digest(ro_tok.encode("utf-8"), primary_val.strip().encode("utf-8")):
                    raise RepoProfileError(
                        f"{PRE_REVIEW_ONLY_TOKEN_ENV} must differ from {primary_var} for readonly_comment_only repo {norm_repo!r}"
                    )
        if permission_verifier is None:
            raise RepoProfileError(f"readonly_comment_only repo {norm_repo!r} requires server-side permission_verifier")
        permission_verifier(norm_repo, ro_tok)
        return ro_tok
    for var in ("GH_TOKEN", "GITHUB_TOKEN"):
        val = source_env.get(var)
        if isinstance(val, str) and val.strip():
            return _validate_token_string(val, var)
    raise RepoProfileError(f"missing GitHub token for repo {norm_repo!r}")


def _paths_collide_or_nest(a: str, b: str) -> bool:
    if a == b:
        return True
    pa, pb = Path(a), Path(b)
    return pa in pb.parents or pb in pa.parents


def _extract_isolation_records(item: RepoProfile | Mapping[str, Any]) -> list[tuple[str, str, str]]:
    out: list[tuple[str, str, str]] = []
    if isinstance(item, Mapping):
        if "repo" not in item or not isinstance(item.get("state_isolation"), Mapping):
            raise RepoProfileError("isolation check item missing required 'repo' or 'state_isolation' object")
        repo = _require_str(item["repo"], "repo")
        si = item["state_isolation"]
        dp = item.get("post_merge_deploy")
        if dp is not None and not isinstance(dp, Mapping):
            raise RepoProfileError(f"{repo}.post_merge_deploy: expected object or null")
        cb = None if dp is None else dp.get("circuit_breaker_path")
        for k in ALL_STATE_ISOLATION_KEYS:
            if k in si and si[k] is not None:
                out.append((repo, f"state_isolation.{k}", _resolve_canonical_path(_require_safe_abs_path(si[k], f"{repo}.state_isolation.{k}"))))
    else:
        repo = item.repo
        cb = item.post_merge_deploy.circuit_breaker_path
        v2_ext = getattr(item, "v2_ext", None)
        for k in ALL_STATE_ISOLATION_KEYS:
            val = getattr(item.state_isolation, k, None)
            if val is None and v2_ext is not None:
                val = getattr(v2_ext, k, None)
            if val is not None:
                out.append((repo, f"state_isolation.{k}", _resolve_canonical_path(_require_safe_abs_path(val, f"{repo}.state_isolation.{k}"))))
    if cb is not None:
        out.append((repo, "post_merge_deploy.circuit_breaker_path", _resolve_canonical_path(_require_safe_abs_path(cb, f"{repo}.circuit_breaker_path"))))
    return out


def strip_v2_keys_for_base(data: Mapping[str, Any], ctx: str) -> dict[str, Any]:
    """Return a shallow copy with v2-only keys stripped for base RepoProfile validation (Fail-Closed on missing required v2 keys)."""
    req_top = {"pre_review_only", "github_auth_mode", "oidc_trigger", "governance_flags"}
    missing = sorted(req_top - set(data))
    if missing:
        raise RepoProfileError(f"{ctx}.schema_version: schema_version=2 missing required v2 keys: {', '.join(missing)}")
    base = {k: v for k, v in data.items() if k not in V2_ONLY_TOP_KEYS}
    rg = data.get("review_gate")
    if isinstance(rg, Mapping):
        base["review_gate"] = {k: v for k, v in rg.items() if k not in V2_ONLY_REVIEW_KEYS}
    si = data.get("state_isolation")
    if isinstance(si, Mapping):
        base["state_isolation"] = {k: v for k, v in si.items() if k not in V2_ONLY_STATE_KEYS}
    return base


def _validate_checks_rel_path(raw: object, ctx: str) -> str:
    try:
        from scripts.ci.release_train_common import validate_safe_rel_path
    except ImportError:
        from release_train_common import validate_safe_rel_path  # type: ignore[no-redef]
    try:
        return validate_safe_rel_path(raw, label=ctx)
    except ValueError as exc:
        raise RepoProfileError(f"{ctx} must be a safe POSIX relative path: {raw!r}") from exc


def _read_worktree_checks_nofollow(repo_root: Path, eff_rel_path: str, ctx: str) -> str | None:
    root_res = repo_root.resolve()
    cur = root_res
    parts = eff_rel_path.split("/")
    for idx, seg in enumerate(parts):
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            raise RepoProfileError(f"{ctx}: symlink rejected in worktree checks path {cur}")
        is_last = idx == len(parts) - 1
        if (is_last and not stat.S_ISREG(st.st_mode)) or (not is_last and not stat.S_ISDIR(st.st_mode)):
            raise RepoProfileError(f"{ctx}: unsafe worktree checks path {cur}")
    if not cur.resolve().is_relative_to(root_res):
        raise RepoProfileError(f"{ctx}: worktree checks path escapes repo root: {cur}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(cur), flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise RepoProfileError(f"{ctx}: worktree checks path is not a regular file: {cur}")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return fh.read(262145)[:262144]
    finally:
        if fd >= 0:
            os.close(fd)


_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def _read_github_contents_file(repo: str, default_branch: str, rel_path: str) -> str | None:
    """Fetch a small regular UTF-8 file from GitHub Contents API (fail-closed -> None)."""
    clean_repo, clean_branch = str(repo or "").strip(), str(default_branch or "").strip()
    if not _GITHUB_REPO_RE.fullmatch(clean_repo) or not clean_branch or ".." in clean_branch or any(ch.isspace() or ord(ch) < 32 for ch in clean_branch):
        return None
    clean_path = _validate_checks_rel_path(rel_path, f"{clean_repo}.required_ci.file_path")
    enc_path = "/".join(urllib.parse.quote(seg, safe="") for seg in clean_path.split("/"))
    try:
        proc = subprocess.run(["gh", "api", f"repos/{clean_repo}/contents/{enc_path}?ref={urllib.parse.quote(clean_branch, safe='')}"], capture_output=True, text=True, timeout=30)
        payload = json.loads(proc.stdout or "") if proc.returncode == 0 else None
        if not isinstance(payload, dict) or payload.get("type") != "file" or payload.get("encoding") != "base64" or not isinstance(payload.get("content"), str):
            return None
        raw = base64.b64decode(payload["content"], validate=False)
        return raw.decode("utf-8") if raw and len(raw) <= 262144 else None
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError, ValueError, TypeError, UnicodeDecodeError):
        return None


def resolve_required_checks_for_repo(
    repo_root: Path | None, *, profile: RepoProfile | None, default_branch: str,
    read_origin_fn: Callable[..., str | None], parse_json_fn: Callable[[str, str], tuple[str, ...]],
    rel_path: str, local_config_path: Path, fallback_checks: tuple[str, ...],
    read_remote_fn: Callable[[str, str, str], str | None] | None = None,
) -> tuple[str, ...]:
    """Resolve required CI check contexts honoring inline_checks profiles, custom file_path, and default_branch."""
    if profile is not None and profile.required_ci.source == "inline_checks":
        checks = tuple(c.context for c in profile.required_ci.checks)
        if not checks:
            raise RepoProfileError(f"{profile.repo}: required_ci.source='inline_checks' has empty checks")
        return checks
    eff_branch = profile.default_branch if profile is not None else default_branch
    eff_rel_path = _validate_checks_rel_path(profile.required_ci.file_path, f"{profile.repo}.required_ci.file_path") if (profile is not None and profile.required_ci.file_path) else _validate_checks_rel_path(rel_path, "rel_path")
    if repo_root is not None:
        origin_raw = read_origin_fn(repo_root, default_branch=eff_branch, rel_path=eff_rel_path) if eff_rel_path != rel_path else read_origin_fn(repo_root, default_branch=eff_branch)
        if origin_raw is not None:
            return parse_json_fn(origin_raw, f"{repo_root} (origin/{eff_branch}:{eff_rel_path})")
        wt_raw = _read_worktree_checks_nofollow(repo_root, eff_rel_path, f"{profile.repo if profile else repo_root}:{eff_rel_path}")
        if wt_raw is not None:
            return parse_json_fn(wt_raw, str(repo_root / eff_rel_path))
    if repo_root is None and profile is not None:
        remote_raw = (read_remote_fn or _read_github_contents_file)(profile.repo, eff_branch, eff_rel_path)
        if remote_raw is not None:
            return parse_json_fn(remote_raw, f"{profile.repo} (github:{eff_branch}:{eff_rel_path})")
    if profile is None and local_config_path.is_file():
        return parse_json_fn(local_config_path.read_text(encoding="utf-8"), str(local_config_path))
    if profile is not None:
        raise RepoProfileError(f"{profile.repo}: missing required checks config on origin/{eff_branch}:{eff_rel_path}")
    return fallback_checks


def validate_cross_repo_state_isolation(profiles: Sequence[RepoProfile | Mapping[str, Any]]) -> None:
    """Reject equal or parent/child nested state_isolation and circuit_breaker paths across and within repos."""
    records: list[tuple[str, str, str]] = []
    for item in profiles:
        records.extend(_extract_isolation_records(item))
    for i, (repo_a, field_a, path_a) in enumerate(records):
        for repo_b, field_b, path_b in records[i + 1 :]:
            if _paths_collide_or_nest(path_a, path_b):
                raise RepoProfileError(
                    f"state path collision/nesting: {repo_a} ({field_a}={path_a!r}) vs {repo_b} ({field_b}={path_b!r})"
                )

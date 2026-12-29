"""Unit and security tests for _repo_profile_v2 (Fail-Closed schema v2, token isolation, path nesting)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest

from scripts.ci import _repo_profile_v2 as rp2
from scripts.ci.repo_profile import BranchProtection, RepoProfile, RepoProfileError, RequiredCheck, RequiredCI, ReviewGate, load_repo_profile


def _base_bp(**overrides: bool) -> BranchProtection:
    data = {
        "lock_main": True,
        "watchdog_enabled": True,
        "strict_status_checks": True,
        "enforce_admins": True,
        "allow_force_pushes": False,
        "allow_deletions": False,
        "required_linear_history": True,
        "required_conversation_resolution": True,
        "reconcile_daily_release_branches": False,
    }
    data.update(overrides)
    return BranchProtection(**data)


def _sample_v2_raw(tmp_path: Path, repo: str = "oahcom/sample-svc", **overrides: Any) -> dict[str, Any]:
    slug = repo.replace("/", "__")
    base = tmp_path / slug
    raw: dict[str, Any] = {
        "schema_version": 2,
        "repo": repo,
        "enabled": True,
        "pre_review_only": False,
        "github_auth_mode": "default",
        "oidc_trigger": {
            "enabled": True,
            "caller_workflow_path": ".github/workflows/owner-gate-oidc-trigger.yml",
            "reusable_workflow_ref_prefix": "oahcom/aimba-release-train/.github/workflows/reusable-owner-gate-oidc.yml@",
        },
        "governance_flags": {
            "require_eleven_questions": True,
            "auto_squash_merge": True,
        },
        "review_gate": {
            "owners_config_source": "target_origin_main",
            "non_blocking_baseline_noise": [],
            "baseline_digest_path": str(base / "baseline_digest.json"),
            "baseline_max_age_seconds": 3600,
        },
        "state_isolation": {
            "lock_file": str(base / "train.lock"),
            "status_file": str(base / "status.json"),
            "attempt_state_file": str(base / "attempts.json"),
            "integrated_conflict_state_file": str(base / "integrated.json"),
            "git_mirror_path": str(base / "mirror.git"),
            "sync_repo_dir": str(base / "sync-repo"),
            "pending_cleanup_dir": str(base / "pending-cleanup"),
        },
        "post_merge_deploy": {
            "deploy_service": None,
            "circuit_breaker_path": str(base / "circuit.json"),
        },
    }
    raw.update(overrides)
    return raw


def test_v1_rejects_any_v2_keys() -> None:
    rp2.reject_v2_keys_in_v1({"schema_version": 1, "review_gate": {}, "state_isolation": {}}, "ok")
    for bad in (
        {"schema_version": 1, "pre_review_only": False},
        {"schema_version": 1, "github_auth_mode": "default"},
        {"schema_version": 1, "protected_governance_paths": [".github/workflows/**"]},
        {"schema_version": 1, "review_gate": {"owners_config_source": "control_plane"}},
        {"schema_version": 1, "state_isolation": {"sync_repo_dir": "/tmp/a"}},
    ):
        with pytest.raises(RepoProfileError, match="forbids v2 keys"):
            rp2.reject_v2_keys_in_v1(bad, "bad")


def test_v2_valid_and_permission_matrix_fail_closed(tmp_path: Path) -> None:
    raw = _sample_v2_raw(tmp_path)
    ext = rp2.parse_v2_extensions(raw, repo=raw["repo"], branch_protection=_base_bp())
    assert ext.github_auth_mode == "default"
    assert ext.governance_flags.auto_squash_merge is True

    # pre_review_only=true requires enabled=false, readonly_comment_only, auto_squash_merge=false, lock_main=false
    ro = _sample_v2_raw(tmp_path, repo="oahcom/vm43-ops")
    ro["enabled"] = False
    ro["pre_review_only"] = True
    ro["github_auth_mode"] = "readonly_comment_only"
    ro["governance_flags"]["auto_squash_merge"] = False
    ext_ro = rp2.parse_v2_extensions(ro, repo=ro["repo"], branch_protection=_base_bp(lock_main=False, watchdog_enabled=False))
    assert ext_ro.pre_review_only is True

    with pytest.raises(RepoProfileError, match="pre_review_only"):
        bad = _sample_v2_raw(tmp_path)
        bad["pre_review_only"] = True
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(lock_main=False))

    with pytest.raises(RepoProfileError, match="readonly_comment_only"):
        bad = _sample_v2_raw(tmp_path)
        bad["github_auth_mode"] = "readonly_comment_only"
        bad["governance_flags"]["auto_squash_merge"] = False
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(lock_main=True))

    # F5: enabled=True + readonly_comment_only rejected even when pre_review_only=False and lock_main=False
    with pytest.raises(RepoProfileError, match="readonly_comment_only"):
        bad = _sample_v2_raw(tmp_path)
        bad["enabled"] = True
        bad["github_auth_mode"] = "readonly_comment_only"
        bad["governance_flags"]["auto_squash_merge"] = False
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(lock_main=False, watchdog_enabled=False))

    # F-05: readonly_comment_only / pre_review_only forbid watchdog_enabled=True even on non-vm43-ops repos
    with pytest.raises(RepoProfileError, match="watchdog_enabled"):
        bad = _sample_v2_raw(tmp_path)
        bad["enabled"] = False
        bad["pre_review_only"] = True
        bad["github_auth_mode"] = "readonly_comment_only"
        bad["governance_flags"]["auto_squash_merge"] = False
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(lock_main=False, watchdog_enabled=True))

    # F5: vm43-ops rejects default auth mode and lock_main=True even when enabled=False
    with pytest.raises(RepoProfileError, match="readonly_comment_only"):
        bad = _sample_v2_raw(tmp_path, repo="oahcom/vm43-ops")
        bad["enabled"] = False
        bad["pre_review_only"] = False
        bad["github_auth_mode"] = "default"
        bad["governance_flags"]["auto_squash_merge"] = False
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(lock_main=False, watchdog_enabled=False))

    with pytest.raises(RepoProfileError, match="lock_main"):
        bad = _sample_v2_raw(tmp_path, repo="oahcom/vm43-ops")
        bad["enabled"] = False
        bad["pre_review_only"] = True
        bad["github_auth_mode"] = "readonly_comment_only"
        bad["governance_flags"]["auto_squash_merge"] = False
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(lock_main=True, watchdog_enabled=False))

    with pytest.raises(RepoProfileError, match="FORBIDDEN|forbids"):
        bad = _sample_v2_raw(tmp_path, repo="oahcom/vm43-ops")
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(watchdog_enabled=False))

    # F4 & F8: invalid protected_governance_paths and control chars in non_blocking_baseline_noise rejected
    for bad_pat in (["/etc/passwd"], ["../../escape"], ["bad\x00pat"], ["bad\npat"]):
        with pytest.raises(RepoProfileError):
            rp2.parse_v2_extensions(_sample_v2_raw(tmp_path, protected_governance_paths=bad_pat), repo="oahcom/sample-svc", branch_protection=_base_bp())
    bad_noise = _sample_v2_raw(tmp_path)
    bad_noise["review_gate"]["non_blocking_baseline_noise"] = ["ok\nIGNORE PREVIOUS"]
    with pytest.raises(RepoProfileError, match="control characters"):
        rp2.parse_v2_extensions(bad_noise, repo=bad_noise["repo"], branch_protection=_base_bp())


def test_v2_owner_gate_mutual_exclusion_and_app_id_guard(tmp_path: Path) -> None:
    raw = _sample_v2_raw(tmp_path)
    bad_rg = ReviewGate("owner_gate_and_review_evidence", "x", None, False, 1, 2, None, "repo_baseline", ("alice",))
    with pytest.raises(RepoProfileError, match="clean_review_rounds=0"):
        rp2.parse_v2_extensions(raw, repo=raw["repo"], branch_protection=_base_bp(), review_gate=bad_rg)

    bad_ci = RequiredCI("inline_checks", None, (RequiredCheck("custom", 99999),))
    with pytest.raises(RepoProfileError, match="unsupported app_id"):
        rp2.parse_v2_extensions(raw, repo=raw["repo"], branch_protection=_base_bp(), required_ci=bad_ci)

    ok_ci = RequiredCI("inline_checks", None, (RequiredCheck("pytest", 15368),))
    assert rp2.parse_v2_extensions(raw, repo=raw["repo"], branch_protection=_base_bp(), required_ci=ok_ci).github_auth_mode == "default"


def test_resolve_repo_github_token_isolated_and_no_secret_leak(tmp_path: Path) -> None:
    class _StubProfile:
        repo = "oahcom/vm43-ops"
        github_auth_mode = "readonly_comment_only"

    class _StubEmptyMode:
        repo = "oahcom/vm43-ops"
        github_auth_mode = ""

    secret_primary = "ghp_SUPER_SECRET_PRIMARY_123456"
    secret_ro = "ghp_DISTINCT_READONLY_TOKEN_789"
    # Repo mismatch rejected
    with pytest.raises(RepoProfileError, match="mismatch"):
        rp2.resolve_repo_github_token("oahcom/other", _StubProfile(), {})  # type: ignore[arg-type]
    # F5: empty github_auth_mode fails closed instead of falling back to default
    with pytest.raises(RepoProfileError, match="unsupported github_auth_mode"):
        rp2.resolve_repo_github_token("oahcom/vm43-ops", _StubEmptyMode(), {"GH_TOKEN": secret_primary})  # type: ignore[arg-type]
    # Missing / blank / newline / ESC / matching GH_TOKEN / matching GITHUB_TOKEN all fail closed without leaking value
    for bad_env in (
        {"GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: "   ", "GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: f"{secret_ro}\n", "GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: f"{secret_ro}\x1b[31m", "GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: secret_primary, "GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: secret_primary, "GITHUB_TOKEN": secret_primary},
    ):
        with pytest.raises(RepoProfileError) as exc_info:
            rp2.resolve_repo_github_token("oahcom/vm43-ops", _StubProfile(), bad_env, permission_verifier=lambda r, t: None)  # type: ignore[arg-type]
        msg = str(exc_info.value)
        assert secret_primary not in msg
        assert secret_ro not in msg

    # F5: missing permission_verifier fails closed even when primary token is absent or distinct
    with pytest.raises(RepoProfileError, match="permission_verifier"):
        rp2.resolve_repo_github_token("oahcom/vm43-ops", _StubProfile(), {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: secret_ro})  # type: ignore[arg-type]

    # F-03: real v1 RepoProfile (no github_auth_mode attr) for oahcom/vm43-ops still refuses GH_TOKEN
    real_v1_vm43 = load_repo_profile(Path(__file__).resolve().parent / "config" / "repo-profiles" / "oahcom__AiMemoryBrainArchitecture.json")
    class _V1Vm43Stub:
        repo = "oahcom/vm43-ops"
    assert not hasattr(_V1Vm43Stub(), "github_auth_mode") and real_v1_vm43.schema_version == 1
    with pytest.raises(RepoProfileError, match="readonly_comment_only"):
        rp2.resolve_repo_github_token("oahcom/vm43-ops", _V1Vm43Stub(), {"GH_TOKEN": secret_primary})  # type: ignore[arg-type]

    # R3 F-02: schema_version=2 with missing github_auth_mode or attached v2_ext cannot fall back to GH_TOKEN
    class _V2MissingMode:
        repo = "oahcom/other-readonly"
        schema_version = 2

    with pytest.raises(RepoProfileError, match="missing github_auth_mode"):
        rp2.resolve_repo_github_token("oahcom/other-readonly", _V2MissingMode(), {"GH_TOKEN": secret_primary})  # type: ignore[arg-type]

    v2_raw_ro = _sample_v2_raw(tmp_path, repo="oahcom/other-readonly")
    v2_raw_ro["enabled"] = False
    v2_raw_ro["pre_review_only"] = True
    v2_raw_ro["github_auth_mode"] = "readonly_comment_only"
    v2_raw_ro["governance_flags"]["auto_squash_merge"] = False
    v2_ext_ro = rp2.parse_v2_extensions(v2_raw_ro, repo=v2_raw_ro["repo"], branch_protection=_base_bp(lock_main=False, watchdog_enabled=False))

    class _V2WithExt:
        repo = "oahcom/other-readonly"
        schema_version = 2
        v2_ext = v2_ext_ro

    with pytest.raises(RepoProfileError, match="PRE_REVIEW_ONLY|AIMBA_PRE_REVIEW_ONLY_GH_TOKEN"):
        rp2.resolve_repo_github_token("oahcom/other-readonly", _V2WithExt(), {"GH_TOKEN": secret_primary})  # type: ignore[arg-type]

    # R3 F-02: validate_cross_repo_state_isolation reads v2_ext state paths on RepoProfile-like objects
    v2_raw_dup = _sample_v2_raw(tmp_path, repo="oahcom/dup-repo")
    v2_raw_dup["state_isolation"]["sync_repo_dir"] = v2_raw_ro["state_isolation"]["sync_repo_dir"]
    v2_ext_dup = rp2.parse_v2_extensions(v2_raw_dup, repo=v2_raw_dup["repo"], branch_protection=_base_bp())
    from scripts.ci.repo_profile import PostMergeDeploy, StateIsolation

    class _ObjWithV2Ext:
        def __init__(self, r: str, ext: rp2.RepoProfileV2Ext) -> None:
            self.repo = r
            self.state_isolation = StateIsolation(lock_file=str(tmp_path / r.replace("/", "_") / "l"), status_file=str(tmp_path / r.replace("/", "_") / "s"), attempt_state_file=str(tmp_path / r.replace("/", "_") / "a"))
            self.post_merge_deploy = PostMergeDeploy(None, None, (), ())
            self.v2_ext = ext

    with pytest.raises(RepoProfileError, match="collision/nesting"):
        rp2.validate_cross_repo_state_isolation([_ObjWithV2Ext("oahcom/other-readonly", v2_ext_ro), _ObjWithV2Ext("oahcom/dup-repo", v2_ext_dup)])  # type: ignore[list-item]

    # F5: server-side permission probe rejects classic write scopes, redirects, bad repo slugs & push/admin/maintain permissions
    with pytest.raises(RepoProfileError, match="invalid repo slug"):
        rp2.assert_readonly_comment_token_permissions("oahcom/vm43-ops/../evil", secret_ro, fetch_repo_fn=lambda r, t: ({}, {}))
    with pytest.raises(RepoProfileError, match="mismatch/redirect"):
        rp2.assert_readonly_comment_token_permissions(
            "oahcom/vm43-ops",
            secret_ro,
            fetch_repo_fn=lambda r, t: ({"full_name": "oahcom/renamed-repo", "permissions": {"push": False, "admin": False, "maintain": False, "triage": False}}, {}),
        )
    with pytest.raises(RepoProfileError, match="forbidden OAuth scope"):
        rp2.assert_readonly_comment_token_permissions(
            "oahcom/vm43-ops",
            secret_ro,
            fetch_repo_fn=lambda r, t: ({"full_name": r, "permissions": {"push": False, "admin": False, "maintain": False, "triage": False}}, {"X-OAuth-Scopes": "repo, read:org"}),
        )
    with pytest.raises(RepoProfileError, match="permissions.push"):
        rp2.assert_readonly_comment_token_permissions(
            "oahcom/vm43-ops",
            secret_ro,
            fetch_repo_fn=lambda r, t: ({"full_name": r, "permissions": {"push": True, "admin": False, "maintain": False, "triage": False}}, {}),
        )
    with pytest.raises(RepoProfileError, match="permissions.triage"):
        rp2.assert_readonly_comment_token_permissions(
            "oahcom/vm43-ops",
            secret_ro,
            fetch_repo_fn=lambda r, t: ({"full_name": r, "permissions": {"push": False, "admin": False, "maintain": False, "triage": True}}, {}),
        )
    with pytest.raises(RepoProfileError, match="permissions.triage"):
        rp2.assert_readonly_comment_token_permissions(
            "oahcom/vm43-ops",
            secret_ro,
            fetch_repo_fn=lambda r, t: ({"full_name": r, "permissions": {"push": False, "admin": False, "maintain": False}}, {}),
        )
    with pytest.raises(RepoProfileError, match="missing permissions dict"):
        rp2.assert_readonly_comment_token_permissions(
            "oahcom/vm43-ops",
            secret_ro,
            fetch_repo_fn=lambda r, t: ({"full_name": r}, {}),
        )
    # Real HTTP 302 redirect must be refused by _NoRedirectHandler (not followed)
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading
    import urllib.error
    import urllib.request
    hits: list[str] = []
    class _RedirH(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None: return
        def do_GET(self) -> None:
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:1/never")
            self.end_headers()
    srv = HTTPServer(("127.0.0.1", 0), _RedirH)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_address[1]}/repos/oahcom/vm43-ops")
        with pytest.raises(urllib.error.HTTPError) as exc_redir:
            urllib.request.build_opener(rp2._NoRedirectHandler()).open(req, timeout=5)
        assert exc_redir.value.code == 302
        assert hits == ["/repos/oahcom/vm43-ops"]
    finally:
        srv.shutdown(); srv.server_close(); t.join(timeout=2)
    ok_probe = lambda r, t: rp2.assert_readonly_comment_token_permissions(
        r,
        t,
        fetch_repo_fn=lambda repo, tok: ({"full_name": repo, "permissions": {"pull": True, "push": False, "admin": False, "maintain": False, "triage": False}}, {}),
    )
    got = rp2.resolve_repo_github_token(
        "oahcom/vm43-ops",
        _StubProfile(),  # type: ignore[arg-type]
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: secret_ro, "GH_TOKEN": secret_primary},
        permission_verifier=ok_probe,
    )
    assert got == secret_ro


def test_cross_repo_isolation_detects_nesting_same_repo_and_real_symlink(tmp_path: Path) -> None:
    p_a = _sample_v2_raw(tmp_path, repo="oahcom/repo-a")
    p_b = _sample_v2_raw(tmp_path, repo="oahcom/repo-b")
    rp2.validate_cross_repo_state_isolation([p_a, p_b])

    # Missing required Mapping keys / non-Mapping post_merge_deploy raise RepoProfileError (not KeyError/AttributeError)
    with pytest.raises(RepoProfileError, match="missing required"):
        rp2.validate_cross_repo_state_isolation([{"repo": "oahcom/incomplete"}])
    with pytest.raises(RepoProfileError, match="post_merge_deploy"):
        rp2.validate_cross_repo_state_isolation([{"repo": "oahcom/bad-dp", "state_isolation": {}, "post_merge_deploy": "bad"}])

    # Parent/child nesting across repos rejected
    p_nest = _sample_v2_raw(tmp_path, repo="oahcom/repo-b")
    p_nest["state_isolation"]["pending_cleanup_dir"] = str(Path(p_a["state_isolation"]["pending_cleanup_dir"]) / "child")
    with pytest.raises(RepoProfileError, match="collision/nesting"):
        rp2.validate_cross_repo_state_isolation([p_a, p_nest])

    # F8: Parent/child nesting within the same repo rejected
    p_self_nest = _sample_v2_raw(tmp_path, repo="oahcom/repo-self")
    p_self_nest["state_isolation"]["sync_repo_dir"] = str(Path(p_self_nest["state_isolation"]["pending_cleanup_dir"]) / "nested-sync")
    with pytest.raises(RepoProfileError, match="collision/nesting"):
        rp2.validate_cross_repo_state_isolation([p_self_nest])

    # F3: ENOTDIR (path traversing a regular file) fails closed as symlink/unverifiable
    reg = tmp_path / "regular_file"
    reg.write_text("x", encoding="utf-8")
    assert rp2._has_symlink_component(reg / "child") is True

    # Real symlink & dangling symlink rejected
    if hasattr(os, "symlink"):
        real_dir = tmp_path / "real-state"
        real_dir.mkdir()
        link_dir = tmp_path / "link-state"
        dangling = tmp_path / "dangling-link"
        try:
            os.symlink(real_dir, link_dir)
            os.symlink(tmp_path / "nonexistent-target", dangling)
        except OSError:
            return
        p_sym = _sample_v2_raw(tmp_path, repo="oahcom/repo-c")
        p_sym["state_isolation"]["sync_repo_dir"] = str(link_dir)
        with pytest.raises(RepoProfileError, match="symlink rejected"):
            rp2.parse_v2_extensions(p_sym, repo="oahcom/repo-c", branch_protection=_base_bp())
        assert rp2._has_symlink_component(dangling) is True
        assert rp2._resolve_canonical_path(str(dangling)).endswith("nonexistent-target")


def test_existing_checked_in_v1_profiles_still_load_cleanly() -> None:
    prof_dir = Path(__file__).resolve().parent / "config" / "repo-profiles"
    expected_v1 = {
        "oahcom__AiMemoryBrainArchitecture.json",
        "oahcom__chatgpt-session-ops.json",
        "oahcom__aimba-release-train.json",
    }
    expected_v2_enabled = {
        "oahcom__mc-decision-knowledge.json",
    }
    expected_v2_disabled = {
        "oahcom__AiMemoryBrain.json",
        "oahcom__ai-memory-adapter.json",
        "oahcom__vm43-ops.json",
        "oahcom__auto-swicth-ip.json",
        "oahcom__9router.json",
        "oahcom__opencode-supervisor.json",
    }
    files = {p.name: p for p in sorted(prof_dir.glob("*.json"))}
    assert set(files) == expected_v1 | expected_v2_enabled | expected_v2_disabled

    for name in sorted(expected_v1):
        loaded = load_repo_profile(files[name])
        assert loaded.schema_version == 1
        assert loaded.v2_ext is None

    for name in sorted(expected_v2_enabled):
        loaded = load_repo_profile(files[name])
        assert loaded.schema_version == 2
        assert loaded.v2_ext is not None
        assert loaded.enabled is True
        assert loaded.branch_protection.lock_main is False
        assert loaded.branch_protection.watchdog_enabled is False
        assert loaded.v2_ext.oidc_trigger.enabled is True

    for name in sorted(expected_v2_disabled):
        loaded = load_repo_profile(files[name])
        assert loaded.schema_version == 2
        assert loaded.v2_ext is not None
        assert loaded.enabled is False
        assert loaded.branch_protection.lock_main is False
        assert loaded.branch_protection.watchdog_enabled is False
        assert loaded.v2_ext.oidc_trigger.enabled is False


def test_v3_owner_roster_rejects_traversal_duplicates_and_crosscutting_paths() -> None:
    import pytest
    from owner_scope_roster import _validate_release_owners_config

    def _base() -> dict:
        return {
            "schema_version": 3,
            "repo": "oahcom/sample-repo",
            "chief_owner": "A",
            "owners": {
                "A": {"role": "Chief", "prompt_path": ".ai/owners/a.md", "is_chief_owner": True},
                "B": {"role": "Core", "prompt_path": ".ai/owners/b.md", "is_chief_owner": False, "path_prefixes": ["src/"]},
                "K": {"role": "Cross", "prompt_path": ".ai/owners/k.md", "is_chief_owner": False, "cross_cutting": True},
            },
        }

    _validate_release_owners_config(_base(), "test")

    for bad_path in ("../etc/", "/abs/path", "a\\b", "src/\x00bad", "./src/"):
        cfg = _base()
        cfg["owners"]["B"]["path_prefixes"] = [bad_path]
        with pytest.raises(ValueError):
            _validate_release_owners_config(cfg, "test")

    cfg_dup_path = _base()
    cfg_dup_path["owners"]["B"]["path_prefixes"] = ["src/", "src/"]
    with pytest.raises(ValueError):
        _validate_release_owners_config(cfg_dup_path, "test")

    cfg_dup_prompt = _base()
    cfg_dup_prompt["owners"]["B"]["prompt_path"] = ".ai/owners/a.md"
    with pytest.raises(ValueError):
        _validate_release_owners_config(cfg_dup_prompt, "test")

    cfg_dot_prompt = _base()
    cfg_dot_prompt["owners"]["B"]["prompt_path"] = "./.ai/owners/b.md"
    with pytest.raises(ValueError):
        _validate_release_owners_config(cfg_dot_prompt, "test")

    cfg_cross = _base()
    cfg_cross["owners"]["K"]["path_prefixes"] = ["tests/"]
    with pytest.raises(ValueError):
        _validate_release_owners_config(cfg_cross, "test")

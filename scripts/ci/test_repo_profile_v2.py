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

    with pytest.raises(RepoProfileError, match="FORBIDDEN|forbids"):
        bad = _sample_v2_raw(tmp_path, repo="oahcom/vm43-ops")
        rp2.parse_v2_extensions(bad, repo=bad["repo"], branch_protection=_base_bp(watchdog_enabled=False))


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

    secret_primary = "ghp_SUPER_SECRET_PRIMARY_123456"
    secret_ro = "ghp_DISTINCT_READONLY_TOKEN_789"
    # Repo mismatch rejected
    with pytest.raises(RepoProfileError, match="mismatch"):
        rp2.resolve_repo_github_token("oahcom/other", _StubProfile(), {})  # type: ignore[arg-type]
    # Missing / blank / newline / matching GH_TOKEN / matching GITHUB_TOKEN all fail closed without leaking value
    for bad_env in (
        {"GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: "   ", "GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: f"{secret_ro}\n", "GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: secret_primary, "GH_TOKEN": secret_primary},
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: secret_primary, "GITHUB_TOKEN": secret_primary},
    ):
        with pytest.raises(RepoProfileError) as exc_info:
            rp2.resolve_repo_github_token("oahcom/vm43-ops", _StubProfile(), bad_env)  # type: ignore[arg-type]
        msg = str(exc_info.value)
        assert secret_primary not in msg
        assert secret_ro not in msg

    got = rp2.resolve_repo_github_token(
        "oahcom/vm43-ops",
        _StubProfile(),  # type: ignore[arg-type]
        {rp2.PRE_REVIEW_ONLY_TOKEN_ENV: secret_ro, "GH_TOKEN": secret_primary},
    )
    assert got == secret_ro


def test_cross_repo_isolation_detects_nesting_and_real_symlink(tmp_path: Path) -> None:
    p_a = _sample_v2_raw(tmp_path, repo="oahcom/repo-a")
    p_b = _sample_v2_raw(tmp_path, repo="oahcom/repo-b")
    rp2.validate_cross_repo_state_isolation([p_a, p_b])

    # Parent/child nesting rejected
    p_nest = _sample_v2_raw(tmp_path, repo="oahcom/repo-b")
    p_nest["state_isolation"]["pending_cleanup_dir"] = str(Path(p_a["state_isolation"]["pending_cleanup_dir"]) / "child")
    with pytest.raises(RepoProfileError, match="collision/nesting"):
        rp2.validate_cross_repo_state_isolation([p_a, p_nest])

    # Real symlink rejected during path validation
    if hasattr(os, "symlink"):
        real_dir = tmp_path / "real-state"
        real_dir.mkdir()
        link_dir = tmp_path / "link-state"
        try:
            os.symlink(real_dir, link_dir)
        except OSError:
            return
        p_sym = _sample_v2_raw(tmp_path, repo="oahcom/repo-c")
        p_sym["state_isolation"]["sync_repo_dir"] = str(link_dir)
        with pytest.raises(RepoProfileError, match="symlink rejected"):
            rp2.parse_v2_extensions(p_sym, repo="oahcom/repo-c", branch_protection=_base_bp())


def test_existing_checked_in_v1_profiles_still_load_cleanly() -> None:
    prof_dir = Path(__file__).resolve().parent / "config" / "repo-profiles"
    for p in sorted(prof_dir.glob("*.json")):
        loaded = load_repo_profile(p)
        assert loaded.schema_version == 1

"""End-to-end integration tests for PR 1A-2 multi-repo wiring and R4 P3 closures."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from scripts.ci import _governance_path_guard as gpg
from scripts.ci import _release_train_promotion_split_helpers as psh
from scripts.ci import _repo_profile_v2 as rp2
from scripts.ci import owner_scope_roster as osr
from scripts.ci import release_train_preflight as rtp
from scripts.ci import release_train_selection as rts
from scripts.ci import repo_profile as rp


def _v2_profile_dict(tmp_path: Path, repo: str = "oahcom/single-og", **overrides: object) -> dict[str, object]:
    slug = repo.replace("/", "__")
    base = tmp_path / slug
    raw: dict[str, object] = {
        "schema_version": 2,
        "repo": repo,
        "enabled": True,
        "pre_review_only": False,
        "github_auth_mode": "default",
        "default_branch": "main",
        "merge_strategy": {
            "mode": "single_pr_squash",
            "target_branch_pattern": "^main$",
            "max_diff_bytes": 28672,
            "max_commits_per_batch": 1,
            "require_linked_issue": True,
        },
        "review_gate": {
            "provider": "owner_gate_and_review_evidence",
            "owners_config_source": "target_origin_main",
            "owners_config_path": "scripts/ci/config/release-owners.json",
            "eval_provider": "gemini_with_chatgpt_fallback",
            "require_review_evidence": True,
            "clean_review_rounds": 0,
            "reviews_per_round": 0,
            "gemini_hmac_key_path": None,
            "baseline_mode": "repo_baseline",
            "baseline_digest_path": str(base / "baseline_digest.json"),
            "baseline_max_age_seconds": 3600,
            "trusted_logins": ["oahcom"],
            "allow_chatgpt_fallback": True,
            "non_blocking_baseline_noise": [],
        },
        "oidc_trigger": {
            "enabled": True,
            "caller_workflow_path": ".github/workflows/owner-gate-oidc-trigger.yml",
            "reusable_workflow_ref_prefix": "oahcom/aimba-release-train/.github/workflows/reusable-owner-gate-oidc.yml@",
        },
        "governance_flags": {
            "require_eleven_questions": True,
            "auto_squash_merge": True,
        },
        "required_ci": {
            "source": "inline_checks",
            "file_path": None,
            "checks": [{"context": "pytest", "app_id": 15368}],
        },
        "branch_protection": {
            "lock_main": True,
            "watchdog_enabled": True,
            "strict_status_checks": True,
            "enforce_admins": True,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "required_linear_history": True,
            "required_conversation_resolution": True,
            "reconcile_daily_release_branches": False,
        },
        "post_merge_deploy": {
            "deploy_service": None,
            "circuit_breaker_path": str(base / "circuit.json"),
            "deploy_unit_globs": [],
            "lockfile_globs": [],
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
        "hotfix_priority": {"enabled": True, "label": "priority:p0-hotfix", "trusted_only": True},
    }
    raw.update(overrides)
    return raw


def test_repo_profile_v2_wired_and_cross_repo_collision_rejected(tmp_path: Path) -> None:
    prof_dir = tmp_path / "profiles"
    prof_dir.mkdir()
    d1 = _v2_profile_dict(tmp_path, repo="oahcom/single-og")
    (prof_dir / "a.json").write_text(json.dumps(d1), encoding="utf-8")
    p1 = rp.load_repo_profile(prof_dir / "a.json")
    assert p1.schema_version == 2 and p1.v2_ext is not None
    assert p1.merge_strategy.mode == "single_pr_squash"
    assert p1.review_gate.provider == "owner_gate_and_review_evidence"
    assert p1.merge_strategy.require_linked_issue is True

    # vm43-ops v2 readonly_comment_only passes end-to-end
    ro = _v2_profile_dict(tmp_path, repo="oahcom/vm43-ops")
    ro["enabled"] = False
    ro["pre_review_only"] = True
    ro["github_auth_mode"] = "readonly_comment_only"
    ro["governance_flags"] = {"require_eleven_questions": True, "auto_squash_merge": False}
    ro["branch_protection"]["lock_main"] = False  # type: ignore[index]
    ro["branch_protection"]["watchdog_enabled"] = False  # type: ignore[index]
    ro_prof = rp.validate_repo_profile_dict(ro, source="vm43-v2")
    assert ro_prof.v2_ext.pre_review_only is True

    # Colliding v2 sync_repo_dir across two profiles rejected by load_all_repo_profiles
    d2 = _v2_profile_dict(tmp_path, repo="oahcom/second-svc")
    d2["state_isolation"]["sync_repo_dir"] = d1["state_isolation"]["sync_repo_dir"]  # type: ignore[index]
    (prof_dir / "b.json").write_text(json.dumps(d2), encoding="utf-8")
    with pytest.raises(rp.RepoProfileError, match="collision/nesting"):
        rp.load_all_repo_profiles(prof_dir)


def test_r4_p3_closures() -> None:
    # R4 F-01: .. segments rejected in reusable_workflow_ref_prefix
    assert rp2._REUSABLE_WF_PREFIX_RE.fullmatch("../../.github/workflows/x.yml@") is None
    # R4 F-02: inline ** pattern matches ancestor directory symlink
    hits = gpg.match_protected_governance_paths(
        [gpg.GovernanceDiffEntry("scripts/foo", "A", "120000", "../evil")],
        ("scripts/**config/release-owners.json",),
    )
    assert len(hits) == 1
    # R4 F-03: raw newline in path yields structured <path-traversal>
    nl_hits = gpg.match_protected_governance_paths([("A", ".github/workflows/evil\n.yml")], (".github/workflows/**",))
    assert len(nl_hits) == 1 and nl_hits[0].matched_pattern == "<path-traversal>"
    # R4 F-04: root "/" rejected; schema_version=None raises RepoProfileError (not TypeError)
    with pytest.raises(rp.RepoProfileError):
        rp2._require_safe_abs_path("/", "test")

    class _NoneSchema:
        repo = "oahcom/bad-sv"
        schema_version = None

    with pytest.raises(rp.RepoProfileError, match="invalid schema_version"):
        rp2.resolve_repo_github_token("oahcom/bad-sv", _NoneSchema(), {"GH_TOKEN": "tok"})  # type: ignore[arg-type]


def test_load_required_checks_inline_and_custom_default_branch_real_git(tmp_path: Path) -> None:
    # inline_checks returns profile checks directly with zero main-required-contexts.json dependency
    prof = rp.validate_repo_profile_dict(_v2_profile_dict(tmp_path, repo="oahcom/inline-svc"))
    assert rts.load_required_checks(tmp_path, profile=prof) == ("pytest",)

    # Real git repo whose default branch is 'custom' (no origin/main exists)
    bare = tmp_path / "remote.git"
    work = tmp_path / "work"
    subprocess.run(["git", "init", "--bare", "-b", "custom", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "custom", str(work)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=str(work), check=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(work), check=True)
    cfg = work / "scripts" / "ci" / "config" / "main-required-contexts.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["custom-gate"]}]}), encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(work), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(work), check=True)
    subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=str(work), check=True)
    subprocess.run(["git", "push", "-u", "origin", "custom"], cwd=str(work), check=True)
    subprocess.run(["git", "fetch", "origin", "custom"], cwd=str(work), check=True)
    assert rts.load_required_checks(work, default_branch="custom") == ("custom-gate",)


def test_cleanup_wal_cross_repo_gc_isolation(tmp_path: Path) -> None:
    pending = tmp_path / "pending-cleanup"
    tmp_a = tmp_path / "aimba-release-a"
    tmp_b = tmp_path / "aimba-release-b"
    tmp_a.mkdir()
    tmp_b.mkdir()
    wal_a = psh.CleanupWAL(pending, run_id="runa1", tmp_dir=str(tmp_a), repo="oahcom/repo-a")
    wal_b = psh.CleanupWAL(pending, run_id="runb1", tmp_dir=str(tmp_b), repo="oahcom/repo-b")
    wal_a.record_tmp_dir(tmp_a)
    wal_b.record_tmp_dir(tmp_b)
    # Mark both tombstones as dead PID 999999
    for wf in (wal_a.path, wal_b.path):
        data = json.loads(wf.read_text(encoding="utf-8"))
        data["pid"] = 999999
        data["proc_starttime_ticks"] = 1
        wf.write_text(json.dumps(data), encoding="utf-8")
    report = psh.prune_orphaned_worktrees_and_tmp(pending, repo="oahcom/repo-a")
    assert report.processed_wals == 1
    assert not tmp_a.exists()
    assert tmp_b.exists() and wal_b.path.exists()
    assert "runb1.json" in report.skipped_live_wals


def test_ci_contract_check_and_global_contract_constant() -> None:
    res = rtp.run_ci_contract_check()
    assert res["ok"] is True and res["repo_profiles_count"] >= 3
    contract = Path(__file__).resolve().parents[2] / osr.MULTI_REPO_GLOBAL_CONTRACT_PATH
    assert contract.is_file()
    class _Ap:
        owner = "CORE"
        release_sha = "a" * 40
        verdict = "APPROVE"
    rendered = osr.build_stage1_prior_approvals_block([_Ap()], stage1_label="CORE, API_1")
    assert "（CORE, API_1）" in rendered

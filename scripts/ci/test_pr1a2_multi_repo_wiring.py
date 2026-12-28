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
from scripts.ci import release_train_common as rtc
from scripts.ci import release_train_convergence as rtconv
from scripts.ci import release_train_convergence_evidence as rce
from scripts.ci import release_train_convergence_runner as rcr
from scripts.ci import release_train_locking as rtl
from scripts.ci import release_train_main_sync as rtms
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
            "require_linked_issue": False,  # single_pr_squash does not yet enforce linked-issue checks (Fail-Closed).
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
    assert p1.merge_strategy.require_linked_issue is False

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


def _init_custom_branch_repo(tmp_path: Path, branch: str = "custom", checks_rel: str = "scripts/ci/config/main-required-contexts.json", contexts: list[str] | None = None) -> tuple[Path, Path, str]:
    bare = tmp_path / f"{branch}-remote.git"
    work = tmp_path / f"{branch}-work"
    subprocess.run(["git", "init", "--bare", "-b", branch, str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", branch, str(work)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=str(work), check=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(work), check=True)
    cfg = work / checks_rel
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": contexts or ["custom-gate"]}]}), encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(work), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(work), check=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(work), check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=str(work), check=True)
    subprocess.run(["git", "push", "-u", "origin", branch], cwd=str(work), check=True)
    subprocess.run(["git", "fetch", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}"], cwd=str(work), check=True)
    return bare, work, sha


@pytest.mark.parametrize(
    "bad_branch",
    ["", " ", "--upload-pack=sh -c id", "main~1", "main^{tree}", "main\nfoo", "main\x7f", "a..b", "a@{1}", "/main", "main/", "main.lock", "a//b", ".hidden"],
)
def test_f01_invalid_default_branch_rejected_everywhere(tmp_path: Path, bad_branch: str) -> None:
    with pytest.raises(ValueError):
        rtc.validate_git_branch_name(bad_branch)
    d = _v2_profile_dict(tmp_path, repo="oahcom/bad-br")
    d["default_branch"] = bad_branch
    with pytest.raises(rp.RepoProfileError):
        rp.validate_repo_profile_dict(d, source="bad-br")
    with pytest.raises(RuntimeError, match="Invalid default_branch"):
        rts.load_required_checks(tmp_path, default_branch=bad_branch)
    with pytest.raises(ValueError):
        rtms._norm_default_branch(bad_branch)
    with pytest.raises(ValueError):
        rce._verify_origin_main_ref(str(tmp_path), default_branch=bad_branch)
    with pytest.raises(ValueError):
        rcr.build_default_turbo_convergence_hook(repo="oahcom/x", repo_dir=str(tmp_path), ai_cmd="echo", default_branch=bad_branch)
    with pytest.raises(ValueError):
        rtl.recover_phase2_checkpoint(
            object(), "oahcom/x", {"target_sha": "a" * 40, "today_branch": "release/2026-12-27", "main_before": "b" * 40},
            tmp_path / "train.lock", type("S", (), {"mark_finished": lambda *a, **k: None})(),
            load_required_checks_fn=lambda: (), default_branch=bad_branch,
        )


def test_f01_rev_expression_cannot_downgrade_required_checks(tmp_path: Path) -> None:
    _bare, work, _sha = _init_custom_branch_repo(tmp_path, branch="main", contexts=["old-weak-check"])
    cfg = work / "scripts" / "ci" / "config" / "main-required-contexts.json"
    cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["strong-check"]}]}), encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(work), check=True)
    subprocess.run(["git", "commit", "-m", "harden"], cwd=str(work), check=True)
    subprocess.run(["git", "push", "origin", "main"], cwd=str(work), check=True)
    subprocess.run(["git", "fetch", "origin", "main"], cwd=str(work), check=True)
    assert rts.load_required_checks(work, default_branch="main") == ("strong-check",)
    with pytest.raises(RuntimeError, match="Invalid default_branch"):
        rts.load_required_checks(work, default_branch="main~1")


def test_f02_f05_untagged_wal_and_corrupt_repo_type_safe_isolation(tmp_path: Path) -> None:
    bare_a = tmp_path / "bare-a.git"
    bare_b = tmp_path / "bare-b.git"
    work_a = tmp_path / "work-a"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare_a)], check=True, capture_output=True)
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare_b)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "main", str(work_a)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "T"], cwd=str(work_a), check=True)
    subprocess.run(["git", "config", "user.email", "t@e.com"], cwd=str(work_a), check=True)
    (work_a / "f.txt").write_text("hi", encoding="utf-8")
    subprocess.run(["git", "add", "-A"], cwd=str(work_a), check=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=str(work_a), check=True)
    sha_a = subprocess.run(["git", "rev-parse", "HEAD"], cwd=str(work_a), check=True, capture_output=True, text=True).stdout.strip()
    subprocess.run(["git", "remote", "add", "origin", str(bare_a)], cwd=str(work_a), check=True)
    subprocess.run(["git", "push", "origin", "HEAD:refs/heads/release-staging/orphan-a"], cwd=str(work_a), check=True)

    pending = tmp_path / "pending"
    pending.mkdir()
    wal_a = pending / "untagged_a.json"
    wal_a.write_text(
        json.dumps({
            "pid": 999999, "proc_starttime_ticks": 1, "repo": "",
            "repo_dir": str(tmp_path / "deleted-work-a"), "tmp_dir": "",
            "remote_branches": {"release-staging/orphan-a": sha_a},
        }),
        encoding="utf-8",
    )
    bad_wal = pending / "corrupt_repo.json"
    bad_wal.write_text(json.dumps({"pid": 999999, "proc_starttime_ticks": 1, "repo": ["oahcom/repo-a"], "tmp_dir": ""}), encoding="utf-8")

    rep = psh.prune_orphaned_worktrees_and_tmp(pending, repo=str(bare_b))
    assert wal_a.exists()
    assert "remote_unknown_repo:release-staging/orphan-a" in rep.failed_items
    assert "bad_wal:corrupt_repo.json:invalid_repo" in rep.failed_items
    assert "corrupt_repo.json" not in rep.skipped_live_wals
    ls_out = subprocess.run(["git", "--git-dir", str(bare_a), "branch", "--list", "release-staging/orphan-a"], check=True, capture_output=True, text=True).stdout
    assert "release-staging/orphan-a" in ls_out

    # Production entrypoints must pass repo=repo to CleanupWAL
    ci_dir = Path(__file__).resolve().parent
    assert "CleanupWAL(resolve_pending_cleanup_dir(lock_file=lock_path), repo=repo)" in (ci_dir / "release_train.py").read_text(encoding="utf-8")
    assert "CleanupWAL(resolve_pending_cleanup_dir(lock_file=lock_path), repo_dir=repo_dir, repo=repo)" in (ci_dir / "release_train_promotion_entry.py").read_text(encoding="utf-8")


def test_f03_convergence_custom_default_branch_end_to_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _bare, work, sha = _init_custom_branch_repo(tmp_path, branch="custom")
    monkeypatch.setattr(
        rce, "_fetch_ancestor_pr_and_issues",
        lambda repo, pr_num, reason: (["Original ejection reason: test", f"PR #{pr_num}", "Issues: []"], [], True, False),
    )
    ctx, complete = rce.default_ancestor_context("oahcom/custom-svc", rtconv.BlockingAncestor(sha=sha, pr_number=42, subject="s", downstream_prs=(), overlapping_files=()), ejection_reason="test", repo_dir=str(work), default_branch="custom")
    assert complete is True and "origin/custom" in ctx and "origin/main" not in ctx
    captured: dict[str, object] = {}

    def _capture_eval(prompt: str) -> str:
        captured["prompt"] = prompt
        return '{"action":"escalate","reason":"unit-test"}'

    res = rcr.run_transient_convergence_hook(
        repo="oahcom/custom-svc", release_branch="release/2026-12-27", repo_dir=str(work),
        blocking_ancestors=[rtconv.BlockingAncestor(sha=sha, pr_number=42, subject="s", downstream_prs=(), overlapping_files=())],
        ai_eval_fn=_capture_eval, inflight_pr_fn=lambda _r, _s: False,
        downstream_context_fn=lambda _r, _p: ("ok", True), state_path=tmp_path / "conv.json",
        escalate_fn=lambda *_a: None, default_branch="custom",
    )
    assert len(res) == 1 and "origin/custom" in str(captured["prompt"]) and "bad revision 'origin/main'" not in str(captured["prompt"])

    # Hook builder forwards default_branch and fetches custom refspec
    hook_captured: dict[str, object] = {}
    monkeypatch.setattr(rcr, "default_has_inflight_pr", lambda _r, _s: False)
    monkeypatch.setattr(rcr, "default_escalate_convergence", lambda *_a: None)
    monkeypatch.setattr(rcr, "call_convergence_ai_cmd", lambda prompt, **_k: (hook_captured.__setitem__("prompt", prompt) or '{"action":"escalate","reason":"hook-test"}'))
    hook = rcr.build_default_turbo_convergence_hook(
        repo="oahcom/custom-svc", repo_dir=str(work), ai_cmd="echo",
        downstream_context_fn=lambda _r, _p: ("ok", True), state_path=tmp_path / "conv2.json", default_branch="custom",
    )
    assert hook is not None
    out = type("O", (), {"summary": {"blocking_ancestors": [{"sha": sha, "pr_number": 42, "subject": "s", "downstream_prs": (), "overlapping_files": ()}]}})()
    ident = type("I", (), {"today_branch": "custom"})()
    hook_res = hook(out, ident)
    assert len(hook_res) == 1 and "origin/custom" in str(hook_captured["prompt"]) and "origin/main" not in str(hook_captured["prompt"])


def test_f04_f06_custom_file_path_no_amba_fallback_and_profile_negatives(tmp_path: Path) -> None:
    # Custom file_path on origin/<default_branch>
    _bare, work, _sha = _init_custom_branch_repo(tmp_path, branch="custom", checks_rel="config/custom-checks.json", contexts=["svc-ci"])
    d = _v2_profile_dict(tmp_path, repo="oahcom/custom-ci")
    d["default_branch"] = "custom"
    d["merge_strategy"] = {"mode": "daily_batch_ff", "target_branch_pattern": "^release/", "max_diff_bytes": 28672, "max_commits_per_batch": 1, "require_linked_issue": True}
    d["required_ci"] = {"source": "repo_origin_main_file", "file_path": "config/custom-checks.json", "checks": []}
    prof = rp.validate_repo_profile_dict(d, source="custom-ci")
    assert rts.load_required_checks(work, profile=prof) == ("svc-ci",)
    assert psh.resolve_pending_cleanup_dir(lock_file=tmp_path / "other.lock", profile=prof) == Path(str(d["state_isolation"]["pending_cleanup_dir"]))  # type: ignore[index]

    # Missing config with profile must fail closed (never fall back to AMBA defaults)
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(rp.RepoProfileError, match="missing required checks config"):
        rts.load_required_checks(empty_dir, profile=prof)

    # Unsafe file_path rejected (both via validator and direct resolve_required_checks_for_repo)
    bad_rel = _v2_profile_dict(tmp_path, repo="oahcom/bad-fp")
    bad_rel["merge_strategy"] = {"mode": "daily_batch_ff", "target_branch_pattern": "^release/", "max_diff_bytes": 28672, "max_commits_per_batch": 1, "require_linked_issue": True}
    bad_rel["required_ci"] = {"source": "repo_origin_main_file", "file_path": "../escape.json", "checks": []}
    with pytest.raises(rp.RepoProfileError):
        bad_prof = rp.validate_repo_profile_dict(bad_rel, source="bad-fp")
        rts.load_required_checks(empty_dir, profile=bad_prof)
    import dataclasses
    mutated = dataclasses.replace(prof, required_ci=dataclasses.replace(prof.required_ci, file_path="../escape.json"))
    with pytest.raises(rp.RepoProfileError, match="safe POSIX relative path"):
        rts.load_required_checks(empty_dir, profile=mutated)

    # v1 containing v2 key rejected; v2 missing required v2 key rejected
    v1_bad = {
        "schema_version": 1, "repo": "oahcom/v1-bad", "enabled": True, "pre_review_only": False, "default_branch": "main",
        "merge_strategy": {"mode": "daily_batch_ff", "target_branch_pattern": "^release/", "max_diff_bytes": 1000, "max_commits_per_batch": 1, "require_linked_issue": True},
        "review_gate": {"provider": "gemini_receipts", "owners_config_path": None, "eval_provider": None, "require_review_evidence": True, "clean_review_rounds": 1, "reviews_per_round": 2, "gemini_hmac_key_path": None, "baseline_mode": "none", "trusted_logins": ["oahcom"], "allow_chatgpt_fallback": False},
        "required_ci": {"source": "inline_checks", "file_path": None, "checks": [{"context": "ci", "app_id": 15368}]},
        "branch_protection": {"lock_main": True, "watchdog_enabled": True, "strict_status_checks": True, "enforce_admins": True, "allow_force_pushes": False, "allow_deletions": False, "required_linear_history": True, "required_conversation_resolution": True, "reconcile_daily_release_branches": False},
        "post_merge_deploy": {"deploy_service": None, "circuit_breaker_path": str(tmp_path / "cb.json"), "deploy_unit_globs": [], "lockfile_globs": []},
        "state_isolation": {"lock_file": str(tmp_path / "l"), "status_file": str(tmp_path / "s"), "attempt_state_file": str(tmp_path / "a")},
        "hotfix_priority": {"enabled": True, "label": "priority:p0-hotfix", "trusted_only": True},
    }
    with pytest.raises(rp.RepoProfileError):
        rp.validate_repo_profile_dict(v1_bad, source="v1-bad")
    v2_missing = _v2_profile_dict(tmp_path, repo="oahcom/v2-miss")
    del v2_missing["oidc_trigger"]
    with pytest.raises(rp.RepoProfileError):
        rp.validate_repo_profile_dict(v2_missing, source="v2-miss")


def test_r2_f01_permission_error_not_misclassified_as_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import errno, os, stat
    restricted = tmp_path / "restricted" / "child.lock"
    restricted.parent.mkdir()
    real_lstat = os.lstat

    def _fake_lstat(p):
        if str(p) == str(restricted):
            raise PermissionError(errno.EACCES, "Permission denied", str(p))
        return real_lstat(p)

    monkeypatch.setattr(os, "lstat", _fake_lstat)
    assert rp2._has_symlink_component(restricted) is False

    # Other OSError (e.g. EIO) remains Fail-Closed True
    def _fake_eio(p):
        if str(p) == str(restricted):
            raise OSError(errno.EIO, "I/O error")
        return real_lstat(p)

    monkeypatch.setattr(os, "lstat", _fake_eio)
    assert rp2._has_symlink_component(restricted) is True

    # Real symlink ancestor above restricted child is still rejected
    def _fake_ancestor_lnk(p):
        if str(p) == str(restricted):
            raise PermissionError(errno.EACCES, "Permission denied", str(p))
        if str(p) == str(restricted.parent):
            return type("St", (), {"st_mode": stat.S_IFLNK | 0o777})()
        return real_lstat(p)

    monkeypatch.setattr(os, "lstat", _fake_ancestor_lnk)
    assert rp2._has_symlink_component(restricted) is True


def test_r2_f02_worktree_checks_symlink_rejected(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os, stat
    work = tmp_path / "work"
    cfg = work / "config" / "custom-checks.json"
    cfg.parent.mkdir(parents=True)
    cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["weak"]}]}), encoding="utf-8")
    d = _v2_profile_dict(tmp_path, repo="oahcom/sym-ci")
    d["merge_strategy"] = {"mode": "daily_batch_ff", "target_branch_pattern": "^release/", "max_diff_bytes": 28672, "max_commits_per_batch": 1, "require_linked_issue": True}
    d["required_ci"] = {"source": "repo_origin_main_file", "file_path": "config/custom-checks.json", "checks": []}
    prof = rp.validate_repo_profile_dict(d, source="sym-ci")
    real_lstat = os.lstat
    cfg_res = cfg.resolve()
    cfg_parent_res = cfg.parent.resolve()

    # Simulate symlink on leaf file (works uniformly across Windows/Linux)
    monkeypatch.setattr(os, "lstat", lambda p: type("St", (), {"st_mode": stat.S_IFLNK | 0o777})() if Path(p) == cfg_res else real_lstat(p))
    with pytest.raises(rp.RepoProfileError, match="symlink rejected"):
        rts.load_required_checks(work, profile=prof)

    # Simulate symlink on intermediate directory 'config'
    monkeypatch.setattr(os, "lstat", lambda p: type("St", (), {"st_mode": stat.S_IFLNK | 0o777})() if Path(p) == cfg_parent_res else real_lstat(p))
    with pytest.raises(rp.RepoProfileError, match="symlink rejected"):
        rts.load_required_checks(work, profile=prof)


def test_r2_f03_wal_probes_4a_4b_4c_and_file_uri(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bare_a, work_a, sha_a = _init_custom_branch_repo(tmp_path, branch="main")
    bare_b = tmp_path / "bare-b.git"
    work_b = tmp_path / "work-b"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare_b)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "main", str(work_b)], check=True, capture_output=True)
    subprocess.run(["git", "remote", "add", "origin", str(bare_b)], cwd=str(work_b), check=True)
    subprocess.run(["git", "push", "origin", "HEAD:refs/heads/release-staging/orphan-a"], cwd=str(work_a), check=True)

    # Probe 4a: repo="" + deleted repo_dir + foreign repo_dir_fallback must NOT delete WAL
    p4a = tmp_path / "p4a"
    p4a.mkdir()
    wal4a = p4a / "w4a.json"
    wal4a.write_text(json.dumps({"pid": 999999, "proc_starttime_ticks": 1, "repo": "", "repo_dir": str(tmp_path / "gone"), "tmp_dir": "", "remote_branches": {"release-staging/orphan-a": sha_a}}), encoding="utf-8")
    rep4a = psh.prune_orphaned_worktrees_and_tmp(p4a, repo="", repo_dir_fallback=work_b)
    assert wal4a.exists() and "remote_unknown_repo:release-staging/orphan-a" in rep4a.failed_items

    # Probe 4b: repo="" + LIVE work_a + foreign target repo="oahcom/repo-b" must skip WAL
    p4b = tmp_path / "p4b"
    p4b.mkdir()
    wal4b = p4b / "w4b.json"
    wal4b.write_text(json.dumps({"pid": 999999, "proc_starttime_ticks": 1, "repo": "", "repo_dir": str(work_a), "tmp_dir": "", "remote_branches": {"release-staging/orphan-a": sha_a}}), encoding="utf-8")
    rep4b = psh.prune_orphaned_worktrees_and_tmp(p4b, repo="oahcom/repo-b")
    assert wal4b.exists() and "w4b.json" in rep4b.skipped_live_wals
    assert "release-staging/orphan-a" in subprocess.check_output(["git", "--git-dir", str(bare_a), "branch", "--list", "release-staging/orphan-a"], text=True)

    # Probe 4c: file:// URI rejected in _parse_wal_record; git_remote_fn not called with ""
    p4c = tmp_path / "p4c"
    p4c.mkdir()
    (p4c / "evil.json").write_text(json.dumps({"pid": 999999, "repo": "file:///tmp/evil.git", "tmp_dir": ""}), encoding="utf-8")
    (p4c / "unk.json").write_text(json.dumps({"pid": 999999, "proc_starttime_ticks": 1, "repo": "", "repo_dir": str(tmp_path / "gone"), "tmp_dir": "", "remote_branches": {"release-staging/orphan-a": sha_a}}), encoding="utf-8")
    called = []
    rep4c = psh.prune_orphaned_worktrees_and_tmp(p4c, repo="oahcom/repo-b", git_remote_fn=lambda args, cwd: called.append(cwd) or "")
    assert "bad_wal:evil.json:invalid_repo" in rep4c.failed_items
    assert "remote_unknown_repo:release-staging/orphan-a" in rep4c.failed_items
    assert called == []

    # Polluted GITHUB_REPOSITORY with unverified WAL must not delete WAL
    monkeypatch.setenv("GITHUB_REPOSITORY", str(bare_b))
    p4d = tmp_path / "p4d"
    p4d.mkdir()
    wal4d = p4d / "w4d.json"
    wal4d.write_text(json.dumps({"pid": 999999, "proc_starttime_ticks": 1, "repo": "", "repo_dir": str(tmp_path / "gone"), "tmp_dir": "", "remote_branches": {"release-staging/orphan-a": sha_a}}), encoding="utf-8")
    rep4d = psh.prune_orphaned_worktrees_and_tmp(p4d, repo="")
    assert wal4d.exists() and "remote_unknown_repo:release-staging/orphan-a" in rep4d.failed_items


def test_r2_f04_ensure_locks_uses_custom_default_branch_end_to_end(tmp_path: Path) -> None:
    d = _v2_profile_dict(tmp_path, repo="oahcom/custom-lock")
    d["default_branch"] = "release/v2"
    d["merge_strategy"] = {"mode": "daily_batch_ff", "target_branch_pattern": "^release/", "max_diff_bytes": 28672, "max_commits_per_batch": 1, "require_linked_issue": True}
    d["required_ci"] = {"source": "repo_origin_main_file", "file_path": "scripts/ci/config/main-required-contexts.json", "checks": []}
    prof = rp.validate_repo_profile_dict(d, source="custom-lock")
    seen: dict[str, object] = {}

    class _FakeGH:
        def __init__(self, repo: str, dry_run: bool = False) -> None:
            self.repo = repo
            self.dry_run = dry_run

        def reconcile_main_protection(self, checks, *, locked=True, branch="main", **kw):
            seen["branch"] = branch
            seen["checks"] = tuple(checks)

    def _fake_load(*, profile=None, default_branch="main"):
        seen["load_branch"] = default_branch
        seen["load_profile"] = profile
        return ("v2-gate",)

    res = rtl._ensure_branch_locks_impl(
        "oahcom/custom-lock", profile=prof, github_cli_cls=_FakeGH,
        load_required_checks_fn=_fake_load,
        daily_release_branches_fn=lambda _n: ("release/2026-12-27", "release/2026-12-28"),
        daily_release_tag_fn=lambda _n: "v2026.12.27",
    )
    assert res["locked_branches"] == ["release/v2"]
    assert seen["branch"] == "release/v2" and seen["load_branch"] == "release/v2" and seen["load_profile"] is prof
    assert seen["checks"] == ("v2-gate",)
    # Verify real GitHubCLI targets URL-encoded non-main branch protection endpoint
    from scripts.ci import release_train_github as rtg
    api_calls: list[list[str]] = []
    real_gh = rtg.GitHubCLI("oahcom/custom-lock", dry_run=False)
    real_gh._run_with_transient_retry = lambda args, **_k: api_calls.append(list(args))  # type: ignore[method-assign]
    real_gh.reconcile_main_protection(("v2-gate",), branch="release/v2")
    assert api_calls and "repos/oahcom/custom-lock/branches/release%2Fv2/protection" in api_calls[0]


def test_r2_f05_unicode_head_and_rel_path_negatives() -> None:
    for bad_br in ("HEAD", "main\u00a0foo", "main\u200bfoo", "main\x85foo", "main\u3000foo"):
        with pytest.raises(ValueError):
            rtc.validate_git_branch_name(bad_br)
    for bad_rel in ("   ", " config/a.json ", "-evil.json", "a/-b.json", "a\u200bb.json", "a\u00a0b.json"):
        with pytest.raises(ValueError):
            rtc.validate_safe_rel_path(bad_rel)
    assert rtc.validate_safe_rel_path("config/custom-checks.json") == "config/custom-checks.json"
    # F-06: main_sync line uses explicit refspec for active_release_branch too
    ms_src = (Path(__file__).resolve().parent / "release_train_main_sync.py").read_text(encoding="utf-8")
    assert '["fetch", "origin", active_release_branch]' not in ms_src
    # R3 F-04: rel_br validated before if fetch_remote:
    assert ms_src.index("rel_br = validate_git_branch_name(active_release_branch") < ms_src.index("if fetch_remote:")


def test_pr1a2b_r3_wal_whitelist_url_norm_and_posix_symlink_fifo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os
    # R3 F-01: WAL repo whitelist rejects local bare paths, ext::, Unicode Cf, traversal, flags, creds, bad ports, query/fragment, two-seg relative dir
    for bad_wal_repo in (
        "/tmp/victim.git", "../bare.git", "sub/local.git", "ext::sh%20-c%20id",
        "oahcom/repo\u200b", "http://github.com/oahcom/r.git", "https://evil.com/oahcom/r.git",
        "https://github.com/oahcom/..", "https://github.com/../repo", "https://github.com/oahcom/...git",
        "ssh://git@github.com/oahcom/..", "git@github.com:oahcom/..", "-flag/repo", "--upload-pack/repo",
        "oahcom/-repo", "https://user:pass@github.com/oahcom/repo.git", "https://github.com:9999/oahcom/repo.git",
        "https://github.com:abc/oahcom/repo.git", "https://github.com/oahcom/repo.git?evil=1#frag",
        "https://github.com///oahcom/repo///",
        "git@github.com:oahcom/repo-a.git//", "git@github.com:oahcom/repo-a//", "git@github.com://oahcom/repo-a.git",
    ):
        assert psh._is_valid_wal_repo_field(bad_wal_repo) is False, bad_wal_repo
    for ok_wal_repo in (None, "", "oahcom/repo-a", "https://github.com/oahcom/repo-a.git", "git@github.com:oahcom/repo-a.git", "ssh://git@github.com:22/oahcom/repo-a.git", "https://github.com:443/oahcom/repo-a.git"):
        assert psh._is_valid_wal_repo_field(ok_wal_repo) is True, ok_wal_repo

    # Verify WAL repo cannot trigger local dir path even when a real relative directory exists
    real_local = tmp_path / "sub" / "local.git"
    real_local.mkdir(parents=True)
    monkeypatch.chdir(tmp_path)
    seen_origins: list[str] = []

    def _rec_remote(args: list[str], cwd: str) -> str:
        if args and args[0] == "ls-remote":
            proc = subprocess.run(["git", "remote", "get-url", "origin"], cwd=cwd, capture_output=True, text=True, check=True)
            seen_origins.append(proc.stdout.strip())
        return ""

    ok_ep, det_ep = psh._delete_remote_branch_ephemeral(
        "sub/local.git", "release-staging/x", "a" * 40,
        git_remote_fn=_rec_remote, allow_local_dir=False,
    )
    assert ok_ep is True and det_ep == "already_absent"
    assert seen_origins == ["https://github.com/sub/local.git.git"]

    # R3 F-02 & R1 F-05: credentialed / explicit-port / git@:/ origin URLs normalize consistently; _should_skip_wal_entry normalizes
    for url in (
        "https://x-access-token:ghs_secret@github.com/oahcom/repo-a.git",
        "https://github.com:443/oahcom/repo-a.git",
        "ssh://git@github.com:22/oahcom/repo-a.git",
        "git@github.com:oahcom/repo-a.git",
        "git@github.com:/oahcom/repo-a.git",
    ):
        assert psh._normalize_repo_identity(url) == "oahcom/repo-a", url
    assert psh._normalize_repo_identity("http://github.com/oahcom/repo-a.git") == ""
    assert psh._normalize_repo_identity("ftp://github.com/oahcom/repo-a.git") == ""
    assert psh._normalize_repo_identity("https://github.com:9999/oahcom/repo-a.git") == ""
    assert psh._normalize_repo_identity("git@github.com:oahcom/repo-a.git//") == ""
    assert psh._normalize_repo_identity("git@github.com://oahcom/repo-a.git") == ""
    assert psh._should_skip_wal_entry({"repo": "https://github.com/oahcom/repo-a.git", "pid": 0}, "oahcom/repo-a") is False
    assert psh._should_skip_wal_entry({"repo": "https://github.com/oahcom/repo-b.git", "pid": 0}, "oahcom/repo-a") is True

    # R3 F-03: real POSIX symlink (leaf + intermediate dir) and FIFO rejected on non-Windows
    if os.name != "nt":
        outside = tmp_path / "outside.json"
        outside.write_text('{"inventories":[{"effective_until":null,"contexts":["weak"]}]}', encoding="utf-8")
        w_leaf = tmp_path / "w_leaf"
        (w_leaf / "config").mkdir(parents=True)
        (w_leaf / "config" / "custom-checks.json").symlink_to(outside)
        with pytest.raises(rp.RepoProfileError, match="symlink rejected"):
            rp2._read_worktree_checks_nofollow(w_leaf, "config/custom-checks.json", "t")
        w_dir = tmp_path / "w_dir"
        w_dir.mkdir()
        ext_dir = tmp_path / "ext_dir"
        ext_dir.mkdir()
        (ext_dir / "custom-checks.json").write_text("{}", encoding="utf-8")
        (w_dir / "config").symlink_to(ext_dir)
        with pytest.raises(rp.RepoProfileError, match="symlink rejected"):
            rp2._read_worktree_checks_nofollow(w_dir, "config/custom-checks.json", "t")
        w_fifo = tmp_path / "w_fifo"
        (w_fifo / "config").mkdir(parents=True)
        os.mkfifo(w_fifo / "config" / "custom-checks.json")
        with pytest.raises(rp.RepoProfileError, match="unsafe worktree"):
            rp2._read_worktree_checks_nofollow(w_fifo, "config/custom-checks.json", "t")


def test_pr1a2b_stages_phase2_and_promotion_split_default_branch(tmp_path: Path) -> None:
    import contextlib
    from datetime import date, datetime
    from scripts.ci import release_train_phase2 as rtp2
    from scripts.ci import release_train_promotion_split as rtps
    from scripts.ci import release_train_stages as rt_stages

    # Stages: prepare_staging_workspace clones & protects custom default_branch
    d = _v2_profile_dict(tmp_path, repo="oahcom/stage-v2")
    d["default_branch"] = "release/v2"
    d["merge_strategy"] = {"mode": "daily_batch_ff", "target_branch_pattern": "^release/", "max_diff_bytes": 28672, "max_commits_per_batch": 1, "require_linked_issue": True}
    prof = rp.validate_repo_profile_dict(d, source="stage-v2")
    gh_calls: list[tuple[str, object]] = []

    class _GH:
        def _git_remote(self, args, cwd=None):
            gh_calls.append(("git_remote", list(args)))
            return ""
        def _run(self, args, cwd=None):
            gh_calls.append(("run", list(args)))
            return "a" * 40
        def reconcile_main_protection(self, req, *, locked=True, branch="main"):
            gh_calls.append(("protect", (tuple(req), locked, branch)))

    rt_stub = type("RT", (), {"load_required_checks": lambda p, *, profile=None, default_branch="main": ("v2-ci",), "datetime": datetime, "CST": None})
    ug = rt_stages.BranchUnlockGuard(_GH(), tmp_path / "l", "release/2026-12-27", date(2026, 12, 27), False, rt_stub, profile=prof, default_branch="release/v2")
    pf = type("PF", (), {"gh": _GH(), "config": type("C", (), {"repo": "oahcom/stage-v2"})(), "today_branch": "release/2026-12-27"})()
    with contextlib.ExitStack() as sg:
        rt_stages.prepare_staging_workspace(pf, tmpdir=str(tmp_path), unlock_guard=ug, staging_guard=sg, rt=rt_stub)
    assert ("git_remote", ["clone", "--no-tags", "--single-branch", "--branch", "release/v2", "https://github.com/oahcom/stage-v2.git", str(tmp_path)]) in gh_calls
    assert ("protect", (("v2-ci",), True, "release/v2")) in gh_calls

    # Phase 2: resolve_target_release_branch passes custom default_branch to compare_branches
    seen_cmp: list[tuple[str, str]] = []
    cmp_gh = type("CGH", (), {
        "branch_exists": lambda self, br: br == "release/2026-12-26",
        "compare_branches": lambda self, a, b: (seen_cmp.append((a, b)) or {"ahead_by": 1}),
    })()
    from datetime import timezone, timedelta
    sel = rtp2.resolve_target_release_branch(cmp_gh, now=datetime(2026, 12, 27, 10, tzinfo=timezone(timedelta(hours=8))), default_branch="release/v2")
    assert sel.today_branch == "release/2026-12-26" and seen_cmp == [("release/v2", "release/2026-12-26")]

    # Promotion split: _guard_origin_main_unchanged fetches explicit custom refspec
    drift_calls: list[list[str]] = []
    d_gh = type("DGH", (), {
        "_git_remote": lambda self, args, cwd=None: (drift_calls.append(list(args)) or ""),
        "_run": lambda self, args, cwd=None: "b" * 40,
    })()
    with pytest.raises(rtps.BaselineDriftError, match="origin/release/v2 moved"):
        rtps._guard_origin_main_unchanged(d_gh, str(tmp_path), "a" * 40, "pre", "suf", default_branch="release/v2")
    assert drift_calls == [["fetch", "origin", "+refs/heads/release/v2:refs/remotes/origin/release/v2"]]

    # Invalid branch rejected across Phase 2 & promotion split & stages
    with pytest.raises(ValueError):
        rtp2.resolve_target_release_branch(cmp_gh, default_branch="HEAD")
    with pytest.raises(ValueError):
        rtps._guard_origin_main_unchanged(d_gh, str(tmp_path), "a" * 40, "pre", "suf", default_branch="main~1")
    with pytest.raises(ValueError):
        rt_stages.BranchUnlockGuard(_GH(), tmp_path / "l", "release/2026-12-27", date(2026, 12, 27), False, rt_stub, default_branch="-bad")
    # F-06: _bind_default_branch overrides duplicate default_branch kwarg cleanly
    assert rtps._bind_default_branch(lambda default_branch="x": default_branch, "release/v2")(default_branch="release/v2") == "release/v2"


def test_pr507_r1_non_main_phase2_toctou_recover_converge_and_dispatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import contextlib
    from datetime import date, datetime, timezone, timedelta
    from scripts.ci import _pr_owner_gate_dispatch as pogd
    from scripts.ci import release_train_phase2 as rtp2
    from scripts.ci import release_train_stages as rt_stages

    m, t = "1" * 40, "2" * 40
    now = datetime(2026, 12, 27, 10, tzinfo=timezone(timedelta(hours=8)))
    unlocks: list[tuple[str, bool]] = []
    pushes: list[list[str]] = []
    fetches: list[list[str]] = []

    class _P2GH:
        def _git_remote(self, args, cwd=None):
            a = list(args)
            if a[:1] == ["fetch"]: fetches.append(a)
            elif a[:1] == ["push"]: pushes.append(a)
            return ""
        def _run(self, args, cwd=None):
            return (m if "origin/release/v2" in " ".join(args) or args[-1] == "FETCH_HEAD" else t) + "\n"
        @contextlib.contextmanager
        def brief_unlock(self, br, *, allow_force_push=False):
            unlocks.append((br, allow_force_push))
            yield
        def ensure_branch(self, _b, _s): return False
        def reconcile_integration_release_protection(self, *_a, **_k): pass
        def create_github_release(self, tag, _s, _n): return tag

    # 1) execute_phase2_promotion_with_toctou -> run_phase2_promotion forwards default_branch
    import os
    if not hasattr(os, "fchmod"):
        monkeypatch.setattr(rtp2, "_ref_update_lock_ctx", lambda _lp: contextlib.nullcontext())
    monkeypatch.setattr(rtp2.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess([], 1, "", ""))
    monkeypatch.setattr(rtp2, "_verify_today_snapshot_before_main_push", lambda *a, **k: None)
    monkeypatch.setattr(rtp2, "_sync_today_branch_after_main_push", lambda *a, **k: True)
    dec = type("Dec", (), {"approved": True, "approvals": []})()
    rtl.execute_phase2_promotion_with_toctou(
        _P2GH(), "oahcom/v2", str(tmp_path), tmp_path / "p2.lock", tag_base="v2026.12.27",
        today_branch="release/2026-12-27", next_branch="release/2026-12-28", main_sha=m, last_good_sha=t,
        accepted=[], ejected=[], skipped=[], approval_decision=dec, active_required=("ci",),
        on_promotion_started=lambda: None, run_phase2_promotion_fn=rtp2.run_phase2_promotion,
        write_tx_checkpoint_fn=lambda *_a: None, clear_tx_checkpoint_fn=lambda *_a: None,
        default_branch="release/v2",
    )
    assert ("release/v2", False) in unlocks
    assert ["push", "origin", f"{t}:refs/heads/release/v2"] in pushes
    assert not any(br == "main" for br, _ in unlocks)

    # 2) recover_phase2_checkpoint forwards default_branch
    unlocks.clear(); pushes.clear()
    tx = {"repo": "oahcom/v2", "today_branch": "release/2026-12-27", "next_branch": "", "tag_base": "v2026.12.27", "main_before": m, "target_sha": t, "release_notes": "n", "completed_stages": []}
    seen_rec_checks: list[tuple[Path, str]] = []
    def _rec_checks(rr: Path, *, default_branch: str = "main") -> tuple[str, ...]:
        seen_rec_checks.append((rr, default_branch))
        return ("ci",)
    rtl.recover_phase2_checkpoint(
        _P2GH(), "oahcom/v2", tx, tmp_path / "rec.lock", type("S", (), {"mark_finished": lambda *a, **k: None})(),
        load_required_checks_fn=_rec_checks, run_phase2_promotion_fn=rtp2.run_phase2_promotion,
        write_tx_checkpoint_fn=lambda *_a: None, clear_tx_checkpoint_fn=lambda *_a: None, default_branch="release/v2",
    )
    assert len(seen_rec_checks) == 1 and seen_rec_checks[0][1] == "release/v2"
    assert ("release/v2", False) in unlocks and ["push", "origin", f"{t}:refs/heads/release/v2"] in pushes

    # 3) stage_promotion_and_rotation threads PreflightContext.default_branch
    seen_exec: dict[str, object] = {}
    rt_p = type("RTP", (), {
        "format_release_notes": lambda **k: "", "run_phase2_promotion": rtp2.run_phase2_promotion,
        "retarget_open_prs": lambda *a, **k: None, "_write_tx_checkpoint": lambda *_a: None, "_clear_tx_checkpoint": lambda *_a: None,
        "execute_phase2_promotion_with_toctou": lambda *a, **k: (seen_exec.update(k) or "v1"),
    })()
    pf = rt_stages.PreflightContext(
        rt_stages.TrainRunConfig("oahcom/v2", False, tmp_path / "s.lock", 60, 1, False, None, None, None, 1),
        _P2GH(), type("BS", (), {"selection_status": "today_branch"})(), date(2026, 12, 27), now,
        "release/2026-12-27", "release/2026-12-28", "v2026.12.27", True, None, None, (), (), "release/v2",
    )
    rt_stages.stage_promotion_and_rotation(
        pf, rt_stages.IntegrationAuditContext(str(tmp_path), m, m, "staging", ("ci",), (), False, {}),
        rt_stages.ApprovalStageResult(t, (), dec, (), (), "A", False, None),
        on_promotion_started=lambda: None, ejected=[], rt=rt_p,
    )
    assert seen_exec.get("default_branch") == "release/v2"

    # 4) converge_diverged_today_branch fetches custom default_branch & today_branch refspecs
    fetches.clear()
    monkeypatch.setattr(rtp2.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess([], 0, "", ""))
    assert rtp2.converge_diverged_today_branch(_P2GH(), str(tmp_path), "release/2026-12-27", m, default_branch="release/v2") is False
    assert ["fetch", "origin", "+refs/heads/release/v2:refs/remotes/origin/release/v2"] in fetches
    assert ["fetch", "origin", "+refs/heads/release/2026-12-27:refs/remotes/origin/release/2026-12-27"] in fetches

    # 5) _pr_owner_gate_dispatch fetches custom default_branch refspec & verifies origin/release/v2^{commit}
    d_prof = _v2_profile_dict(tmp_path, repo="oahcom/disp-v2")
    d_prof["default_branch"] = "release/v2"
    d_prof["merge_strategy"] = {"mode": "daily_batch_ff", "target_branch_pattern": "^release/", "max_diff_bytes": 28672, "max_commits_per_batch": 1, "require_linked_issue": True}
    prof = rp.validate_repo_profile_dict(d_prof, source="disp-v2")
    monkeypatch.setattr(rtl, "resolve_optional_repo_profile", lambda _r: prof)
    disp_cmds: list[list[str]] = []
    class _Stop(Exception): pass
    def _fake_sub(cmd, **_k):
        disp_cmds.append(list(cmd))
        if "rev-parse" in cmd:
            raise _Stop()
        return subprocess.CompletedProcess(cmd, 0, "", "")
    fake_sub_mod = type("Sub", (), {"run": _fake_sub, "CompletedProcess": subprocess.CompletedProcess, "TimeoutExpired": subprocess.TimeoutExpired})
    monkeypatch.setattr(pogd, "subprocess", fake_sub_mod)
    monkeypatch.setattr(pogd, "_facade_attr", lambda name, default: fake_sub_mod if name == "subprocess" else default)
    monkeypatch.setattr(pogd, "managed_repo_lock", lambda *_a, **_k: contextlib.nullcontext())
    with pytest.raises(_Stop):
        pogd._default_run_owner_review(
            "oahcom/disp-v2", {"number": 7, "baseRefOid": m, "headRefOid": t},
            eval_cmd="echo", repo_root=tmp_path,
        )
    assert any("+refs/heads/release/v2:refs/remotes/origin/release/v2" in c for c in disp_cmds)
    assert any("origin/release/v2^{commit}" in c for c in disp_cmds)

    # 6) promote_decoupled_batch forwards default_branch via _bind_default_branch
    from scripts.ci import release_train_promotion_split as rtps
    seen_p2_br: list[str] = []
    cand = rtps.PromotionCandidate(sha=t, pr_number=7, head_sha=t)
    monkeypatch.setattr(rtps, "_resolve_today_exclude_refs", lambda *_a: ((), m))
    monkeypatch.setattr(rtps, "collect_promoted_patch_ids", lambda *_a, **_k: set())
    monkeypatch.setattr(rtps, "filter_idempotent_candidates", lambda cands, *_a, **_k: ([cand], [], []))
    monkeypatch.setattr(rtps, "verify_candidate_evidence", lambda cands, *_a, **_k: ([cand], []))
    monkeypatch.setattr(rtps, "isolate_and_build_promotion_head", lambda *_a, **_k: (t, [cand], []))
    monkeypatch.setattr(rtps, "_run_owner_approval_isolation_loop", lambda *a, **k: (None, t, [cand], [7], {}, False))
    monkeypatch.setattr(rtps, "execute_phase2_split_promotion", lambda *_a, **k: (k["run_phase2_promotion_fn"]() or "ok"))
    class _PBGH:
        def _git_remote(self, args, cwd=None): fetches.append(list(args)); return ""
        def _run(self, args, cwd=None): return m + "\n"
    fetches.clear()
    res_pb = rtps.promote_decoupled_batch(
        _PBGH(), repo="oahcom/v2", repo_dir=str(tmp_path), today_branch="release/2026-12-27", tag_base="v1",
        candidates=[cand], lock_path=tmp_path / "pb.lock", required_checks=("ci",),
        review_verifier=lambda *_a: (True, "ok"), verify_candidate_ci=lambda *_a: (True, []),
        owner_approval_callback=lambda *_a: (t, dec, [7]),
        run_phase2_promotion_fn=lambda *, default_branch="main": seen_p2_br.append(default_branch),
        write_tx_checkpoint=lambda *_a: None, clear_tx_checkpoint=lambda *_a: None,
        default_branch="release/v2",
    )
    assert res_pb == "ok" and seen_p2_br == ["release/v2"]
    assert ["fetch", "origin", "+refs/heads/release/v2:refs/remotes/origin/release/v2"] in fetches


def test_pr507_r2_f01_f03_promotion_entry_varkw_fail_closed_and_branch_guard(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone
    from unittest.mock import Mock
    from scripts.ci import release_train_promotion_entry as pe
    from scripts.ci import release_train_stages as rt_stages
    CST = timezone(timedelta(hours=8))

    assert not hasattr(rt_stages.BranchUnlockGuard, "branch_kwargs")
    seen_kw: dict[str, object] = {}

    class _FakeSplit:
        accepted_prs = [1]
        ejected = []
        skipped_idempotent_prs = []
        today_branch_converged = True
        owner_rejection_metadata = {}
        promoted = False
        promoted_main = None
        release_tag = None

    def _promote_varkw(_gh, **kwargs):
        seen_kw.update(kwargs)
        return _FakeSplit()

    def _promote_no_br(
        _gh, *, repo, repo_dir, lock_path, today_branch, tag_base, expected_main_sha,
        accepted_prs, candidate_prs, required_checks, review_verifier, session_verifier,
        batch_size, timeout_per_pr, now, wait_for_checks, on_promotion_started,
        write_tx_checkpoint, clear_tx_checkpoint, run_phase2_promotion,
        owner_approval_callback, partial_batch, integrated_pr_numbers,
        integrated_commit_shas, preverified_ci_shas,
    ):
        return _FakeSplit()

    base_kw = dict(
        gh=Mock(), repo="oahcom/v2", repo_dir=str(tmp_path), lock_path=tmp_path / "l",
        main_sha="a" * 40, last_good_sha="a" * 40, today_branch="release/2026-12-27", staging_branch="release-staging/x",
        tag_base="v1", integrated_prs=[], surviving_prs=[], active_required=("ci",),
        timeout_per_pr=60, batch_size=1, target_now=datetime.now(CST),
        chatgpt_eval_cmd=None, approval_issue=None, session_db=None,
        verify_review_evidence_fn=lambda *a, **k: (True, "ok"), session_verifier=None,
        verify_owner_session_fn=None, wait_for_checks_fn=lambda *a, **k: None,
        push_staging_fn=lambda *a, **k: None, on_promotion_started=lambda: None,
        write_tx_checkpoint_fn=lambda *a: None, clear_tx_checkpoint_fn=lambda *a: None,
        run_phase2_promotion_fn=lambda *a, **k: "v1", run_owner_approval_gate_fn=lambda *a, **k: None,
        ejected=[], partial_batch=False, integrated_commit_shas={}, preverified_ci_shas={},
    )
    pe.run_decoupled_promotion_with_owner_gate(
        **base_kw, promote_fn=_promote_varkw, convergence_ref_override="ref/x", default_branch="release/v2",
    )
    assert seen_kw["default_branch"] == "release/v2" and seen_kw["convergence_ref_override"] == "ref/x"
    with pytest.raises(RuntimeError, match="does not support non-main default_branch"):
        pe.run_decoupled_promotion_with_owner_gate(**base_kw, promote_fn=_promote_no_br, default_branch="release/v2")
    # F-03: Mock unlock_guard works safely in branch_name_of & prepare_staging_workspace
    mock_ug = Mock()
    assert rt_stages.branch_name_of(mock_ug) == "main"

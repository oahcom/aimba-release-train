"""Unit tests for Fail-Closed multi-repo profile loader and checked-in profiles."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

import pytest

from repo_profile import (
    DEFAULT_REPO_PROFILES_DIR,
    RepoProfileError,
    get_repo_profile,
    list_enabled_profiles,
    list_watchdog_profiles,
    load_all_repo_profiles,
    load_repo_profile,
    validate_repo_profile_dict,
)


def _sample(repo: str = "oahcom/example-repo", *, enabled: bool = True) -> dict[str, Any]:
    raw = json.loads((DEFAULT_REPO_PROFILES_DIR / "oahcom__chatgpt-session-ops.json").read_text(encoding="utf-8"))
    slug = repo.replace("/", "__")
    raw["repo"] = repo
    raw["enabled"] = enabled
    raw["state_isolation"] = {
        "lock_file": f"/var/lib/aimba-release-train/release-train-{slug}.lock",
        "status_file": f"/var/lib/aimba-release-train/status-{slug}.json",
        "attempt_state_file": f"/var/lib/aimba-release-train/attempts-{slug}.json",
    }
    raw["post_merge_deploy"]["circuit_breaker_path"] = f"/var/lib/aimba-release-train/circuit-open-{slug}.json"
    return raw


def _write(path: Path, payload: dict[str, Any]) -> Path:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def test_load_checked_in_profiles_and_selectors() -> None:
    v1_repos = {
        "oahcom/AiMemoryBrainArchitecture",
        "oahcom/chatgpt-session-ops",
        "oahcom/aimba-release-train",
    }
    all_repos = v1_repos | {
        "oahcom/AiMemoryBrain",
        "oahcom/ai-memory-adapter",
        "oahcom/vm43-ops",
        "oahcom/auto-swicth-ip",
        "oahcom/9router",
        "oahcom/mc-decision-knowledge",
        "oahcom/opencode-supervisor",
    }
    loaded = load_all_repo_profiles(DEFAULT_REPO_PROFILES_DIR)
    assert {p.repo for p in loaded} == all_repos

    watchdog = list_watchdog_profiles(DEFAULT_REPO_PROFILES_DIR)
    assert {p.repo for p in watchdog} == v1_repos
    assert all(p.branch_protection.lock_main for p in watchdog)

    enabled = list_enabled_profiles(DEFAULT_REPO_PROFILES_DIR)
    assert {p.repo for p in enabled} == {
        "oahcom/AiMemoryBrainArchitecture",
        "oahcom/chatgpt-session-ops",
        "oahcom/mc-decision-knowledge",
        "oahcom/ai-memory-adapter",
    }

    vm43 = get_repo_profile("oahcom/vm43-ops")
    assert vm43.schema_version == 2
    assert vm43.enabled is False
    assert vm43.branch_protection.lock_main is False
    assert vm43.branch_protection.watchdog_enabled is False
    assert vm43.v2_ext is not None
    assert vm43.v2_ext.pre_review_only is True
    assert vm43.v2_ext.github_auth_mode == "readonly_comment_only"
    assert vm43.v2_ext.governance_flags.auto_squash_merge is False

    amba = get_repo_profile("oahcom/AiMemoryBrainArchitecture")
    assert amba.enabled and amba.merge_strategy.mode == "daily_batch_ff"
    assert amba.merge_strategy.target_branch_pattern == r"^release/\d{4}-\d{2}-\d{2}$"
    assert amba.merge_strategy.max_commits_per_batch == 50
    assert amba.review_gate.provider == "owner_gate_and_review_evidence"
    assert amba.branch_protection.reconcile_daily_release_branches is True
    assert amba.post_merge_deploy.deploy_service is None
    assert amba.state_isolation.attempt_state_file == "/var/lib/aimba-release-train/pr_owner_gate_attempts.json"
    assert amba.hotfix_priority.enabled and amba.hotfix_priority.label == "priority:p0-hotfix" and amba.hotfix_priority.trusted_only

    cso = get_repo_profile("oahcom/chatgpt-session-ops")
    assert cso.enabled and cso.merge_strategy.mode == "single_pr_squash"
    assert cso.merge_strategy.max_diff_bytes == 28672 and cso.merge_strategy.max_commits_per_batch == 1
    assert cso.review_gate.provider == "gemini_receipts"
    assert cso.review_gate.clean_review_rounds == 2 and cso.review_gate.reviews_per_round == 2
    assert cso.review_gate.gemini_hmac_key_path == "/etc/aimba/gemini-receipt-hmac.key"
    assert cso.review_gate.baseline_mode == "repo_baseline"
    assert cso.required_ci.source == "inline_checks" and len(cso.required_ci.checks) == 9
    assert all(c.app_id == 15368 for c in cso.required_ci.checks)
    assert cso.branch_protection.strict_status_checks is False
    assert cso.post_merge_deploy.deploy_service == "so-mcp"
    assert cso.post_merge_deploy.circuit_breaker_path == "/var/lib/aimba-release-train/circuit-open-oahcom_2fchatgpt-session-ops.json"

    art = get_repo_profile("oahcom/aimba-release-train")
    assert art.enabled is False and art.branch_protection.lock_main and art.branch_protection.watchdog_enabled
    assert art.branch_protection.strict_status_checks and art.branch_protection.required_linear_history
    assert art.required_ci.source == "inline_checks"
    assert [(c.context, c.app_id) for c in art.required_ci.checks] == [("pytest", 15368)]
    assert art.post_merge_deploy.deploy_service is None


@pytest.mark.parametrize(
    ("mutator", "pattern"),
    [
        (lambda d: d.__setitem__("unknown_field", True), "unknown properties"),
        (lambda d: d["hotfix_priority"].__setitem__("extra", 1), "unknown properties"),
        (lambda d: d.pop("state_isolation"), "missing required properties"),
        (lambda d: d["branch_protection"].pop("watchdog_enabled"), "missing required properties"),
        (lambda d: d.__setitem__("schema_version", 2), "schema_version"),
        (lambda d: d.__setitem__("schema_version", True), "expected integer"),
        (lambda d: d["merge_strategy"].__setitem__("mode", "rebase_merge"), "invalid value"),
        (lambda d: d["review_gate"].__setitem__("provider", "manual"), "invalid value"),
        (lambda d: d["required_ci"].__setitem__("source", "github_api"), "invalid value"),
    ],
)
def test_schema_fail_closed_rejections(mutator: Any, pattern: str) -> None:
    payload = _sample()
    mutator(payload)
    with pytest.raises(RepoProfileError, match=pattern):
        validate_repo_profile_dict(payload)


def test_forbids_vm43_ops_enabled_true() -> None:
    for repo in ("oahcom/vm43-ops", "OAHCOM/VM43-OPS"):
        with pytest.raises(RepoProfileError, match="security invariant violation"):
            validate_repo_profile_dict(_sample(repo=repo, enabled=True))
        with pytest.raises(RepoProfileError, match="watchdog_enabled=true"):
            validate_repo_profile_dict(_sample(repo=repo, enabled=False))
    disabled = _sample(repo="oahcom/vm43-ops", enabled=False)
    disabled["branch_protection"]["watchdog_enabled"] = False
    prof = validate_repo_profile_dict(disabled)
    assert prof.enabled is False and prof.branch_protection.watchdog_enabled is False


def test_rejects_symlink_file_and_directory(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    real_file = _write(real_dir / "repo.json", _sample())
    sym_file = real_dir / "link.json"
    sym_file.symlink_to(real_file)

    with pytest.raises(RepoProfileError, match="symlink rejected"):
        load_repo_profile(sym_file)
    with pytest.raises(RepoProfileError, match="symlink rejected"):
        load_all_repo_profiles(real_dir)

    sym_dir = tmp_path / "dir_link"
    sym_dir.symlink_to(real_dir)
    with pytest.raises(RepoProfileError, match="symlink rejected"):
        load_all_repo_profiles(sym_dir)


def test_rejects_duplicate_repo_and_state_collisions(tmp_path: Path) -> None:
    p1 = _sample("oahcom/repo-a", enabled=True)
    p2 = _sample("oahcom/repo-b", enabled=True)

    for field in ("lock_file", "status_file", "attempt_state_file"):
        d = tmp_path / f"dup_{field}"
        d.mkdir()
        colliding = copy.deepcopy(p2)
        colliding["state_isolation"][field] = p1["state_isolation"][field]
        _write(d / "a.json", p1)
        _write(d / "b.json", colliding)
        with pytest.raises(RepoProfileError, match=f"state_isolation.{field} collision"):
            load_all_repo_profiles(d)

    d_repo = tmp_path / "dup_repo"
    d_repo.mkdir()
    _write(d_repo / "a.json", p1)
    _write(d_repo / "b.json", _sample("OAHCOM/Repo-A", enabled=False))
    with pytest.raises(RepoProfileError, match="duplicate repo profile"):
        load_all_repo_profiles(d_repo)


def test_rejects_watchdog_state_collision_and_empty_inline_checks(tmp_path: Path) -> None:
    p1, p2 = _sample("oahcom/repo-a", enabled=True), _sample("oahcom/repo-b", enabled=False)
    p2["branch_protection"]["watchdog_enabled"], p2["state_isolation"]["lock_file"] = True, p1["state_isolation"]["lock_file"]
    d = tmp_path / "w"; d.mkdir(); _write(d / "a.json", p1); _write(d / "b.json", p2)
    with pytest.raises(RepoProfileError, match="state_isolation.lock_file collision"): load_all_repo_profiles(d)
    for en, lm in ((True, False), (False, True)):
        b = _sample("oahcom/repo-e", enabled=en); b["branch_protection"]["lock_main"], b["required_ci"]["checks"] = lm, []
        with pytest.raises(RepoProfileError, match="required_ci.checks"): validate_repo_profile_dict(b)
    ok = _sample("oahcom/repo-off", enabled=False); ok["branch_protection"]["lock_main"], ok["required_ci"]["checks"] = False, []
    assert validate_repo_profile_dict(ok).required_ci.checks == ()


@pytest.mark.parametrize(
    ("mutator", "pattern"),
    [
        (lambda d: d["review_gate"].__setitem__("provider", "owner_gate_and_review_evidence"), "provider='gemini_receipts'"),
        (lambda d: d["review_gate"].__setitem__("clean_review_rounds", 0), "clean_review_rounds >= 1"),
        (lambda d: d["review_gate"].__setitem__("reviews_per_round", 0), "reviews_per_round >= 1"),
        (lambda d: d["review_gate"].__setitem__("require_review_evidence", False), "require_review_evidence=true"),
        (lambda d: d["merge_strategy"].__setitem__("require_linked_issue", True), "require_linked_issue=true"),
    ],
)
def test_single_pr_squash_fail_closed_schema_invariants(mutator: Any, pattern: str) -> None:
    payload = _sample("oahcom/squash-fail-closed", enabled=True)
    mutator(payload)
    with pytest.raises(RepoProfileError, match=pattern):
        validate_repo_profile_dict(payload)


@pytest.mark.parametrize("bad_repo", ["../evil", "./evil", "oahcom/..", "oahcom/.", "../..", "./."])
def test_rejects_dot_and_dotdot_repo_segments(bad_repo: str) -> None:
    with pytest.raises(RepoProfileError, match="invalid owner/repo format"):
        validate_repo_profile_dict(_sample(bad_repo))


def test_allows_dot_prefixed_valid_repo_names() -> None:
    for good_repo in ("oahcom/.github", "oahcom/foo.bar"):
        prof = validate_repo_profile_dict(_sample(good_repo))
        assert prof.repo == good_repo


@pytest.mark.parametrize(
    ("section", "field", "bad_val"),
    [
        ("review_gate", "owners_config_path", ""),
        ("review_gate", "owners_config_path", "   "),
        ("review_gate", "eval_provider", "  "),
        ("review_gate", "gemini_hmac_key_path", "\t "),
        ("post_merge_deploy", "deploy_service", "   "),
        ("post_merge_deploy", "circuit_breaker_path", " "),
    ],
)
def test_opt_str_rejects_whitespace_only(section: str, field: str, bad_val: str) -> None:
    payload = _sample()
    payload[section][field] = bad_val
    with pytest.raises(RepoProfileError, match="expected non-empty string"):
        validate_repo_profile_dict(payload)


def test_post_merge_deploy_circuit_breaker_validation_and_uniqueness(tmp_path: Path) -> None:
    p_missing = _sample("oahcom/repo-missing-cb")
    p_missing["post_merge_deploy"]["circuit_breaker_path"] = None
    with pytest.raises(RepoProfileError, match="required when deploy_service is set"):
        validate_repo_profile_dict(p_missing)

    for bad_cb in ("relative/cb.json", "-leading-dash.json", "/../" if False else "./cb.json"):
        p_bad = _sample("oahcom/repo-bad-cb")
        p_bad["post_merge_deploy"]["circuit_breaker_path"] = bad_cb
        with pytest.raises(RepoProfileError, match="absolute path"):
            validate_repo_profile_dict(p_bad)

    p1 = _sample("oahcom/repo-cb-a", enabled=True)
    p2 = _sample("oahcom/repo-cb-b", enabled=False)
    p2["post_merge_deploy"]["circuit_breaker_path"] = p1["post_merge_deploy"]["circuit_breaker_path"]
    d = tmp_path / "cb_dup"
    d.mkdir()
    _write(d / "a.json", p1)
    _write(d / "b.json", p2)
    with pytest.raises(RepoProfileError, match="circuit_breaker_path collision"):
        load_all_repo_profiles(d)


def test_load_repo_profile_rejects_oversized_file(tmp_path: Path) -> None:
    big = tmp_path / "oversized.json"
    big.write_text('{"pad": "' + ("x" * (256 * 1024 + 32)) + '"}', encoding="utf-8")
    with pytest.raises(RepoProfileError, match="exceeds"):
        load_repo_profile(big)


@pytest.mark.parametrize("bad_svc", ["-foo", "--flag", "../bad", "a b", "foo/bar", ".hidden"])
def test_rejects_invalid_deploy_service(bad_svc: str) -> None:
    payload = _sample("oahcom/repo-bad-svc")
    payload["post_merge_deploy"]["deploy_service"] = bad_svc
    with pytest.raises(RepoProfileError, match="invalid service name"):
        validate_repo_profile_dict(payload)


@pytest.mark.parametrize("good_svc", ["so-mcp", "foo@bar.service", "svc_1.0"])
def test_allows_valid_deploy_service(good_svc: str) -> None:
    payload = _sample("oahcom/repo-good-svc")
    payload["post_merge_deploy"]["deploy_service"] = good_svc
    prof = validate_repo_profile_dict(payload)
    assert prof.post_merge_deploy.deploy_service == good_svc


@pytest.mark.parametrize("field", ["lock_file", "status_file", "attempt_state_file"])
@pytest.mark.parametrize("bad_path", ["relative/file.json", "./state.lock", "-leading-dash.lock"])
def test_rejects_invalid_state_isolation_paths(field: str, bad_path: str) -> None:
    payload = _sample("oahcom/repo-bad-state")
    payload["state_isolation"][field] = bad_path
    with pytest.raises(RepoProfileError, match="absolute path"):
        validate_repo_profile_dict(payload)


def test_allow_chatgpt_fallback_defaults_false_and_enforces_eval_provider() -> None:
    base = _sample("oahcom/repo-fallback-default", enabled=True)
    prof_default = validate_repo_profile_dict(base)
    assert prof_default.review_gate.allow_chatgpt_fallback is False

    bad_type = _sample("oahcom/repo-fallback-type", enabled=True)
    bad_type["review_gate"]["allow_chatgpt_fallback"] = "true"
    with pytest.raises(RepoProfileError, match="expected boolean"):
        validate_repo_profile_dict(bad_type)

    bad_ep = _sample("oahcom/repo-fallback-bad-ep", enabled=True)
    bad_ep["review_gate"]["allow_chatgpt_fallback"] = True
    bad_ep["review_gate"]["eval_provider"] = "gemini_receipts"
    with pytest.raises(RepoProfileError, match="eval_provider='gemini_with_chatgpt_fallback'"):
        validate_repo_profile_dict(bad_ep)

    ok = _sample("oahcom/repo-fallback-ok", enabled=True)
    ok["review_gate"]["allow_chatgpt_fallback"] = True
    ok["review_gate"]["eval_provider"] = "gemini_with_chatgpt_fallback"
    prof_ok = validate_repo_profile_dict(ok)
    assert prof_ok.review_gate.allow_chatgpt_fallback is True
    assert prof_ok.review_gate.eval_provider == "gemini_with_chatgpt_fallback"


def _sample_sync_compliance() -> dict[str, object]:
    return {
        "enabled": True,
        "zero_diff_audit_files": [
            {
                "path_template": "14-ai-development/reports/main-sync-{main_short}-to-{release_slug}.md",
                "allowed_path_prefix": "14-ai-development/reports/main-sync-",
            },
            {
                "path_template": "docs/en/14-ai-development/reports/main-sync-{main_short}-to-{release_slug}.md",
                "allowed_path_prefix": "docs/en/14-ai-development/reports/main-sync-",
            },
            {
                "path_template": "docs/zh-CN/14-ai-development/reports/main-sync-{main_short}-to-{release_slug}.md",
                "allowed_path_prefix": "docs/zh-CN/14-ai-development/reports/main-sync-",
            },
        ],
    }


def test_amba_profile_loads_sync_pr_compliance_audit_path_whitelist() -> None:
    import repo_profile as rp

    prof = rp.get_repo_profile("oahcom/AiMemoryBrainArchitecture")
    comp = prof.sync_pr_compliance
    assert comp is not None
    assert comp.enabled is True
    assert len(comp.zero_diff_audit_files) == 3

    paths = [
        "14-ai-development/reports/main-sync-b6790cd40106-to-release-2026-12-26.md",
        "docs/en/14-ai-development/reports/main-sync-b6790cd40106-to-release-2026-12-26.md",
        "docs/zh-CN/14-ai-development/reports/main-sync-b6790cd40106-to-release-2026-12-26.md",
    ]
    assert rp.matches_compliance_audit_paths(paths, comp) is True
    assert rp.matches_compliance_audit_paths([*paths, "crates/foo.rs"], comp) is False
    assert rp.matches_compliance_audit_paths(["../14-ai-development/reports/main-sync-b6790cd40106-to-release-2026-12-26.md"], comp) is False
    assert rp.matches_compliance_audit_paths([], comp) is True


def test_sync_pr_compliance_rejects_unsafe_paths() -> None:
    bad_prefix = _sample("oahcom/repo-bad-prefix")
    bad_prefix["sync_pr_compliance"] = _sample_sync_compliance()
    bad_prefix["sync_pr_compliance"]["zero_diff_audit_files"][0]["path_template"] = "crates/main-sync-{main_short}.md"
    bad_prefix["sync_pr_compliance"]["zero_diff_audit_files"][0]["allowed_path_prefix"] = "crates/main-sync-"
    with pytest.raises(RepoProfileError, match="forbidden"):
        validate_repo_profile_dict(bad_prefix)

    bad_trav = _sample("oahcom/repo-bad-trav")
    bad_trav["sync_pr_compliance"] = _sample_sync_compliance()
    bad_trav["sync_pr_compliance"]["zero_diff_audit_files"][0]["path_template"] = "../etc/passwd"
    with pytest.raises(RepoProfileError, match="traversal|relative"):
        validate_repo_profile_dict(bad_trav)

"""Shared synthetic daily_batch_ff RepoProfile fixtures for tests."""

from __future__ import annotations

import contextlib
import json
import sys
from pathlib import Path
from typing import Any, Iterator
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from repo_profile import RepoProfile, validate_repo_profile_dict


def make_daily_batch_ff_profile_dict(
    repo: str = "oahcom/AiMemoryBrainArchitecture",
    *,
    enabled: bool = True,
    lock_file: str = "/var/lib/aimba-release-train/release-train.lock",
) -> dict[str, Any]:
    slug = repo.replace("/", "__")
    return {
        "schema_version": 1,
        "repo": repo,
        "enabled": enabled,
        "default_branch": "main",
        "merge_strategy": {
            "mode": "daily_batch_ff",
            "target_branch_pattern": r"^release/\d{4}-\d{2}-\d{2}$",
            "max_diff_bytes": None,
            "max_commits_per_batch": 30,
            "require_linked_issue": True,
        },
        "review_gate": {
            "provider": "owner_gate_and_review_evidence",
            "owners_config_path": "scripts/ci/config/release-owners.json",
            "eval_provider": "gemini_with_chatgpt_fallback",
            "require_review_evidence": True,
            "clean_review_rounds": 0,
            "reviews_per_round": 0,
            "gemini_hmac_key_path": None,
            "baseline_mode": "aimba_digest",
            "trusted_logins": ["oahcom", "oahcom0831-design"],
        },
        "required_ci": {
            "source": "repo_origin_main_file",
            "file_path": "scripts/ci/config/main-required-contexts.json",
            "checks": [],
        },
        "branch_protection": {
            "lock_main": True,
            "watchdog_enabled": True,
            "strict_status_checks": True,
            "enforce_admins": True,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "required_linear_history": False,
            "required_conversation_resolution": False,
            "reconcile_daily_release_branches": True,
        },
        "post_merge_deploy": {
            "deploy_service": None,
            "circuit_breaker_path": None,
            "deploy_unit_globs": [],
            "lockfile_globs": [],
        },
        "state_isolation": {
            "lock_file": lock_file,
            "status_file": f"/var/lib/aimba-release-train/status-{slug}.json",
            "attempt_state_file": f"/var/lib/aimba-release-train/attempts-{slug}.json",
        },
        "hotfix_priority": {
            "enabled": True,
            "label": "priority:p0-hotfix",
            "trusted_only": True,
        },
    }


def make_daily_batch_ff_profile(
    repo: str = "oahcom/AiMemoryBrainArchitecture",
    *,
    enabled: bool = True,
    lock_file: str = "/var/lib/aimba-release-train/release-train.lock",
) -> RepoProfile:
    return validate_repo_profile_dict(
        make_daily_batch_ff_profile_dict(repo, enabled=enabled, lock_file=lock_file),
        source=f"<synthetic:{repo}>",
    )


def write_daily_batch_ff_profiles_dir(
    directory: Path,
    repo: str = "oahcom/AiMemoryBrainArchitecture",
    *,
    enabled: bool = True,
    lock_file: str = "/var/lib/aimba-release-train/release-train.lock",
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    slug = repo.replace("/", "__")
    (directory / f"{slug}.json").write_text(
        json.dumps(
            make_daily_batch_ff_profile_dict(repo, enabled=enabled, lock_file=lock_file),
            indent=2,
        ),
        encoding="utf-8",
    )
    return directory


@contextlib.contextmanager
def patch_daily_batch_ff_profile(
    repo: str = "oahcom/AiMemoryBrainArchitecture",
    *,
    enabled: bool = True,
    lock_file: str = "/var/lib/aimba-release-train/release-train.lock",
) -> Iterator[RepoProfile]:
    """Patch release_train + release_train_locking profile resolution to return a synthetic daily_batch_ff profile."""
    import release_train as rt_mod
    import release_train_locking as rl_mod

    synthetic = make_daily_batch_ff_profile(repo, enabled=enabled, lock_file=lock_file)
    orig = rl_mod.resolve_optional_repo_profile
    target = repo.strip().lower()

    def _resolver(r: str, *, profile: RepoProfile | None = None, profiles_dir: Path | None = None) -> RepoProfile | None:
        if profile is not None or profiles_dir is not None:
            return orig(r, profile=profile, profiles_dir=profiles_dir)
        if str(r or "").strip().lower() == target:
            return synthetic
        return orig(r)

    with contextlib.ExitStack() as stack:
        stack.enter_context(mock.patch.object(rl_mod, "resolve_optional_repo_profile", side_effect=_resolver))
        stack.enter_context(mock.patch.object(rt_mod, "resolve_optional_repo_profile", side_effect=_resolver))
        for mod_name in ("scripts.ci.release_train", "scripts.ci.release_train_locking"):
            mod = sys.modules.get(mod_name)
            if mod is not None and mod is not rt_mod and mod is not rl_mod and hasattr(mod, "resolve_optional_repo_profile"):
                stack.enter_context(mock.patch.object(mod, "resolve_optional_repo_profile", side_effect=_resolver))
        yield synthetic

"""Tests for owner_scope_roster Schema v3 (custom Owner IDs, no J/K requirement, repo binding)."""

from __future__ import annotations

import pytest

from scripts.ci import owner_scope_roster as osr


def _sample_v3(**overrides: object) -> dict[str, object]:
    data: dict[str, object] = {
        "schema_version": 3,
        "repo": "oahcom/sample-svc",
        "chief_owner": "CHIEF",
        "global_contract_path": "14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md",
        "owners": {
            "CHIEF": {
                "role": "Chief Release Owner",
                "prompt_path": ".ai/owners/chief.md",
                "path_prefixes": [],
            },
            "CORE": {
                "role": "Core Module Owner",
                "prompt_path": ".ai/owners/core.md",
                "path_prefixes": ["src/"],
            },
            "API_1": {
                "role": "API & Quality Owner",
                "prompt_path": ".ai/owners/api.md",
                "cross_cutting": True,
                "trigger_extensions": [".py"],
            },
        },
    }
    data.update(overrides)
    return data


def test_v3_accepts_custom_ids_without_j_or_k() -> None:
    cfg = osr._validate_release_owners_config(_sample_v3(), "v3-ok")
    assert cfg["schema_version"] == 3
    matched, chief = osr.map_changed_paths_to_owners(["src/main.py"], cfg)
    assert chief == "CHIEF"
    assert sorted(matched) == ["API_1", "CORE"]


@pytest.mark.parametrize(
    "bad_id",
    ["core", "1API", "OWNER_ID_TOO_LONG_X", "APPROVE", "APPROVED", "REJECT", "REJECTED", "UNKNOWN", "ALL"],
)
def test_v3_rejects_invalid_or_reserved_owner_ids(bad_id: str) -> None:
    data = _sample_v3()
    owners = dict(data["owners"])  # type: ignore[arg-type]
    owners[bad_id] = {"role": "Bad", "prompt_path": ".ai/owners/bad.md"}
    data["owners"] = owners
    with pytest.raises(ValueError):
        osr._validate_release_owners_config(data, f"bad-{bad_id}")


def test_v3_rejects_bad_repo_and_missing_chief_and_legacy_v2_preserved() -> None:
    for bad_repo in ("invalid-repo", " /oahcom/sample-svc.git/ ", "oahcom/sample-svc.git", "oahcom/.github", "oahcom/foo..bar", "-bad/repo"):
        with pytest.raises(ValueError, match="repo"):
            osr._validate_release_owners_config(_sample_v3(repo=bad_repo), f"bad-{bad_repo}")
    # Valid v3 repo always normalizes cleanly
    assert osr.normalize_repo_id(_sample_v3()["repo"]) is not None  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="chief_owner"):
        osr._validate_release_owners_config(_sample_v3(chief_owner="MISSING"), "bad-chief")
    with pytest.raises(ValueError, match="chief_owner"):
        osr._validate_release_owners_config(_sample_v3(chief_owner=" CHIEF "), "padded-chief")
    # map_changed_paths_to_owners still strips chief_owner defensively for legacy v1/v2 configs
    legacy_cfg = _sample_v3(chief_owner=" CHIEF ")
    matched, chief = osr.map_changed_paths_to_owners(["src/main.py"], legacy_cfg)
    assert chief == "CHIEF"
    assert sorted(matched) == ["API_1", "CORE"]
    # Existing v2 still strictly demands J and K
    with pytest.raises(ValueError, match="Owner J and Owner K"):
        osr._validate_release_owners_config(
            {"schema_version": 2, "chief_owner": "A", "owners": {"A": {"path_prefixes": []}}},
            "v2-no-jk",
        )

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
                "is_chief_owner": True,
                "prompt_path": ".ai/owners/chief.md",
                "path_prefixes": [],
            },
            "CORE": {
                "role": "Core Module Owner",
                "is_chief_owner": False,
                "prompt_path": ".ai/owners/core.md",
                "path_prefixes": ["src/"],
            },
            "API_1": {
                "role": "API & Quality Owner",
                "is_chief_owner": False,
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
    owners[bad_id] = {"role": "Bad", "is_chief_owner": False, "prompt_path": ".ai/owners/bad.md"}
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


def test_v3_requires_prompt_path_role_and_matching_is_chief_owner() -> None:
    no_prompt = _sample_v3()
    no_prompt["owners"] = {**no_prompt["owners"], "CORE": {"role": "Core", "is_chief_owner": False, "path_prefixes": ["src/"]}}  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="prompt_path"):
        osr._validate_release_owners_config(no_prompt, "no-prompt")

    bad_prompt = _sample_v3()
    bad_prompt["owners"] = {**bad_prompt["owners"], "CORE": {"role": "Core", "is_chief_owner": False, "prompt_path": "../escape.md"}}  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="traversal|absolute"):
        osr._validate_release_owners_config(bad_prompt, "bad-prompt")

    legacy_title = _sample_v3()
    legacy_title["owners"] = {**legacy_title["owners"], "CORE": {"title": "Core", "is_chief_owner": False, "prompt_path": ".ai/owners/core.md"}}  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="role"):
        osr._validate_release_owners_config(legacy_title, "legacy-title")

    bad_chief_flag = _sample_v3()
    bad_chief_flag["owners"] = {**bad_chief_flag["owners"], "CORE": {"role": "Core", "is_chief_owner": True, "prompt_path": ".ai/owners/core.md"}}  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="is_chief_owner"):
        osr._validate_release_owners_config(bad_chief_flag, "bad-chief-flag")

    cc_chief = _sample_v3()
    cc_chief["owners"] = {**cc_chief["owners"], "CHIEF": {"role": "Chief", "is_chief_owner": True, "cross_cutting": True, "prompt_path": ".ai/owners/chief.md"}}  # type: ignore[dict-item]
    with pytest.raises(ValueError, match="cross_cutting"):
        osr._validate_release_owners_config(cc_chief, "cc-chief")

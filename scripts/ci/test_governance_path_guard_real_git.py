"""Real-git subprocess tests for _governance_path_guard (rename/delete/symlink/case/NUL-delimited)."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from scripts.ci import _governance_path_guard as gpg

PATTERNS = (
    ".github/workflows/**",
    "scripts/ci/config/release-owners.json",
    ".ai/owners/**",
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _init_repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    (repo / "scripts" / "ci" / "config").mkdir(parents=True)
    (repo / "scripts" / "ci" / "config" / "release-owners.json").write_text("{}\n", encoding="utf-8")
    (repo / "tmp").mkdir()
    (repo / "tmp" / "incoming.yml").write_text("name: in\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("print(1)\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


def _commit_symlink(repo: Path, rel_path: str, target: str) -> str:
    blob = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"],
        cwd=str(repo),
        input=target.encode("utf-8"),
        capture_output=True,
        check=True,
    ).stdout.decode("ascii").strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},{rel_path}")
    _git(repo, "commit", "-m", f"add symlink {rel_path}")
    return _git(repo, "rev-parse", "HEAD")


def test_rename_out_and_in_both_hit_real_git(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(tmp_path)
    _git(repo, "mv", ".github/workflows/ci.yml", "tmp/moved-out.yml")
    _git(repo, "commit", "-m", "move out")
    head_out = _git(repo, "rev-parse", "HEAD")
    hits_out = gpg.match_protected_governance_paths(
        gpg.collect_pr_governance_diff_entries(repo, base_sha, head_out),
        PATTERNS,
    )
    assert any(h.path == ".github/workflows/ci.yml" and h.change_type == "R" for h in hits_out)

    _git(repo, "mv", "tmp/incoming.yml", ".github/workflows/incoming.yml")
    _git(repo, "commit", "-m", "move in")
    head_in = _git(repo, "rev-parse", "HEAD")
    hits_in = gpg.match_protected_governance_paths(
        gpg.collect_pr_governance_diff_entries(repo, head_out, head_in),
        PATTERNS,
    )
    assert any(h.path == ".github/workflows/incoming.yml" and h.change_type == "R" for h in hits_in)


def test_delete_case_bypass_spaces_and_unicode_real_git(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(tmp_path)
    _git(repo, "rm", "scripts/ci/config/release-owners.json")
    blob = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"],
        cwd=str(repo),
        input=b"name: bypass\n",
        capture_output=True,
        check=True,
    ).stdout.decode("ascii").strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},.GitHub/workflows/绕过 空格.yml")
    _git(repo, "commit", "-m", "delete and case bypass")
    head_sha = _git(repo, "rev-parse", "HEAD")
    hits = gpg.match_protected_governance_paths(
        gpg.collect_pr_governance_diff_entries(repo, base_sha, head_sha),
        PATTERNS,
    )
    hit_paths = {h.path for h in hits}
    assert "scripts/ci/config/release-owners.json" in hit_paths
    assert ".GitHub/workflows/绕过 空格.yml" in hit_paths


def test_symlink_target_and_escape_detected_real_git(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(tmp_path)
    head_1 = _commit_symlink(repo, "docs/sneaky.yml", "../.github/workflows/ci.yml")
    hits_1 = gpg.match_protected_governance_paths(
        gpg.collect_pr_governance_diff_entries(repo, base_sha, head_1),
        PATTERNS,
    )
    assert any(h.path == "docs/sneaky.yml" and h.change_type == "SYMLINK" for h in hits_1)

    head_2 = _commit_symlink(repo, ".ai/owners/escape.md", "/etc/passwd")
    hits_2 = gpg.match_protected_governance_paths(
        gpg.collect_pr_governance_diff_entries(repo, head_1, head_2),
        PATTERNS,
    )
    assert any(h.path == ".ai/owners/escape.md" and h.matched_pattern == "<symlink-escape>" for h in hits_2)


def test_clean_app_edit_passes_and_empty_patterns_fail_closed(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(tmp_path)
    (repo / "src" / "app.py").write_text("print(2)\n", encoding="utf-8")
    _git(repo, "add", "src/app.py")
    _git(repo, "commit", "-m", "app change")
    head_sha = _git(repo, "rev-parse", "HEAD")
    entries = gpg.collect_pr_governance_diff_entries(repo, base_sha, head_sha)
    assert gpg.match_protected_governance_paths(entries, PATTERNS) == ()
    with pytest.raises(ValueError, match="non-empty"):
        gpg.match_protected_governance_paths(entries, ())

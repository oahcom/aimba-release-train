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


def test_dir_symlink_gitlink_rename_delete_case_and_dot_seg(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(tmp_path)
    # F1: directory symlinks pointing to protected dirs (with and without trailing /)
    h1 = _commit_symlink(repo, "docs/wf_dir_slash", "../.github/workflows/")
    h2 = _commit_symlink(repo, "docs/wf_dir_noslash", "../.github/workflows")
    h3 = _commit_symlink(repo, "docs/owners_dir", "../.ai/owners")
    for a, b, link in ((base_sha, h1, "docs/wf_dir_slash"), (h1, h2, "docs/wf_dir_noslash"), (h2, h3, "docs/owners_dir")):
        hits = gpg.match_protected_governance_paths(gpg.collect_pr_governance_diff_entries(repo, a, b), PATTERNS)
        assert any(h.path == link and h.change_type == "SYMLINK" for h in hits), (link, hits)

    # F1: gitlink (160000) occupying protected directory prefix
    gl_hits = gpg.match_protected_governance_paths(
        [gpg.GovernanceDiffEntry(path=".github/workflows", change_type="A", new_mode="160000")],
        PATTERNS,
    )
    assert any(h.path == ".github/workflows" and h.matched_pattern == ".github/workflows/**" for h in gl_hits)

    # F2: harmless symlink rename returns () instead of false <symlink-escape>
    h4 = _commit_symlink(repo, "src/ok_link", "app.py")
    ok_blob = _git(repo, "rev-parse", f"{h4}:src/ok_link")
    _git(repo, "rm", "--cached", "src/ok_link")
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{ok_blob},src/ok_link_renamed")
    _git(repo, "commit", "-m", "rename harmless symlink")
    h5 = _git(repo, "rev-parse", "HEAD")
    assert gpg.match_protected_governance_paths(gpg.collect_pr_governance_diff_entries(repo, h4, h5), PATTERNS) == ()

    # F2: deleting symlink pointing at protected file hits
    h6 = _commit_symlink(repo, "docs/prot_link.yml", "../.github/workflows/ci.yml")
    _git(repo, "rm", "--cached", "docs/prot_link.yml")
    _git(repo, "commit", "-m", "delete protected symlink")
    h7 = _git(repo, "rev-parse", "HEAD")
    del_hits = gpg.match_protected_governance_paths(gpg.collect_pr_governance_diff_entries(repo, h6, h7), PATTERNS)
    assert any(h.path == "docs/prot_link.yml" and h.change_type == "SYMLINK" for h in del_hits)

    # F7: non-.github case bypass and /./ segment folding (both tuple and GovernanceDiffEntry)
    case_dot_hits = gpg.match_protected_governance_paths(
        [
            ("A", ".AI/owners/chief.md"),
            ("M", ".github/./workflows/ci.yml"),
            gpg.GovernanceDiffEntry(path=".github/./workflows/ci2.yml", change_type="M"),
        ],
        PATTERNS,
    )
    assert len(case_dot_hits) == 3

    # F-01: ancestor-directory symlinks (.ai -> evil_ai, docs/gh_root -> ../.github, docs/root -> ..) and gitlinks
    h8 = _commit_symlink(repo, ".ai", "evil_ai")
    h9 = _commit_symlink(repo, "docs/gh_root", "../.github")
    h10 = _commit_symlink(repo, "docs/repo_root_link", "..")
    for a, b, link in ((h7, h8, ".ai"), (h8, h9, "docs/gh_root"), (h9, h10, "docs/repo_root_link")):
        anc_hits = gpg.match_protected_governance_paths(gpg.collect_pr_governance_diff_entries(repo, a, b), PATTERNS)
        assert any(h.path == link and h.change_type == "SYMLINK" for h in anc_hits), (link, anc_hits)
    anc_gl_hits = gpg.match_protected_governance_paths(
        [
            gpg.GovernanceDiffEntry(path=".github", change_type="A", new_mode="160000"),
            gpg.GovernanceDiffEntry(path="scripts/ci/config", change_type="A", new_mode="160000"),
        ],
        PATTERNS,
    )
    assert len(anc_gl_hits) == 2

    # F-02: T (symlink -> regular file) and M (protected symlink -> harmless symlink) both hit old side
    h11 = _commit_symlink(repo, "docs/type_chg.yml", "../.github/workflows/ci.yml")
    reg_blob = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"], cwd=str(repo), input=b"benign\n", capture_output=True, check=True,
    ).stdout.decode("ascii").strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"100644,{reg_blob},docs/type_chg.yml")
    _git(repo, "commit", "-m", "T symlink to regular")
    h12 = _git(repo, "rev-parse", "HEAD")
    t_hits = gpg.match_protected_governance_paths(gpg.collect_pr_governance_diff_entries(repo, h11, h12), PATTERNS)
    assert any(h.path == "docs/type_chg.yml" and h.change_type == "SYMLINK" for h in t_hits), t_hits

    h13 = _commit_symlink(repo, "docs/retarget.yml", "../.github/workflows/ci.yml")
    harmless_blob = subprocess.run(
        ["git", "hash-object", "-w", "--stdin"], cwd=str(repo), input=b"../src/app.py", capture_output=True, check=True,
    ).stdout.decode("ascii").strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{harmless_blob},docs/retarget.yml")
    _git(repo, "commit", "-m", "M retarget symlink")
    h14 = _git(repo, "rev-parse", "HEAD")
    m_hits = gpg.match_protected_governance_paths(gpg.collect_pr_governance_diff_entries(repo, h13, h14), PATTERNS)
    assert any(h.path == "docs/retarget.yml" and h.change_type == "SYMLINK" for h in m_hits), m_hits

    # F-04: backslash-absolute, UNC, and Windows drive-letter symlink targets caught as <symlink-escape>
    for win_target in (r"\etc\passwd", r"\\server\share\x", r"C:\Windows\win.ini"):
        esc_hits = gpg.match_protected_governance_paths(
            [gpg.GovernanceDiffEntry(path="docs/win_link", change_type="A", new_mode="120000", symlink_target=win_target)],
            PATTERNS,
        )
        assert len(esc_hits) == 1 and esc_hits[0].matched_pattern == "<symlink-escape>", (win_target, esc_hits)

    # R3 F-01: gitlink still caught even when repo sets diff.ignoreSubmodules=all
    _git(repo, "config", "diff.ignoreSubmodules", "all")
    sub_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "rm", "-r", "--cached", ".github/workflows")
    _git(repo, "update-index", "--add", "--cacheinfo", f"160000,{sub_sha},.github/workflows")
    _git(repo, "commit", "-m", "add gitlink under ignoreSubmodules=all")
    h15 = _git(repo, "rev-parse", "HEAD")
    gl_ign_hits = gpg.match_protected_governance_paths(
        gpg.collect_pr_governance_diff_entries(repo, h14, h15),
        PATTERNS,
    )
    assert any(h.path == ".github/workflows" and h.matched_pattern == ".github/workflows/**" for h in gl_ign_hits), gl_ign_hits

    # R3 F-03: wildcard directory segments in protected patterns match ancestor dir symlinks/gitlinks
    wc_hits = gpg.match_protected_governance_paths(
        [
            gpg.GovernanceDiffEntry(path="scripts/ci", change_type="A", new_mode="120000", symlink_target="../evil_ci"),
            gpg.GovernanceDiffEntry(path="docs/link", change_type="A", new_mode="120000", symlink_target="../a"),
        ],
        ("scripts/*/config/release-owners.json", "*/*.yml"),
    )
    assert len(wc_hits) == 2, wc_hits

    # R3 F-04: direct raw absolute/drive paths hit <path-traversal>
    abs_hits = gpg.match_protected_governance_paths(
        [("A", "/etc/passwd"), ("A", r"C:\Windows\win.ini")],
        PATTERNS,
    )
    assert [h.matched_pattern for h in abs_hits] == ["<path-traversal>", "<path-traversal>"], abs_hits

    # R3 F-06: newline inside symlink target returns structured <symlink-escape> (not ValueError)
    nl_hits = gpg.match_protected_governance_paths(
        [gpg.GovernanceDiffEntry(path="docs/nl", change_type="A", new_mode="120000", symlink_target="../.github/workflows/ci.yml\n")],
        PATTERNS,
    )
    assert len(nl_hits) == 1 and nl_hits[0].matched_pattern == "<symlink-escape>", nl_hits

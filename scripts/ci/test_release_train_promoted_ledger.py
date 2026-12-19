"""Focused regression tests for the durable, fail-closed promoted-commit ledger."""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

CI_DIR = Path(__file__).resolve().parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import _release_train_promoted_ledger as ledger
import release_train_phase2 as phase2
import release_train_selection_replay as replay


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path, name: str = "repo") -> tuple[Path, str]:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial commit")
    base_sha = _git(repo, "rev-parse", "HEAD")
    return repo, base_sha


def _commit_file(repo: Path, filename: str, content: str, message: str) -> str:
    target = repo / filename
    target.write_text(content, encoding="utf-8")
    _git(repo, "add", filename)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD")


def _make_source_commit(repo: Path, base_sha: str, branch: str, filename: str, content: str, msg: str) -> str:
    _git(repo, "checkout", "-b", branch, base_sha)
    sha = _commit_file(repo, filename, content, msg)
    _git(repo, "checkout", "main")
    return sha


def test_record_cherry_pick_and_skip_without_patch_id_or_gh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, base_sha = _init_repo(tmp_path)
    orig_sha = _make_source_commit(repo, base_sha, "release/2026-12-19", "a.txt", "alpha\n", "feat: alpha")
    main_after = _commit_file(
        repo,
        "a.txt",
        "alpha\n",
        f"feat: alpha\n\n(cherry picked from commit {orig_sha})\n",
    )

    ledger_file = tmp_path / "state" / "promoted_commit_ledger.json"
    monkeypatch.setenv(ledger.LEDGER_PATH_ENV, str(ledger_file))

    written = ledger.record_promoted_commits_after_main_push(
        str(repo),
        main_before=base_sha,
        target_sha=main_after,
        repo="oahcom/aimba-release-train",
    )
    assert written == 1
    assert ledger_file.is_file()
    mode = stat.S_IMODE(os.lstat(ledger_file).st_mode)
    assert mode == 0o600
    assert not list(ledger_file.parent.glob("*.tmp"))

    payload = json.loads(ledger_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == 1
    assert payload["entries"][orig_sha]["main_sha"] == main_after
    assert payload["entries"][orig_sha]["mode"] == "cherry_pick"

    # Next cycle must skip orig_sha directly via ledger without patch-id, tree-prefix, or gh calls.
    def _fail(*args, **kwargs):
        raise AssertionError(f"should not be called when ledger covers all commits: {args!r}")

    monkeypatch.setattr(replay, "_compute_verbatim_patch_id", _fail)
    monkeypatch.setattr(replay, "_find_tree_equivalent_squash_prefix_shas", _fail)
    gh = SimpleNamespace(_run=_fail)

    skipped = replay._find_already_replayed_shas(
        gh,
        str(repo),
        main_after,
        orig_sha,
        candidate_shas={orig_sha},
        raw_commit_shas=[orig_sha],
        repo="oahcom/aimba-release-train",
    )
    assert skipped == {orig_sha}


def test_bundle_combine_and_skipped_empty_recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, base_sha = _init_repo(tmp_path)
    src1 = _make_source_commit(repo, base_sha, "src1", "f1.txt", "one\n", "feat: one")
    src2 = _make_source_commit(repo, base_sha, "src2", "f2.txt", "two\n", "feat: two")
    src_empty = _make_source_commit(repo, base_sha, "src_empty", "f3.txt", "three\n", "feat: empty")

    combined_sha = _commit_file(
        repo,
        "combined.txt",
        "one+two\n",
        (
            "feat: bundle combine\n\n"
            f"(cherry picked from commit {src1})\n"
            f"(cherry picked from commit {src2})\n"
        ),
    )
    ledger_file = tmp_path / "ledger.json"
    monkeypatch.setenv(ledger.LEDGER_PATH_ENV, str(ledger_file))

    written = ledger.record_promoted_commits_after_main_push(
        str(repo),
        main_before=base_sha,
        target_sha=combined_sha,
        explicit_mappings=[{"orig_sha": src_empty, "main_sha": combined_sha, "mode": "skipped_empty"}],
        repo="oahcom/aimba-release-train",
    )
    assert written == 3
    entries = json.loads(ledger_file.read_text(encoding="utf-8"))["entries"]
    assert entries[src1] == {**entries[src1], "main_sha": combined_sha, "mode": "bundle_combine"}
    assert entries[src2] == {**entries[src2], "main_sha": combined_sha, "mode": "bundle_combine"}
    assert entries[src_empty] == {**entries[src_empty], "main_sha": combined_sha, "mode": "skipped_empty"}

    hits = ledger.lookup_verified_promoted_shas(
        [src1, src2, src_empty],
        combined_sha,
        repo_dir=str(repo),
        repo="oahcom/aimba-release-train",
    )
    assert hits == {src1, src2, src_empty}


def test_failed_push_and_non_ancestor_staging_sha_never_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base_sha = _init_repo(tmp_path)
    orig_sha = _make_source_commit(repo, base_sha, "release/2026-12-19", "x.txt", "x\n", "feat: x")
    staging_sha = _make_source_commit(
        repo,
        base_sha,
        "staging",
        "x.txt",
        "x\n",
        f"feat: x\n\n(cherry picked from commit {orig_sha})\n",
    )
    ledger_file = tmp_path / "ledger.json"
    monkeypatch.setenv(ledger.LEDGER_PATH_ENV, str(ledger_file))

    # 1. Explicit non-ancestor staging SHA must NOT be recorded.
    written = ledger.record_promoted_commits(
        [{"orig_sha": orig_sha, "main_sha": staging_sha, "mode": "cherry_pick"}],
        target_main_sha=base_sha,
        repo_dir=str(repo),
        repo="oahcom/aimba-release-train",
    )
    assert written == 0
    assert not ledger_file.exists()

    # 2. Failed push in run_phase2_promotion must NOT create or populate the ledger.
    class _FailingGH:
        def _git_remote(self, args, cwd=None):
            if args[:1] == ["push"]:
                raise RuntimeError("remote rejected push")
            return ""

        def _run(self, args, cwd=None):
            if args[:2] == ["git", "rev-parse"]:
                return base_sha
            return ""

        def ensure_branch(self, *_args, **_kwargs):
            pass

        def reconcile_integration_release_protection(self, *_args, **_kwargs):
            pass

        def brief_unlock(self, *_args, **_kwargs):
            class _Ctx:
                def __enter__(self):
                    return self

                def __exit__(self, *_exc):
                    return False

            return _Ctx()

    tx = {
        "repo": "oahcom/aimba-release-train",
        "today_branch": "release/2026-12-19",
        "tag_base": "v2026.12.19",
        "main_before": base_sha,
        "target_sha": staging_sha,
        "accepted": [1],
        "completed_stages": [],
        "partial_batch": True,
        "promoted_commit_mappings": [{"orig_sha": orig_sha, "main_sha": staging_sha, "mode": "skipped_empty"}],
    }
    monkeypatch.setattr(phase2, "assert_not_future_release_branch", lambda *_a, **_kw: None)
    monkeypatch.setattr(phase2, "_verify_today_snapshot_before_main_push", lambda *_a, **_kw: None)

    with pytest.raises(RuntimeError, match="remote rejected push"):
        phase2.run_phase2_promotion(
            _FailingGH(),
            str(repo),
            tx,
            tmp_path / "train.lock",
            ["check"],
            MagicMock(),
            MagicMock(),
        )
    assert not ledger_file.exists()


def test_stale_corrupt_schema_symlink_and_repo_mismatch_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, base_sha = _init_repo(tmp_path)
    orig_sha = _make_source_commit(repo, base_sha, "release/2026-12-19", "a.txt", "a\n", "feat: a")
    stale_main = _make_source_commit(repo, base_sha, "rolled-back", "a.txt", "a\n", "feat: reverted")
    current_main = _commit_file(repo, "b.txt", "b\n", "feat: other")

    ledger_file = tmp_path / "ledger.json"
    monkeypatch.setenv(ledger.LEDGER_PATH_ENV, str(ledger_file))

    # Case 1: non-ancestor stale main_sha
    ledger_file.write_text(
        json.dumps({
            "schema_version": 1,
            "entries": {orig_sha: {"main_sha": stale_main, "mode": "cherry_pick", "repo": "oahcom/aimba-release-train"}},
        }),
        encoding="utf-8",
    )
    assert ledger.lookup_verified_promoted_shas(
        [orig_sha], current_main, repo_dir=str(repo), repo="oahcom/aimba-release-train",
    ) == set()

    # Case 2: repo mismatch
    ledger_file.write_text(
        json.dumps({
            "schema_version": 1,
            "entries": {orig_sha: {"main_sha": current_main, "mode": "cherry_pick", "repo": "other/repo"}},
        }),
        encoding="utf-8",
    )
    assert ledger.lookup_verified_promoted_shas(
        [orig_sha], current_main, repo_dir=str(repo), repo="oahcom/aimba-release-train",
    ) == set()

    # Case 3: corrupt JSON
    ledger_file.write_text("{not valid json", encoding="utf-8")
    assert ledger.lookup_verified_promoted_shas(
        [orig_sha], current_main, repo_dir=str(repo), repo="oahcom/aimba-release-train",
    ) == set()

    # Case 4: unsupported schema_version
    ledger_file.write_text(
        json.dumps({"schema_version": 99, "entries": {orig_sha: {"main_sha": current_main}}}),
        encoding="utf-8",
    )
    assert ledger.lookup_verified_promoted_shas(
        [orig_sha], current_main, repo_dir=str(repo), repo="oahcom/aimba-release-train",
    ) == set()

    # Case 5: symlink rejected via O_NOFOLLOW
    real_target = tmp_path / "real.json"
    real_target.write_text(
        json.dumps({"schema_version": 1, "entries": {orig_sha: {"main_sha": current_main, "mode": "cherry_pick"}}}),
        encoding="utf-8",
    )
    sym_path = tmp_path / "sym_ledger.json"
    os.symlink(real_target, sym_path)
    assert ledger.lookup_verified_promoted_shas(
        [orig_sha], current_main, repo_dir=str(repo), ledger_path=sym_path,
    ) == set()

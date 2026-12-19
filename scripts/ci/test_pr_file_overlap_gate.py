"""Real-git-repo tests for CI File-Overlap Consolidation Gate and ART lock-time guard."""
from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci import _release_train_conflict_reconciliation as recon
from scripts.ci import _release_train_issue_bundle as issue_bundle
from scripts.ci import check_pr_file_overlap as overlap

RELEASE_BRANCH = "release/2026-12-19"


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return (proc.stdout or "").strip()


def _init_repo(tmp_path: Path) -> tuple[Path, str]:
    """Create a real git repo with origin/main and origin/release/2026-12-19 refs."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test Bot")
    _git(repo, "config", "user.email", "test@example.com")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    (repo / "shared.py").write_text("x = 1\n", encoding="utf-8")
    cfg_dst = repo / "scripts" / "ci" / "config" / "release-owners.json"
    cfg_dst.parent.mkdir(parents=True, exist_ok=True)
    cfg_dst.write_text(
        (Path(__file__).resolve().parent / "config" / "release-owners.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "initial commit")
    main_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/main", main_sha)
    _git(repo, "update-ref", f"refs/remotes/origin/{RELEASE_BRANCH}", main_sha)
    _git(repo, "checkout", "-b", RELEASE_BRANCH)
    return repo, main_sha


def _commit_on_release(repo: Path, files: dict[str, str], msg: str) -> str:
    _git(repo, "checkout", RELEASE_BRANCH)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)
    sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", f"refs/remotes/origin/{RELEASE_BRANCH}", sha)
    return sha


def _commit_pr_branch(
    repo: Path,
    base_sha: str,
    files: dict[str, str],
    msg: str,
    *,
    branch: str = "pr-branch",
) -> str:
    _git(repo, "checkout", "-B", branch, base_sha)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", msg)
    return _git(repo, "rev-parse", "HEAD")


def test_non_release_base_exits_cleanly(tmp_path: Path) -> None:
    repo, _ = _init_repo(tmp_path)
    res = overlap.validate_pr_file_overlap(repo, base_ref="main", pr_head="HEAD")
    assert res.ok is True
    assert res.status == "skipped_non_release_base"


def test_no_overlap_passes(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    _commit_on_release(repo, {"unpromoted.txt": "u1\n"}, "unpromoted commit")
    pr_head = _commit_pr_branch(repo, main_sha, {"pr_only.txt": "p1\n"}, "pr commit")

    res = overlap.validate_pr_file_overlap(
        repo, base_ref=RELEASE_BRANCH, pr_head=pr_head, labels=["ready-to-merge"],
    )
    assert res.ok is True
    assert res.status == "no_overlap"


def test_no_overlap_with_stray_overlap_label_fails(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    _commit_on_release(repo, {"unpromoted.txt": "u1\n"}, "unpromoted commit")
    pr_head = _commit_pr_branch(repo, main_sha, {"pr_only.txt": "p1\n"}, "pr commit")

    res = overlap.validate_pr_file_overlap(
        repo, base_ref=RELEASE_BRANCH, pr_head=pr_head, labels=["overlap:merge"],
    )
    assert res.ok is False
    assert res.status == "stale_overlap_label"


def test_overlap_zero_labels_fails(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted shared change")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared change")

    res = overlap.validate_pr_file_overlap(
        repo, base_ref=RELEASE_BRANCH, pr_head=pr_head, labels=[],
    )
    assert res.ok is False
    assert res.status == "invalid_overlap_label_count"
    assert res.overlapped_commits == (unp,)


def test_overlap_two_labels_fails(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted shared change")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared change")

    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason: test both labels\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge", "overlap:replace"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "invalid_overlap_label_count"


@pytest.mark.parametrize("hold_label", ["hold", "do-not-merge"])
def test_overlap_with_hold_label_fails_explicitly(tmp_path: Path, hold_label: str) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted shared change")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared change")

    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason: holding\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:replace", hold_label],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "held_pending_manual_resolution"
    assert "held/withdrawn pending manual resolution" in res.reason


def test_overlap_missing_sha_fails(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp1 = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted 1")
    unp2 = _commit_on_release(repo, {"shared.py": "x = 3\n"}, "unpromoted 2")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 4\n"}, "pr shared")

    body = f"Aimba-Supersedes-Commit: {unp1}\nAimba-Overlap-Reason: only cited first\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "missing_supersedes_commit_sha"
    assert res.missing_commits == (unp2,)


def test_overlap_invalid_short_sha_fails(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")

    body = f"Aimba-Supersedes-Commit: {unp[:12]}\nAimba-Overlap-Reason: short sha\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:replace"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "invalid_supersedes_commit_sha"


def test_overlap_unknown_sha_fails(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")
    bogus = "f" * 40

    body = (
        f"Aimba-Supersedes-Commit: {unp}\n"
        f"Aimba-Supersedes-Commit: {bogus}\n"
        "Aimba-Overlap-Reason: includes bogus\n"
    )
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:replace"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "unknown_supersedes_commit_sha"
    assert res.extra_commits == (bogus,)


def test_overlap_empty_reason_fails(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")

    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason:   \n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "missing_overlap_reason"


@pytest.mark.parametrize(
    "disposition_label,marker_style",
    [
        ("overlap:merge", "trailer"),
        ("overlap:replace", "html"),
        ("overlap:revert-old", "trailer"),
    ],
)
def test_overlap_valid_dispositions_pass(
    tmp_path: Path, disposition_label: str, marker_style: str,
) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")
    marker = (
        f"Aimba-Supersedes-Commit: {unp}"
        if marker_style == "trailer"
        else f"<!-- aimba-supersedes-commit: {unp} -->"
    )
    body = f"{marker}\nAimba-Overlap-Reason: consolidated cleanly\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=[disposition_label],
        pr_body=body,
    )
    assert res.ok is True
    assert res.status == "overlap_declared_valid"
    assert res.disposition == disposition_label.split(":", 1)[1]
    assert res.overlap_reason == "consolidated cleanly"


def test_rename_bypass_attempt_is_caught(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 1\n# unpromoted edit\n"}, "edit shared.py")

    # PR renames shared.py -> renamed_shared.py without changing content drastically so git detects R*.
    _git(repo, "checkout", "-B", "pr-rename", main_sha)
    _git(repo, "mv", "shared.py", "renamed_shared.py")
    _git(repo, "commit", "-m", "rename shared.py")
    pr_head = _git(repo, "rev-parse", "HEAD")

    res = overlap.validate_pr_file_overlap(
        repo, base_ref=RELEASE_BRANCH, pr_head=pr_head, labels=[],
    )
    assert res.ok is False
    assert res.status == "invalid_overlap_label_count"
    assert "shared.py" in res.overlapped_files
    assert res.overlapped_commits == (unp,)


def test_shallow_missing_merge_base_fails_closed(tmp_path: Path) -> None:
    repo, _ = _init_repo(tmp_path)
    # Create an unrelated orphan commit for origin/main so merge-base(origin/main, origin/release/...) fails.
    _git(repo, "checkout", "--orphan", "orphan-main")
    _git(repo, "rm", "-rf", ".")
    (repo / "orphan.txt").write_text("unrelated\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "orphan main")
    orphan_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/main", orphan_sha)

    res = overlap.validate_pr_file_overlap(
        repo, base_ref=RELEASE_BRANCH, pr_head=f"refs/remotes/origin/{RELEASE_BRANCH}",
    )
    assert res.ok is False
    assert res.status == "fail_closed_shallow_or_missing_merge_base"
    assert "fetch-depth: 0" in res.reason


def test_cli_json_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")

    rc_fail = overlap.main([
        "--repo-dir", str(repo),
        "--base-ref", RELEASE_BRANCH,
        "--pr-head", pr_head,
        "--json",
    ])
    assert rc_fail == 1
    out_fail = json.loads(capsys.readouterr().out)
    assert out_fail["ok"] is False

    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason: cli ok\n"
    rc_ok = overlap.main([
        "--repo-dir", str(repo),
        "--base-ref", RELEASE_BRANCH,
        "--pr-head", pr_head,
        "--label", "overlap:merge",
        "--pr-body", body,
        "--json",
    ])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["ok"] is True
    assert out_ok["disposition"] == "merge"


def test_collect_squash_preserved_markers_includes_overlap_trailers(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = "a" * 40
    msg = (
        "feat: consolidate shared\n\n"
        f"Aimba-Supersedes-Commit: {unp}\n"
        "Aimba-Overlap-Disposition: merge\n"
        "Aimba-Overlap-Reason: combine both patches\n"
    )
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 9\n"}, msg)
    markers = issue_bundle.collect_squash_preserved_markers(str(repo), main_sha, pr_head)
    assert f"Aimba-Supersedes-Commit: {unp}" in markers
    assert "Aimba-Overlap-Disposition: merge" in markers
    assert "Aimba-Overlap-Reason: combine both patches" in markers


def test_extract_overlap_disposition_uses_digest_bound_body() -> None:
    sha = "b" * 40
    body = (
        f"Aimba-Supersedes-Commit: {'c' * 40}\n"
        "Aimba-Overlap-Disposition: merge\n"
        "Aimba-Overlap-Reason: fold together\n"
    )
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    item = {
        "commit": {"sha": sha},
        "pr_meta": {"headRefOid": sha, "body": body},
        "review_evidence": {"verified_head_sha": sha, "verified_pr_body_sha256": digest},
    }
    assert recon._extract_overlap_disposition(item) == "merge"

    tampered = {
        **item,
        "pr_meta": {"headRefOid": sha, "body": body + "extra"},
    }
    assert recon._extract_overlap_disposition(tampered) == ""


def test_maybe_auto_squash_merge_lock_time_overlap_race_rejection(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 10\n"}, "pr change")
    # Simulate sibling PR merging onto origin/release/2026-12-19 touching shared.py
    # while this PR awaits/holds _GITHUB_WRITE_LOCK.
    _commit_on_release(repo, {"shared.py": "x = 20\n"}, "sibling concurrent merge")

    pr_payload = {
        "number": 42,
        "title": "feat: update shared",
        "body": "normal body without overlap declaration",
        "state": "OPEN",
        "isDraft": False,
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "baseRefName": RELEASE_BRANCH,
        "baseRefOid": main_sha,
        "headRefOid": pr_head,
        "createdAt": "2026-01-01T00:00:00Z",
        "isCrossRepository": False,
        "labels": [{"name": "ready-for-release"}],
        "reviewDecision": "APPROVED",
    }
    merge_called = {"count": 0}

    def _run_merge(_cmd, **_kwargs):
        merge_called["count"] += 1
        return SimpleNamespace(returncode=0, stderr="")

    with (
        mock.patch.object(auto_merge, "load_required_checks", return_value=("ci",)),
        mock.patch.object(auto_merge, "evaluate_checks", return_value=("SUCCESS", ["ci"])),
        mock.patch.object(auto_merge, "verify_review_evidence", return_value=(True, "ok")),
        mock.patch.object(
            auto_merge,
            "_fetch_and_verify_live_comments",
            return_value=([], None),
        ),
        mock.patch.object(
            auto_merge,
            "_prepare_and_validate_merge_body",
            return_value=("merge body", None),
        ),
        mock.patch.object(
            auto_merge,
            "_fetch_and_validate_pr_snapshot",
            return_value=(pr_payload, pr_payload["title"], pr_payload["body"], "merge body", None),
        ),
    ):
        res = auto_merge.maybe_auto_squash_merge(
            "oahcom/aimba-release-train",
            pr_payload,
            comments=[],
            active_release_branch=RELEASE_BRANCH,
            trusted_logins=frozenset({"owner"}),
            repo_root=repo,
            session_verifier=lambda _ev, _sha: (True, "ok"),
            get_pr_fn=lambda _repo, _num, **_kw: pr_payload,
            get_comments_fn=lambda _repo, _num, **_kw: [],
            get_check_runs_fn=lambda _repo, _sha: [],
            run_merge_fn=_run_merge,
            fetch_overlap_refs_fn=lambda *_a, **_kw: (True, pr_head, ""),
        )

    assert res.merged is False
    assert res.status == "refused"
    assert res.reason.startswith("file_overlap_guard_failed:")
    assert merge_called["count"] == 0


def test_maybe_auto_squash_merge_injects_overlap_disposition_trailer(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 10\n"}, "pr change")
    unp = _commit_on_release(repo, {"shared.py": "x = 20\n"}, "sibling unpromoted")

    pr_body = (
        f"Aimba-Supersedes-Commit: {unp}\n"
        "Aimba-Overlap-Reason: merge both edits cleanly\n"
    )
    pr_payload = {
        "number": 43,
        "title": "feat: merge shared",
        "body": pr_body,
        "state": "OPEN",
        "isDraft": False,
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "baseRefName": RELEASE_BRANCH,
        "baseRefOid": main_sha,
        "headRefOid": pr_head,
        "createdAt": "2026-01-01T00:00:00Z",
        "isCrossRepository": False,
        "labels": [{"name": "ready-for-release"}, {"name": "overlap:merge"}],
        "reviewDecision": "APPROVED",
    }
    captured: dict[str, str | None] = {"input_text": None}

    def _run_merge(_cmd, *, input_text=None, **_kwargs):
        captured["input_text"] = input_text
        return SimpleNamespace(returncode=0, stderr="")

    with (
        mock.patch.object(auto_merge, "load_required_checks", return_value=("ci",)),
        mock.patch.object(auto_merge, "evaluate_checks", return_value=("SUCCESS", ["ci"])),
        mock.patch.object(auto_merge, "verify_review_evidence", return_value=(True, "ok")),
        mock.patch.object(auto_merge, "_fetch_and_verify_live_comments", return_value=([], None)),
        mock.patch.object(auto_merge, "_prepare_and_validate_merge_body", return_value=("merge body\n", None)),
        mock.patch.object(
            auto_merge,
            "_fetch_and_validate_pr_snapshot",
            return_value=(pr_payload, pr_payload["title"], pr_payload["body"], "merge body\n", None),
        ),
    ):
        res = auto_merge.maybe_auto_squash_merge(
            "oahcom/aimba-release-train",
            pr_payload,
            comments=[],
            active_release_branch=RELEASE_BRANCH,
            trusted_logins=frozenset({"owner"}),
            repo_root=repo,
            session_verifier=lambda _ev, _sha: (True, "ok"),
            get_pr_fn=lambda _repo, _num, **_kw: pr_payload,
            get_comments_fn=lambda _repo, _num, **_kw: [],
            get_check_runs_fn=lambda _repo, _sha: [],
            run_merge_fn=_run_merge,
            fetch_overlap_refs_fn=lambda *_a, **_kw: (True, pr_head, ""),
        )

    assert res.merged is True
    assert captured["input_text"] is not None
    assert "Aimba-Overlap-Disposition: merge" in captured["input_text"]


def test_maybe_auto_squash_merge_fetch_failure_fails_closed(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 10\n"}, "pr change")
    pr_payload = {
        "number": 44,
        "title": "feat: update shared",
        "body": "clean",
        "state": "OPEN",
        "isDraft": False,
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "baseRefName": RELEASE_BRANCH,
        "baseRefOid": main_sha,
        "headRefOid": pr_head,
        "createdAt": "2026-01-01T00:00:00Z",
        "isCrossRepository": False,
        "labels": [{"name": "ready-for-release"}],
        "reviewDecision": "APPROVED",
    }
    merge_called = {"count": 0}

    def _run_merge(_cmd, **_kwargs):
        merge_called["count"] += 1
        return SimpleNamespace(returncode=0, stderr="")

    with (
        mock.patch.object(auto_merge, "load_required_checks", return_value=("ci",)),
        mock.patch.object(auto_merge, "evaluate_checks", return_value=("SUCCESS", ["ci"])),
        mock.patch.object(auto_merge, "verify_review_evidence", return_value=(True, "ok")),
        mock.patch.object(auto_merge, "_fetch_and_verify_live_comments", return_value=([], None)),
        mock.patch.object(auto_merge, "_prepare_and_validate_merge_body", return_value=("merge body", None)),
        mock.patch.object(
            auto_merge,
            "_fetch_and_validate_pr_snapshot",
            return_value=(pr_payload, pr_payload["title"], pr_payload["body"], "merge body", None),
        ),
    ):
        res = auto_merge.maybe_auto_squash_merge(
            "oahcom/aimba-release-train",
            pr_payload,
            comments=[],
            active_release_branch=RELEASE_BRANCH,
            trusted_logins=frozenset({"owner"}),
            repo_root=repo,
            session_verifier=lambda _ev, _sha: (True, "ok"),
            get_pr_fn=lambda _repo, _num, **_kw: pr_payload,
            get_comments_fn=lambda _repo, _num, **_kw: [],
            get_check_runs_fn=lambda _repo, _sha: [],
            run_merge_fn=_run_merge,
            fetch_overlap_refs_fn=lambda *_a, **_kw: (False, "", "network timeout"),
        )

    assert res.merged is False
    assert res.status == "refused"
    assert "failed to fetch overlap refs" in res.reason
    assert merge_called["count"] == 0


def test_corrupt_event_path_fails_closed(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    rc = overlap.main(["--event-path", str(bad_json), "--json"])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["status"] == "fail_closed_invalid_event_payload"

    missing = tmp_path / "does_not_exist.json"
    rc_missing = overlap.main(["--event-path", str(missing), "--json"])
    assert rc_missing == 1
    payload_missing = json.loads(capsys.readouterr().out)
    assert payload_missing["ok"] is False
    assert payload_missing["status"] == "fail_closed_invalid_event_payload"

    no_pr = tmp_path / "no_pr.json"
    no_pr.write_text(json.dumps({"action": "synchronize"}), encoding="utf-8")
    rc_no_pr = overlap.main(["--event-path", str(no_pr), "--json"])
    assert rc_no_pr == 1
    payload_no_pr = json.loads(capsys.readouterr().out)
    assert payload_no_pr["status"] == "fail_closed_invalid_event_payload"


def test_conflicting_overlap_disposition_trailer_fails_closed(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")
    body = (
        f"Aimba-Supersedes-Commit: {unp}\n"
        "Aimba-Overlap-Disposition: replace\n"
        "Aimba-Overlap-Reason: conflicting trailer vs label\n"
    )
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "conflicting_overlap_disposition_trailer"


def test_unknown_overlap_foo_label_fails_closed(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")
    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason: unknown label\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:foo"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "invalid_overlap_label"


def test_multi_commit_overlap_all_shas_declared_passes(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp1 = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted 1")
    unp2 = _commit_on_release(repo, {"shared.py": "x = 3\n"}, "unpromoted 2")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 4\n"}, "pr shared")
    body = (
        f"Aimba-Supersedes-Commit: {unp1}\n"
        f"Aimba-Supersedes-Commit: {unp2}\n"
        "Aimba-Overlap-Reason: consolidated both commits\n"
    )
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
    )
    assert res.ok is True
    assert res.status == "overlap_declared_valid"
    assert set(res.overlapped_commits) == {unp1, unp2}


def test_code_block_supersedes_example_does_not_false_positive(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")
    body = (
        "Example usage: `Aimba-Supersedes-Commit: <sha>`\n"
        "```\n"
        "Aimba-Supersedes-Commit: not-a-real-sha\n"
        "```\n"
        f"Aimba-Supersedes-Commit: {unp}\n"
        "Aimba-Overlap-Reason: real declaration outside code block\n"
    )
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
    )
    assert res.ok is True
    assert res.status == "overlap_declared_valid"
    assert res.declared_supersedes_commits == (unp,)


def test_try_reconcile_cherry_pick_conflict_propagates_overlap_disposition() -> None:
    from scripts.ci import release_train_git_utils as git_utils

    sha = "a" * 40
    sup_sha = "b" * 40
    body = (
        f"Aimba-Supersedes-Commit: {sha}\n"
        "Aimba-Overlap-Disposition: merge\n"
        "Aimba-Overlap-Reason: fold together\n"
    )
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    later_item = {
        "commit": {"sha": sup_sha},
        "pr_meta": {"headRefOid": sup_sha, "body": body},
        "review_evidence": {"verified_head_sha": sup_sha, "verified_pr_body_sha256": digest},
    }
    captured: dict[str, str] = {}

    def _fake_select(_sha, _unmerged, _later, _conv, _run_git, credit_out, **_kw):
        credit_out[sha] = sup_sha
        return "ours"

    def _fake_apply(_sha, _unmerged, _strat, _run_git, *, supersedes_sha="", overlap_disposition=""):
        captured["supersedes_sha"] = supersedes_sha
        captured["overlap_disposition"] = overlap_disposition
        return "replayed"

    with (
        mock.patch.object(git_utils, "_select_conflict_reconciliation_strategy", side_effect=_fake_select),
        mock.patch.object(git_utils, "_apply_conflict_reconciliation", side_effect=_fake_apply),
    ):
        status = git_utils._try_reconcile_cherry_pick_conflict(
            sha,
            {"shared.py"},
            [later_item],
            sup_sha,
            lambda _cmd: SimpleNamespace(returncode=0, stdout="", stderr=""),
            missing_ancestor=False,
        )

    assert status == "replayed"
    assert captured["supersedes_sha"] == sup_sha
    assert captured["overlap_disposition"] == "merge"


def test_real_shallow_clone_depth1_fails_closed(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted 1")
    _commit_on_release(repo, {"shared.py": "x = 3\n"}, "unpromoted 2")
    shallow_dir = tmp_path / "shallow"
    _git(tmp_path, "clone", "--depth=1", f"--branch={RELEASE_BRANCH}", f"file://{repo}", str(shallow_dir))
    assert _git(shallow_dir, "rev-parse", "--is-shallow-repository") == "true"

    res = overlap.validate_pr_file_overlap(
        shallow_dir,
        base_ref=RELEASE_BRANCH,
        pr_head="HEAD",
    )
    assert res.ok is False
    assert res.status in ("fail_closed_missing_ref", "fail_closed_shallow_or_missing_merge_base")
    assert "fetch-depth: 0" in res.reason


def test_default_fetch_overlap_refs_bare_remote_stale_and_base_sha_mismatch(tmp_path: Path) -> None:
    # Set up a real bare remote with main, release/2026-12-19, and refs/pull/77/head.
    bare = tmp_path / "origin.git"
    _git(tmp_path, "init", "--bare", str(bare))

    seed = tmp_path / "seed"
    seed.mkdir()
    _git(seed, "init", "-b", "main")
    _git(seed, "config", "user.name", "Test Bot")
    _git(seed, "config", "user.email", "test@example.com")
    (seed / "shared.py").write_text("x = 1\n", encoding="utf-8")
    _git(seed, "add", "-A")
    _git(seed, "commit", "-m", "initial")
    main_sha = _git(seed, "rev-parse", "HEAD")
    _git(seed, "remote", "add", "origin", str(bare))
    _git(seed, "push", "origin", f"HEAD:refs/heads/main", f"HEAD:refs/heads/{RELEASE_BRANCH}")

    # PR #77 modifies shared.py based on main_sha.
    _git(seed, "checkout", "-b", "pr-77", main_sha)
    (seed / "shared.py").write_text("x = 10\n", encoding="utf-8")
    _git(seed, "commit", "-am", "pr 77 edit")
    pr_head = _git(seed, "rev-parse", "HEAD")
    _git(seed, "push", "origin", f"{pr_head}:refs/pull/77/head")

    # Local clone starts with stale origin/release/2026-12-19 == main_sha.
    local = tmp_path / "local"
    _git(tmp_path, "clone", str(bare), str(local))
    _git(local, "fetch", "origin", f"+refs/heads/{RELEASE_BRANCH}:refs/remotes/origin/{RELEASE_BRANCH}")

    # Advance bare remote release/2026-12-19 with a sibling overlapping commit.
    _git(seed, "checkout", "-B", RELEASE_BRANCH, main_sha)
    (seed / "shared.py").write_text("x = 20\n", encoding="utf-8")
    _git(seed, "commit", "-am", "sibling merge on release")
    new_base_sha = _git(seed, "rev-parse", "HEAD")
    _git(seed, "push", "origin", f"{new_base_sha}:refs/heads/{RELEASE_BRANCH}")

    # 1) expected_base_sha mismatch (stale main_sha vs fetched new_base_sha) fails closed.
    ok_mismatch, _, err_mismatch = auto_merge._default_fetch_overlap_refs(
        local,
        base_ref=RELEASE_BRANCH,
        pr_number=77,
        head_sha=pr_head,
        expected_base_sha=main_sha,
    )
    assert ok_mismatch is False
    assert "does not match expected base" in err_mismatch

    # 2) Matching expected_base_sha succeeds and fetches the new overlapping ref.
    ok_match, fetched_pr_ref, err_match = auto_merge._default_fetch_overlap_refs(
        local,
        base_ref=RELEASE_BRANCH,
        pr_number=77,
        head_sha=pr_head,
        expected_base_sha=new_base_sha,
    )
    assert ok_match is True
    assert err_match == ""
    assert fetched_pr_ref == "refs/remotes/origin/pr-77-head"

    # 3) Running validate_pr_file_overlap on the freshly fetched refs catches the overlap.
    res = overlap.validate_pr_file_overlap(
        local,
        base_ref=RELEASE_BRANCH,
        pr_head=fetched_pr_ref,
        labels=[],
        owners_config_path=_REAL_OWNERS_CONFIG,
    )
    assert res.ok is False
    assert res.status == "invalid_overlap_label_count"
    assert res.overlapped_commits == (new_base_sha,)


_REAL_OWNERS_CONFIG = Path(__file__).resolve().parent / "config" / "release-owners.json"


def test_cross_domain_barrier_blocks_3_business_owners_on_dirty_release(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"crates/memory-domain/mod.rs": "// unp\n"}, "unpromoted B edit")
    pr_head = _commit_pr_branch(
        repo,
        main_sha,
        {
            "crates/memory-domain/mod.rs": "// B\n",
            "crates/agent-integration/mod.rs": "// C\n",
            "crates/memory-store/mod.rs": "// D\n",
        },
        "pr touching B, C, D",
    )
    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason: cross domain\n"
    for label in ("overlap:merge", "overlap:replace"):
        res = overlap.validate_pr_file_overlap(
            repo,
            base_ref=RELEASE_BRANCH,
            pr_head=pr_head,
            labels=[label],
            pr_body=body,
            owners_config_path=_REAL_OWNERS_CONFIG,
        )
        assert res.ok is False
        assert res.status == "cross_domain_barrier_dirty_release"
        assert "B" in res.reason and "C" in res.reason and "D" in res.reason


def test_cross_domain_barrier_counts_chief_owner_a(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"crates/memory-domain/mod.rs": "// unp\n"}, "unpromoted B edit")
    # Touches Chief Owner A (Cargo.toml), B, and C = 3 non-cross-cutting domains.
    pr_head = _commit_pr_branch(
        repo,
        main_sha,
        {
            "Cargo.toml": "[package]\nname = \"x\"\n",
            "crates/memory-domain/mod.rs": "// B\n",
            "crates/agent-integration/mod.rs": "// C\n",
        },
        "pr touching A, B, C",
    )
    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason: chief plus two\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
        owners_config_path=_REAL_OWNERS_CONFIG,
    )
    assert res.ok is False
    assert res.status == "cross_domain_barrier_dirty_release"
    assert "A" in res.reason and "B" in res.reason and "C" in res.reason


def test_missing_default_owners_config_on_dirty_release_fails_closed(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    # Remove default scripts/ci/config/release-owners.json on a dirty release branch.
    cfg = repo / "scripts" / "ci" / "config" / "release-owners.json"
    cfg.unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "remove owners config")
    _git(repo, "update-ref", "refs/remotes/origin/main", _git(repo, "rev-parse", "HEAD"))
    dirty_base = _git(repo, "rev-parse", "HEAD")
    _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted edit")
    pr_head = _commit_pr_branch(repo, dirty_base, {"other.py": "y = 1\n"}, "pr without owners config")

    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=[],
    )
    assert res.ok is False
    assert res.status == "fail_closed_invalid_owners_config"


def test_duplicate_conflicting_disposition_trailers_fail_closed(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"shared.py": "x = 2\n"}, "unpromoted")
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 3\n"}, "pr shared")
    body = (
        f"Aimba-Supersedes-Commit: {unp}\n"
        "Aimba-Overlap-Disposition: merge\n"
        "Aimba-Overlap-Disposition: replace\n"
        "Aimba-Overlap-Reason: conflicting duplicate trailers\n"
    )
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
    )
    assert res.ok is False
    assert res.status == "conflicting_overlap_disposition_trailer"

    # Code-block example must not suppress trailer injection.
    example_body = "```\nAimba-Overlap-Disposition: replace\n```\nPR text\n"
    injected = overlap.inject_overlap_disposition_trailer(example_body, "merge")
    assert injected.endswith("Aimba-Overlap-Disposition: merge\n")

    # Reconciliation must refuse conflicting duplicate trailers.
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    item = {
        "commit": {"sha": pr_head},
        "pr_meta": {"headRefOid": pr_head, "body": body},
        "review_evidence": {"verified_head_sha": pr_head, "verified_pr_body_sha256": digest},
    }
    assert recon._extract_overlap_disposition(item) == ""
    assert recon._has_conflicting_overlap_disposition(item) is True
    assert recon._extract_superseded_commit_refs(item) == ()


def test_cross_domain_barrier_allows_3_business_owners_on_clean_release(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    # No unpromoted commits on origin/release/2026-12-19 (clean branch).
    pr_head = _commit_pr_branch(
        repo,
        main_sha,
        {
            "crates/memory-domain/mod.rs": "// B\n",
            "crates/agent-integration/mod.rs": "// C\n",
            "crates/memory-store/mod.rs": "// D\n",
        },
        "pr touching B, C, D on clean release",
    )
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=[],
        owners_config_path=_REAL_OWNERS_CONFIG,
    )
    assert res.ok is True
    assert res.status == "no_overlap"


def test_cross_domain_barrier_excludes_cross_cutting_owner_k(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    unp = _commit_on_release(repo, {"crates/memory-domain/mod.rs": "// unp\n"}, "unpromoted B edit")
    # Touches B + C + cross-cutting K (via .rs) = 3 total including K, but only 2 business owners.
    pr_head = _commit_pr_branch(
        repo,
        main_sha,
        {
            "crates/memory-domain/mod.rs": "// B\n",
            "crates/agent-integration/mod.rs": "// C\n",
        },
        "pr touching B, C, and K",
    )
    body = f"Aimba-Supersedes-Commit: {unp}\nAimba-Overlap-Reason: two business domains plus K\n"
    res = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_head,
        labels=["overlap:merge"],
        pr_body=body,
        owners_config_path=_REAL_OWNERS_CONFIG,
    )
    assert res.ok is True
    assert res.status == "overlap_declared_valid"


def test_overlap_merge_does_not_evict_or_replace_in_reconciliation() -> None:
    sha = "1" * 40
    sup_sha = "2" * 40

    def _make_item(disposition: str) -> dict:
        body = (
            f"Aimba-Supersedes-Commit: {sha}\n"
            f"Aimba-Overlap-Disposition: {disposition}\n"
            "Aimba-Overlap-Reason: test disposition\n"
        )
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
        return {
            "commit": {"sha": sup_sha},
            "pr_meta": {"headRefOid": sup_sha, "body": body},
            "review_evidence": {"verified_head_sha": sup_sha, "verified_pr_body_sha256": digest},
        }

    merge_item = _make_item("merge")
    replace_item = _make_item("replace")
    revert_item = _make_item("revert-old")

    # _extract_superseded_commit_refs returns empty for merge, non-empty for replace/revert-old.
    assert recon._extract_superseded_commit_refs(merge_item) == ()
    assert recon._extract_superseded_commit_refs(replace_item) == (sha,)
    assert recon._extract_superseded_commit_refs(revert_item) == (sha,)

    # select_conflict_reconciliation_strategy refuses merge even with custom extractor returning sha.
    no_conflict = lambda *_a, **_kw: (False, [])
    run_git = lambda _cmd: SimpleNamespace(returncode=0, stdout="", stderr="")
    assert (
        recon.select_conflict_reconciliation_strategy(
            sha,
            {"shared.py"},
            [merge_item],
            sup_sha,
            run_git,
            merge_tree_conflicts_fn=no_conflict,
            extract_superseded_refs_fn=lambda _it, run_git=None: (sha,),
            matches_commit_sha_fn=recon._matches_commit_sha,
        )
        is None
    )
    for item in (replace_item, revert_item):
        assert (
            recon.select_conflict_reconciliation_strategy(
                sha,
                {"shared.py"},
                [item],
                sup_sha,
                run_git,
                merge_tree_conflicts_fn=no_conflict,
                extract_superseded_refs_fn=recon._extract_superseded_commit_refs,
                matches_commit_sha_fn=recon._matches_commit_sha,
            )
            == "ours"
        )

    # apply_conflict_reconciliation refuses ours-drop when overlap_disposition == 'merge'.
    assert (
        recon.apply_conflict_reconciliation(
            sha,
            {"shared.py"},
            "ours",
            run_git,
            supersedes_sha=sup_sha,
            overlap_disposition="merge",
        )
        is None
    )


@pytest.mark.parametrize(
    "ev_disp,body_disp",
    [
        ("merge", "replace"),
        ("replace", "merge"),
    ],
)
def test_conflicting_evidence_vs_body_overlap_disposition_fails_closed(
    ev_disp: str, body_disp: str,
) -> None:
    sha = "3" * 40
    sup_sha = "4" * 40
    body = (
        f"Aimba-Supersedes-Commit: {sha}\n"
        f"Aimba-Overlap-Disposition: {body_disp}\n"
        "Aimba-Overlap-Reason: cross-source conflict test\n"
    )
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    item = {
        "commit": {"sha": sup_sha},
        "pr_meta": {"headRefOid": sup_sha, "body": body},
        "review_evidence": {
            "verified_head_sha": sup_sha,
            "verified_pr_body_sha256": digest,
            "overlap_disposition": ev_disp,
        },
    }
    assert recon._extract_overlap_disposition(item) == ""
    assert recon._has_conflicting_overlap_disposition(item) is True
    assert recon._extract_superseded_commit_refs(item) == ()

    no_conflict = lambda *_a, **_kw: (False, [])
    run_git = lambda _cmd: SimpleNamespace(returncode=0, stdout="", stderr="")
    assert (
        recon.select_conflict_reconciliation_strategy(
            sha,
            {"shared.py"},
            [item],
            sup_sha,
            run_git,
            merge_tree_conflicts_fn=no_conflict,
            extract_superseded_refs_fn=lambda _it, run_git=None: (sha,),
            matches_commit_sha_fn=recon._matches_commit_sha,
        )
        is None
    )


def test_maybe_auto_squash_merge_non_release_base_skips_fetch_overlap_refs(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    pr_head = _commit_pr_branch(repo, main_sha, {"shared.py": "x = 20\n"}, "pr to main")
    pr_payload = {
        "number": 45,
        "title": "feat: direct main squash",
        "body": "clean",
        "state": "OPEN",
        "isDraft": False,
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
        "baseRefName": RELEASE_BRANCH,
        "baseRefOid": main_sha,
        "headRefOid": pr_head,
        "createdAt": "2026-01-01T00:00:00Z",
        "isCrossRepository": False,
        "labels": [{"name": "ready-for-release"}],
        "reviewDecision": "APPROVED",
    }
    locked_main_pr = dict(pr_payload, baseRefName="main")
    fetch_called = {"count": 0}
    merge_called = {"count": 0}

    def _unexpected_fetch(*_a, **_kw):
        fetch_called["count"] += 1
        return (False, "", "should not be called for non-release base")

    def _run_merge(_cmd, **_kwargs):
        merge_called["count"] += 1
        return SimpleNamespace(returncode=0, stderr="")

    with (
        mock.patch.object(auto_merge, "load_required_checks", return_value=("ci",)),
        mock.patch.object(auto_merge, "evaluate_checks", return_value=("SUCCESS", ["ci"])),
        mock.patch.object(auto_merge, "verify_review_evidence", return_value=(True, "ok")),
        mock.patch.object(auto_merge, "_fetch_and_verify_live_comments", return_value=([], None)),
        mock.patch.object(auto_merge, "_prepare_and_validate_merge_body", return_value=("merge body", None)),
        mock.patch.object(
            auto_merge,
            "_fetch_and_validate_pr_snapshot",
            return_value=(locked_main_pr, locked_main_pr["title"], locked_main_pr["body"], "merge body", None),
        ),
    ):
        res = auto_merge.maybe_auto_squash_merge(
            "oahcom/aimba-release-train",
            pr_payload,
            comments=[],
            active_release_branch=RELEASE_BRANCH,
            trusted_logins=frozenset({"owner"}),
            repo_root=repo,
            session_verifier=lambda _ev, _sha: (True, "ok"),
            get_pr_fn=lambda _repo, _num, **_kw: pr_payload,
            get_comments_fn=lambda _repo, _num, **_kw: [],
            get_check_runs_fn=lambda _repo, _sha: [],
            run_merge_fn=_run_merge,
            fetch_overlap_refs_fn=_unexpected_fetch,
        )

    assert fetch_called["count"] == 0
    assert merge_called["count"] == 1
    assert res.merged is True


def test_explicit_owners_config_path_custom_and_fail_closed(tmp_path: Path) -> None:
    repo, main_sha = _init_repo(tmp_path)
    # 1. Explicit missing path fails closed even on a clean release branch.
    clean_pr = _commit_pr_branch(repo, main_sha, {"dom1/a.py": "1\n"}, "clean pr")
    res_missing = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=clean_pr,
        owners_config_path=str(tmp_path / "does-not-exist.json"),
    )
    assert res_missing.ok is False
    assert res_missing.status == "fail_closed_invalid_owners_config"

    # 2. Explicit invalid JSON path fails closed.
    bad_cfg = tmp_path / "bad-owners.json"
    bad_cfg.write_text("{not valid json", encoding="utf-8")
    res_bad = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=clean_pr,
        owners_config_path=bad_cfg,
    )
    assert res_bad.ok is False
    assert res_bad.status == "fail_closed_invalid_owners_config"

    # 3. Custom valid owners_config_path (passed as str) is respected on a dirty release branch.
    custom_cfg = tmp_path / "custom-owners.json"
    custom_cfg_data = json.loads(_REAL_OWNERS_CONFIG.read_text(encoding="utf-8"))
    for owner_id, prefix in (("A", "dom1/"), ("B", "dom2/"), ("C", "dom3/")):
        custom_cfg_data["owners"][owner_id]["path_prefixes"] = [prefix]
        custom_cfg_data["owners"][owner_id]["root_files"] = []
    custom_cfg.write_text(json.dumps(custom_cfg_data), encoding="utf-8")
    _commit_on_release(repo, {"unrelated.py": "unpromoted = 1\n"}, "unpromoted")

    pr_3dom = _commit_pr_branch(
        repo,
        main_sha,
        {"dom1/a.py": "1\n", "dom2/b.py": "2\n", "dom3/c.py": "3\n"},
        "3 custom domains",
    )
    res_blocked = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_3dom,
        owners_config_path=str(custom_cfg),
    )
    assert res_blocked.ok is False
    assert res_blocked.status == "cross_domain_barrier_dirty_release"

    pr_2dom = _commit_pr_branch(
        repo,
        main_sha,
        {"dom1/a.py": "1\n", "dom2/b.py": "2\n"},
        "2 custom domains",
    )
    res_ok = overlap.validate_pr_file_overlap(
        repo,
        base_ref=RELEASE_BRANCH,
        pr_head=pr_2dom,
        owners_config_path=str(custom_cfg),
    )
    assert res_ok.ok is True


@pytest.mark.parametrize("bad_value", ["", "   "])
def test_cli_owners_config_empty_fails_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bad_value: str,
) -> None:
    repo, main_sha = _init_repo(tmp_path)
    _commit_pr_branch(repo, main_sha, {"a.py": "1\n"}, "clean pr")
    rc = overlap.main([
        "--repo-dir", str(repo),
        "--base-ref", RELEASE_BRANCH,
        "--owners-config", bad_value,
        "--json",
    ])
    assert rc == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["status"] == "fail_closed_invalid_owners_config"


def test_default_fetch_overlap_refs_expected_base_sha_boundaries(tmp_path: Path) -> None:
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
    seed = tmp_path / "seed"
    subprocess.run(["git", "clone", str(bare), str(seed)], check=True, capture_output=True)
    _git(seed, "config", "user.email", "t@example.com")
    _git(seed, "config", "user.name", "Test")
    (seed / "f.py").write_text("base\n", encoding="utf-8")
    _git(seed, "add", "f.py")
    _git(seed, "commit", "-m", "base")
    _git(seed, "push", "origin", "main")
    _git(seed, "checkout", "-b", RELEASE_BRANCH)
    _git(seed, "push", "origin", RELEASE_BRANCH)
    _git(seed, "checkout", "-b", "feat/pr-46")
    (seed / "f.py").write_text("pr\n", encoding="utf-8")
    _git(seed, "add", "f.py")
    _git(seed, "commit", "-m", "pr 46")
    pr_head = _git(seed, "rev-parse", "HEAD")
    _git(seed, "push", "origin", "HEAD:refs/pull/46/head")

    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", str(bare), str(clone)], check=True, capture_output=True)

    for invalid in ("", "   ", "deadbeef"):
        ok, ref, err = overlap._default_fetch_overlap_refs(
            clone,
            base_ref=RELEASE_BRANCH,
            pr_number=46,
            head_sha=pr_head,
            expected_base_sha=invalid,
        )
        assert ok is False
        assert ref == ""
        assert "invalid or empty expected_base_sha" in err

    # None skips base SHA check and succeeds.
    ok_none, ref_none, err_none = overlap._default_fetch_overlap_refs(
        clone,
        base_ref=RELEASE_BRANCH,
        pr_number=46,
        head_sha=pr_head,
        expected_base_sha=None,
    )
    assert ok_none is True, err_none
    assert ref_none == "refs/remotes/origin/pr-46-head"

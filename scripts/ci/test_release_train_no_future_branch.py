"""Offline regression tests ensuring unpromoted runs never create future next_branch."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.ci.release_train as rt  # noqa: E402


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


def _init_local_repo(root: Path, *, create_today: Optional[str] = None) -> tuple[Path, Path, str]:
    bare = root / "origin.git"
    work = root / "work"
    work.mkdir()
    _git(root, "init", "--bare", str(bare))
    _git(work, "init", "-b", "main")
    _git(work, "config", "user.name", "Test")
    _git(work, "config", "user.email", "test@example.invalid")
    (work / "README.md").write_text("base\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", "base commit")
    _git(work, "remote", "add", "origin", str(bare))
    _git(work, "push", "origin", "main")
    main_sha = _git(work, "rev-parse", "HEAD")
    if create_today:
        _git(work, "branch", create_today)
        _git(work, "push", "origin", create_today)
    return bare, work, main_sha


def _make_local_remote_run(bare: Path):
    real_run = rt.GitHubCLI._run

    def _wrapped(self_gh, args, *, input_text=None, cwd=None, env=None, timeout=None):
        argv = list(args)
        if argv[:2] == ["gh", "pr"] and argv[2:3] in (["list"], ["edit"]):
            return "[]" if argv[2] == "list" else ""
        rewritten = [
            str(bare) if str(arg).startswith("https://github.com/") else arg
            for arg in argv
        ]
        return real_run(
            self_gh,
            rewritten,
            input_text=input_text,
            cwd=cwd,
            env=env,
            timeout=timeout,
        )

    return _wrapped


def _add_pr_ref(bare: Path, work: Path, pr_number: int) -> str:
    _git(work, "checkout", "-B", f"pr-branch-{pr_number}", "main")
    (work / f"feature_{pr_number}.txt").write_text(f"pr {pr_number}\n", encoding="utf-8")
    _git(work, "add", ".")
    _git(work, "commit", "-m", f"feat: PR #{pr_number}")
    pr_sha = _git(work, "rev-parse", "HEAD")
    _git(work, "push", "origin", f"HEAD:refs/pull/{pr_number}/head")
    _git(work, "checkout", "main")
    return pr_sha


class ReleaseTrainNoFutureBranchTests(unittest.TestCase):
    def test_no_changes_and_missing_today_branch_never_creates_or_protects_next_branch(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, _work, main_sha = _init_local_repo(root, create_today=None)
            db = root / "session.sqlite3"
            db.touch()
            ensure_calls: list[tuple[str, str]] = []
            protection_calls: list[tuple[str, bool]] = []

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.ra, "load_release_owners_from_git", return_value={}),
                mock.patch.object(rt.GitHubCLI, "_run", new=_make_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(
                    rt.GitHubCLI,
                    "ensure_branch",
                    side_effect=lambda br, sha: ensure_calls.append((br, sha)),
                ),
                mock.patch.object(
                    rt.GitHubCLI,
                    "reconcile_integration_release_protection",
                    side_effect=lambda br, _checks, *, locked=False: protection_calls.append((br, locked)),
                ),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertFalse(result["promoted"])
            self.assertEqual(result["approval_status"], "no_changes")
            self.assertEqual(result["main_before"], main_sha)
            self.assertEqual(result["main_after"], main_sha)
            self.assertEqual(ensure_calls, [])
            self.assertEqual(protection_calls, [])
            chk = subprocess.run(
                ["git", "show-ref", "--verify", f"refs/heads/{nxt}"],
                cwd=bare,
                capture_output=True,
            )
            self.assertNotEqual(chk.returncode, 0)

    def test_unpromoted_with_existing_today_branch_skips_next_branch_and_unlocks_today(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, _work, _main_sha = _init_local_repo(root, create_today=today)
            db = root / "session.sqlite3"
            db.touch()
            ensure_calls: list[tuple[str, str]] = []
            protection_calls: list[tuple[str, bool]] = []

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.ra, "load_release_owners_from_git", return_value={}),
                mock.patch.object(rt.GitHubCLI, "_run", new=_make_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=True),
                mock.patch.object(rt.GitHubCLI, "tag_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(
                    rt.GitHubCLI,
                    "ensure_branch",
                    side_effect=lambda br, sha: ensure_calls.append((br, sha)),
                ),
                mock.patch.object(
                    rt.GitHubCLI,
                    "reconcile_integration_release_protection",
                    side_effect=lambda br, _checks, *, locked=False: protection_calls.append((br, locked)),
                ),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertFalse(result["promoted"])
            self.assertEqual(result["approval_status"], "no_changes")
            self.assertEqual(ensure_calls, [])
            self.assertIn((today, True), protection_calls)
            self.assertIn((today, False), protection_calls)
            self.assertFalse(any(br == nxt for br, _locked in protection_calls))

    def test_unapproved_candidate_never_creates_or_protects_next_branch(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, work, main_sha = _init_local_repo(root, create_today=None)
            pr_sha = _add_pr_ref(bare, work, 201)
            db = root / "session.sqlite3"
            db.touch()
            cand_pr = rt.CandidatePR(
                number=201,
                title="feat: test unapproved PR",
                head_sha=pr_sha,
                base_branch="main",
                created_at="2026-12-08T00:00:00Z",
                labels=[rt.READY_LABEL],
                checks={c: "success" for c in rt.REQUIRED_CHECKS},
                is_draft=False,
                comments=[],
            )
            ensure_calls: list[tuple[str, str]] = []
            protection_calls: list[tuple[str, bool]] = []
            denied_decision = SimpleNamespace(
                approved=False,
                rejected_prs=[],
                reason="missing_owner_approval",
                approvals=[],
            )

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.ra, "load_release_owners_from_git", return_value={"A": {"id": "A"}}),
                mock.patch.object(rt.ra, "resolve_impacted_owners", return_value=(["B"], "A")),
                mock.patch.object(rt.ra, "verify_all_owner_approvals", return_value=denied_decision),
                mock.patch.object(rt.GitHubCLI, "_run", new=_make_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[cand_pr]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(
                    rt.GitHubCLI,
                    "get_check_runs",
                    return_value=[{
                        "name": "required-check",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": 15368},
                    }],
                ),
                mock.patch.object(
                    rt.GitHubCLI,
                    "ensure_branch",
                    side_effect=lambda br, sha: ensure_calls.append((br, sha)),
                ),
                mock.patch.object(
                    rt.GitHubCLI,
                    "reconcile_integration_release_protection",
                    side_effect=lambda br, _checks, *, locked=False: protection_calls.append((br, locked)),
                ),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertFalse(result["promoted"])
            self.assertEqual(result["approval_status"], "missing_owner_approval")
            self.assertEqual(result["main_after"], main_sha)
            self.assertEqual(ensure_calls, [])
            self.assertEqual(protection_calls, [])

    def test_promoted_true_creates_and_protects_next_branch(self) -> None:
        today, nxt = rt.daily_release_branches()
        today_tag = rt.daily_release_tag()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, work, main_sha = _init_local_repo(root, create_today=None)
            pr_sha = _add_pr_ref(bare, work, 202)
            db = root / "session.sqlite3"
            db.touch()
            cand_pr = rt.CandidatePR(
                number=202,
                title="feat: approved PR",
                head_sha=pr_sha,
                base_branch="main",
                created_at="2026-12-08T00:00:00Z",
                labels=[rt.READY_LABEL],
                checks={c: "success" for c in rt.REQUIRED_CHECKS},
                is_draft=False,
                comments=[],
            )
            ensure_calls: list[tuple[str, str]] = []
            protection_calls: list[tuple[str, bool]] = []

            def fake_ensure_branch(_self_gh, branch: str, sha: str) -> None:
                ensure_calls.append((branch, sha))
                chk = subprocess.run(
                    ["git", "show-ref", "--verify", f"refs/heads/{branch}"],
                    cwd=bare,
                    capture_output=True,
                )
                if chk.returncode != 0:
                    _git(bare, "update-ref", f"refs/heads/{branch}", sha)

            approved_decision = SimpleNamespace(
                approved=True,
                rejected_prs=[],
                reason="approved",
                approvals=[
                    SimpleNamespace(
                        owner="A",
                        verdict="APPROVE",
                        session_id="sess-a-1",
                        summary="Approved.",
                    )
                ],
            )

            with (
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value=today_tag),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch.object(rt.ra, "load_release_owners_from_git", return_value={"A": {"id": "A"}}),
                mock.patch.object(rt.ra, "resolve_impacted_owners", return_value=(["B"], "A")),
                mock.patch.object(rt.ra, "verify_all_owner_approvals", return_value=approved_decision),
                mock.patch.object(rt.GitHubCLI, "_run", new=_make_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", return_value=False),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[cand_pr]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "_update_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "create_github_release", return_value=today_tag),
                mock.patch.object(
                    rt.GitHubCLI,
                    "get_check_runs",
                    return_value=[{
                        "name": "required-check",
                        "status": "completed",
                        "conclusion": "success",
                        "app": {"id": 15368},
                    }],
                ),
                mock.patch.object(rt.GitHubCLI, "ensure_branch", new=fake_ensure_branch),
                mock.patch.object(
                    rt.GitHubCLI,
                    "reconcile_integration_release_protection",
                    side_effect=lambda br, _checks, *, locked=False: protection_calls.append((br, locked)),
                ),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertTrue(result["promoted"])
            self.assertEqual(result["release_tag"], today_tag)
            self.assertNotEqual(result["main_after"], main_sha)
            target_sha = result["main_after"]
            self.assertNotIn(nxt, [br for br, _ in ensure_calls])
            self.assertNotIn((nxt, False), protection_calls)
            self.assertEqual(protection_calls[-1], (today, False))
            today_ref_sha = _git(bare, "rev-parse", f"refs/heads/{today}")
            self.assertEqual(today_ref_sha, target_sha)
            chk_next = subprocess.run(
                ["git", "show-ref", "--verify", f"refs/heads/{nxt}"],
                cwd=bare,
                capture_output=True,
            )
            self.assertNotEqual(chk_next.returncode, 0)


if __name__ == "__main__":
    unittest.main()

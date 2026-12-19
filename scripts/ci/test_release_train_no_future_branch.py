"""Offline regression tests ensuring unpromoted runs never create future next_branch."""
from __future__ import annotations

import contextlib
import subprocess
import sys
import tempfile
import unittest
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.ci.release_train as rt  # noqa: E402
from scripts.ci.test_git_gh_helpers_support import run_git  # noqa: E402

_FROZEN_SAME_DAY_CST = datetime(2026, 12, 8, 10, 0, tzinfo=rt.CST)


@contextlib.contextmanager
def _freeze_cst_clock(frozen_now: datetime):
    """Freeze wall-clock datetime.now() across release_train and policy modules without mocking policy logic."""

    class _FrozenDateTime(datetime):
        @classmethod
        def now(cls, tz=None):
            return frozen_now.astimezone(tz) if tz is not None else frozen_now.replace(tzinfo=None)

    phase2_mod = sys.modules[rt.run_phase2_promotion.__module__]
    locking_mod = sys.modules[rt._may_unlock_unpromoted_release.__module__]
    candidates = [
        rt,
        locking_mod,
        sys.modules[rt.daily_release_branches.__module__],
        sys.modules[phase2_mod.may_unlock_release_date.__module__],
        sys.modules[locking_mod.may_unlock_release_date.__module__],
    ]
    seen: set[int] = set()
    with contextlib.ExitStack() as stack:
        for mod in candidates:
            if id(mod) in seen or not hasattr(mod, "datetime"):
                continue
            seen.add(id(mod))
            stack.enter_context(mock.patch.object(mod, "datetime", _FrozenDateTime))
        yield


def _git(cwd: Path, *args: str) -> str:
    return run_git(cwd, *args, check=True).stdout.strip()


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
        if argv[:2] == ["gh", "api"] and len(argv) >= 3 and "/issues/" in str(argv[2]):
            issue_num = int(str(argv[2]).rsplit("/", 1)[-1])
            return f'{{"number": {issue_num}, "state": "open"}}'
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
                _freeze_cst_clock(_FROZEN_SAME_DAY_CST),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch("scripts.ci.pr_owner_gate.load_release_owners_from_git", return_value={}),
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
                _freeze_cst_clock(_FROZEN_SAME_DAY_CST),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch("scripts.ci.pr_owner_gate.load_release_owners_from_git", return_value={}),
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
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value=None),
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
            self.assertNotIn((today, True), protection_calls)
            self.assertIn((today, False), protection_calls)
            self.assertFalse(any(br == nxt for br, _locked in protection_calls))

    def test_unapproved_candidate_never_creates_or_protects_next_branch(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, work, main_sha = _init_local_repo(root, create_today=today)
            pr_sha = _add_pr_ref(bare, work, 201)
            db = root / "session.sqlite3"
            db.touch()
            cand_pr = rt.CandidatePR(
                number=201,
                title="feat: test unapproved PR",
                head_sha=pr_sha,
                base_branch=today,
                created_at="2026-12-08T00:00:00Z",
                labels=[rt.READY_LABEL],
                checks={c: "success" for c in rt.REQUIRED_CHECKS},
                is_draft=False,
                comments=[],
                closing_issues=[9201],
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
                _freeze_cst_clock(_FROZEN_SAME_DAY_CST),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch("scripts.ci.pr_owner_gate.load_release_owners_from_git", return_value={"A": {"id": "A"}}),
                mock.patch("scripts.ci.pr_owner_gate.resolve_impacted_owners", return_value=(["B"], "A")),
                mock.patch("scripts.ci.pr_owner_gate.verify_all_owner_approvals", return_value=denied_decision),
                mock.patch.object(rt.GitHubCLI, "_run", new=_make_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", side_effect=lambda br: br == today),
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
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value=None),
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
            self.assertEqual({br for br, _ in protection_calls}, {today})

    def test_promoted_true_creates_and_protects_next_branch(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, work, main_sha = _init_local_repo(root, create_today=today)
            pr_sha = _add_pr_ref(bare, work, 202)
            db = root / "session.sqlite3"
            db.touch()
            cand_pr = rt.CandidatePR(
                number=202,
                title="feat: approved PR",
                head_sha=pr_sha,
                base_branch=today,
                created_at="2026-12-08T00:00:00Z",
                labels=[rt.READY_LABEL],
                checks={c: "success" for c in rt.REQUIRED_CHECKS},
                is_draft=False,
                comments=[],
                closing_issues=[9202],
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
                _freeze_cst_clock(_FROZEN_SAME_DAY_CST),
                mock.patch.object(rt, "daily_release_branches", return_value=(today, nxt)),
                mock.patch.object(rt, "daily_release_tag", return_value="v2026.12.08"),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch("scripts.ci.pr_owner_gate.load_release_owners_from_git", return_value={"A": {"id": "A"}}),
                mock.patch("scripts.ci.pr_owner_gate.resolve_impacted_owners", return_value=(["B"], "A")),
                mock.patch("scripts.ci.pr_owner_gate.verify_all_owner_approvals", return_value=approved_decision),
                mock.patch.object(rt.GitHubCLI, "_run", new=_make_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", side_effect=lambda br: br == today),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[cand_pr]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "_update_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "create_github_release", return_value="v2026.12.08"),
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
                mock.patch.object(rt, "retarget_rollover_open_prs", return_value=None),
            ):
                result = rt.run_release_train(
                    "oahcom/AiMemoryBrainArchitecture",
                    dry_run=False,
                    lock_file=str(root / "release-train.lock"),
                    require_review_evidence=False,
                    session_db=str(db),
                )

            self.assertTrue(result["promoted"])
            self.assertEqual(result["release_tag"], "v2026.12.08")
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

    def test_promoted_historical_release_date_after_midnight_stays_locked(self) -> None:
        today, nxt = "release/2026-12-08", "release/2026-12-09"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare, work, main_sha = _init_local_repo(root, create_today=today)
            pr_sha = _add_pr_ref(bare, work, 203)
            db = root / "session.sqlite3"
            db.touch()
            cand_pr = rt.CandidatePR(
                number=203,
                title="feat: historical catch-up PR",
                head_sha=pr_sha,
                base_branch=today,
                created_at="2026-12-08T23:30:00Z",
                labels=[rt.READY_LABEL],
                checks={c: "success" for c in rt.REQUIRED_CHECKS},
                is_draft=False,
                comments=[],
                closing_issues=[9203],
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
                _freeze_cst_clock(datetime(2026, 12, 9, 0, 5, tzinfo=rt.CST)),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt, "load_required_checks", return_value=("required-check",)),
                mock.patch("scripts.ci.pr_owner_gate.load_release_owners_from_git", return_value={"A": {"id": "A"}}),
                mock.patch("scripts.ci.pr_owner_gate.resolve_impacted_owners", return_value=(["B"], "A")),
                mock.patch("scripts.ci.pr_owner_gate.verify_all_owner_approvals", return_value=approved_decision),
                mock.patch.object(rt.GitHubCLI, "_run", new=_make_local_remote_run(bare)),
                mock.patch.object(rt.GitHubCLI, "branch_exists", side_effect=lambda br: br == today),
                mock.patch.object(rt.GitHubCLI, "list_ready_prs", return_value=[cand_pr]),
                mock.patch.object(rt.GitHubCLI, "set_branch_lock", return_value=None),
                mock.patch.object(rt.GitHubCLI, "reconcile_main_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "_update_protection", return_value=None),
                mock.patch.object(rt.GitHubCLI, "create_github_release", return_value="v2026.12.08"),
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
                    release_date=date(2026, 12, 8),
                )

            self.assertTrue(result["promoted"])
            self.assertEqual(result["release_tag"], "v2026.12.08")
            self.assertNotEqual(result["main_after"], main_sha)
            self.assertNotIn(nxt, [br for br, _ in ensure_calls])
            self.assertNotIn((nxt, False), protection_calls)
            self.assertEqual(protection_calls[-1], (today, True))
            self.assertNotIn((today, False), protection_calls)


if __name__ == "__main__":
    unittest.main()

"""High-signal tests for baseline_digest.md contract and bounded cross-midnight carryover."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import unittest
from datetime import date, datetime, timedelta
from pathlib import Path
from unittest import mock

from scripts.ci import chatgpt_eval_dispatch as disp
from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import _zero_diff_bridge_release_parent
from scripts.ci.release_train_phase2 import (
    CARRYOVER_LOOKBACK_DAYS,
    resolve_target_release_branch,
    run_phase2_promotion,
)
from scripts.ci.release_train_selection import CST
from scripts.ci.test_git_gh_helpers_support import run_git


from scripts.ci._test_daily_batch_profile_helpers import patch_daily_batch_ff_profile

def _git(cwd: Path, *args: str) -> str:
    return run_git(cwd, *args, check=True).stdout.strip()


class TestBaselineDigestAndCarryoverContract(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self.enterContext(patch_daily_batch_ff_profile())

    def test_verify_baseline_digest_max_age_validation_and_optional_expected_sha(self) -> None:
        sha = "a" * 40
        valid = {"head_sha": sha, "required_contexts": ["pytest"], "architecture_red_lines": ["fc"]}
        with tempfile.TemporaryDirectory() as tmp:
            md_path = Path(tmp) / "baseline_digest.md"
            md_path.write_text(json.dumps(valid), encoding="utf-8")
            self.assertEqual(
                disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(md_path)}, require_expected_sha=False),
                0,
            )
            for bad_age in ("0", "-10", "not-a-number"):
                self.assertEqual(
                    disp._verify_baseline_digest(
                        {"AIMBA_BASELINE_DIGEST_PATH": str(md_path), "AIMBA_BASELINE_MAX_AGE_SECONDS": bad_age},
                        require_expected_sha=False,
                    ),
                    6,
                )
            md_path.write_text(json.dumps({**valid, "head_sha": "short"}), encoding="utf-8")
            self.assertEqual(
                disp._verify_baseline_digest({"AIMBA_BASELINE_DIGEST_PATH": str(md_path)}, require_expected_sha=False),
                7,
            )

    def test_run_release_train_preflights_baseline_digest_before_git_or_github(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "work-items.sqlite3"
            db.touch()
            missing_digest = root / "missing_digest.md"
            with (
                mock.patch.dict(os.environ, {"AIMBA_BASELINE_DIGEST_PATH": str(missing_digest)}, clear=False),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt.GitHubCLI, "branch_exists", side_effect=AssertionError("must fail before GitHub")),
            ):
                with self.assertRaisesRegex(RuntimeError, r"baseline_digest contract check failed \(exit_code=4"):
                    rt.run_release_train(
                        "oahcom/AiMemoryBrainArchitecture",
                        dry_run=False,
                        lock_file=str(root / "train.lock"),
                        chatgpt_eval_cmd="/custom/owner_eval_wrapper",
                        session_db=str(db),
                    )

    def test_resolve_target_release_branch_fast_path_carryover_bounded_and_fail_closed(self) -> None:
        now = datetime(2026, 12, 10, 8, 0, tzinfo=CST)

        # 1. Today's branch exists -> 0 list/compare calls
        gh_today = mock.Mock()
        gh_today.branch_exists.return_value = True
        sel_today = resolve_target_release_branch(gh_today, now=now)
        self.assertEqual(sel_today.today_branch, "release/2026-12-10")
        self.assertEqual(sel_today.selection_status, "today_branch")
        gh_today.list_release_branches.assert_not_called()
        gh_today.compare_branches.assert_not_called()

        # 2. Explicit --release-date -> zero drift, 0 list/compare calls
        gh_exp = mock.Mock()
        gh_exp.branch_exists.return_value = True
        sel_exp = resolve_target_release_branch(gh_exp, release_date=date(2026, 12, 8), now=now)
        self.assertEqual(sel_exp.today_branch, "release/2026-12-08")
        self.assertEqual(sel_exp.selection_status, "explicit_date")
        gh_exp.list_release_branches.assert_not_called()

        # 3. Single historical carryover (even multi-day gap) -> next_branch == natural_today (no semantic split)
        #    Branches older than CARRYOVER_LOOKBACK_DAYS are never probed (strictly bounded, zero paginate/slurp)
        #    and require explicit --release-date.
        older_than_window = f"release/{(date(2026, 12, 10) - timedelta(days=CARRYOVER_LOOKBACK_DAYS + 2)).isoformat()}"
        gh_carry = mock.Mock()
        gh_carry.branch_exists.side_effect = lambda br: br in {older_than_window, "release/2026-12-08", "release/2026-12-09"}
        gh_carry.compare_branches.side_effect = lambda _base, head: {"ahead_by": 3 if head in {older_than_window, "release/2026-12-08"} else 0}
        sel_carry = resolve_target_release_branch(gh_carry, now=now)
        self.assertEqual(sel_carry.today_branch, "release/2026-12-08")
        self.assertEqual(sel_carry.next_branch, "release/2026-12-10")
        self.assertEqual(sel_carry.target_date, date(2026, 12, 8))
        self.assertEqual(sel_carry.selection_status, "carryover_selected")
        self.assertEqual(sel_carry.carryover_from, "release/2026-12-08")
        gh_carry.list_release_branches.assert_not_called()
        self.assertEqual(gh_carry.branch_exists.call_count, CARRYOVER_LOOKBACK_DAYS + 1)
        self.assertEqual(gh_carry.compare_branches.call_count, 2)
        # Older-than-window branch is still reachable via explicit --release-date
        sel_old_exp = resolve_target_release_branch(gh_carry, release_date=date(2026, 12, 10) - timedelta(days=CARRYOVER_LOOKBACK_DAYS + 2), now=now)
        self.assertEqual(sel_old_exp.today_branch, older_than_window)
        self.assertEqual(sel_old_exp.selection_status, "explicit_date")

        # 4. >= 2 unpromoted historical branches -> Fail-Closed with chronological guidance
        gh_multi = mock.Mock()
        gh_multi.branch_exists.side_effect = lambda br: br in {"release/2026-12-08", "release/2026-12-09"}
        gh_multi.compare_branches.return_value = {"ahead_by": 2}
        with self.assertRaisesRegex(RuntimeError, r"multiple unpromoted historical release branches.*--release-date 2026-12-08"):
            resolve_target_release_branch(gh_multi, now=now)

        # 5. Bridged/superseded older branch (ancestor of newer pending branch) -> not false Fail-Closed
        #    e.g. on 2026-12-11, locked release/2026-12-09 (ahead_by=36 vs main) is 100% subsumed by release/2026-12-10
        gh_subsumed = mock.Mock()
        gh_subsumed.branch_exists.side_effect = lambda br: br in {"release/2026-12-09", "release/2026-12-10"}
        gh_subsumed.compare_branches.side_effect = lambda base, head: (
            {"ahead_by": 0} if (base == "release/2026-12-10" and head == "release/2026-12-09") else {"ahead_by": 36}
        )
        sel_sub = resolve_target_release_branch(gh_subsumed, now=datetime(2026, 12, 11, 2, 0, tzinfo=CST))
        self.assertEqual(sel_sub.today_branch, "release/2026-12-10")
        self.assertEqual(sel_sub.next_branch, "release/2026-12-11")
        self.assertEqual(sel_sub.selection_status, "carryover_selected")
        self.assertEqual(sel_sub.carryover_from, "release/2026-12-10")

    def test_bare_git_cross_midnight_carryover_and_pr67_zero_diff_bridge_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bare = root / "origin.git"
            work = root / "work"
            _git(root, "init", "--bare", "-b", "main", str(bare))
            _git(root, "clone", str(bare), str(work))
            _git(work, "config", "user.name", "Tester")
            _git(work, "config", "user.email", "tester@example.invalid")
            (work / "base.txt").write_text("v1\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "base")
            _git(work, "push", "origin", "main")
            main_sha = _git(work, "rev-parse", "HEAD")

            # Historical release/2026-12-09 with 1 unpromoted commit
            _git(work, "checkout", "-b", "release/2026-12-09")
            (work / "feat.txt").write_text("carryover\n", encoding="utf-8")
            _git(work, "add", ".")
            _git(work, "commit", "-m", "feat: carryover (#101)")
            _git(work, "push", "origin", "release/2026-12-09")
            carry_sha = _git(work, "rev-parse", "HEAD")

            # Also verify PR #67 zero-diff cross-day bridge merge detection on the same bare repo
            _git(work, "checkout", "-b", "release/2026-12-10", main_sha)
            _git(work, "merge", "--no-ff", "-m", "chore: bridge release/2026-12-09 into release/2026-12-10", "release/2026-12-09")
            bridge_sha = _git(work, "rev-parse", "HEAD")
            self.assertEqual(
                _zero_diff_bridge_release_parent(
                    bridge_sha,
                    repo_dir=str(work),
                    main_sha=main_sha,
                    integration_branch="release/2026-12-10",
                    list_earlier_release_bases=lambda: ["release/2026-12-09"],
                    verify_ancestor_release_base=lambda br, sha: (br == "release/2026-12-09" and sha == carry_sha, "ok"),
                ),
                carry_sha,
            )

            # Verify Phase 2 promotion of carried-over release/2026-12-09 on 2026-12-10 CST seals it locked=True
            protection_calls: list[tuple[str, bool]] = []
            gh = rt.GitHubCLI("oahcom/test", dry_run=False)
            real_run = rt.GitHubCLI._run
            tx = {
                "target_sha": carry_sha,
                "main_before": main_sha,
                "today_branch": "release/2026-12-09",
                "next_branch": "release/2026-12-10",
                "tag_base": "v2026.12.09",
                "release_notes": "carryover release",
                "completed_stages": [],
            }
            with (
                mock.patch.object(gh, "_run", side_effect=lambda args, **kw: real_run(gh, args, **kw)),
                mock.patch.object(gh, "brief_unlock", side_effect=lambda *_a, **_kw: mock.MagicMock()),
                mock.patch.object(gh, "ensure_branch", return_value=None),
                mock.patch.object(gh, "create_github_release", return_value="v2026.12.09"),
                mock.patch.object(
                    gh,
                    "reconcile_integration_release_protection",
                    side_effect=lambda br, _req, *, locked=False: protection_calls.append((br, locked)),
                ),
            ):
                tag = run_phase2_promotion(
                    gh, str(work), tx, root / "train.lock", ("pytest",),
                    lambda *_a: None, lambda *_a: None,
                    now=datetime(2026, 12, 10, 8, 30, tzinfo=CST),
                )
            self.assertEqual(tag, "v2026.12.09")
            self.assertEqual(_git(bare, "rev-parse", "refs/heads/main"), carry_sha)
            self.assertEqual(protection_calls[-1], ("release/2026-12-09", True))

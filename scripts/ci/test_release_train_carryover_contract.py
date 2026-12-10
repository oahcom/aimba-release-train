"""High-signal tests for baseline_digest.md contract and bounded cross-midnight carryover."""
from __future__ import annotations

import contextlib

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
    detect_open_prs_requiring_retarget,
    perform_post_clear_rollover,
    resolve_target_release_branch,
    run_phase2_promotion,
)
from scripts.ci.release_train_stages import (
    ApprovalStageResult,
    IntegrationAuditContext,
    PreflightContext,
    TrainRunConfig,
    stage_promotion_and_rotation,
)
from scripts.ci.release_train_selection import CST


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


class TestBaselineDigestAndCarryoverContract(unittest.TestCase):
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

        # 1. Today's branch exists and no unpromoted historical branches -> today_branch
        gh_today = mock.Mock()
        gh_today.list_release_branches.return_value = ["release/2026-12-09", "release/2026-12-10"]
        gh_today.branch_exists.return_value = True
        gh_today.compare_branches.side_effect = lambda _base, head: {"ahead_by": 2 if head == "release/2026-12-10" else 0}
        sel_today = resolve_target_release_branch(gh_today, now=now)
        self.assertEqual(sel_today.today_branch, "release/2026-12-10")
        self.assertEqual(sel_today.selection_status, "today_branch")
        self.assertEqual(sel_today.cleared_historical_branches, ("release/2026-12-09",))

        # 1b. Today's branch exists BUT an older non-subsumed branch is also ahead -> Fail-Closed
        gh_today_multi = mock.Mock()
        gh_today_multi.list_release_branches.return_value = ["release/2026-12-08", "release/2026-12-10"]
        gh_today_multi.branch_exists.return_value = True
        gh_today_multi.compare_branches.return_value = {"ahead_by": 2}
        with self.assertRaisesRegex(RuntimeError, r"multiple unpromoted historical release branches.*--release-date 2026-12-08"):
            resolve_target_release_branch(gh_today_multi, now=now)

        # 2. Explicit --release-date -> zero drift, 0 list/compare calls
        gh_exp = mock.Mock()
        gh_exp.branch_exists.return_value = True
        sel_exp = resolve_target_release_branch(gh_exp, release_date=date(2026, 12, 8), now=now)
        self.assertEqual(sel_exp.today_branch, "release/2026-12-08")
        self.assertEqual(sel_exp.selection_status, "explicit_date")
        gh_exp.list_release_branches.assert_not_called()

        # 3. Single historical carryover even >14 days old -> all-branch scan discovers it
        older_than_window = f"release/{(date(2026, 12, 10) - timedelta(days=CARRYOVER_LOOKBACK_DAYS + 5)).isoformat()}"
        gh_carry = mock.Mock()
        gh_carry.list_release_branches.return_value = [older_than_window, "release/2026-12-09"]
        gh_carry.branch_exists.side_effect = lambda br: br in {older_than_window, "release/2026-12-09"}
        gh_carry.compare_branches.side_effect = lambda _base, head: {"ahead_by": 3 if head == older_than_window else 0}
        sel_carry = resolve_target_release_branch(gh_carry, now=now)
        self.assertEqual(sel_carry.today_branch, older_than_window)
        self.assertEqual(sel_carry.next_branch, "release/2026-12-10")
        self.assertEqual(sel_carry.target_date, date(2026, 12, 10) - timedelta(days=CARRYOVER_LOOKBACK_DAYS + 5))
        self.assertEqual(sel_carry.selection_status, "carryover_selected")
        self.assertEqual(sel_carry.carryover_from, older_than_window)

        # 4. >= 2 unpromoted historical branches -> Fail-Closed with chronological guidance
        gh_multi = mock.Mock()
        gh_multi.list_release_branches.return_value = ["release/2026-12-08", "release/2026-12-09"]
        gh_multi.branch_exists.side_effect = lambda br: br in {"release/2026-12-08", "release/2026-12-09"}
        gh_multi.compare_branches.return_value = {"ahead_by": 2}
        with self.assertRaisesRegex(RuntimeError, r"multiple unpromoted historical release branches.*--release-date 2026-12-08"):
            resolve_target_release_branch(gh_multi, now=now)

        # 4b. Subsumption check rejects non-int float 0.0 (Fail-Closed)
        gh_float = mock.Mock()
        gh_float.list_release_branches.return_value = ["release/2026-12-09", "release/2026-12-10"]
        gh_float.branch_exists.return_value = True
        gh_float.compare_branches.side_effect = lambda base, head: (
            {"ahead_by": 0.0} if (base == "release/2026-12-10" and head == "release/2026-12-09") else {"ahead_by": 3}
        )
        with self.assertRaisesRegex(RuntimeError, r"invalid ahead_by=0\.0"):
            resolve_target_release_branch(gh_float, now=now)

        # 5. Bridged/superseded older branch (ancestor of newer pending branch) -> not false Fail-Closed
        #    e.g. on 2026-12-11, locked release/2026-12-09 (ahead_by=36 vs main) is 100% subsumed by release/2026-12-10
        gh_subsumed = mock.Mock()
        gh_subsumed.list_release_branches.return_value = ["release/2026-12-09", "release/2026-12-10"]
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

    def test_post_clear_rollover_seals_old_branch_switches_to_today_and_flags_open_prs(self) -> None:
        gh = mock.Mock()
        gh.list_open_prs_by_base.return_value = [{"number": 412}, {"number": 415}]
        protection_calls: list[tuple[str, bool]] = []
        gh.reconcile_integration_release_protection.side_effect = (
            lambda br, _req, *, locked=False: protection_calls.append((br, locked))
        )
        sha = "c" * 40
        with mock.patch("sys.stderr", new_callable=lambda: __import__("io").StringIO()) as err:
            info = perform_post_clear_rollover(gh, sealed_branches=("release/2026-12-09",), target_branch="release/2026-12-10", target_sha=sha, required_checks=("rt-gates",))
        self.assertTrue(info["rolled_over"])
        self.assertEqual(info["sealed_branches"], ["release/2026-12-09"])
        self.assertEqual(info["active_branch"], "release/2026-12-10")
        self.assertEqual(
            info["retarget_required_prs"],
            [{"number": 412, "old_base": "release/2026-12-09", "target_base": "release/2026-12-10"}, {"number": 415, "old_base": "release/2026-12-09", "target_base": "release/2026-12-10"}],
        )
        gh.ensure_branch.assert_called_once_with("release/2026-12-10", sha)
        self.assertEqual(protection_calls, [("release/2026-12-09", True), ("release/2026-12-10", False)])
        self.assertIn("rollover_retarget_required", err.getvalue())
        self.assertIn("#412 (release/2026-12-09)", err.getvalue())
        self.assertIn("retarget to release/2026-12-10", err.getvalue())

    def test_stage_promotion_and_rotation_rollover_only_when_carryover_fully_cleared(self) -> None:
        now = datetime(2026, 12, 10, 8, 0, tzinfo=CST)
        gh_sel = mock.Mock()
        gh_sel.list_release_branches.return_value = ["release/2026-12-09"]
        gh_sel.branch_exists.side_effect = lambda br: br == "release/2026-12-09"
        gh_sel.compare_branches.return_value = {"ahead_by": 4}
        sel = resolve_target_release_branch(gh_sel, now=now)
        self.assertEqual(sel.selection_status, "carryover_selected")

        gh = mock.Mock()
        gh.compare_branches.return_value = {"ahead_by": 0}
        gh.list_open_prs_by_base.return_value = [{"number": 501}]
        cfg = TrainRunConfig(
            repo="oahcom/test", dry_run=False, lock_path=Path("/tmp/t.lock"),
            timeout_per_pr=60, batch_size=4, require_review_evidence=True,
            chatgpt_eval_cmd=None, approval_issue=None, session_db=None, effective_max_commits=0,
        )
        pf = PreflightContext(
            cfg, gh, sel, sel.target_date, now, "release/2026-12-09", "release/2026-12-10",
            "v2026.12.09", True, None, None, (), (),
        )
        ap = ApprovalStageResult("b" * 40, (101,), None, (), (), "A", True, "v2026.12.09")

        # partial_batch=True -> carryover NOT yet cleared -> MUST NOT create release/2026-12-10
        au_partial = IntegrationAuditContext("/tmp/w", "a" * 40, "a" * 40, "release-staging/2026-12-09", ("rt-gates",), (), True, {})
        res_partial = stage_promotion_and_rotation(pf, au_partial, ap, on_promotion_started=lambda: None, ejected=[], rt=rt)
        self.assertIsNone(res_partial.rollover_info)
        gh.ensure_branch.assert_not_called()

        # partial_batch=False -> carryover cleared -> MUST seal old, create & unlock release/2026-12-10, report #501
        au_full = IntegrationAuditContext("/tmp/w", "a" * 40, "a" * 40, "release-staging/2026-12-09", ("rt-gates",), (), False, {})
        res_full = stage_promotion_and_rotation(pf, au_full, ap, on_promotion_started=lambda: None, ejected=[], rt=rt)
        self.assertIsNotNone(res_full.rollover_info)
        self.assertEqual(res_full.rollover_info["active_branch"], "release/2026-12-10")
        self.assertEqual(res_full.rollover_info["retarget_required_prs"][0]["number"], 501)
        self.assertTrue(res_full.rollover_info["retarget_detection_complete"])
        gh.ensure_branch.assert_called_once_with("release/2026-12-10", "b" * 40)

    def test_carryover_unpromoted_never_exits_zero_as_no_changes(self) -> None:
        now = datetime(2026, 12, 10, 8, 0, tzinfo=CST)
        gh_sel = mock.Mock()
        gh_sel.list_release_branches.return_value = ["release/2026-12-09"]
        gh_sel.branch_exists.side_effect = lambda br: br == "release/2026-12-09"
        gh_sel.compare_branches.return_value = {"ahead_by": 2}
        sel = resolve_target_release_branch(gh_sel, now=now)
        self.assertEqual(sel.cleared_historical_branches, ())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "so-mcp.sqlite3"
            db.touch()
            pf = PreflightContext(TrainRunConfig("oahcom/test", False, root / "train.lock", 60, 4, False, None, None, str(db), 0), mock.Mock(), sel, sel.target_date, now, "release/2026-12-09", "release/2026-12-10", "v2026.12.09", False, None, None, (), ())
            ug = mock.Mock(promoted=False)
            with mock.patch.multiple(rt, stage_preflight_and_branch=mock.Mock(return_value=(pf, ug)), run_startup_drift_gate=mock.Mock(return_value=None), _load_tx_checkpoint=mock.Mock(return_value=None), prepare_staging_workspace=mock.Mock(return_value=("a" * 40, ("rt-gates",), "release-staging/2026-12-09", mock.Mock())), run_staging_integration_batches=mock.Mock(return_value=("a" * 40, [])), run_owner_approval_gate=mock.Mock(return_value=("a" * 40, [], None, [], [], "A")), stage_promotion_and_rotation=mock.Mock(return_value=mock.Mock(promoted=False, release_tag=None, rollover_info=None)), check_github_rate_limit_budget=mock.Mock(return_value=None)):
                res = rt.run_release_train("oahcom/test", lock_file=str(root / "train.lock"), require_review_evidence=False, session_db=str(db))
                self.assertTrue(res["blocked"])
                self.assertEqual(res["status"], "blocked")
                self.assertEqual(res["approval_status"], "carryover_pending")
                self.assertEqual(res["branch_selection_status"], "carryover_selected")

            # CLI main() exits non-zero when carryover_selected is not promoted
            with mock.patch.multiple(rt, check_github_rate_limit_budget=mock.Mock(return_value=None), run_release_train=mock.Mock(return_value=res)):
                rc = rt.main(["--repo", "oahcom/test", "--allow-missing-review-evidence", "--session-db", str(db)])
            self.assertEqual(rc, 1)

    def test_watchdog_rollover_emits_retarget_warning_for_open_prs_on_cleared_branch(self) -> None:
        now = datetime(2026, 12, 10, 0, 5, tzinfo=CST)
        fake = mock.Mock()
        fake.tag_exists.return_value = False
        fake.branch_exists.return_value = False
        fake.list_release_branches.return_value = ["release/2026-12-09"]
        fake.get_branch_sha.return_value = "d" * 40
        fake.compare_branches.return_value = {"status": "identical", "ahead_by": 0, "behind_by": 0}
        fake.list_open_prs_by_base.return_value = [{"number": 777}]
        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake),
            mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
        ):
            res = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
        self.assertEqual(res["status"], "reconciled")
        self.assertIn("retarget open PR #777 from release/2026-12-09 to release/2026-12-10", res["warnings"])
        self.assertEqual(detect_open_prs_requiring_retarget(fake, ["release/2026-12-10"], "release/2026-12-10"), [])

    def test_p1_preflight_read_only_and_rollover_deferred(self) -> None:
        sel = rt.BranchSelection(date(2026, 12, 10), "release/2026-12-10", "release/2026-12-11", False, "branch_missing", None, ("release/2026-12-09",))
        with tempfile.TemporaryDirectory() as td:
            lk, db = str(Path(td) / "l"), Path(td) / "s.db"
            db.touch()
            ev, rm = [], mock.Mock()
            gh = mock.Mock(get_branch_sha=mock.Mock(return_value="e" * 40), set_branch_lock=mock.Mock(side_effect=lambda b, l: ev.append(f"lock:{b}:{l}")))
            gh.list_ready_prs.side_effect = lambda today_branch=None: ev.append(f"prs:{today_branch}") or []
            p = lambda **kw: mock.patch.multiple(rt, GitHubCLI=mock.Mock(return_value=gh), resolve_target_release_branch=mock.Mock(return_value=sel), make_sqlite_session_verifier=mock.Mock(), load_required_checks=mock.Mock(return_value=("c",)), _load_tx_checkpoint=mock.Mock(return_value=None), **kw)
            for dg, sdb, m in ((RuntimeError("drift"), str(db), "drift"), (None, None, "requires --session-db")):
                with p(run_startup_drift_gate=mock.Mock(side_effect=dg), perform_post_clear_rollover=rm), self.assertRaisesRegex(RuntimeError, m):
                    rt.run_release_train("o/t", lock_file=lk, require_review_evidence=False, session_db=sdb)
                rm.assert_not_called()
            ev.clear()
            with p(run_startup_drift_gate=mock.Mock(return_value=None), perform_post_clear_rollover=mock.Mock(side_effect=lambda *a, **k: ev.append("roll") or {"rolled_over": True, "retarget_detection_complete": True}), prepare_staging_workspace=mock.Mock(side_effect=RuntimeError("stop"))), self.assertRaisesRegex(RuntimeError, "stop"):
                rt.run_release_train("o/t", lock_file=lk, require_review_evidence=False, session_db=str(db))
            self.assertEqual(ev, ["prs:None", "lock:main:True", "roll", "prs:release/2026-12-10"])

    def test_p1_rollover_protection_fail_closed(self) -> None:
        s = "f" * 40
        for cr, eff, m, d in ((True, [None, RuntimeError("u"), None], "locked fail-closed", False), (True, [None, RuntimeError("u"), RuntimeError("l")], "rolled back", True), (False, [None, RuntimeError("u"), RuntimeError("l")], "rollback skipped", False)):
            gh = mock.Mock(dry_run=False, ensure_branch=mock.Mock(return_value=cr), get_branch_sha=mock.Mock(return_value=s), reconcile_integration_release_protection=mock.Mock(side_effect=eff))
            with self.assertRaisesRegex(RuntimeError, m):
                perform_post_clear_rollover(gh, sealed_branches=("release/2026-12-09",), target_branch="release/2026-12-10", target_sha=s, required_checks=("c",))
            gh.delete_branch.assert_called_once_with("release/2026-12-10", expected_sha=s) if d else gh.delete_branch.assert_not_called()

    def test_p1_promotion_blocks_rollover_on_live_ahead_by(self) -> None:
        now, sel = datetime(2026, 12, 10, 8, 0, tzinfo=CST), rt.BranchSelection(date(2026, 12, 9), "release/2026-12-09", "release/2026-12-10", True, "carryover_selected", "release/2026-12-09")
        cfg, au, ap = TrainRunConfig("o/t", False, Path("/tmp/l"), 60, 4, True, None, None, None, 0), IntegrationAuditContext("/tmp/w", "a" * 40, "a" * 40, "release-staging/2026-12-09", ("c",), (), False, {}), ApprovalStageResult("b" * 40, (101,), None, (), (), "A", True, "v2026.12.09")
        for bad in ({"ahead_by": 2}, {"ahead_by": True}, {"ahead_by": "0"}, {}, RuntimeError("err")):
            gh = mock.Mock(compare_branches=mock.Mock(side_effect=bad) if isinstance(bad, Exception) else mock.Mock(return_value=bad))
            pf = PreflightContext(cfg, gh, sel, sel.target_date, now, "release/2026-12-09", "release/2026-12-10", "v2026.12.09", True, None, None, (), ())
            self.assertIsNone(stage_promotion_and_rotation(pf, au, ap, on_promotion_started=lambda: None, ejected=[], rt=rt).rollover_info)
            gh.ensure_branch.assert_not_called()

    def test_p1_rollover_syncs_existing_behind_target_branch_and_rejects_diverged(self) -> None:
        old_sha, new_sha = "1" * 40, "2" * 40
        state = {"sha": old_sha}
        prot_calls: list[tuple[str, bool]] = []
        gh = mock.Mock(dry_run=False)
        gh.ensure_branch.return_value = False
        gh.get_branch_sha.side_effect = lambda _br: state["sha"]
        gh.compare_branches.return_value = {"status": "ahead", "behind_by": 0, "ahead_by": 2}
        gh.brief_unlock.return_value = contextlib.nullcontext()
        gh.fast_forward_branch.side_effect = lambda _br, sha: state.__setitem__("sha", sha)
        gh.reconcile_integration_release_protection.side_effect = (
            lambda br, _req, *, locked=False: prot_calls.append((br, locked))
        )
        gh.list_open_prs_by_base.return_value = []
        info = perform_post_clear_rollover(
            gh, sealed_branches=("release/2026-12-09",), target_branch="release/2026-12-10",
            target_sha=new_sha, required_checks=("rt-gates",),
        )
        self.assertTrue(info["rolled_over"])
        self.assertEqual(state["sha"], new_sha)
        gh.fast_forward_branch.assert_called_once_with("release/2026-12-10", new_sha)
        self.assertEqual(
            prot_calls,
            [("release/2026-12-09", True), ("release/2026-12-10", True), ("release/2026-12-10", False)],
        )

        # Diverged / ahead / unverified existing target branch must stay locked and fail-closed
        for bad_cmp in (
            {"status": "diverged", "behind_by": 1, "ahead_by": 2},
            {"status": "behind", "behind_by": 1, "ahead_by": 0},
            {"status": "ahead", "behind_by": 0, "ahead_by": True},
        ):
            gh_bad = mock.Mock(dry_run=False)
            gh_bad.ensure_branch.return_value = False
            gh_bad.get_branch_sha.return_value = old_sha
            gh_bad.compare_branches.return_value = bad_cmp
            bad_prot: list[tuple[str, bool]] = []
            gh_bad.reconcile_integration_release_protection.side_effect = (
                lambda br, _req, *, locked=False: bad_prot.append((br, locked))
            )
            with self.assertRaisesRegex(RuntimeError, "cannot fast-forward.*locked fail-closed"):
                perform_post_clear_rollover(
                    gh_bad, sealed_branches=("release/2026-12-09",), target_branch="release/2026-12-10",
                    target_sha=new_sha, required_checks=("rt-gates",),
                )
            gh_bad.fast_forward_branch.assert_not_called()
            self.assertEqual(bad_prot, [("release/2026-12-09", True), ("release/2026-12-10", True)])

            # Post-fast-forward SHA mismatch must also fail-closed
            gh_mm = mock.Mock(dry_run=False)
            gh_mm.ensure_branch.return_value = False
            gh_mm.get_branch_sha.side_effect = [old_sha, old_sha, "3" * 40]
            gh_mm.compare_branches.return_value = {"status": "ahead", "behind_by": 0, "ahead_by": 1}
            gh_mm.brief_unlock.return_value = contextlib.nullcontext()
            with self.assertRaisesRegex(RuntimeError, "post-rollover SHA.*locked fail-closed"):
                perform_post_clear_rollover(
                    gh_mm, sealed_branches=("release/2026-12-09",), target_branch="release/2026-12-10",
                    target_sha=new_sha, required_checks=("rt-gates",),
                )

    def test_p1_carryover_preserves_and_seals_cleared_historical_branches(self) -> None:
        gh = mock.Mock()
        gh.branch_exists.side_effect = lambda br: br in ("release/2026-12-07", "release/2026-12-08")
        gh.list_release_branches.return_value = ["release/2026-12-07", "release/2026-12-08"]
        gh.compare_branches.side_effect = lambda _base, br: {"ahead_by": 0} if br == "release/2026-12-07" else {"ahead_by": 2}
        now = datetime(2026, 12, 10, 8, 0, tzinfo=CST)
        sel = resolve_target_release_branch(gh, now=now)
        self.assertEqual(sel.selection_status, "carryover_selected")
        self.assertEqual(sel.today_branch, "release/2026-12-08")
        self.assertEqual(sel.cleared_historical_branches, ("release/2026-12-07",))
        cfg = TrainRunConfig("o/t", False, Path("/tmp/l"), 60, 4, True, None, None, None, 0)
        au = IntegrationAuditContext("/tmp/w", "a" * 40, "a" * 40, "release-staging/2026-12-08", ("c",), (), False, {})
        ap = ApprovalStageResult("b" * 40, (101,), None, (), (), "A", True, "v2026.12.08")
        gh_stage = mock.Mock(compare_branches=mock.Mock(return_value={"ahead_by": 0}))
        pf = PreflightContext(cfg, gh_stage, sel, sel.target_date, now, sel.today_branch, sel.next_branch, "v2026.12.08", True, None, None, (), ())
        sealed_seen: list[tuple[str, ...]] = []
        with mock.patch.object(rt, "perform_post_clear_rollover", side_effect=lambda _g, *, sealed_branches, **_kw: sealed_seen.append(tuple(sealed_branches)) or {"rolled_over": True}):
            res = stage_promotion_and_rotation(pf, au, ap, on_promotion_started=lambda: None, ejected=[], rt=rt)
        self.assertTrue(res.promoted)
        self.assertEqual(sealed_seen, [("release/2026-12-08", "release/2026-12-07")])

    def test_p2_malformed_retarget_pr_entry_marks_detection_incomplete(self) -> None:
        gh = mock.Mock(dry_run=False, ensure_branch=mock.Mock(return_value=True), get_branch_sha=mock.Mock(return_value="c" * 40))
        gh.list_open_prs_by_base.return_value = [{"number": 42}, {"number": "bad"}, {"number": 42}]
        prot_calls: list[tuple[str, bool]] = []
        gh.reconcile_integration_release_protection.side_effect = lambda br, _req, *, locked=False: prot_calls.append((br, locked))
        info = perform_post_clear_rollover(
            gh, sealed_branches=("release/2026-12-09",), target_branch="release/2026-12-10",
            target_sha="c" * 40, required_checks=("c",),
        )
        self.assertFalse(info["retarget_detection_complete"])
        self.assertEqual(info["retarget_required_prs"], [{"number": 42, "old_base": "release/2026-12-09", "target_base": "release/2026-12-10"}])
        self.assertEqual(prot_calls, [("release/2026-12-09", True), ("release/2026-12-10", False), ("release/2026-12-10", True)])

        # If fail-closed re-locking also fails after incomplete retarget detection on a newly created branch, rollback delete
        gh_rb = mock.Mock(dry_run=False, ensure_branch=mock.Mock(return_value=True), get_branch_sha=mock.Mock(return_value="c" * 40))
        gh_rb.list_open_prs_by_base.return_value = [{"number": "bad"}]
        gh_rb.reconcile_integration_release_protection.side_effect = [None, None, RuntimeError("lock-fail")]
        with self.assertRaisesRegex(RuntimeError, "retarget_detection_incomplete.*rolled back"):
            perform_post_clear_rollover(
                gh_rb, sealed_branches=("release/2026-12-09",), target_branch="release/2026-12-10",
                target_sha="c" * 40, required_checks=("c",),
            )
        gh_rb.delete_branch.assert_called_once_with("release/2026-12-10", expected_sha="c" * 40)

    def test_watchdog_maybe_create_today_branch_fails_closed_when_retarget_detection_incomplete(self) -> None:
        from scripts.ci.release_train_locking import _maybe_create_today_branch

        gh = mock.Mock()
        gh.compare_branches.return_value = {"ahead_by": 0, "behind_by": 0}
        gh.get_branch_sha.return_value = "d" * 40
        gh.ensure_branch.return_value = True
        gh.list_open_prs_by_base.return_value = [{"number": 42}, {"number": "bad"}]
        prot_calls: list[tuple[str, bool]] = []
        gh.reconcile_integration_release_protection.side_effect = lambda br, _req, *, locked=False: prot_calls.append((br, locked))
        errors: list[str] = []
        warnings: list[str] = []
        ok = _maybe_create_today_branch(
            gh,
            "release/2026-12-10",
            ["release/2026-12-09"],
            ["pytest"],
            errors,
            warnings,
        )
        self.assertFalse(ok)
        self.assertTrue(any("retarget detection incomplete" in e for e in errors), errors)
        self.assertTrue(any("#42" in w for w in warnings), warnings)
        self.assertEqual(prot_calls, [("release/2026-12-10", False), ("release/2026-12-10", True)])
        gh.delete_branch.assert_not_called()

        # If fail-closed lock compensation fails on newly created branch, must delete-rollback
        for created_flag, expect_del, expect_msg in ((True, True, "rolled back"), (False, False, "skipped rollback deletion")):
            gh2 = mock.Mock()
            gh2.compare_branches.return_value = {"ahead_by": 0, "behind_by": 0}
            gh2.get_branch_sha.return_value = "d" * 40
            gh2.ensure_branch.return_value = created_flag
            gh2.reconcile_integration_release_protection.side_effect = [None, RuntimeError("lock-err")]
            gh2.list_open_prs_by_base.side_effect = RuntimeError("api-err")
            errs2, warns2 = [], []
            ok2 = _maybe_create_today_branch(gh2, "release/2026-12-10", ["release/2026-12-09"], ["pytest"], errs2, warns2)
            self.assertFalse(ok2)
            self.assertTrue(any(expect_msg in e for e in errs2), errs2)
            if expect_del:
                gh2.delete_branch.assert_called_once_with("release/2026-12-10", expected_sha="d" * 40)
            else:
                gh2.delete_branch.assert_not_called()

    def test_run_release_train_blocks_when_rollover_retarget_detection_incomplete(self) -> None:
        sel = rt.BranchSelection(date(2026, 12, 10), "release/2026-12-10", "release/2026-12-11", False, "branch_missing", None, ("release/2026-12-09",))
        with tempfile.TemporaryDirectory() as td:
            lk, db = str(Path(td) / "l"), Path(td) / "s.db"
            db.touch()
            for bad_rinfo in ({"rolled_over": True, "retarget_detection_complete": False}, {"rolled_over": True}):
                gh = mock.Mock(get_branch_sha=mock.Mock(return_value="e" * 40))
                gh.list_ready_prs.return_value = []
                prep = mock.Mock(side_effect=AssertionError("must not advance after incomplete retarget detection"))
                with mock.patch.multiple(
                    rt,
                    GitHubCLI=mock.Mock(return_value=gh),
                    resolve_target_release_branch=mock.Mock(return_value=sel),
                    make_sqlite_session_verifier=mock.Mock(),
                    load_required_checks=mock.Mock(return_value=("c",)),
                    _load_tx_checkpoint=mock.Mock(return_value=None),
                    run_startup_drift_gate=mock.Mock(return_value=None),
                    perform_post_clear_rollover=mock.Mock(return_value=bad_rinfo),
                    prepare_staging_workspace=prep,
                ), self.assertRaisesRegex(RuntimeError, "retarget detection incomplete"):
                    rt.run_release_train("o/t", lock_file=lk, require_review_evidence=False, session_db=str(db))
                prep.assert_not_called()
                gh.reconcile_integration_release_protection.assert_called_with("release/2026-12-10", ("c",), locked=True)
                # list_ready_prs was called only once during preflight (today_branch=None), never for today_branch
                for call in gh.list_ready_prs.call_args_list:
                    self.assertNotEqual(call.kwargs.get("today_branch"), "release/2026-12-10")

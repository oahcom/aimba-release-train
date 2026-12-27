#!/usr/bin/env python3
"""Unit tests for midnight rollover PR retargeting and SIGTERM cancellation/teardown fixes."""
from __future__ import annotations

import io
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
for _p in (_REPO_ROOT, _CI_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci.release_train_integration import retarget_open_prs, retarget_rollover_open_prs
from scripts.ci.release_train_phase2 import BranchSelection
from scripts.ci.release_train_promotion_isolation import (
    _restore_checkout_and_delete_staging,
    _rollback_staging_on_error,
)
from scripts.ci.release_train_selection import CST
from scripts.ci.release_train_signal_guard import (
    RunCancelledError,
    ShutdownSignalGuard,
    format_cancelled_run_payload,
)
from scripts.ci.release_train_stages import TrainRunConfig, stage_preflight_and_branch
from scripts.ci.release_train_turbo import classify_retry_outcome


class _StubRolloverGH:
    def __init__(
        self,
        *,
        existing_branches: set[str],
        compare_result: dict,
        open_prs_by_base: dict[str, list[dict]],
        fail_prs: set[int] | None = None,
        dry_run: bool = False,
        all_open_prs: list[dict] | None = None,
    ) -> None:
        self.existing_branches = set(existing_branches)
        self.compare_result = dict(compare_result)
        self.open_prs_by_base = {k: list(v) for k, v in open_prs_by_base.items()}
        self.fail_prs = set(fail_prs or set())
        self.dry_run = dry_run
        self.all_open_prs = list(all_open_prs) if all_open_prs is not None else None
        self.compare_calls: list[tuple[str, str]] = []
        self.list_calls: list[str] = []
        self.retarget_calls: list[tuple[int, str]] = []

    def branch_exists(self, branch: str) -> bool:
        return branch in self.existing_branches

    def compare_branches(self, base: str, head: str) -> dict:
        self.compare_calls.append((base, head))
        return dict(self.compare_result)

    def list_open_prs_by_base(self, base: str) -> list[dict]:
        self.list_calls.append(base)
        return list(self.open_prs_by_base.get(base, []))

    def list_open_prs_for_diagnostics(self) -> list[dict]:
        if self.all_open_prs is not None:
            return list(self.all_open_prs)
        return [
            {"number": pr["number"], "baseRefName": base}
            for base, prs in self.open_prs_by_base.items()
            for pr in prs
        ]

    def retarget_pr_base(self, pr_number: int, new_base: str) -> None:
        if pr_number in self.fail_prs:
            raise RuntimeError(f"simulated API error on PR #{pr_number}")
        self.retarget_calls.append((pr_number, new_base))


class MidnightRolloverRetargetTests(unittest.TestCase):
    def test_retargets_when_yesterday_is_ancestor_or_identical_to_today(self) -> None:
        for cmp_payload in (
            {"status": "identical", "ahead_by": 0, "behind_by": 0},
            {"status": "behind", "ahead_by": 0, "behind_by": 3},
        ):
            gh = _StubRolloverGH(
                existing_branches={"release/2026-12-14", "release/2026-12-15"},
                compare_result=cmp_payload,
                open_prs_by_base={"release/2026-12-14": [{"number": 101}, {"number": 102}]},
            )
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                res = retarget_rollover_open_prs(gh, "release/2026-12-15")
            self.assertEqual(res["status"], "retargeted")
            self.assertEqual(res["old_base"], "release/2026-12-14")
            self.assertEqual(res["new_base"], "release/2026-12-15")
            self.assertEqual(res["retargeted"], [101, 102])
            self.assertEqual(res["failed"], [])
            self.assertEqual(gh.compare_calls, [("release/2026-12-15", "release/2026-12-14")])
            self.assertEqual(
                gh.retarget_calls,
                [(101, "release/2026-12-15"), (102, "release/2026-12-15")],
            )
            self.assertIn("retargeted_count=2", stderr_buf.getvalue())
            self.assertIn("failed_count=0", stderr_buf.getvalue())

    def test_partial_per_pr_failure_continues_and_logs_structured_failures(self) -> None:
        gh = _StubRolloverGH(
            existing_branches={"release/2026-12-14", "release/2026-12-15"},
            compare_result={"status": "behind", "ahead_by": 0, "behind_by": 1},
            open_prs_by_base={"release/2026-12-14": [{"number": 201}, {"number": 202}, {"number": 203}]},
            fail_prs={202},
        )
        stderr_buf = io.StringIO()
        with redirect_stderr(stderr_buf):
            res = retarget_rollover_open_prs(gh, "release/2026-12-15")
        self.assertEqual(res["status"], "partial_failure")
        self.assertEqual(res["retargeted"], [201, 203])
        self.assertEqual(len(res["failed"]), 1)
        self.assertEqual(res["failed"][0]["number"], 202)
        self.assertIn("simulated API error on PR #202", res["failed"][0]["error"])
        self.assertIn("retargeted_count=2", stderr_buf.getvalue())
        self.assertIn("failed_count=1", stderr_buf.getvalue())

    def test_refuses_fail_closed_when_yesterday_is_not_ancestor_of_today(self) -> None:
        for cmp_payload in (
            {"status": "ahead", "ahead_by": 2, "behind_by": 0},
            {"status": "diverged", "ahead_by": 1, "behind_by": 4},
        ):
            gh = _StubRolloverGH(
                existing_branches={"release/2026-12-14", "release/2026-12-15"},
                compare_result=cmp_payload,
                open_prs_by_base={"release/2026-12-14": [{"number": 301}]},
            )
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                res = retarget_rollover_open_prs(gh, "release/2026-12-15")
            self.assertEqual(res["status"], "refused_not_ancestor")
            self.assertEqual(res["retargeted"], [])
            self.assertEqual(res["failed"], [])
            self.assertEqual(gh.list_calls, [])
            self.assertEqual(gh.retarget_calls, [])
            self.assertIn("rollover_retarget_refused", stderr_buf.getvalue())

    def test_raises_fail_closed_on_invalid_compare_ahead_by(self) -> None:
        for bad_ahead in (None, -1, True, "0"):
            gh = _StubRolloverGH(
                existing_branches={"release/2026-12-14", "release/2026-12-15"},
                compare_result={"status": "identical", "ahead_by": bad_ahead},
                open_prs_by_base={"release/2026-12-14": [{"number": 401}]},
            )
            with self.assertRaisesRegex(RuntimeError, "Fail-Closed"):
                retarget_rollover_open_prs(gh, "release/2026-12-15")
            self.assertEqual(gh.retarget_calls, [])

    def test_turbo_pre_cycle_hooks_retargets_before_owner_gate_on_today_branch(self) -> None:
        call_order: list[str] = []

        def _fake_retarget(repo: str, active_branch: str) -> dict:
            call_order.append(f"retarget:{active_branch}")
            return {
                "status": "retargeted",
                "old_base": "release/2026-12-14",
                "new_base": active_branch,
                "retargeted": [11],
                "failed": [],
            }

        def _fake_owner_gate(**kwargs):
            call_order.append(f"owner_gate:{kwargs['active_release_branch']}")
            return []

        with tempfile.TemporaryDirectory() as td:
            summary = turbo_helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-15",
                repo_dir=td,
                run_main_sync=False,
                run_owner_gate=True,
                active_release_branch="release/2026-12-15",
                retarget_rollover_fn=_fake_retarget,
                owner_gate_fn=_fake_owner_gate,
            )
        self.assertEqual(call_order, ["retarget:release/2026-12-15", "owner_gate:release/2026-12-15"])
        self.assertEqual(summary["rollover_retarget"]["status"], "retargeted")

    def test_stage_preflight_and_branch_retargets_before_listing_ready_prs(self) -> None:
        call_order: list[str] = []

        class _FakeGH:
            def __init__(self, repo: str, dry_run: bool = False) -> None:
                self.repo = repo
                self.dry_run = dry_run

            def list_ready_prs(self, *, today_branch: str | None = None):
                call_order.append(f"list_ready_prs:{today_branch}")
                return []

        class _FakeStatus:
            def mark_running(self, **kwargs) -> None:
                pass

        class _FakeGuard:
            def callback(self, fn) -> None:
                pass

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sessions.sqlite3"
            db_path.write_text("", encoding="utf-8")
            rt = SimpleNamespace(
                GitHubCLI=_FakeGH,
                CST=CST,
                datetime=datetime,
                daily_release_branches=lambda _dt: ("release/2026-12-15", "release/2026-12-16"),
                daily_release_tag=lambda _dt: "v2026.12.15",
                make_sqlite_session_verifier=lambda *_a, **_kw: (lambda *_x: (True, "ok")),
                run_startup_preflight=lambda *_a, **_kw: None,
                _verify_baseline_digest=lambda *_a, **_kw: None,
                _resolve_baseline_digest_path=lambda *_a, **_kw: Path(td) / "digest.md",
                resolve_target_release_branch=lambda *_a, **_kw: BranchSelection(
                    target_date=date(2026, 12, 15),
                    today_branch="release/2026-12-15",
                    next_branch="release/2026-12-16",
                    today_branch_exists=True,
                    selection_status="today_branch",
                ),
                load_required_checks=lambda: ["CI"],
                retarget_rollover_open_prs=lambda _gh, tb, *, dry_run=False: call_order.append(
                    f"retarget:{tb}:{dry_run}"
                ),
                select_eligible_prs=lambda *_a, **_kw: ([], []),
            )
            cfg = TrainRunConfig(
                repo="oahcom/AiMemoryBrainArchitecture",
                dry_run=False,
                lock_path=Path(td) / "rt.lock",
                timeout_per_pr=60,
                batch_size=10,
                require_review_evidence=False,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(db_path),
                effective_max_commits=20,
            )
            stage_preflight_and_branch(
                cfg,
                release_date=None,
                train_status=_FakeStatus(),
                release_guard=_FakeGuard(),
                rt=rt,
            )
        self.assertEqual(
            call_order,
            ["retarget:release/2026-12-15:False", "list_ready_prs:release/2026-12-15"],
        )



    def test_dry_run_skips_listing_and_retargeting_after_ancestor_check(self) -> None:
        gh = _StubRolloverGH(
            existing_branches={"release/2026-12-14", "release/2026-12-15"},
            compare_result={"status": "identical", "ahead_by": 0, "behind_by": 0},
            open_prs_by_base={"release/2026-12-14": [{"number": 501}]},
        )
        res = retarget_rollover_open_prs(gh, "release/2026-12-15", dry_run=True)
        self.assertEqual(res["status"], "dry_run")
        self.assertEqual(res["retargeted"], [])
        self.assertEqual(res["failed"], [])
        self.assertEqual(gh.compare_calls, [("release/2026-12-15", "release/2026-12-14")])
        self.assertEqual(gh.list_calls, [])
        self.assertEqual(gh.retarget_calls, [])

    def test_skips_cleanly_when_client_lacks_branch_exists_or_compare_branches(self) -> None:
        res = retarget_rollover_open_prs(SimpleNamespace(), "release/2026-12-15")
        self.assertEqual(res["status"], "skipped_unsupported_client")
        self.assertEqual(res["old_base"], "release/2026-12-14")
        self.assertEqual(res["retargeted"], [])
        self.assertEqual(res["failed"], [])

    def test_compare_branches_exception_propagates_from_retarget_rollover_without_retargeting(self) -> None:
        gh = _StubRolloverGH(
            existing_branches={"release/2026-12-14", "release/2026-12-15"},
            compare_result={"status": "identical", "ahead_by": 0},
            open_prs_by_base={"release/2026-12-14": [{"number": 601}]},
        )

        def _boom(_base: str, _head: str) -> dict:
            raise RuntimeError("transient compare_branches error")

        gh.compare_branches = _boom  # type: ignore[method-assign]
        with self.assertRaisesRegex(RuntimeError, "transient compare_branches error"):
            retarget_rollover_open_prs(gh, "release/2026-12-15")
        self.assertEqual(gh.list_calls, [])
        self.assertEqual(gh.retarget_calls, [])

    def test_stage_preflight_and_branch_isolates_compare_branches_exception_but_propagates_cancel(self) -> None:
        call_order: list[str] = []

        class _FakeGH:
            def __init__(self, repo: str, dry_run: bool = False) -> None:
                self.repo = repo
                self.dry_run = dry_run

            def branch_exists(self, _branch: str) -> bool:
                return True

            def compare_branches(self, _base: str, _head: str) -> dict:
                raise RuntimeError("transient compare_branches failure")

            def list_ready_prs(self, *, today_branch: str | None = None):
                call_order.append(f"list_ready_prs:{today_branch}")
                return []

        class _FakeStatus:
            def mark_running(self, **kwargs) -> None:
                pass

        class _FakeGuard:
            def callback(self, fn) -> None:
                pass

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sessions.sqlite3"
            db_path.write_text("", encoding="utf-8")
            rt = SimpleNamespace(
                GitHubCLI=_FakeGH,
                CST=CST,
                datetime=datetime,
                daily_release_branches=lambda _dt: ("release/2026-12-15", "release/2026-12-16"),
                daily_release_tag=lambda _dt: "v2026.12.15",
                make_sqlite_session_verifier=lambda *_a, **_kw: (lambda *_x: (True, "ok")),
                run_startup_preflight=lambda *_a, **_kw: None,
                _verify_baseline_digest=lambda *_a, **_kw: None,
                _resolve_baseline_digest_path=lambda *_a, **_kw: Path(td) / "digest.md",
                resolve_target_release_branch=lambda *_a, **_kw: BranchSelection(
                    target_date=date(2026, 12, 15),
                    today_branch="release/2026-12-15",
                    next_branch="release/2026-12-16",
                    today_branch_exists=True,
                    selection_status="today_branch",
                ),
                load_required_checks=lambda: ["CI"],
                retarget_rollover_open_prs=retarget_rollover_open_prs,
                select_eligible_prs=lambda *_a, **_kw: ([], []),
            )
            cfg = TrainRunConfig(
                repo="oahcom/AiMemoryBrainArchitecture",
                dry_run=False,
                lock_path=Path(td) / "rt.lock",
                timeout_per_pr=60,
                batch_size=10,
                require_review_evidence=False,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(db_path),
                effective_max_commits=20,
            )
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                with self.assertRaisesRegex(RuntimeError, "rollover_retarget_error"):
                    stage_preflight_and_branch(
                        cfg,
                        release_date=None,
                        train_status=_FakeStatus(),
                        release_guard=_FakeGuard(),
                        rt=rt,
                    )
            self.assertEqual(call_order, [])

            for bad_status in ("partial_failure", "refused_not_ancestor"):
                rt.retarget_rollover_open_prs = lambda *_a, _st=bad_status, **_kw: {"status": _st}
                with self.assertRaisesRegex(RuntimeError, f"rollover_retarget_failed.*{bad_status}"):
                    stage_preflight_and_branch(
                        cfg,
                        release_date=None,
                        train_status=_FakeStatus(),
                        release_guard=_FakeGuard(),
                        rt=rt,
                    )
            self.assertEqual(call_order, [])

            def _cancel_retarget(*_a, **_kw):
                raise RunCancelledError("cancelled by SIGTERM")

            rt.retarget_rollover_open_prs = _cancel_retarget
            with self.assertRaises(RunCancelledError):
                stage_preflight_and_branch(
                    cfg,
                    release_date=None,
                    train_status=_FakeStatus(),
                    release_guard=_FakeGuard(),
                    rt=rt,
                )

    def test_retarget_open_prs_propagates_run_cancelled_error_immediately(self) -> None:
        gh = _StubRolloverGH(
            existing_branches={"release/2026-12-14", "release/2026-12-15"},
            compare_result={"status": "identical", "ahead_by": 0},
            open_prs_by_base={"release/2026-12-14": [{"number": 701}, {"number": 702}]},
        )

        def _cancel_on_first(_pr: int, _base: str) -> None:
            raise RunCancelledError("cancelled during retarget")

        gh.retarget_pr_base = _cancel_on_first  # type: ignore[method-assign]
        failures: list[dict] = []
        with self.assertRaises(RunCancelledError):
            retarget_open_prs(gh, "release/2026-12-14", "release/2026-12-15", failures=failures)
        self.assertEqual(failures, [])

    def test_cross_cst_day_carryover_retries_older_base_after_previous_partial_failure(self) -> None:
        gh_day1 = _StubRolloverGH(
            existing_branches={"release/2026-12-14", "release/2026-12-15"},
            compare_result={"status": "behind", "ahead_by": 0, "behind_by": 1},
            open_prs_by_base={"release/2026-12-14": [{"number": 801}]},
            fail_prs={801},
        )
        res_day1 = retarget_rollover_open_prs(gh_day1, "release/2026-12-15")
        self.assertEqual(res_day1["status"], "partial_failure")
        self.assertEqual(res_day1["failed"][0]["old_base"], "release/2026-12-14")

        gh_day2 = _StubRolloverGH(
            existing_branches={"release/2026-12-14", "release/2026-12-15", "release/2026-12-16"},
            compare_result={"status": "behind", "ahead_by": 0, "behind_by": 2},
            open_prs_by_base={
                "release/2026-12-14": [{"number": 801}],
                "release/2026-12-15": [{"number": 802}],
            },
        )
        res_day2 = retarget_rollover_open_prs(gh_day2, "release/2026-12-16")
        self.assertEqual(res_day2["status"], "retargeted")
        self.assertEqual(res_day2["retargeted"], [801, 802])
        self.assertEqual(res_day2["checked_bases"], ["release/2026-12-14", "release/2026-12-15"])
        self.assertEqual(
            gh_day2.retarget_calls,
            [(801, "release/2026-12-16"), (802, "release/2026-12-16")],
        )

    def test_skipped_and_noop_statuses_emit_unified_structured_audit_records(self) -> None:
        cases = [
            ("skipped_invalid_branch", lambda: retarget_rollover_open_prs(SimpleNamespace(), "main")),
            ("skipped_unsupported_client", lambda: retarget_rollover_open_prs(SimpleNamespace(), "release/2026-12-15")),
            (
                "skipped_today_missing",
                lambda: retarget_rollover_open_prs(
                    _StubRolloverGH(
                        existing_branches={"release/2026-12-14"},
                        compare_result={"status": "identical", "ahead_by": 0},
                        open_prs_by_base={},
                    ),
                    "release/2026-12-15",
                ),
            ),
            (
                "skipped_yesterday_missing",
                lambda: retarget_rollover_open_prs(
                    _StubRolloverGH(
                        existing_branches={"release/2026-12-15"},
                        compare_result={"status": "identical", "ahead_by": 0},
                        open_prs_by_base={},
                    ),
                    "release/2026-12-15",
                ),
            ),
            (
                "no_open_prs",
                lambda: retarget_rollover_open_prs(
                    _StubRolloverGH(
                        existing_branches={"release/2026-12-14", "release/2026-12-15"},
                        compare_result={"status": "identical", "ahead_by": 0},
                        open_prs_by_base={},
                    ),
                    "release/2026-12-15",
                ),
            ),
        ]
        for expected_status, invoke in cases:
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                res = invoke()
            self.assertEqual(res["status"], expected_status)
            audit = res["audit"]
            self.assertEqual(audit["event"], "rollover_retarget")
            self.assertEqual(audit["status"], expected_status)
            self.assertEqual(audit["retargeted_count"], 0)
            self.assertEqual(audit["failed_count"], 0)
            self.assertTrue(audit["reason"])
            self.assertIn(f"[release-train] rollover_retarget status={expected_status}", stderr_buf.getvalue())

        logged: list[tuple[str, dict]] = []
        orig_log = turbo_helpers.log_turbo_event
        orig_integration = sys.modules["scripts.ci.release_train_integration"].retarget_rollover_open_prs
        try:
            turbo_helpers.log_turbo_event = lambda event, **fields: logged.append((event, fields))
            sys.modules["scripts.ci.release_train_integration"].retarget_rollover_open_prs = (
                lambda _gh, br, dry_run=False: {
                    "status": "skipped_yesterday_missing",
                    "old_base": "release/2026-12-14",
                    "new_base": br,
                    "checked_bases": [],
                    "retargeted": [],
                    "failed": [],
                    "audit": {"reason": "yesterday_branch_missing"},
                }
            )
            turbo_helpers._retarget_rollover_prs_if_needed("oahcom/AiMemoryBrainArchitecture", "release/2026-12-15")
        finally:
            turbo_helpers.log_turbo_event = orig_log
            sys.modules["scripts.ci.release_train_integration"].retarget_rollover_open_prs = orig_integration
        self.assertEqual(len(logged), 1)
        self.assertEqual(logged[0][0], "rollover_retarget")
        self.assertEqual(logged[0][1]["status"], "skipped_yesterday_missing")
        self.assertEqual(logged[0][1]["reason"], "yesterday_branch_missing")


class SigtermPayloadAndTeardownTests(unittest.TestCase):
    def test_format_cancelled_run_payload_round_trips_parse_and_resolve_retry_fields(self) -> None:
        payload = format_cancelled_run_payload(
            "oahcom/AiMemoryBrainArchitecture",
            dry_run=False,
            reason="received SIGTERM during staging",
        )
        summary, parse_ok = turbo_helpers.parse_cycle_summary_json(json.dumps(payload))
        self.assertTrue(parse_ok)
        self.assertEqual(summary["retry_class"], "blocked_transient")
        retry_class, retry_after, blocker_kind = turbo_helpers.resolve_parsed_retry_fields(
            143,
            summary,
            has_tx=False,
            valid_retry_classes=turbo_helpers.VALID_RETRY_CLASSES,
            classify_fn=classify_retry_outcome,
        )
        self.assertEqual(retry_class, "blocked_transient")
        self.assertEqual(retry_after, 0)
        self.assertEqual(blocker_kind, "cancelled")

    def _init_temp_git_repo(self, repo_dir: Path) -> tuple[str, str]:
        def _git(*args: str) -> str:
            proc = subprocess.run(
                ["git", *args],
                cwd=str(repo_dir),
                capture_output=True,
                text=True,
                check=True,
            )
            return proc.stdout.strip()

        _git("init", "-b", "main")
        _git("config", "user.name", "test")
        _git("config", "user.email", "test@example.com")
        (repo_dir / "README.md").write_text("hello\n", encoding="utf-8")
        _git("add", "README.md")
        _git("commit", "-m", "initial")
        base_sha = _git("rev-parse", "HEAD")
        _git("checkout", "-B", "release-staging/test-teardown", base_sha)
        (repo_dir / "staging.txt").write_text("temp\n", encoding="utf-8")
        _git("add", "staging.txt")
        _git("commit", "-m", "staging commit")
        return base_sha, "release-staging/test-teardown"

    def test_teardown_and_rollback_succeed_after_sigterm_within_cleanup_budget(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td)
            base_sha, staging_branch = self._init_temp_git_repo(repo_dir)
            branch_ref = f"refs/heads/{staging_branch}"
            with ShutdownSignalGuard(cleanup_budget_seconds=10.0, install_handlers=False) as guard:
                guard.request_cancel(signal.SIGTERM)
                self.assertTrue(guard.is_cancelled())
                _rollback_staging_on_error(str(repo_dir), staging_branch, branch_ref, base_sha)
                _restore_checkout_and_delete_staging(
                    str(repo_dir), staging_branch, branch_ref, "main", base_sha
                )
            head_branch = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=str(repo_dir),
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
            self.assertEqual(head_branch, "main")
            branch_exists = subprocess.run(
                ["git", "show-ref", "--verify", "--quiet", branch_ref],
                cwd=str(repo_dir),
                check=False,
            ).returncode
            self.assertEqual(branch_exists, 1)

    def test_teardown_logs_warning_instead_of_raising_when_cleanup_budget_exhausted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo_dir = Path(td)
            base_sha, staging_branch = self._init_temp_git_repo(repo_dir)
            branch_ref = f"refs/heads/{staging_branch}"
            with ShutdownSignalGuard(cleanup_budget_seconds=1.0, install_handlers=False) as guard:
                guard.request_cancel(signal.SIGTERM)
                guard._shutdown_deadline = time.monotonic() - 1.0
                stderr_buf = io.StringIO()
                with redirect_stderr(stderr_buf):
                    _restore_checkout_and_delete_staging(
                        str(repo_dir), staging_branch, branch_ref, "main", base_sha
                    )
            self.assertIn("staging teardown interrupted by exhausted cleanup budget", stderr_buf.getvalue())

    def test_turbo_rollover_failure_blocks_owner_gate_fail_closed(self) -> None:
        for bad_status in ("partial_failure", "refused_not_ancestor", "error"):
            owner_gate_calls: list[str] = []
            with tempfile.TemporaryDirectory() as td:
                summary = turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-15",
                    repo_dir=td,
                    run_main_sync=False,
                    run_owner_gate=True,
                    active_release_branch="release/2026-12-15",
                    retarget_rollover_fn=lambda _r, _b: {"status": bad_status},
                    owner_gate_fn=lambda **kw: owner_gate_calls.append(kw["active_release_branch"]) or [],
                )
            self.assertTrue(summary["main_sync_blocked"])
            self.assertEqual(summary["main_sync_wait_mode"], "blocked")
            self.assertEqual(summary["owner_gate"], {"action": "owner_gate_skipped_rollover_retarget_failed"})
            self.assertEqual(owner_gate_calls, [])

    def test_owner_gate_bg_allow_rollover_retarget_false_skips_retarget_across_midnight(self) -> None:
        call_order: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            summary = turbo_helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-15",
                repo_dir=td,
                run_main_sync=False,
                run_owner_gate=True,
                allow_rollover_retarget=False,
                active_release_branch="release/2026-12-14",
                retarget_rollover_fn=lambda _r, b: call_order.append(f"retarget:{b}") or {"status": "retargeted"},
                owner_gate_fn=lambda **kw: call_order.append(f"owner_gate:{kw['active_release_branch']}") or [],
            )
        self.assertEqual(call_order, ["owner_gate:release/2026-12-14"])
        self.assertIsNone(summary.get("rollover_retarget"))

    def test_run_cancellable_subprocess_teardown_handles_timeout_expired(self) -> None:
        import scripts.ci.release_train_signal_guard as sg

        orig_term = sg.terminate_process_group
        try:
            def _boom_term(*_a, **_kw):
                raise subprocess.TimeoutExpired(cmd=["sleep", "10"], timeout=0.1)

            sg.terminate_process_group = _boom_term
            with self.assertRaises(subprocess.TimeoutExpired):
                sg.run_cancellable_subprocess(["python3", "-c", "import time; time.sleep(5)"], timeout=0.1)
        finally:
            sg.terminate_process_group = orig_term


class _RealGitRolloverGH:
    """Git-backed GitHub client stub computing compare_branches from a real local git repository."""

    def __init__(
        self,
        repo_dir: Path,
        open_prs: list[dict],
        *,
        comment_error: Exception | None = None,
        existing_comments: dict[int, list[dict]] | None = None,
        list_comments_error: Exception | None = None,
    ) -> None:
        self.repo_dir = repo_dir
        self.open_prs = [dict(p) for p in open_prs]
        self.comment_error = comment_error
        self.existing_comments: dict[int, list[dict]] = {
            k: [dict(c) for c in v] for k, v in (existing_comments or {}).items()
        }
        self.list_comments_error = list_comments_error
        self.dry_run = False
        self.compare_calls: list[tuple[str, str]] = []
        self.retarget_calls: list[tuple[int, str]] = []
        self.comment_calls: list[tuple[int, str]] = []
        self.list_comments_calls: list[int] = []
        self.list_release_branches_calls = 0

    def _git(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", *args], cwd=str(self.repo_dir), capture_output=True, text=True, check=False, timeout=20
        )

    def branch_exists(self, branch: str) -> bool:
        return self._git("show-ref", "--verify", "--quiet", f"refs/heads/{branch}").returncode == 0

    def compare_branches(self, base: str, head: str) -> dict:
        self.compare_calls.append((base, head))
        ahead = int(self._git("rev-list", "--count", f"{base}..{head}").stdout.strip())
        behind = int(self._git("rev-list", "--count", f"{head}..{base}").stdout.strip())
        if ahead == 0 and behind == 0:
            status = "identical"
        elif ahead == 0 and behind > 0:
            status = "behind"
        elif ahead > 0 and behind == 0:
            status = "ahead"
        else:
            status = "diverged"
        return {"status": status, "ahead_by": ahead, "behind_by": behind}

    def list_open_prs_for_diagnostics(self) -> list[dict]:
        return [{"number": p["number"], "baseRefName": p["base"]} for p in self.open_prs]

    def list_release_branches(self) -> list[str]:
        self.list_release_branches_calls += 1
        out = self._git("for-each-ref", "--format=%(refname:short)", "refs/heads/release/").stdout
        return [ln.strip() for ln in out.splitlines() if ln.strip()]

    def list_open_prs_by_base(self, base: str) -> list[dict]:
        return [{"number": p["number"]} for p in self.open_prs if p["base"] == base]

    def retarget_pr_base(self, pr_number: int, new_base: str) -> None:
        self.retarget_calls.append((pr_number, new_base))
        for p in self.open_prs:
            if p["number"] == pr_number:
                p["base"] = new_base

    def list_pr_comments(self, pr_number: int) -> list[dict]:
        self.list_comments_calls.append(pr_number)
        if self.list_comments_error is not None:
            raise self.list_comments_error
        return list(self.existing_comments.get(pr_number, []))

    def comment_pr(self, pr_number: int, body: str) -> None:
        if self.comment_error is not None:
            raise self.comment_error
        self.comment_calls.append((pr_number, body))
        self.existing_comments.setdefault(pr_number, []).append({"body": body})


class Issue486RolloverRetargetIntegrationTests(unittest.TestCase):
    def _init_git_repo(self, td: Path) -> Path:
        def _git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=str(td), capture_output=True, text=True, check=True)

        _git("init", "-b", "main")
        _git("config", "user.name", "test-bot")
        _git("config", "user.email", "test-bot@aimba.local")
        (td / "base.txt").write_text("base\n", encoding="utf-8")
        _git("add", "base.txt")
        _git("commit", "-m", "initial")
        return td

    def test_real_git_scenarios_ancestor_ahead_diverged_historical_and_no_open_prs(self) -> None:
        with tempfile.TemporaryDirectory() as raw_td:
            repo = self._init_git_repo(Path(raw_td))
            _git = lambda *a: subprocess.run(["git", *a], cwd=str(repo), capture_output=True, text=True, check=True)

            # Diverged old historical branch release/2026-12-10 (NO open PRs).
            _git("checkout", "-b", "release/2026-12-10", "main")
            (repo / "old_diverge.txt").write_text("diverged\n", encoding="utf-8")
            _git("add", "old_diverge.txt")
            _git("commit", "-m", "old diverged commit")

            # release/2026-12-25 at main, release/2026-12-26 ahead of release/2026-12-25 by 1 commit.
            _git("checkout", "-b", "release/2026-12-25", "main")
            _git("checkout", "-b", "release/2026-12-26", "release/2026-12-25")
            (repo / "today.txt").write_text("today\n", encoding="utf-8")
            _git("add", "today.txt")
            _git("commit", "-m", "today commit")

            # Scenario A + C: clean release/2026-12-25 (with open PRs) + diverged release/2026-12-10 (0 open PRs).
            gh_a = _RealGitRolloverGH(
                repo,
                [{"number": 4855, "base": "release/2026-12-25"}, {"number": 4856, "base": "main"}],
            )
            stderr_a = io.StringIO()
            with redirect_stderr(stderr_a):
                res_a = retarget_rollover_open_prs(gh_a, "release/2026-12-26")
            self.assertEqual(res_a["status"], "retargeted")
            self.assertEqual(res_a["retargeted"], [4855])
            self.assertEqual(res_a["checked_bases"], ["release/2026-12-25"])
            self.assertEqual(gh_a.list_release_branches_calls, 0)
            self.assertEqual(gh_a.compare_calls, [("release/2026-12-26", "release/2026-12-25")])
            self.assertEqual(len(gh_a.comment_calls), 1)
            self.assertIn("<!-- aimba-rollover-retarget: old_base=release/2026-12-25 new_base=release/2026-12-26 -->", gh_a.comment_calls[0][1])
            self.assertIn("rollover_retarget status=retargeted", stderr_a.getvalue())

            # No open PRs on older release/* -> fast no_open_prs with checked_bases=0 and 0 compare calls.
            gh_empty = _RealGitRolloverGH(repo, [{"number": 4856, "base": "main"}])
            stderr_e = io.StringIO()
            with redirect_stderr(stderr_e):
                res_e = retarget_rollover_open_prs(gh_empty, "release/2026-12-26")
            self.assertEqual(res_e["status"], "no_open_prs")
            self.assertEqual(res_e["checked_bases"], [])
            self.assertEqual(gh_empty.compare_calls, [])
            self.assertEqual(gh_empty.list_release_branches_calls, 0)
            self.assertIn("checked_bases=0", stderr_e.getvalue())

            # Scenario B: add 1 commit on release/2026-12-25 not in release/2026-12-26 -> refused_not_ancestor.
            _git("checkout", "release/2026-12-25")
            (repo / "extra.txt").write_text("unmerged\n", encoding="utf-8")
            _git("add", "extra.txt")
            _git("commit", "-m", "extra commit on yesterday")
            gh_b = _RealGitRolloverGH(repo, [{"number": 4857, "base": "release/2026-12-25"}])
            stderr_b = io.StringIO()
            with redirect_stderr(stderr_b):
                res_b = retarget_rollover_open_prs(gh_b, "release/2026-12-26")
            self.assertEqual(res_b["status"], "refused_not_ancestor")
            self.assertEqual(gh_b.retarget_calls, [])
            self.assertEqual(res_b["refused_bases"][0]["open_pr_numbers"], [4857])
            self.assertIn("rollover_retarget_refused", stderr_b.getvalue())
            self.assertIn("open_pr_numbers=[4857]", stderr_b.getvalue())

    def test_env_switches_bounds_and_non_fatal_comment_failure(self) -> None:
        with tempfile.TemporaryDirectory() as raw_td:
            repo = self._init_git_repo(Path(raw_td))
            _git = lambda *a: subprocess.run(["git", *a], cwd=str(repo), capture_output=True, text=True, check=True)
            _git("checkout", "-b", "release/2026-12-25", "main")
            _git("checkout", "-b", "release/2026-12-26", "main")

            # AIMBA_ROLLOVER_RETARGET_ENABLED=0 skips before any gh API call.
            gh_off = _RealGitRolloverGH(repo, [{"number": 10, "base": "release/2026-12-25"}])
            stderr_off = io.StringIO()
            with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_ENABLED": "0"}, clear=False), redirect_stderr(stderr_off):
                res_off = retarget_rollover_open_prs(gh_off, "release/2026-12-26")
            self.assertEqual(res_off["status"], "disabled_by_env")
            self.assertEqual(gh_off.compare_calls, [])
            self.assertEqual(gh_off.retarget_calls, [])
            self.assertIn("status=disabled_by_env", stderr_off.getvalue())

            # AIMBA_ROLLOVER_RETARGET_MAX_PRS=1 truncates 3 open PRs to 1 + truncated_count=2.
            gh_cap = _RealGitRolloverGH(
                repo,
                [{"number": n, "base": "release/2026-12-25"} for n in (11, 12, 13)],
            )
            with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_MAX_PRS": "1"}, clear=False), redirect_stderr(io.StringIO()):
                res_cap = retarget_rollover_open_prs(gh_cap, "release/2026-12-26")
            self.assertEqual(res_cap["status"], "retargeted")
            self.assertEqual(res_cap["retargeted"], [11])
            self.assertEqual(res_cap["max_prs"], 1)
            self.assertEqual(res_cap["truncated_count"], 2)

            # Boundary values 20 and 100 accepted; invalid values fail closed with ValueError.
            for valid_val in ("1", "20", "100"):
                gh_v = _RealGitRolloverGH(repo, [])
                with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_MAX_PRS": valid_val}, clear=False), redirect_stderr(io.StringIO()):
                    res_v = retarget_rollover_open_prs(gh_v, "release/2026-12-26")
                self.assertEqual(res_v["max_prs"], int(valid_val))
            for bad_val in ("0", "-1", "101", "abc"):
                with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_MAX_PRS": bad_val}, clear=False):
                    with self.assertRaises(ValueError):
                        retarget_rollover_open_prs(_RealGitRolloverGH(repo, []), "release/2026-12-26")

            # AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED=0 skips comments cleanly.
            gh_nocmt = _RealGitRolloverGH(repo, [{"number": 21, "base": "release/2026-12-25"}])
            with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED": "0"}, clear=False), redirect_stderr(io.StringIO()):
                res_nocmt = retarget_rollover_open_prs(gh_nocmt, "release/2026-12-26")
            self.assertEqual(res_nocmt["status"], "retargeted")
            self.assertEqual(gh_nocmt.comment_calls, [])

            # Comment API failure is non-fatal: retarget stays "retargeted" with comment_failed=1.
            gh_cmterr = _RealGitRolloverGH(
                repo,
                [{"number": 22, "base": "release/2026-12-25"}],
                comment_error=RuntimeError("502 Bad Gateway"),
            )
            stderr_cmterr = io.StringIO()
            with redirect_stderr(stderr_cmterr):
                res_cmterr = retarget_rollover_open_prs(gh_cmterr, "release/2026-12-26")
            self.assertEqual(res_cmterr["status"], "retargeted")
            self.assertEqual(res_cmterr["retargeted"], [22])
            self.assertEqual(res_cmterr["failed"], [])
            self.assertEqual(res_cmterr["comment_failed"], 1)
            self.assertIn("WARNING: rollover_retarget comment failed for PR #22", stderr_cmterr.getvalue())

    def test_pre_cycle_hooks_runs_rollover_retarget_during_main_sync_waiting_but_not_permanent(self) -> None:
        for wait_action in ("pr_created", "pr_pending"):
            retarget_calls: list[str] = []
            owner_gate_calls: list[str] = []
            with tempfile.TemporaryDirectory() as td:
                summary = turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-26",
                    repo_dir=td,
                    run_main_sync=True,
                    run_owner_gate=True,
                    active_release_branch="release/2026-12-26",
                    main_sync_fn=lambda **_kw: SimpleNamespace(action=wait_action, pr_number=4854),
                    retarget_rollover_fn=lambda _r, br: (retarget_calls.append(br), {"status": "retargeted", "retargeted": [4855], "failed": []})[1],
                    owner_gate_fn=lambda **kw: owner_gate_calls.append(kw["active_release_branch"]) or [],
                )
            self.assertEqual(retarget_calls, ["release/2026-12-26"], msg=f"action={wait_action}")
            self.assertEqual(summary["rollover_retarget"]["status"], "retargeted")
            self.assertTrue(summary["main_sync_blocked"])
            self.assertEqual(summary["main_sync_wait_mode"], "waiting")
            self.assertEqual(owner_gate_calls, [], "owner_gate must stay gated during main_sync wait")

        # Permanent main_sync failure must still skip rollover_retarget.
        for perm_action in ("conflict_blocked", "error"):
            retarget_calls = []
            with tempfile.TemporaryDirectory() as td:
                summary = turbo_helpers.run_pre_cycle_governance_hooks(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    cst_date="2026-12-26",
                    repo_dir=td,
                    run_main_sync=True,
                    run_owner_gate=True,
                    active_release_branch="release/2026-12-26",
                    main_sync_fn=lambda **_kw: SimpleNamespace(action=perm_action, pr_number=None),
                    retarget_rollover_fn=lambda _r, br: (retarget_calls.append(br), {"status": "retargeted"})[1],
                    owner_gate_fn=lambda **_kw: [],
                )
            self.assertEqual(retarget_calls, [], msg=f"permanent action={perm_action} must skip rollover")
            self.assertIsNone(summary["rollover_retarget"])
            self.assertTrue(summary["main_sync_blocked"])
            self.assertEqual(summary["main_sync_wait_mode"], "permanent")

        # Refused rollover during main_sync waiting must fail closed to wait_mode="blocked".
        with tempfile.TemporaryDirectory() as td:
            summary = turbo_helpers.run_pre_cycle_governance_hooks(
                repo="oahcom/AiMemoryBrainArchitecture",
                cst_date="2026-12-26",
                repo_dir=td,
                run_main_sync=True,
                run_owner_gate=True,
                active_release_branch="release/2026-12-26",
                main_sync_fn=lambda **_kw: SimpleNamespace(action="pr_pending", pr_number=4854),
                retarget_rollover_fn=lambda _r, _br: {"status": "refused_not_ancestor"},
                owner_gate_fn=lambda **_kw: [],
            )
        self.assertTrue(summary["main_sync_blocked"])
        self.assertEqual(summary["main_sync_wait_mode"], "blocked")
        self.assertEqual(summary["owner_gate"], {"action": "owner_gate_skipped_rollover_retarget_failed"})

    def test_post_rollover_audit_comment_deduplicates_and_fails_safe_on_query_error(self) -> None:
        from scripts.ci._release_train_integration_helpers import post_rollover_audit_comment
        from scripts.ci._release_train_turbo_runtime import UnreapedChildProcessError
        from scripts.ci.release_train_github import GitHubCLI

        with tempfile.TemporaryDirectory() as raw_td:
            repo = self._init_git_repo(Path(raw_td))
            gh = _RealGitRolloverGH(repo, [])
            failures: list[dict] = []
            # First call posts 1 comment; repeated call / retry sees marker and skips.
            post_rollover_audit_comment(
                gh, 4855, "release/2026-12-25", "release/2026-12-26",
                compare_status="behind", comment_failures=failures,
            )
            post_rollover_audit_comment(
                gh, 4855, "release/2026-12-25", "release/2026-12-26",
                compare_status="behind", comment_failures=failures,
            )
            self.assertEqual(len(gh.comment_calls), 1)
            self.assertEqual(gh.list_comments_calls, [4855, 4855])
            self.assertEqual(failures, [])

            # Transient failure querying existing comments fails safe: logs warning and does NOT spam.
            gh_err = _RealGitRolloverGH(repo, [], list_comments_error=RuntimeError("503 Service Unavailable"))
            err_failures: list[dict] = []
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                post_rollover_audit_comment(
                    gh_err, 4856, "release/2026-12-25", "release/2026-12-26",
                    compare_status="identical", comment_failures=err_failures,
                )
            self.assertEqual(gh_err.comment_calls, [])
            self.assertEqual(len(err_failures), 1)
            self.assertIn("503 Service Unavailable", err_failures[0]["error"])
            self.assertIn("comment dedup check failed for PR #4856", stderr_buf.getvalue())

            # Cancellation/unreaped errors during comment listing propagate immediately.
            for exc_obj in (
                InterruptedError("sigint"),
                RunCancelledError("sigterm"),
                UnreapedChildProcessError("gh", 5.0),
            ):
                gh_cancel = _RealGitRolloverGH(repo, [], list_comments_error=exc_obj)
                with self.assertRaises(type(exc_obj)):
                    post_rollover_audit_comment(
                        gh_cancel, 4857, "release/2026-12-25", "release/2026-12-26",
                        compare_status="identical",
                    )

        # Verify GitHubCLI.list_pr_comments parses paginated --slurp responses.
        cli = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        with mock.patch.object(
            cli, "_run_with_transient_retry",
            return_value=json.dumps([[{"body": "first"}], [{"body": "second"}]]),
        ) as mock_run:
            comments = cli.list_pr_comments(4855)
        self.assertEqual(comments, [{"body": "first"}, {"body": "second"}])
        self.assertIn("repos/oahcom/AiMemoryBrainArchitecture/issues/4855/comments?per_page=100", mock_run.call_args.args[0])

    def test_invalid_rollover_enabled_env_fails_closed_and_cross_base_max_prs_truncates(self) -> None:
        with tempfile.TemporaryDirectory() as raw_td:
            repo = self._init_git_repo(Path(raw_td))
            _git = lambda *a: subprocess.run(["git", *a], cwd=str(repo), capture_output=True, text=True, check=True)
            for br in ("release/2026-12-23", "release/2026-12-24", "release/2026-12-25", "release/2026-12-26"):
                _git("checkout", "-b", br, "main")

            # Invalid AIMBA_ROLLOVER_RETARGET_ENABLED values fail closed to disabled_by_env.
            for bad_bool in ("maybe", "2", "enabled"):
                gh_bad = _RealGitRolloverGH(repo, [{"number": 31, "base": "release/2026-12-25"}])
                stderr_bad = io.StringIO()
                with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_ENABLED": bad_bool}, clear=False), redirect_stderr(stderr_bad):
                    res_bad = retarget_rollover_open_prs(gh_bad, "release/2026-12-26")
                self.assertEqual(res_bad["status"], "disabled_by_env", msg=f"bad_bool={bad_bool}")
                self.assertEqual(gh_bad.compare_calls, [])
                self.assertEqual(gh_bad.retarget_calls, [])
                self.assertIn("failing closed to False", stderr_bad.getvalue())

            # Cross multiple older branches hitting AIMBA_ROLLOVER_RETARGET_MAX_PRS=3 truncates remainder accurately.
            gh_multi = _RealGitRolloverGH(
                repo,
                [
                    {"number": 101, "base": "release/2026-12-23"},
                    {"number": 102, "base": "release/2026-12-23"},
                    {"number": 201, "base": "release/2026-12-24"},
                    {"number": 202, "base": "release/2026-12-24"},
                    {"number": 301, "base": "release/2026-12-25"},
                    {"number": 302, "base": "release/2026-12-25"},
                ],
            )
            stderr_multi = io.StringIO()
            with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_MAX_PRS": "3"}, clear=False), redirect_stderr(stderr_multi):
                res_multi = retarget_rollover_open_prs(gh_multi, "release/2026-12-26")
            self.assertEqual(res_multi["status"], "retargeted")
            self.assertEqual(res_multi["retargeted"], [101, 102, 201])
            self.assertEqual(res_multi["max_prs"], 3)
            self.assertEqual(res_multi["truncated_count"], 3)
            self.assertIn("truncated_count=3", stderr_multi.getvalue())

    def test_stage_preflight_propagates_interrupted_and_unreaped_errors_directly(self) -> None:
        from scripts.ci._release_train_turbo_runtime import UnreapedChildProcessError

        class _FakeGH:
            def __init__(self, repo: str, dry_run: bool = False) -> None:
                self.repo = repo
                self.dry_run = dry_run

        class _FakeStatus:
            def mark_running(self, **kwargs) -> None:
                pass

        class _FakeGuard:
            def callback(self, fn) -> None:
                pass

        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sessions.sqlite3"
            db_path.write_text("", encoding="utf-8")
            cfg = TrainRunConfig(
                repo="oahcom/AiMemoryBrainArchitecture",
                dry_run=False,
                lock_path=Path(td) / "rt.lock",
                timeout_per_pr=60,
                batch_size=10,
                require_review_evidence=False,
                chatgpt_eval_cmd=None,
                approval_issue=None,
                session_db=str(db_path),
                effective_max_commits=20,
            )
            for exc_obj in (
                InterruptedError("interrupted"),
                RunCancelledError("cancelled"),
                UnreapedChildProcessError("gh", 5.0),
            ):
                rt = SimpleNamespace(
                    GitHubCLI=_FakeGH,
                    CST=CST,
                    datetime=datetime,
                    daily_release_branches=lambda _dt: ("release/2026-12-15", "release/2026-12-16"),
                    daily_release_tag=lambda _dt: "v2026.12.15",
                    make_sqlite_session_verifier=lambda *_a, **_kw: (lambda *_x: (True, "ok")),
                    run_startup_preflight=lambda *_a, **_kw: None,
                    _verify_baseline_digest=lambda *_a, **_kw: None,
                    _resolve_baseline_digest_path=lambda *_a, **_kw: Path(td) / "digest.md",
                    resolve_target_release_branch=lambda *_a, **_kw: BranchSelection(
                        target_date=date(2026, 12, 15),
                        today_branch="release/2026-12-15",
                        next_branch="release/2026-12-16",
                        today_branch_exists=True,
                        selection_status="today_branch",
                    ),
                    load_required_checks=lambda: ["CI"],
                    retarget_rollover_open_prs=lambda *_a, _e=exc_obj, **_kw: (_ for _ in ()).throw(_e),
                    select_eligible_prs=lambda *_a, **_kw: ([], []),
                )
                with self.assertRaises(type(exc_obj)):
                    stage_preflight_and_branch(
                        cfg,
                        release_date=None,
                        train_status=_FakeStatus(),
                        release_guard=_FakeGuard(),
                        rt=rt,
                    )



    def test_post_rollover_audit_comment_skips_list_and_comment_in_dry_run(self) -> None:
        from scripts.ci._release_train_integration_helpers import post_rollover_audit_comment

        class _DryRunGh:
            dry_run = True
            list_calls = 0
            comment_calls = 0

            def list_pr_comments(self, pr_number: int) -> list[dict]:
                self.list_calls += 1
                return []

            def comment_pr(self, pr_number: int, body: str) -> None:
                self.comment_calls += 1

        gh = _DryRunGh()
        post_rollover_audit_comment(gh, 498, "release/2026-12-25", "release/2026-12-26", compare_status="identical")
        self.assertEqual(gh.list_calls, 0)
        self.assertEqual(gh.comment_calls, 0)

    def test_list_open_prs_for_diagnostics_warns_on_1000_limit_truncation(self) -> None:
        from scripts.ci.release_train_github import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        full_payload = json.dumps([{"number": i, "baseRefName": "release/2026-12-26"} for i in range(1000)])
        small_payload = json.dumps([{"number": 1, "baseRefName": "release/2026-12-26"}])

        with mock.patch.object(gh, "_run_with_transient_retry", return_value=full_payload), mock.patch("sys.stderr", new=io.StringIO()) as err:
            items = gh.list_open_prs_for_diagnostics()
        self.assertEqual(len(items), 1000)
        self.assertIn("WARNING: list_open_prs_for_diagnostics", err.getvalue())
        self.assertIn("--limit 1000", err.getvalue())

        with mock.patch.object(gh, "_run_with_transient_retry", return_value=small_payload), mock.patch("sys.stderr", new=io.StringIO()) as err2:
            items2 = gh.list_open_prs_for_diagnostics()
        self.assertEqual(len(items2), 1)
        self.assertEqual(err2.getvalue(), "")

    def test_rollover_base_discovery_omits_unused_fields_and_fail_closes_on_1000_limit(self) -> None:
        from datetime import date
        from scripts.ci._release_train_integration_helpers import discover_older_release_bases_with_prs
        from scripts.ci.release_train_github import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture", dry_run=False)
        seen_cmds: list[list[str]] = []

        def _fake_ok(cmd: list[str]) -> str:
            seen_cmds.append(list(cmd))
            return json.dumps([{"number": 4855, "baseRefName": "release/2026-12-25"}])

        with mock.patch.object(gh, "_run_with_transient_retry", side_effect=_fake_ok):
            bases, prs_by_base, used_diag = discover_older_release_bases_with_prs(
                gh, date(2026, 12, 26), "release/2026-12-25"
            )
        self.assertTrue(used_diag)
        self.assertEqual(bases, ["release/2026-12-25"])
        self.assertEqual(prs_by_base, {"release/2026-12-25": [4855]})
        self.assertEqual(len(seen_cmds), 1)
        json_fields = seen_cmds[0][seen_cmds[0].index("--json") + 1]
        self.assertEqual(json_fields, "number,baseRefName")
        self.assertNotIn("closingIssuesReferences", json_fields)
        self.assertNotIn("files", json_fields)

        full_1000 = json.dumps([{"number": i + 1, "baseRefName": "release/2026-12-25"} for i in range(1000)])
        with mock.patch.object(gh, "_run_with_transient_retry", return_value=full_1000):
            with self.assertRaises(RuntimeError) as ctx1:
                discover_older_release_bases_with_prs(gh, date(2026, 12, 26), "release/2026-12-25")
        self.assertIn("Fail-Closed", str(ctx1.exception))
        self.assertIn("--limit 1000", str(ctx1.exception))

        with mock.patch.object(gh, "_run_with_transient_retry", return_value=full_1000):
            with self.assertRaises(RuntimeError) as ctx2:
                gh.list_open_prs_by_base("release/2026-12-25")
        self.assertIn("Fail-Closed", str(ctx2.exception))
        self.assertIn("--limit 1000", str(ctx2.exception))

    def test_turbo_cycle_runs_rollover_retarget_only_once_while_standalone_cli_still_runs(self) -> None:
        from datetime import datetime, timezone
        from types import SimpleNamespace
        from scripts.ci import release_train_stages as stages
        from scripts.ci import release_train_turbo as turbo

        # 1) Real TurboSupervisor child process receives AIMBA_ROLLOVER_RETARGET_DONE_BRANCH when pre-cycle ran rollover.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            env_out = tmp / "child_env.json"
            child_script = tmp / "check_env.py"
            child_script.write_text(
                "import json, os, pathlib, sys\n"
                "pathlib.Path(sys.argv[1]).write_text(json.dumps({'done': os.environ.get('AIMBA_ROLLOVER_RETARGET_DONE_BRANCH')}), encoding='utf-8')\n"
                "print(json.dumps({'status': 'idle', 'promoted': False}))\n",
                encoding="utf-8",
            )
            identity = turbo.compute_work_identity(
                cst_date="2026-12-26", main_sha="a" * 40, today_branch="release/2026-12-26",
                today_branch_sha="b" * 40, eligible_prs=(),
            )
            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=(sys.executable, str(child_script), str(env_out)),
                lock_file=str(tmp / "t.lock"),
                baseline_digest_path=tmp / "d.md",
                now_utc_fn=lambda: datetime(2026, 12, 25, 20, 0, tzinfo=timezone.utc),
                pre_cycle_hooks_fn=lambda _d: {
                    "active_release_branch": "release/2026-12-26",
                    "main_sync_blocked": False,
                    "rollover_retarget": {"status": "no_open_prs"},
                },
                fetch_work_identity_fn=lambda _d: identity,
                health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
            )
            try:
                sup.run_once()
            finally:
                sup.close()
            self.assertEqual(json.loads(env_out.read_text(encoding="utf-8"))["done"], "release/2026-12-26")
            self.assertIsNone(os.environ.get("AIMBA_ROLLOVER_RETARGET_DONE_BRANCH"))

        # 2) _run_stage_rollover_retarget skips matching branch, still runs on new-day branch and standalone CLI.
        calls: list[str] = []
        fake_rt = SimpleNamespace(
            retarget_rollover_open_prs=lambda _gh, tb, dry_run=False: (calls.append(tb), {"status": "no_op"})[1]
        )
        fake_gh = SimpleNamespace()
        with mock.patch.dict(os.environ, {"AIMBA_ROLLOVER_RETARGET_DONE_BRANCH": "release/2026-12-26"}):
            stages._run_stage_rollover_retarget(fake_rt, fake_gh, "release/2026-12-26", dry_run=False)
            self.assertEqual(calls, [])
            stages._run_stage_rollover_retarget(fake_rt, fake_gh, "release/2026-12-27", dry_run=False)
            self.assertEqual(calls, ["release/2026-12-27"])
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("AIMBA_ROLLOVER_RETARGET_DONE_BRANCH", None)
            stages._run_stage_rollover_retarget(fake_rt, fake_gh, "release/2026-12-26", dry_run=False)
            self.assertEqual(calls, ["release/2026-12-27", "release/2026-12-26"])

if __name__ == "__main__":
    unittest.main()

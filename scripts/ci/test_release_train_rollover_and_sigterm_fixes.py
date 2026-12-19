#!/usr/bin/env python3
"""Unit tests for midnight rollover PR retargeting and SIGTERM cancellation/teardown fixes."""
from __future__ import annotations

import io
import json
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
        release_branches: list[str] | None = None,
    ) -> None:
        self.existing_branches = set(existing_branches)
        self.compare_result = dict(compare_result)
        self.open_prs_by_base = {k: list(v) for k, v in open_prs_by_base.items()}
        self.fail_prs = set(fail_prs or set())
        self.dry_run = dry_run
        self.all_open_prs = list(all_open_prs) if all_open_prs is not None else None
        self.release_branches = list(release_branches) if release_branches is not None else None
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

    def list_release_branches(self) -> list[str]:
        if self.release_branches is not None:
            return list(self.release_branches)
        return sorted(self.existing_branches)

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

            def list_ready_prs(self, *, today_branch: str | None = None, include_main: bool = True):
                _ = include_main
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
                load_required_checks=lambda *_a, **_kw: ["CI"],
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

            def list_ready_prs(self, *, today_branch: str | None = None, include_main: bool = True):
                _ = include_main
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
                load_required_checks=lambda *_a, **_kw: ["CI"],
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


if __name__ == "__main__":
    unittest.main()

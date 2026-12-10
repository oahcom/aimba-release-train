#!/usr/bin/env python3
"""Deterministic unit tests closing all 9 acceptance scenarios of Issue #63."""
from __future__ import annotations

import fcntl
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from contextlib import redirect_stderr
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import chatgpt_eval_dispatch as disp
import release_train as rt
import release_train_hardening as rth
from release_train_github import wait_for_required_checks
from release_train_integration import IntegrationAuditBlockedError
from release_train_phase2 import resolve_target_release_branch
from release_train_selection import CST, REQUIRED_CHECKS


class _FakeHTTPResponse:
    def __init__(self, body: str, status: int = 200) -> None:
        self._body = body.encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *_a) -> bool:
        return False


class TestIssue63Hardening(unittest.TestCase):
    # 1. Cross-midnight carryover draining & explicit --release-date isolation
    def test_carryover_draining_and_explicit_date_no_drift(self) -> None:
        now = datetime(2026, 12, 10, 1, 30, tzinfo=CST)
        gh = mock.Mock()
        gh.branch_exists.side_effect = lambda br: br == "release/2026-12-09"
        gh.compare_branches.return_value = {"ahead_by": 4}

        sel = resolve_target_release_branch(gh, now=now)
        self.assertEqual(sel.today_branch, "release/2026-12-09")
        self.assertEqual(sel.next_branch, "release/2026-12-10")
        self.assertEqual(sel.selection_status, "carryover_selected")
        self.assertEqual(sel.carryover_from, "release/2026-12-09")

        # Explicit --release-date never drifts to another branch
        sel_explicit = resolve_target_release_branch(gh, release_date=date(2026, 12, 10), now=now)
        self.assertEqual(sel_explicit.today_branch, "release/2026-12-10")
        self.assertEqual(sel_explicit.selection_status, "branch_missing")
        self.assertFalse(sel_explicit.today_branch_exists)

    # 2. Multi-day (>= 2) un-drained historical branches Fail-Closed
    def test_multi_day_undrained_branches_fail_closed_chronologically(self) -> None:
        now = datetime(2026, 12, 10, 9, 0, tzinfo=CST)
        gh = mock.Mock()
        gh.branch_exists.side_effect = lambda br: br in {"release/2026-12-07", "release/2026-12-09"}
        gh.compare_branches.side_effect = lambda base, head: (
            {"ahead_by": 2} if base == "main" else {"ahead_by": 1}
        )
        with self.assertRaisesRegex(
            RuntimeError,
            r"Fail-Closed: multiple unpromoted historical release branches.*release/2026-12-07.*release/2026-12-09.*--release-date 2026-12-07",
        ):
            resolve_target_release_branch(gh, now=now)

    # 3. Post-drain rollover & open-PR retarget detection
    def test_post_drain_rollover_detects_open_prs_targeting_sealed_branch(self) -> None:
        gh = mock.Mock()
        gh.list_open_prs_by_base.side_effect = lambda base: (
            [{"number": 3101}, {"number": 3102}] if base == "release/2026-12-09" else []
        )
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            found = rth.detect_open_prs_targeting_sealed_branches(
                gh,
                ["release/2026-12-09"],
                active_branch="release/2026-12-10",
                repo="oahcom/AiMemoryBrainArchitecture",
            )
        self.assertEqual(len(found), 2)
        self.assertEqual(found[0]["pr_number"], 3101)
        self.assertEqual(found[0]["old_base"], "release/2026-12-09")
        self.assertEqual(found[0]["target_base"], "release/2026-12-10")
        self.assertIn("gh api -X PATCH repos/oahcom/AiMemoryBrainArchitecture/pulls/3101 -f base=release/2026-12-10", found[0]["retarget_command"])
        self.assertIn("rollover_retarget_required", err_buf.getvalue())

    def test_ensure_branch_locks_reports_retarget_prs_after_rollover(self) -> None:
        now = datetime(2026, 12, 10, 0, 5, tzinfo=CST)
        fake_gh = mock.Mock()
        fake_gh.repo = "oahcom/AiMemoryBrainArchitecture"
        fake_gh.dry_run = False
        fake_gh.tag_exists.return_value = False
        fake_gh.branch_exists.side_effect = lambda br: br == "release/2026-12-09"
        fake_gh.list_release_branches.return_value = ["release/2026-12-09"]
        fake_gh.compare_branches.return_value = {"ahead_by": 0}
        fake_gh.get_branch_sha.return_value = "a" * 40
        fake_gh.ensure_branch.return_value = True
        fake_gh.list_open_prs_by_base.return_value = [{"number": 3201}]
        fake_gh._run_with_transient_retry.return_value = "[]"

        with (
            mock.patch.object(rt, "GitHubCLI", return_value=fake_gh),
            mock.patch.object(rt, "load_required_checks", return_value=("rt-gates",)),
        ):
            res = rt.ensure_branch_locks("oahcom/AiMemoryBrainArchitecture", now=now, lock_file=None)
        self.assertEqual(res["status"], "reconciled")
        self.assertIn("release/2026-12-09", res["locked_branches"])
        fake_gh.ensure_branch.assert_called_once_with("release/2026-12-10", "a" * 40)
        self.assertEqual(len(res["retarget_required_prs"]), 1)
        self.assertEqual(res["retarget_required_prs"][0]["pr_number"], 3201)
        self.assertEqual(res["retarget_required_prs"][0]["target_base"], "release/2026-12-10")

    # 4. Preflight contract checks: env validation, /readyz?require_worker=1, & baseline_digest
    def test_preflight_env_and_so_mcp_readyz_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "AIMBA_SO_MCP_READYZ_URL"):
            rth.validate_preflight_env({"AIMBA_SO_MCP_READYZ_URL": "ftp://localhost/readyz"})
        with self.assertRaisesRegex(ValueError, "AIMBA_MIN_TMP_FREE_MB"):
            rth.validate_preflight_env({"AIMBA_MIN_TMP_FREE_MB": "-5"})

        seen_urls: list[str] = []

        def _ok_opener(url: str, *, timeout: float) -> _FakeHTTPResponse:
            seen_urls.append(url)
            return _FakeHTTPResponse(json.dumps({"ok": True, "worker_alive": True, "available_accounts": 3}))

        ok_res = rth.check_so_mcp_readyz("http://127.0.0.1:8765/readyz", opener=_ok_opener)
        self.assertTrue(ok_res["ok"])
        self.assertIn("require_worker=1", seen_urls[0])

        # worker_alive=false -> Fail-Closed
        with self.assertRaisesRegex(RuntimeError, "worker_alive=false"):
            rth.check_so_mcp_readyz(
                "http://127.0.0.1:8765/readyz",
                opener=lambda _u, **_k: _FakeHTTPResponse(json.dumps({"ok": True, "worker_alive": False})),
            )
        # all_in_cooldown=true -> Fail-Closed
        with self.assertRaisesRegex(RuntimeError, "all_in_cooldown=true"):
            rth.check_so_mcp_readyz(
                "http://127.0.0.1:8765/readyz",
                opener=lambda _u, **_k: _FakeHTTPResponse(json.dumps({"ok": True, "all_in_cooldown": True})),
            )
        # HTTP 503 -> Fail-Closed
        def _err_503(url: str, **_k):
            raise urllib.error.HTTPError(url, 503, "Service Unavailable", hdrs=None, fp=None)

        with self.assertRaisesRegex(RuntimeError, "HTTP 503"):
            rth.check_so_mcp_readyz("http://127.0.0.1:8765/readyz", opener=_err_503)

    # 5. Full upfront historical PR review evidence scan & failure classification
    def test_upfront_audit_error_includes_head_sha_and_failure_categories(self) -> None:
        unverified = [
            {
                "commit": {"sha": "1" * 40},
                "pr_number": 401,
                "pr_meta": {"headRefOid": "a" * 40},
                "reason": "missing valid AIMBA_REVIEW_EVIDENCE comment",
            },
            {
                "commit": {"sha": "2" * 40},
                "pr_number": 402,
                "pr_meta": {"headRefOid": "b" * 40},
                "reason": "evidence head_sha does not match PR headRefOid",
            },
            {
                "commit": {"sha": "3" * 40},
                "pr_number": 403,
                "pr_meta": {"headRefOid": "c" * 40},
                "reason": "reviewer_1_reply strict verdict rejected: REQUEST_CHANGES",
            },
        ]
        err = IntegrationAuditBlockedError(unverified)
        self.assertEqual(len(err.unverified_commits), 3)
        self.assertEqual(err.unverified_commits[0]["head_sha"], "a" * 40)
        self.assertEqual(err.unverified_commits[0]["failure_category"], "missing_evidence")
        self.assertEqual(err.unverified_commits[1]["failure_category"], "sha_mismatch")
        self.assertEqual(err.unverified_commits[2]["failure_category"], "verdict_rejected")

        buf = io.StringIO()
        with redirect_stderr(buf):
            summary = rth.emit_upfront_audit_block_summary(
                err.unverified_commits, total_scanned=5, verified_count=2
            )
        self.assertEqual(summary["total_scanned"], 5)
        self.assertEqual(summary["unverified_count"], 3)
        self.assertIn("upfront_audit_blocked", buf.getvalue())

    # 6. CI transient flake vs deterministic failure & unreadable check-runs diagnostics
    def test_check_run_classification_and_transient_polling_retry(self) -> None:
        runs = [
            {
                "id": 101,
                "name": "rt-gates",
                "status": "completed",
                "conclusion": "failure",
                "app": {"id": 15368},
                "html_url": "https://github.com/oahcom/x/runs/101",
                "output": {"title": "RT-15", "summary": "NOT_RUNNABLE: runner dropped"},
            },
            {
                "id": 102,
                "name": "rust-workspace-test",
                "status": "completed",
                "conclusion": "failure",
                "app": {"id": 15368},
                "html_url": "https://github.com/oahcom/x/runs/102",
                "output": {"title": "cargo test", "summary": "assertion failed in test_core"},
            },
            {
                "id": 103,
                "name": "crate-layering",
                "status": "completed",
                "conclusion": "timed_out",
                "app": {"id": 15368},
                "html_url": "https://github.com/oahcom/x/runs/103",
                "output": {"title": "timeout", "summary": "job timed out"},
            },
        ]
        diags = rth.collect_check_run_diagnostics(runs, required=("rt-gates", "rust-workspace-test", "crate-layering"))
        by_name = {d["name"]: d for d in diags}
        self.assertEqual(by_name["rt-gates"]["failure_kind"], "not_runnable")
        self.assertEqual(by_name["rust-workspace-test"]["failure_kind"], "deterministic_failure")
        self.assertEqual(by_name["crate-layering"]["failure_kind"], "transient_infra")

        # wait_for_required_checks retries transient 502 error then emits diagnostics on FAILURE
        calls = {"n": 0}

        def _flaky_fetch(_sha: str):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("HTTP 502 Bad Gateway")
            return runs

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            ok, details = wait_for_required_checks(
                _flaky_fetch,
                "d" * 40,
                required=("rt-gates", "rust-workspace-test", "crate-layering"),
                poll_interval_seconds=0,
                sleep_fn=lambda _s: None,
            )
        self.assertFalse(ok)
        self.assertEqual(calls["n"], 2)
        self.assertIn("check_run_diagnostics", err_buf.getvalue())
        self.assertEqual(len(details), 3)

    # 7. so-mcp rate-limit / long-cooldown bounded backoff & immediate Fail-Closed
    def test_so_mcp_rate_limit_bounded_backoff_and_long_cooldown_fail_closed(self) -> None:
        # Case A: short cooldown (retry_after=2s <= max_wait=10s) -> retries once and succeeds
        sleeps: list[float] = []
        client_short = mock.Mock()
        client_short.enqueue.side_effect = [
            {"job_id": "j1"},
            {"job_id": "j2"},
            {"job_id": "j3"},
        ]
        client_short.get_job.side_effect = [
            {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "retry_after_seconds": 2}},
            {"status": "succeeded", "result": {"conversation_id": "cid-1", "account": "acct-a"}},
            {"status": "succeeded", "result": {}},
        ]
        client_short.read_session.return_value = {
            "messages": [{"role": "assistant", "content": "APPROVE", "content_truncated": False}]
        }
        cid, acct, reply = disp._dispatch_with_retry(
            client_short,
            "review prompt",
            env={"AIMBA_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS": "10"},
            create_timeout=30,
            send_timeout=30,
            sleep_fn=sleeps.append,
        )
        self.assertEqual((cid, acct, reply), ("cid-1", "acct-a", "APPROVE"))
        self.assertEqual(sleeps, [2.0])

        # Case B: long cooldown (retry_after=900s > max_wait=60s) -> Fail-Closed immediately with 0 sleep
        sleeps_long: list[float] = []
        client_long = mock.Mock()
        client_long.enqueue.return_value = {"job_id": "j-long"}
        client_long.get_job.return_value = {
            "status": "failed",
            "error": {"code": "ACCOUNT_COOLDOWN", "retry_after_seconds": 900},
        }
        with self.assertRaisesRegex(disp._SoMcpRateLimitError, r"900\.0s > max_wait=60\.0s"):
            disp._dispatch_with_retry(
                client_long,
                "review prompt",
                env={"AIMBA_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS": "60"},
                create_timeout=30,
                send_timeout=30,
                sleep_fn=sleeps_long.append,
            )
        self.assertEqual(sleeps_long, [])

    # 8. Lock release on exception, /tmp free-space Fail-Closed, & stale release-staging/* hygiene
    def test_tmp_space_fail_closed_and_lock_released_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock_path = root / "train.lock"
            db = root / "session.sqlite3"
            db.touch()
            low_disk = SimpleNamespace(total=100 * 1024 * 1024, used=90 * 1024 * 1024, free=10 * 1024 * 1024)
            with (
                mock.patch.object(rth.shutil, "disk_usage", return_value=low_disk),
                mock.patch.object(rt, "make_sqlite_session_verifier", return_value=mock.Mock()),
                mock.patch.object(rt.GitHubCLI, "branch_exists", side_effect=AssertionError("must fail before GitHub")),
            ):
                with self.assertRaisesRegex(RuntimeError, r"insufficient temp disk space"):
                    rt.run_release_train(
                        "oahcom/AiMemoryBrainArchitecture",
                        dry_run=False,
                        lock_file=str(lock_path),
                        session_db=str(db),
                    )
            # Lock must be released cleanly so another process can acquire LOCK_EX | LOCK_NB immediately
            with open(lock_path, "r+", encoding="utf-8") as fh:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)

    def test_stale_staging_branches_detection_and_controlled_cleanup(self) -> None:
        gh = mock.Mock()
        gh.repo = "oahcom/AiMemoryBrainArchitecture"
        gh.dry_run = False
        gh._run_with_transient_retry.return_value = json.dumps([
            {"ref": "refs/heads/release-staging/2026-12-08", "object": {"sha": "1" * 40}},
            {"ref": "refs/heads/release-staging/2026-12-10", "object": {"sha": "2" * 40}},
            {"ref": "refs/heads/release-staging/revert-v2026.12.01", "object": {"sha": "3" * 40}},
        ])
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            res = rth.inspect_stale_staging_branches(
                gh,
                today_date=date(2026, 12, 10),
                active_staging_branch="release-staging/2026-12-10",
                cleanup=True,
            )
        # Only past dated staging branch is auto-deleted; today's active & non-dated revert branch are untouched
        gh.delete_branch.assert_called_once_with("release-staging/2026-12-08", expected_sha="1" * 40)
        self.assertEqual(res["cleaned"], ["release-staging/2026-12-08"])
        self.assertEqual(len(res["stale"]), 2)
        self.assertIn("stale_staging_branches", err_buf.getvalue())

    # 9. Production-contract consistency test
    def test_production_contract_consistency(self) -> None:
        self.assertEqual(len(REQUIRED_CHECKS), 6)
        sha = "f" * 40
        digest = {
            "head_sha": sha,
            "required_contexts": list(REQUIRED_CHECKS),
            "architecture_red_lines": ["main_lock_branch_true", "fail_closed"],
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "baseline_digest.md"
            p.write_text(json.dumps(digest), encoding="utf-8")
            env = {
                "AIMBA_BASELINE_DIGEST_PATH": str(p),
                "AIMBA_EXPECTED_MAIN_SHA": sha,
                "AIMBA_MIN_TMP_FREE_MB": "1",
                "AIMBA_SO_MCP_READYZ_URL": "http://127.0.0.1:8765/readyz?require_worker=1",
                "AIMBA_SO_MCP_MAX_COOLDOWN_WAIT_SECONDS": "60",
            }
            validated = rth.validate_preflight_env(env)
            self.assertEqual(validated["min_tmp_free_mb"], 1)
            self.assertEqual(disp._verify_baseline_digest(env, require_expected_sha=True), 0)
            disk_res = rth.check_tmp_disk_space(min_free_mb=1, tmp_dir=td)
            self.assertTrue(disk_res["ok"])


if __name__ == "__main__":
    unittest.main()

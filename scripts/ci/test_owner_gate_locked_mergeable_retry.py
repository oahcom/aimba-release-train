#!/usr/bin/env python3
"""Unit tests for bounded pre-merge locked recheck retry on transient mergeable=UNKNOWN."""
from __future__ import annotations

import contextlib
import io
import json
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from typing import Any

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import _release_train_auto_merge as auto_merge
from scripts.ci import _release_train_auto_merge_helpers as helpers
from scripts.ci._release_train_diff_fingerprint import format_owner_gate_receipt
from scripts.ci.release_train_evidence import sha256_text

REPO = "oahcom/AiMemoryBrainArchitecture"
BRANCH = "release/2026-12-19"
TRUSTED = frozenset({"oahcom0831-design"})
HEAD_SHA = "b8d739602c3b" + "0" * 28
BASE_SHA = "a" * 40
REQUIRED_CHECKS = ("ci-gate",)
GITHUB_ACTIONS_APP_ID = 15368
WORKER_UUID = "11111111-1111-4111-8111-111111111111"
REV1_UUID = "22222222-2222-4222-8222-222222222222"
REV2_UUID = "33333333-3333-4333-8333-333333333333"


def _make_pr(number: int = 4311, *, mergeable: Any = "MERGEABLE", merge_state: str = "CLEAN") -> dict[str, Any]:
    return {
        "number": number,
        "title": f"fix: PR #{number}",
        "body": "Fixes #100\n\nSummary of change.",
        "state": "OPEN",
        "isDraft": False,
        "isCrossRepository": False,
        "baseRefName": BRANCH,
        "baseRefOid": BASE_SHA,
        "headRefOid": HEAD_SHA,
        "mergeable": mergeable,
        "mergeable_state": merge_state,
        "mergeStateStatus": merge_state,
        "createdAt": "2026-12-19T01:00:00Z",
        "author": {"login": "oahcom0831-design"},
        "labels": [{"name": "ready-for-release"}],
    }


def _comments() -> list[dict[str, Any]]:
    payload = {
        "schema_version": 2,
        "head_sha": HEAD_SHA,
        "verdict": "APPROVE_2X",
        "worker_session": WORKER_UUID,
        "reviewer_1": REV1_UUID,
        "reviewer_2": REV2_UUID,
        "review_provider": "chatgpt",
        "reviewer_1_prompt_sha256": sha256_text(f"Adversarial review #1 for {HEAD_SHA}"),
        "reviewer_2_prompt_sha256": sha256_text(f"Adversarial review #2 for {HEAD_SHA}"),
        "reviewer_1_reply": "Independent audit 1 passed.\nFINAL_VERDICT: APPROVE",
        "reviewer_2_reply": "Independent audit 2 passed.\nFINAL_VERDICT: APPROVE",
    }
    evidence_body = f"Review complete\n<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(payload)} -->"
    receipt_body = f"{format_owner_gate_receipt(1, HEAD_SHA, 'passed')}\n### AIMBA Owner Gate"
    return [
        {"author": {"login": "oahcom0831-design"}, "body": evidence_body, "createdAt": "2026-12-19T01:05:00Z"},
        {"author": {"login": "oahcom0831-design"}, "body": receipt_body, "createdAt": "2026-12-19T01:06:00Z"},
    ]


def _green_checks() -> list[dict[str, Any]]:
    return [
        {
            "id": 100,
            "name": "ci-gate",
            "status": "completed",
            "conclusion": "success",
            "created_at": "2026-12-19T01:02:00Z",
            "app": {"id": GITHUB_ACTIONS_APP_ID},
        }
    ]


def _ok_verifier(_ev: dict[str, str], _head: str) -> tuple[bool, str]:
    return True, "ok"


def _invoke_merge(pr: dict[str, Any], *, get_pr_fn: Any, run_merge_fn: Any, lock: threading.Lock, **extra: Any) -> Any:
    comments = _comments()
    with contextlib.redirect_stderr(io.StringIO()):
        return auto_merge.maybe_auto_squash_merge(
            REPO,
            pr,
            comments=comments,
            active_release_branch=BRANCH,
            trusted_logins=TRUSTED,
            required_checks=REQUIRED_CHECKS,
            session_verifier=_ok_verifier,
            get_pr_fn=get_pr_fn,
            get_comments_fn=lambda *_, **__: comments,
            get_check_runs_fn=lambda _r, _s: _green_checks(),
            get_pr_files_fn=lambda _r, _n: [{"filename": "src/app.py", "status": "modified"}],
            run_merge_fn=run_merge_fn,
            write_lock=lock,
            **extra,
        )


class TestLockedRecheckMergeableRetry(unittest.TestCase):
    def test_locked_recheck_unknown_then_mergeable_retries_and_merges(self) -> None:
        lock = threading.Lock()
        states = [
            _make_pr(4311, mergeable="MERGEABLE", merge_state="CLEAN"),
            _make_pr(4311, mergeable="UNKNOWN", merge_state="UNKNOWN"),
            _make_pr(4311, mergeable=None, merge_state="UNKNOWN"),
            _make_pr(4311, mergeable="MERGEABLE", merge_state="CLEAN"),
        ]
        locked_flags: list[bool] = []
        sleeps: list[float] = []
        merge_calls: list[Any] = []
        now = [100.0]

        def _get_pr(_r: str, _n: int, **_kw: Any) -> dict[str, Any]:
            idx = len(locked_flags)
            locked_flags.append(lock.locked())
            return dict(states[min(idx, len(states) - 1)])

        def _sleep(sec: float) -> None:
            sleeps.append(sec)
            now[0] += sec

        def _merge(cmd: Any, *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
            merge_calls.append((cmd, input_text))
            return subprocess.CompletedProcess(list(cmd), 0, stdout="merged", stderr="")

        res = _invoke_merge(
            _make_pr(4311),
            get_pr_fn=_get_pr,
            run_merge_fn=_merge,
            lock=lock,
            env={
                helpers.AUTO_MERGE_LOCKED_UNKNOWN_RETRIES_ENV: "3",
                helpers.AUTO_MERGE_LOCKED_UNKNOWN_BACKOFF_SECONDS_ENV: "1.5",
            },
            clock_fn=lambda: now[0],
            sleep_fn=_sleep,
        )
        self.assertEqual(res.status, "merged")
        self.assertTrue(res.merged)
        self.assertEqual(locked_flags, [False, True, True, True])
        self.assertEqual(sleeps, [1.5, 3.0])
        self.assertEqual(len(merge_calls), 1)

    def test_locked_recheck_unknown_exhausted_fails_closed(self) -> None:
        lock = threading.Lock()
        calls = [0]
        sleeps: list[float] = []
        merge_calls: list[Any] = []
        now = [200.0]

        def _get_pr(_r: str, _n: int, **_kw: Any) -> dict[str, Any]:
            calls[0] += 1
            if not lock.locked():
                return _make_pr(4312, mergeable="MERGEABLE", merge_state="CLEAN")
            return _make_pr(4312, mergeable="UNKNOWN", merge_state="UNKNOWN")

        def _sleep(sec: float) -> None:
            sleeps.append(sec)
            now[0] += sec

        res = _invoke_merge(
            _make_pr(4312),
            get_pr_fn=_get_pr,
            run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            lock=lock,
            env={
                helpers.AUTO_MERGE_LOCKED_UNKNOWN_RETRIES_ENV: "2",
                helpers.AUTO_MERGE_LOCKED_UNKNOWN_BACKOFF_SECONDS_ENV: "1.0",
            },
            clock_fn=lambda: now[0],
            sleep_fn=_sleep,
        )
        self.assertEqual(res.status, "refused")
        self.assertFalse(res.merged)
        self.assertIn("pre-merge locked recheck failed", res.reason)
        self.assertIn("UNKNOWN", res.reason)
        self.assertEqual(calls[0], 4)  # 1 outside lock + 1 initial locked + 2 locked retries
        self.assertEqual(sleeps, [1.0, 2.0])
        self.assertEqual(merge_calls, [])

    def test_locked_recheck_conflicting_or_dirty_fails_immediately_without_retry(self) -> None:
        for label, mergeable, merge_state in [
            ("conflicting", "CONFLICTING", "DIRTY"),
            ("false_dirty", False, "DIRTY"),
            ("mergeable_dirty", "MERGEABLE", "DIRTY"),
        ]:
            with self.subTest(case=label):
                lock = threading.Lock()
                locked_calls = [0]
                sleeps: list[float] = []
                merge_calls: list[Any] = []

                def _get_pr(_r: str, _n: int, **_kw: Any) -> dict[str, Any]:
                    if not lock.locked():
                        return _make_pr(4313, mergeable="MERGEABLE", merge_state="CLEAN")
                    locked_calls[0] += 1
                    return _make_pr(4313, mergeable=mergeable, merge_state=merge_state)

                res = _invoke_merge(
                    _make_pr(4313),
                    get_pr_fn=_get_pr,
                    run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
                    lock=lock,
                    sleep_fn=lambda s: sleeps.append(s),
                )
                self.assertEqual(res.status, "refused")
                self.assertFalse(res.merged)
                self.assertEqual(locked_calls[0], 1)
                self.assertEqual(sleeps, [])
                self.assertEqual(merge_calls, [])

    def test_locked_recheck_respects_total_wait_budget_and_probe_timeout(self) -> None:
        now = [500.0]
        timeouts: list[float] = []
        sleeps: list[float] = []

        def _get_pr(_r: str, _n: int, *, timeout: float | None = None, attempts: int = 1) -> dict[str, Any]:
            self.assertEqual(attempts, 1)
            assert timeout is not None
            timeouts.append(timeout)
            now[0] += 0.5
            return _make_pr(4314, mergeable="UNKNOWN", merge_state="UNKNOWN")

        def _sleep(sec: float) -> None:
            sleeps.append(sec)
            now[0] += sec

        with contextlib.redirect_stderr(io.StringIO()):
            fetched, abort_reason = helpers._fetch_pr_with_locked_unknown_retry(
                _get_pr,
                REPO,
                4314,
                expected_head_sha=HEAD_SHA,
                locked_timeout=10.0,
                env={
                    helpers.AUTO_MERGE_LOCKED_UNKNOWN_RETRIES_ENV: "4",
                    helpers.AUTO_MERGE_LOCKED_UNKNOWN_BACKOFF_SECONDS_ENV: "3.0",
                },
                clock_fn=lambda: now[0],
                sleep_fn=_sleep,
                max_total_wait_seconds=5.0,
            )
        self.assertIsNone(abort_reason)
        self.assertEqual(fetched["mergeable"], "UNKNOWN")
        self.assertLessEqual(sum(sleeps), 5.0)
        self.assertLessEqual(now[0] - 500.0, 5.5)
        self.assertGreaterEqual(len(timeouts), 2)
        self.assertLess(timeouts[-1], timeouts[0])

    def test_locked_recheck_aborts_on_stop_requested(self) -> None:
        lock = threading.Lock()
        stop_flag = [False]
        merge_calls: list[Any] = []

        def _get_pr(_r: str, _n: int, **_kw: Any) -> dict[str, Any]:
            if not lock.locked():
                return _make_pr(4315, mergeable="MERGEABLE", merge_state="CLEAN")
            return _make_pr(4315, mergeable="UNKNOWN", merge_state="UNKNOWN")

        res = _invoke_merge(
            _make_pr(4315),
            get_pr_fn=_get_pr,
            run_merge_fn=lambda cmd, **_kw: merge_calls.append(cmd),
            lock=lock,
            stop_requested_fn=lambda: stop_flag[0],
            sleep_fn=lambda _s: stop_flag.__setitem__(0, True),
        )
        self.assertEqual(res.status, "aborted")
        self.assertFalse(res.merged)
        self.assertIn("stop requested", res.reason)
        self.assertEqual(merge_calls, [])


if __name__ == "__main__":
    unittest.main()

"""Tests for Issue #63 Part 4: check-runs transient retry & so-mcp 429/cooldown bounded backoff."""
from __future__ import annotations

import io, json, sys, unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

R = Path(__file__).resolve().parents[2]
if str(R) not in sys.path:
    sys.path.insert(0, str(R))

import scripts.ci.chatgpt_eval_dispatch as disp
import scripts.ci.release_approval as ra
from scripts.ci.gh_transient_retry import RateLimitExceededError
from scripts.ci.release_train_check_runs import fetch_check_runs
from scripts.ci.release_train_github import wait_for_required_checks
from scripts.ci.release_train_retry import SoMcpRateLimitError, classify_somcp_error, compute_bounded_backoff, is_check_runs_retryable_error
from scripts.ci.release_train_selection import REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID


def _green() -> list[dict]:
    return [{"id": i + 1, "name": n, "status": "completed", "conclusion": "success", "app": {"id": REQUIRED_CHECKS_APP_ID}} for i, n in enumerate(REQUIRED_CHECKS)]


class _FakeClient:
    def __init__(self, out: list[dict | BaseException]) -> None:
        self.out, self.jobs, self.seq = list(out), {}, 0

    def enqueue(self, **_kw) -> dict:
        self.seq += 1
        j = f"j{self.seq}"
        o = self.out.pop(0)
        if isinstance(o, BaseException):
            raise o
        self.jobs[j] = o
        return {"job_id": j}

    def get_job(self, *, job_id: str, **_kw) -> dict:
        return self.jobs[job_id]

    def read_session(self, **_kw) -> dict:
        return {"messages": [{"role": "assistant", "message_id": "m1", "content": "APPROVE"}]}


class TestIssue63Part4(unittest.TestCase):
    def test_backoff_and_classifiers(self) -> None:
        self.assertEqual(compute_bounded_backoff(1, base_seconds=2.0, max_seconds=10.0), 2.0)
        self.assertEqual(compute_bounded_backoff(4, base_seconds=2.0, max_seconds=10.0), 10.0)
        self.assertEqual(compute_bounded_backoff(1, base_seconds=2.0, max_seconds=15.0, retry_after_seconds=9.0), 9.0)
        self.assertEqual(compute_bounded_backoff(1, base_seconds=2.0, max_seconds=15.0, retry_after_seconds=999.0), 15.0)
        self.assertEqual(compute_bounded_backoff(1, base_seconds=2.0, max_seconds=15.0, retry_after_seconds=float("inf")), 2.0)
        self.assertEqual(classify_somcp_error("HTTP 429; Retry-After: 12"), ("rate_limit_cooldown", 12.0))
        self.assertEqual(classify_somcp_error("cd", err_code="RESOURCE_EXHAUSTED", err_dict={"cooldown_seconds": 7.5}), ("rate_limit_cooldown", 7.5))
        self.assertEqual(classify_somcp_error("OUTCOME_UNKNOWN", err_code="OUTCOME_UNKNOWN"), ("outcome_unknown", None))
        for f in ("AUTH_REQUIRED", "HTTP 401", "HTTP 403", "HTTP 422", "SyntaxError"):
            self.assertEqual(classify_somcp_error(f)[0], "non_transient")
        for ok_e in (TimeoutError("t"), RuntimeError("HTTP 502"), RuntimeError("HTTP 429"), RateLimitExceededError("rl")):
            self.assertTrue(is_check_runs_retryable_error(ok_e))
        for bad_e in (RuntimeError("HTTP 401"), RuntimeError("returned error: 403 forbidden"), RuntimeError("HTTP 404"), ValueError("bad")):
            self.assertFalse(is_check_runs_retryable_error(bad_e))

    def test_check_runs_retry_and_zero_downgrade(self) -> None:
        racy, full = json.dumps([{"total_count": 2, "check_runs": [{"id": 1}]}]), json.dumps([{"total_count": 2, "check_runs": [{"id": 1}, {"id": 2}]}])
        sl, seq = [], iter([racy, racy, full])
        self.assertEqual(([r["id"] for r in fetch_check_runs(lambda _a: next(seq), "o/r", "a" * 40, max_attempts=3, backoff_seconds=0.25, sleep_fn=sl.append)], sl), ([1, 2], [0.25, 0.5]))

        now, ws, sc = {"t": 0.0}, [], iter([RuntimeError("HTTP 502"), RuntimeError("HTTP 429; Retry-After: 5"), _green()])
        with redirect_stderr(io.StringIO()):
            res = wait_for_required_checks(
                lambda _s: (_ for _ in ()).throw(x) if isinstance((x := next(sc)), BaseException) else x,
                "b" * 40, required=REQUIRED_CHECKS, timeout_seconds=120, poll_interval_seconds=2,
                max_transient_timeouts=3, sleep_fn=lambda s: (ws.append(s), now.__setitem__("t", now["t"] + s)), clock_fn=lambda: now["t"],
            )
        self.assertEqual((res, ws), ((True, []), [2.0, 5.0]))
        with redirect_stderr(io.StringIO()), self.assertRaisesRegex(RuntimeError, "transient check-runs error limit exceeded"):
            wait_for_required_checks(lambda _s: (_ for _ in ()).throw(RuntimeError("HTTP 503")), "c" * 40, required=REQUIRED_CHECKS, timeout_seconds=600, poll_interval_seconds=1, max_transient_timeouts=2, sleep_fn=lambda _s: None, clock_fn=lambda: 0.0)

        calls = 0
        def auth(_s: str):
            nonlocal calls
            calls += 1
            raise RuntimeError("HTTP 401")
        with self.assertRaisesRegex(RuntimeError, "HTTP 401"):
            wait_for_required_checks(auth, "d" * 40, required=REQUIRED_CHECKS, sleep_fn=lambda _s: None, clock_fn=lambda: 0.0)
        self.assertEqual((calls, len(REQUIRED_CHECKS)), (1, 6))
        partial = _green()[:-1] + [{"id": 99, "name": REQUIRED_CHECKS[-1], "status": "completed", "conclusion": "action_required", "app": {"id": REQUIRED_CHECKS_APP_ID}}]
        self.assertEqual(wait_for_required_checks(lambda _s: partial, "e" * 40, required=REQUIRED_CHECKS, timeout_seconds=10, poll_interval_seconds=1, sleep_fn=lambda _s: None, clock_fn=lambda: 0.0), (False, [f"{REQUIRED_CHECKS[-1]}:action_required"]))

    def test_somcp_429_cooldown_and_owner_retry(self) -> None:
        sl: list[float] = []
        c1 = _FakeClient([
            {"status": "succeeded", "result": {"conversation_id": "c1", "account": "a1"}},
            {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "cooldown_seconds": 6}},
            RuntimeError("HTTP 429; Retry-After: 999"),
            {"status": "succeeded", "result": {"conversation_id": "c2", "account": "a2"}},
            {"status": "succeeded", "result": {}},
        ])
        with redirect_stderr(io.StringIO()):
            res = disp._dispatch_with_retry(c1, "p", env={}, create_timeout=60, send_timeout=60, max_rate_limit_retries=3, backoff_seconds=2.0, max_rate_limit_backoff_seconds=20.0, sleep_fn=sl.append)
        self.assertEqual((res, sl), (("c2", "a2", "APPROVE"), [6.0, 20.0]))

        s2, c2 = [], _FakeClient([
            {"status": "failed", "error": {"code": "ACCOUNT_COOLDOWN", "cooldown_seconds": 3}},
            {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED", "cooldown_seconds": 5}},
            {"status": "failed", "error": {"code": "RESOURCE_EXHAUSTED"}},
        ])
        with redirect_stderr(io.StringIO()), self.assertRaises(SoMcpRateLimitError):
            disp._dispatch_with_retry(c2, "p", env={}, create_timeout=60, send_timeout=60, max_rate_limit_retries=2, backoff_seconds=2.0, max_rate_limit_backoff_seconds=10.0, sleep_fn=s2.append)
        self.assertEqual(s2, [3.0, 5.0])

        with mock.patch("sys.stdin", io.StringIO("p")), mock.patch.object(disp, "_verify_baseline_digest", return_value=0), mock.patch.object(disp, "_drop_privs"), mock.patch.object(disp, "_dispatch_with_retry", side_effect=SoMcpRateLimitError("x")), mock.patch.dict(sys.modules, {"src.session_ops.chatgpt_direct_client": mock.MagicMock()}), redirect_stderr(io.StringIO()):
            self.assertEqual(disp.main(), 8)

        s3, calls = [], 0
        def fake_d(_a, _p, require_session_id=True, **_kw):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("RESOURCE_EXHAUSTED account_cooldown; Retry-After: 4")
            return "APPROVE", "sid-ok"
        with mock.patch.object(ra, "dispatch_chatgpt_owner_eval_with_session", side_effect=fake_d):
            self.assertEqual((*ra.dispatch_owner_eval_with_retry(["d"], "p", max_attempts=2, retry_delay_seconds=1.0, sleep_fn=s3.append), s3), ("APPROVE", "sid-ok", [4.0]))


if __name__ == "__main__":
    unittest.main()

"""Regression tests for Owner Gate baseline_digest synchronization drift."""
from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import _pr_owner_gate_dispatch as dispatch
from scripts.ci import _release_train_turbo_helpers as turbo_helpers
from scripts.ci import owner_gate_state as ogs
from scripts.ci import pr_owner_gate as pog
from scripts.ci.release_train_git_utils import managed_repo_lock

REPO = "oahcom/aimba-release-train"
PR = 4906
HEAD = "a" * 40
MAIN = "b" * 40


def _race_release_attempt(path: str, pr_number: int, head_sha: str, start_event, result_queue) -> None:
    """Child-process target: use the real flock + atomic JSON state writer."""
    start_event.wait(5)
    try:
        result = ogs.release_reserved_attempt_with_lock(
            Path(path), REPO, pr_number, 1, head_sha, lock_fn=managed_repo_lock,
        )
        result_queue.put(("ok", result))
    except BaseException as exc:  # pragma: no cover - surfaced in parent assertion
        result_queue.put(("error", f"{type(exc).__name__}: {exc}"))


class TestBaselineDigestParsing(unittest.TestCase):
    def test_json_digest_ready_mismatch_invalid_and_required_fields(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "baseline_digest.md"
            payload = {
                "head_sha": MAIN,
                "required_contexts": ["pr-gate"],
                "architecture_red_lines": {
                    "ghost_modules_owner_crate": "memory-runtime",
                    "forbidden_new_crates": ["Memory Lifecycle Manager"],
                },
            }
            path.write_text(json.dumps(payload), encoding="utf-8")
            self.assertTrue(turbo_helpers.check_baseline_digest(path, expected_main_sha=MAIN).ready)
            mismatch = turbo_helpers.check_baseline_digest(path, expected_main_sha=HEAD)
            self.assertFalse(mismatch.ready)
            self.assertEqual(mismatch.reason, "digest_head_sha_mismatch")
            payload["head_sha"] = "short-sha"
            path.write_text(json.dumps(payload), encoding="utf-8")
            invalid = turbo_helpers.check_baseline_digest(path, expected_main_sha=MAIN)
            self.assertEqual(invalid.reason, "digest_head_sha_invalid")
            payload["head_sha"] = MAIN
            payload["architecture_red_lines"] = ["no-admin"]
            path.write_text(json.dumps(payload), encoding="utf-8")
            list_shape = turbo_helpers.check_baseline_digest(path, expected_main_sha=MAIN)
            self.assertFalse(list_shape.ready)
            self.assertEqual(list_shape.reason, "digest_invalid_json:ValueError")
            payload["architecture_red_lines"] = {"ghost_modules_owner_crate": "memory-runtime"}
            payload["required_contexts"] = "pr-gate"
            path.write_text(json.dumps(payload), encoding="utf-8")
            bad_contexts = turbo_helpers.check_baseline_digest(path, expected_main_sha=MAIN)
            self.assertFalse(bad_contexts.ready)
            self.assertEqual(bad_contexts.reason, "digest_invalid_json:ValueError")
            path.write_text(json.dumps({"head_sha": MAIN}), encoding="utf-8")
            malformed = turbo_helpers.check_baseline_digest(path, expected_main_sha=MAIN)
            self.assertTrue(malformed.reason.startswith("digest_invalid_json:"))

    def test_json_stale_and_markdown_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "baseline_digest.md"
            path.write_text(json.dumps({"head_sha": MAIN, "required_contexts": [], "architecture_red_lines": {}}), encoding="utf-8")
            st = path.stat()
            os.utime(path, (st.st_atime, st.st_mtime - 4000))
            stale = turbo_helpers.check_baseline_digest(path, expected_main_sha=MAIN, max_age_seconds=3600)
            self.assertEqual(stale.reason, "digest_stale")
            path.write_text(f"# Baseline\nhead_sha: `{MAIN}`\n", encoding="utf-8")
            self.assertTrue(turbo_helpers.check_baseline_digest(path, expected_main_sha=MAIN).ready)

    def test_real_amba_generator_output_is_accepted(self) -> None:
        """Consume exact bytes emitted by AMBA scripts/ci/generate_baseline_digest.py.

        Source: oahcom/AiMemoryBrainArchitecture@60b097b67e39f79fe25176f1498e1b452bc10473
        Generator line 319 emits architecture_red_lines as a JSON object (dict).
        Fixture generated with:
            python3 scripts/ci/generate_baseline_digest.py --repo-root <AMBA> --output <file>
        Raw-byte SHA-256 is asserted below to pin fixture provenance.
        """
        fixture = Path(__file__).resolve().parent / "fixtures" / "baseline_digest_amba_60b097b.json"
        raw = fixture.read_bytes()
        self.assertEqual(
            hashlib.sha256(raw).hexdigest(),
            "e284e414bfecdbf6bd2738aca2ed4db241feb12e357e4aa4c4d50e24835d744a",
        )
        payload = json.loads(raw.decode("utf-8"))
        self.assertEqual(payload["head_sha"], "60b097b67e39f79fe25176f1498e1b452bc10473")
        self.assertIsInstance(payload["architecture_red_lines"], dict)
        self.assertEqual(payload["architecture_red_lines"]["ghost_modules_owner_crate"], "memory-runtime")
        self.assertIsInstance(payload["required_contexts"], list)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "baseline_digest.md"
            path.write_bytes(raw)
            ready = turbo_helpers.check_baseline_digest(
                path, expected_main_sha=payload["head_sha"], max_age_seconds=3600,
            )
            self.assertTrue(ready.ready, ready)
            self.assertEqual(ready.reason, "ok")
            self.assertEqual(ready.head_sha, payload["head_sha"])
            mismatch = turbo_helpers.check_baseline_digest(
                path, expected_main_sha="f" * 40, max_age_seconds=3600,
            )
            self.assertFalse(mismatch.ready)
            self.assertEqual(mismatch.reason, "digest_head_sha_mismatch")


class TestBaselineDigestDriftState(unittest.TestCase):
    def _reserve(self, path: Path) -> None:
        self.assertTrue(ogs.try_reserve_attempt_with_lock(
            path, REPO, PR, 1, HEAD, lock_fn=managed_repo_lock, max_runs=2,
            now_fn=lambda: time.time(), pid_fn=os.getpid, is_pid_alive_fn=lambda _pid: True,
        ))

    def test_drift_releases_reservation_without_incrementing_transient_quota(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "pr_owner_gate_attempts.json"
            self._reserve(state)
            error = ogs.BaselineDigestDriftError(
                expected_sha=MAIN, observed_sha=HEAD, reason="digest_head_sha_mismatch", wait_timeout_seconds=0,
            )
            released, reason = pog._rollback_or_mark_attempt_on_error(state, REPO, PR, 1, HEAD, error)
            self.assertTrue(released, reason)
            raw = json.loads(state.read_text(encoding="utf-8"))
            self.assertNotIn(f"{REPO.lower()}#{PR}", raw)
            self.assertNotIn(ogs.TRANSIENT_ROLLBACKS_STATE_KEY, raw)
            action = ogs._make_transient_rollback_action(PR, HEAD, error)
            self.assertEqual(action.action, "deferred_baseline_digest_drift")
            self.assertEqual(action.status, "deferred")

    def test_two_real_processes_racing_to_release_do_not_lose_state_or_increment_quota(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "pr_owner_gate_attempts.json"
            self._reserve(state)
            ctx = multiprocessing.get_context("fork")
            start = ctx.Event()
            out = ctx.Queue()
            workers = [ctx.Process(target=_race_release_attempt, args=(str(state), PR, HEAD, start, out)) for _ in range(2)]
            for worker in workers:
                worker.start()
            start.set()
            for worker in workers:
                worker.join(10)
                self.assertFalse(worker.is_alive(), "child process did not exit/reap")
                self.assertEqual(worker.exitcode, 0)
            results = [out.get(timeout=2) for _ in workers]
            self.assertFalse(any(kind == "error" for kind, _ in results), results)
            self.assertEqual(sum(value is True for _, value in results), 1, results)
            raw = json.loads(state.read_text(encoding="utf-8"))
            self.assertNotIn(f"{REPO.lower()}#{PR}", raw)
            self.assertNotIn(ogs.TRANSIENT_ROLLBACKS_STATE_KEY, raw)

    def test_two_different_pr_drift_releases_preserve_both_atomic_state_updates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state = Path(td) / "pr_owner_gate_attempts.json"
            for pr_number, head_sha in ((4906, HEAD), (4907, "c" * 40)):
                self.assertTrue(ogs.try_reserve_attempt_with_lock(
                    state, REPO, pr_number, 1, head_sha, lock_fn=managed_repo_lock, max_runs=2,
                    now_fn=lambda: time.time(), pid_fn=os.getpid, is_pid_alive_fn=lambda _pid: True,
                ))
            ctx = multiprocessing.get_context("fork")
            start = ctx.Event()
            out = ctx.Queue()
            workers = [
                ctx.Process(target=_race_release_attempt, args=(str(state), 4906, HEAD, start, out)),
                ctx.Process(target=_race_release_attempt, args=(str(state), 4907, "c" * 40, start, out)),
            ]
            for worker in workers:
                worker.start()
            start.set()
            for worker in workers:
                worker.join(10)
                self.assertFalse(worker.is_alive(), "child process did not exit/reap")
                self.assertEqual(worker.exitcode, 0)
            results = [out.get(timeout=2) for _ in workers]
            self.assertEqual(results, [("ok", True), ("ok", True)])
            raw = json.loads(state.read_text(encoding="utf-8"))
            self.assertNotIn(f"{REPO.lower()}#4906", raw)
            self.assertNotIn(f"{REPO.lower()}#4907", raw)
            self.assertNotIn(ogs.TRANSIENT_ROLLBACKS_STATE_KEY, raw)

    def test_transient_rollback_env_invalid_negative_and_huge_values_are_bounded(self) -> None:
        env_name = ogs.MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT_ENV
        with mock.patch.dict(os.environ, {env_name: "not-an-int"}, clear=False):
            self.assertEqual(ogs.resolve_max_transient_rollbacks_per_attempt(), ogs.DEFAULT_MAX_TRANSIENT_ROLLBACKS_PER_ATTEMPT)
        with mock.patch.dict(os.environ, {env_name: "-9"}, clear=False):
            self.assertEqual(ogs.resolve_max_transient_rollbacks_per_attempt(), 0)
        with mock.patch.dict(os.environ, {env_name: "999999"}, clear=False):
            self.assertEqual(ogs.resolve_max_transient_rollbacks_per_attempt(), ogs.MAX_ALLOWED_TRANSIENT_ROLLBACKS_PER_ATTEMPT)

    def test_digest_wait_env_invalid_negative_and_oversized_values_fall_back_or_clamp(self) -> None:
        timeout_name = dispatch.TURBO_DIGEST_WAIT_TIMEOUT_SECONDS_ENV
        poll_name = dispatch.TURBO_DIGEST_POLL_INTERVAL_SECONDS_ENV
        age_name = dispatch.TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS_ENV
        defaults = (
            dispatch.DEFAULT_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS,
            dispatch.DEFAULT_TURBO_DIGEST_POLL_INTERVAL_SECONDS,
            dispatch.DEFAULT_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS,
        )
        with mock.patch.dict(os.environ, {timeout_name: "bad", poll_name: "bad", age_name: "bad"}, clear=False):
            self.assertEqual(dispatch._resolve_baseline_digest_wait_settings(), defaults)
        with mock.patch.dict(os.environ, {timeout_name: "-5", poll_name: "-1", age_name: "-1"}, clear=False):
            self.assertEqual(dispatch._resolve_baseline_digest_wait_settings(), (1, 0.05, 60))
        with mock.patch.dict(os.environ, {timeout_name: "99999", poll_name: "99999", age_name: "999999"}, clear=False):
            self.assertEqual(dispatch._resolve_baseline_digest_wait_settings(), (3600, 300.0, 86400))

    def test_repeated_digest_drift_wait_is_bounded_and_explicitly_deferred(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "baseline_digest.md"
            path.write_text(json.dumps({"head_sha": HEAD, "required_contexts": [], "architecture_red_lines": {}}), encoding="utf-8")
            started = time.monotonic()
            result = turbo_helpers.wait_for_baseline_digest(
                path, expected_main_sha=MAIN, timeout_seconds=1, poll_interval_seconds=0.05,
            )
            elapsed = time.monotonic() - started
            self.assertFalse(result.ready)
            self.assertEqual(result.reason, "digest_head_sha_mismatch")
            self.assertGreaterEqual(elapsed, 0.9)
            self.assertLess(elapsed, 1.5)
            error = ogs.BaselineDigestDriftError(
                expected_sha=MAIN, observed_sha=result.head_sha, reason=result.reason, wait_timeout_seconds=1,
            )
            self.assertFalse(error.consume_transient_quota)
            self.assertIn("deferred without transient rollback quota", str(error))


class TestOwnerGateDispatchBaselinePreflight(unittest.TestCase):
    def test_dispatch_waits_for_digest_after_fetch_and_defers_before_any_owner_prompt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            work = root / "work"
            subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
            subprocess.run(["git", "init", "-b", "main", str(work)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Baseline Drift Test"], cwd=work, check=True)
            subprocess.run(["git", "config", "user.email", "baseline-drift@example.invalid"], cwd=work, check=True)
            target = work / "target.py"
            target.write_text("VALUE = 1\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-m", "base"], cwd=work, check=True, capture_output=True)
            base_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work, text=True).strip()
            subprocess.run(["git", "remote", "add", "origin", str(bare)], cwd=work, check=True)
            subprocess.run(["git", "push", "origin", "main"], cwd=work, check=True, capture_output=True)
            target.write_text("VALUE = 2\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=work, check=True)
            subprocess.run(["git", "commit", "-m", "pr change"], cwd=work, check=True, capture_output=True)
            head_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work, text=True).strip()
            subprocess.run(["git", "push", "origin", f"{head_sha}:refs/pull/{PR}/head"], cwd=work, check=True, capture_output=True)
            pr = {"number": PR, "title": "drift", "baseRefOid": base_sha, "headRefOid": head_sha, "baseRefName": "main"}
            digest_path = root / "digest.json"
            digest_path.write_text(json.dumps({
                "head_sha": HEAD,
                "required_contexts": [],
                "architecture_red_lines": {},
            }), encoding="utf-8")
            with mock.patch.dict(os.environ, {
                "AIMBA_BASELINE_DIGEST_PATH": str(digest_path),
                "AIMBA_TURBO_DIGEST_WAIT_TIMEOUT_SECONDS": "1",
                "AIMBA_TURBO_DIGEST_POLL_INTERVAL_SECONDS": "0.05",
                "AIMBA_TURBO_BASELINE_DIGEST_MAX_AGE_SECONDS": "3600",
            }, clear=False), \
                 mock.patch.object(dispatch, "_gh_api_paginate_list") as files_mock, \
                 mock.patch.object(dispatch.pr_preflight_cli, "dispatch_preflight_prompts") as prompt_mock:
                with self.assertRaises(ogs.BaselineDigestDriftError) as raised:
                    dispatch._default_run_owner_review(REPO, pr, eval_cmd="echo unused", repo_root=work)
            self.assertEqual(raised.exception.expected_sha, base_sha)
            self.assertEqual(raised.exception.observed_sha, HEAD)
            self.assertEqual(raised.exception.reason, "digest_head_sha_mismatch")
            self.assertEqual(raised.exception.wait_timeout_seconds, 1)
            files_mock.assert_not_called()
            prompt_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()

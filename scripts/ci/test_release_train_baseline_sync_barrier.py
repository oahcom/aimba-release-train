"""Standalone unit tests for baseline_sync_barrier (python3 -I compatible)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

import baseline_sync_barrier as barrier_mod
from baseline_sync_barrier import (
    EXIT_CODE_BASELINE_MISMATCH,
    BaselineHeadMismatchError,
    BaselineStateError,
    BaselineSyncState,
    ensure_baseline_head_aligned,
    read_sync_state,
    write_sync_state,
)

REPO = "oahcom/AiMemoryBrainArchitecture"
OLD_SHA = "52dd4e8b09741a2b3c4d5e6f708192a3b4c5d6e7"
NEW_SHA = "b8a19a0b06ae9f8e7d6c5b4a39281706f5e4d3c2"


class BaselineSyncBarrierTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.state_path = self.root / "baseline_sync_state.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _clock(self, start: datetime | None = None):
        current = [start or datetime(2026, 12, 9, 0, 5, 31, tzinfo=timezone.utc)]

        def _now() -> datetime:
            ts = current[0]
            current[0] = ts + timedelta(seconds=1)
            return ts

        return _now

    def test_initial_aligned_zero_refresh(self) -> None:
        refresh_calls: list[str] = []
        result = ensure_baseline_head_aligned(
            REPO,
            get_local_sha=lambda _: NEW_SHA.upper(),
            get_remote_sha=lambda _: f"  {NEW_SHA}  ",
            refresh_fn=refresh_calls.append,
            state_path=self.state_path,
            now_fn=self._clock(),
        )
        self.assertEqual(result.repo, REPO)
        self.assertEqual(result.head_sha, NEW_SHA)
        self.assertFalse(result.refreshed)
        self.assertFalse(result.diagnostic.on_demand_refresh_triggered)
        self.assertEqual(result.diagnostic.reason, "already_aligned")
        self.assertEqual(refresh_calls, [])

    def test_initial_mismatch_aligned_after_single_refresh(self) -> None:
        local_head = [OLD_SHA]
        refresh_calls: list[str] = []

        def _refresh(repo: str) -> None:
            refresh_calls.append(repo)
            local_head[0] = NEW_SHA

        result = ensure_baseline_head_aligned(
            REPO,
            get_local_sha=lambda _: local_head[0],
            get_remote_sha=lambda _: NEW_SHA,
            refresh_fn=_refresh,
            state_path=self.state_path,
            now_fn=self._clock(),
        )
        self.assertEqual(refresh_calls, [REPO])
        self.assertTrue(result.refreshed)
        self.assertEqual(result.head_sha, NEW_SHA)
        self.assertTrue(result.diagnostic.on_demand_refresh_triggered)
        self.assertEqual(result.diagnostic.reason, "aligned_after_on_demand_refresh")
        self.assertIsNone(result.diagnostic.last_sync_error)
        self.assertEqual(result.diagnostic.last_sync_attempt_at, "2026-12-09T00:05:31+00:00")
        self.assertEqual(result.diagnostic.last_sync_success_at, "2026-12-09T00:05:32+00:00")

        persisted = read_sync_state(self.state_path, default_repo=REPO)
        self.assertEqual(persisted.last_synced_sha, NEW_SHA)
        self.assertEqual(persisted.last_sync_success_at, "2026-12-09T00:05:32+00:00")
        self.assertIsNone(persisted.last_sync_error)

    def test_post_refresh_still_mismatched_fail_closed(self) -> None:
        write_sync_state(
            self.state_path,
            BaselineSyncState(
                repo=REPO,
                last_sync_attempt_at="2026-12-08T23:55:00+00:00",
                last_sync_success_at="2026-12-08T23:55:02+00:00",
                last_sync_error=None,
                last_synced_sha=OLD_SHA,
            ),
        )
        refresh_calls: list[str] = []

        with self.assertRaises(BaselineHeadMismatchError) as ctx:
            ensure_baseline_head_aligned(
                REPO,
                get_local_sha=lambda _: OLD_SHA,
                get_remote_sha=lambda _: NEW_SHA,
                refresh_fn=refresh_calls.append,
                state_path=self.state_path,
                now_fn=self._clock(),
            )

        err = ctx.exception
        self.assertEqual(refresh_calls, [REPO])
        self.assertEqual(err.exit_code, EXIT_CODE_BASELINE_MISMATCH)
        self.assertEqual(err.exit_code, 7)
        diag = err.diagnostic
        self.assertEqual(diag.repo, REPO)
        self.assertEqual(diag.remote_sha, NEW_SHA)
        self.assertEqual(diag.local_sha, OLD_SHA)
        self.assertTrue(diag.on_demand_refresh_triggered)
        self.assertEqual(diag.reason, "post_refresh_head_sha_mismatch")
        self.assertEqual(diag.last_sync_attempt_at, "2026-12-09T00:05:31+00:00")
        self.assertEqual(diag.last_sync_success_at, "2026-12-08T23:55:02+00:00")
        self.assertIn("post_refresh_mismatch", diag.last_sync_error or "")
        self.assertIn(f"({NEW_SHA} != {OLD_SHA})", str(err))
        self.assertIn("post_refresh_head_sha_mismatch", str(err))

    def test_refresh_callback_exception_fail_closed(self) -> None:
        refresh_calls: list[str] = []

        def _broken_refresh(repo: str) -> None:
            refresh_calls.append(repo)
            raise OSError("git fetch origin failed: network unreachable")

        with self.assertRaises(BaselineHeadMismatchError) as ctx:
            ensure_baseline_head_aligned(
                REPO,
                get_local_sha=lambda _: OLD_SHA,
                get_remote_sha=lambda _: NEW_SHA,
                refresh_fn=_broken_refresh,
                state_path=self.state_path,
                now_fn=self._clock(),
            )

        err = ctx.exception
        self.assertEqual(refresh_calls, [REPO])
        self.assertEqual(err.exit_code, 7)
        self.assertIsInstance(err.__cause__, OSError)
        diag = err.diagnostic
        self.assertTrue(diag.on_demand_refresh_triggered)
        self.assertEqual(diag.reason, "sync_pipeline_error")
        self.assertEqual(diag.remote_sha, NEW_SHA)
        self.assertEqual(diag.local_sha, OLD_SHA)
        self.assertIn("OSError: git fetch origin failed", diag.last_sync_error or "")

        persisted = read_sync_state(self.state_path, default_repo=REPO)
        self.assertEqual(persisted.last_sync_attempt_at, "2026-12-09T00:05:31+00:00")
        self.assertIn("network unreachable", persisted.last_sync_error or "")

    def test_never_triggers_second_refresh_within_single_call(self) -> None:
        call_count = 0

        def _noop_refresh(_repo: str) -> None:
            nonlocal call_count
            call_count += 1

        with self.assertRaises(BaselineHeadMismatchError) as ctx:
            ensure_baseline_head_aligned(
                REPO,
                get_local_sha=lambda _: OLD_SHA,
                get_remote_sha=lambda _: NEW_SHA,
                refresh_fn=_noop_refresh,
                state_path=self.state_path,
            )
        self.assertEqual(call_count, 1)
        self.assertEqual(ctx.exception.exit_code, 7)

        fail_count = 0

        def _failing_refresh(_repo: str) -> None:
            nonlocal fail_count
            fail_count += 1
            raise RuntimeError("sync boom")

        with self.assertRaises(BaselineHeadMismatchError) as ctx2:
            ensure_baseline_head_aligned(
                REPO,
                get_local_sha=lambda _: OLD_SHA,
                get_remote_sha=lambda _: NEW_SHA,
                refresh_fn=_failing_refresh,
                state_path=self.state_path,
            )
        self.assertEqual(fail_count, 1)
        self.assertEqual(ctx2.exception.exit_code, 7)

    def test_corrupted_and_missing_fields_state_file_fail_closed(self) -> None:
        # 1. Invalid JSON syntax fails closed on read and on aligned/mismatch barrier paths.
        self.state_path.write_text("{corrupt-json", encoding="utf-8")
        with self.assertRaises(BaselineStateError):
            read_sync_state(self.state_path, default_repo=REPO)

        refresh_calls: list[str] = []
        with self.assertRaises(BaselineStateError):
            ensure_baseline_head_aligned(
                REPO,
                get_local_sha=lambda _: NEW_SHA,
                get_remote_sha=lambda _: NEW_SHA,
                refresh_fn=refresh_calls.append,
                state_path=self.state_path,
            )
        with self.assertRaises(BaselineStateError):
            ensure_baseline_head_aligned(
                REPO,
                get_local_sha=lambda _: OLD_SHA,
                get_remote_sha=lambda _: NEW_SHA,
                refresh_fn=refresh_calls.append,
                state_path=self.state_path,
            )
        self.assertEqual(refresh_calls, [])

        # 2. Non-object JSON fails closed.
        self.state_path.write_text('["not", "an", "object"]', encoding="utf-8")
        with self.assertRaises(BaselineStateError):
            read_sync_state(self.state_path, default_repo=REPO)

        # 3. Empty JSON object {} fails closed (never silently defaults to None).
        self.state_path.write_text("{}", encoding="utf-8")
        with self.assertRaises(BaselineStateError):
            read_sync_state(self.state_path, default_repo=REPO)

        # 4. Missing any required field fails closed.
        full_valid = {
            "repo": REPO,
            "last_sync_attempt_at": None,
            "last_sync_success_at": None,
            "last_sync_error": None,
            "last_synced_sha": NEW_SHA,
        }
        for key in full_valid:
            partial = dict(full_valid)
            del partial[key]
            self.state_path.write_text(json.dumps(partial), encoding="utf-8")
            with self.assertRaises(BaselineStateError, msg=f"missing '{key}' must fail closed"):
                read_sync_state(self.state_path, default_repo=REPO)

        # 5. Empty/whitespace/null repo fails closed.
        for bad_repo in (None, "", "   "):
            bad_payload = dict(full_valid, repo=bad_repo)
            self.state_path.write_text(json.dumps(bad_payload), encoding="utf-8")
            with self.assertRaises(BaselineStateError, msg=f"repo={bad_repo!r} must fail closed"):
                read_sync_state(self.state_path, default_repo=REPO)

        # 6. Wrong field type fails closed.
        bad_type = dict(full_valid, last_sync_error=12345)
        self.state_path.write_text(json.dumps(bad_type), encoding="utf-8")
        with self.assertRaises(BaselineStateError):
            read_sync_state(self.state_path, default_repo=REPO)

    def test_invalid_repo_and_sha_validation_guards(self) -> None:
        # 1. Invalid repo values (empty, whitespace, non-string) raise ValueError.
        for bad_repo in ("", "   ", None, 123, ["repo"]):
            with self.assertRaises(ValueError, msg=f"repo={bad_repo!r} must raise ValueError"):
                ensure_baseline_head_aligned(
                    bad_repo,  # type: ignore[arg-type]
                    get_local_sha=lambda _: NEW_SHA,
                    get_remote_sha=lambda _: NEW_SHA,
                    refresh_fn=lambda _: None,
                    state_path=self.state_path,
                )

        # 2. Invalid remote_sha (empty, short 8/12-char prefix, non-hex, wrong length, non-str) raises ValueError.
        bad_shas = ("", "   ", None, 12345, "52dd4e8b", "52dd4e8b0974", "g" * 40, f"{NEW_SHA}a", NEW_SHA[:-1])
        for bad_remote in bad_shas:
            with self.assertRaises(ValueError, msg=f"remote_sha={bad_remote!r} must raise ValueError"):
                ensure_baseline_head_aligned(
                    REPO,
                    get_local_sha=lambda _: NEW_SHA,
                    get_remote_sha=lambda _: bad_remote,  # type: ignore[return-value]
                    refresh_fn=lambda _: None,
                    state_path=self.state_path,
                )

        # 3. Invalid local_sha (short prefix / non-hex / None) is never treated as aligned; triggers 1 refresh & fails closed if still invalid.
        for bad_local in ("52dd4e8b", "52dd4e8b0974", "z" * 40, "", None):
            refresh_calls: list[str] = []
            with self.assertRaises(BaselineHeadMismatchError) as ctx:
                ensure_baseline_head_aligned(
                    REPO,
                    get_local_sha=lambda _, val=bad_local: val,
                    get_remote_sha=lambda _: NEW_SHA,
                    refresh_fn=refresh_calls.append,
                    state_path=self.state_path,
                )
            self.assertEqual(refresh_calls, [REPO])
            self.assertEqual(ctx.exception.exit_code, 7)
            self.assertIsNone(ctx.exception.diagnostic.local_sha)

    def test_atomic_state_read_write_roundtrip_and_no_tmp_leak(self) -> None:
        state = BaselineSyncState(
            repo=REPO,
            last_sync_attempt_at="2026-12-09T00:05:31+00:00",
            last_sync_success_at="2026-12-09T00:05:32+00:00",
            last_sync_error=None,
            last_synced_sha=NEW_SHA,
        )
        write_sync_state(self.state_path, state)
        self.assertEqual(read_sync_state(self.state_path, default_repo=REPO), state)
        leftover_tmps = list(self.root.glob(".*.tmp"))
        self.assertEqual(leftover_tmps, [])

    def test_write_and_replace_exception_cleans_tmp_and_releases_lock(self) -> None:
        state = BaselineSyncState(
            repo=REPO,
            last_sync_attempt_at="2026-12-09T00:05:31+00:00",
            last_sync_success_at="2026-12-09T00:05:32+00:00",
            last_sync_error=None,
            last_synced_sha=NEW_SHA,
        )

        # 1. os.replace raises -> original OSError surfaces, .tmp is cleaned, lock is re-acquirable.
        with mock.patch.object(barrier_mod.os, "replace", side_effect=OSError("simulated replace failure")):
            with self.assertRaisesRegex(OSError, "simulated replace failure"):
                write_sync_state(self.state_path, state)
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

        # 2. os.fsync raises during write -> original OSError surfaces, .tmp is cleaned, even if unlink fails.
        with mock.patch.object(barrier_mod.os, "fsync", side_effect=OSError("simulated fsync failure")):
            with mock.patch.object(Path, "unlink", side_effect=OSError("simulated unlink failure")):
                with self.assertRaisesRegex(OSError, "simulated fsync failure"):
                    write_sync_state(self.state_path, state)
        # Clean up the simulated un-unlinked file from the unlink-failure test, then verify normal write failure cleans up.
        for leftover in self.root.glob(".*.tmp"):
            leftover.unlink()

        with mock.patch.object(barrier_mod.os, "fsync", side_effect=OSError("simulated fsync failure 2")):
            with self.assertRaisesRegex(OSError, "simulated fsync failure 2"):
                write_sync_state(self.state_path, state)
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

        # 3. Lock must be cleanly released and immediately re-acquirable for subsequent writes/reads.
        write_sync_state(self.state_path, state)
        self.assertEqual(read_sync_state(self.state_path, default_repo=REPO), state)
        self.assertEqual(list(self.root.glob(".*.tmp")), [])

    def test_multithreaded_flock_mutual_exclusion_and_single_refresh(self) -> None:
        worker_count = 12
        start_barrier = threading.Barrier(worker_count)
        local_head = [OLD_SHA]
        probe_lock = threading.Lock()
        active_in_refresh = 0
        max_concurrent_in_refresh = 0
        refresh_count = 0
        results = []
        errors: list[BaseException] = []

        def _refresh(_repo: str) -> None:
            nonlocal active_in_refresh, max_concurrent_in_refresh, refresh_count
            with probe_lock:
                active_in_refresh += 1
                max_concurrent_in_refresh = max(max_concurrent_in_refresh, active_in_refresh)
                refresh_count += 1
            time.sleep(0.05)
            local_head[0] = NEW_SHA
            with probe_lock:
                active_in_refresh -= 1

        def _worker() -> None:
            try:
                start_barrier.wait(timeout=5)
                res = ensure_baseline_head_aligned(
                    REPO,
                    get_local_sha=lambda _: local_head[0],
                    get_remote_sha=lambda _: NEW_SHA,
                    refresh_fn=_refresh,
                    state_path=self.state_path,
                )
                with probe_lock:
                    results.append(res)
            except BaseException as exc:  # pragma: no cover - surfaced by assertion
                with probe_lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_worker) for _ in range(worker_count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            self.assertFalse(t.is_alive())

        self.assertEqual(errors, [])
        self.assertEqual(len(results), worker_count)
        self.assertEqual(max_concurrent_in_refresh, 1)
        self.assertEqual(refresh_count, 1)
        self.assertEqual(sum(1 for r in results if r.refreshed), 1)
        self.assertTrue(all(r.head_sha == NEW_SHA for r in results))

        persisted = read_sync_state(self.state_path, default_repo=REPO)
        self.assertEqual(persisted.last_synced_sha, NEW_SHA)
        self.assertIsNone(persisted.last_sync_error)
        self.assertEqual(list(self.root.glob(".*.tmp")), [])


if __name__ == "__main__":
    unittest.main()

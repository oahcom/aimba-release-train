#!/usr/bin/env python3
"""Anti-cheating real-OS-primitive tests for Wave 1C state I/O, locking, and retry convergence."""
from __future__ import annotations

import ast
import errno
import fcntl
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CI_DIR.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import scripts.ci._release_train_integrated_conflict_guard as icg
import scripts.ci._release_train_state_io as sio
import scripts.ci.gh_transient_retry as gtr
import scripts.ci.release_train_locking as rtl


class _RunCancelledError(BaseException):
    """Simulated cancellation signal inheriting from BaseException (must never be swallowed)."""


def _probe_nonblocking_flock_in_subprocess(lock_path: Path) -> str:
    code = (
        "import errno, fcntl, os, sys\n"
        "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)\n"
        "try:\n"
        "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)\n"
        "    print('ACQUIRED')\n"
        "    fcntl.flock(fd, fcntl.LOCK_UN)\n"
        "except BlockingIOError:\n"
        "    print('BLOCKED')\n"
        "finally:\n"
        "    os.close(fd)\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", code, str(lock_path)],
        capture_output=True, text=True, check=True, timeout=15,
    )
    return res.stdout.strip()


@unittest.skipUnless(os.name == "posix", "Real flock/O_NOFOLLOW/mode tests require POSIX")
class TestWave1CStateIOConcurrencyAndSafety(unittest.TestCase):
    def test_8_processes_x_5_hits_concurrent_conflict_rmw_real_flock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "integrated_conflict_replay_state.json"
            worker = (
                "import sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                "import scripts.ci._release_train_integrated_conflict_guard as icg\n"
                "p = Path(sys.argv[1])\n"
                "for _ in range(5):\n"
                "    icg._record_integrated_conflict_hit(\n"
                "        p, pr_number=777, main_sha='a'*40, fingerprint='fp1234567890abcd', threshold=20,\n"
                "    )\n"
            )
            procs = [
                subprocess.Popen([sys.executable, "-c", worker, str(state_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for _ in range(8)
            ]
            for p in procs:
                out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, f"worker failed: stdout={out} stderr={err}")

            data = json.loads(state_file.read_text(encoding="utf-8"))
            self.assertEqual(data["777"]["count"], 40)
            self.assertEqual(stat.S_IMODE(state_file.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(sio.companion_lock_path(state_file).lstat().st_mode), 0o600)
            tmp_leftovers = [f.name for f in root.iterdir() if f.name.endswith(".tmp")]
            self.assertEqual(tmp_leftovers, [], f"Leftover .tmp files: {tmp_leftovers}")

    def test_concurrent_checkpoint_write_and_load_real_flock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            lock_file = root / "release-train.lock"
            writer_code = (
                "import sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                "import scripts.ci.release_train_locking as rtl\n"
                "lp = Path(sys.argv[1]); wid = int(sys.argv[2])\n"
                "for i in range(10):\n"
                "    rtl._write_tx_checkpoint(lp, {'target_sha': f'{wid:02d}' + 'b'*38, 'seq': i})\n"
            )
            reader_code = (
                "import sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                "import scripts.ci.release_train_locking as rtl\n"
                "lp = Path(sys.argv[1])\n"
                "for _ in range(25):\n"
                "    cp = rtl._load_tx_checkpoint(lp)\n"
                "    if cp is not None:\n"
                "        assert isinstance(cp, dict) and len(cp['target_sha']) == 40\n"
            )
            procs = [
                subprocess.Popen([sys.executable, "-c", writer_code, str(lock_file), str(w)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for w in range(4)
            ] + [
                subprocess.Popen([sys.executable, "-c", reader_code, str(lock_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                for _ in range(4)
            ]
            for p in procs:
                out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, f"checkpoint worker failed: stdout={out} stderr={err}")

            cp_path = rtl._tx_checkpoint_path(lock_file)
            self.assertEqual(stat.S_IMODE(cp_path.lstat().st_mode), 0o600)
            self.assertEqual([f.name for f in root.iterdir() if f.name.endswith(".tmp")], [])

    def test_symlinks_trigger_eloop_and_preserve_external_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sentinel = root / "external_sentinel.txt"
            sentinel_text = "DO-NOT-TOUCH-SENTINEL-2026"
            sentinel.write_text(sentinel_text, encoding="utf-8")

            # 1. state_path symlink
            state_link = root / "state_link.json"
            state_link.symlink_to(sentinel)
            with self.assertRaises(OSError) as ctx:
                icg._record_integrated_conflict_hit(state_link, pr_number=1, main_sha="a" * 40, fingerprint="fp1")
            self.assertEqual(ctx.exception.errno, errno.ELOOP)
            with self.assertRaises(OSError) as ctx2:
                icg._eject_integrated_pr(
                    object(), 1, "release/2026-12-15",
                    "merge_back_conflict_with_release_branch: conflict", "prepare: conflict",
                    main_sha="a" * 40, conflict_state_path=state_link,
                )
            self.assertEqual(ctx2.exception.errno, errno.ELOOP)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

            # 2. state_path.lock symlink
            state_file = root / "real_state.json"
            sio.companion_lock_path(state_file).symlink_to(sentinel)
            with self.assertRaises(OSError) as ctx3:
                icg._record_integrated_conflict_hit(state_file, pr_number=2, main_sha="a" * 40, fingerprint="fp2")
            self.assertEqual(ctx3.exception.errno, errno.ELOOP)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

            # 3. release-train.lock symlink
            main_lock_link = root / "release-train.lock"
            main_lock_link.symlink_to(sentinel)
            with self.assertRaises(OSError) as ctx4:
                rtl._open_lock_file(main_lock_link)
            self.assertEqual(ctx4.exception.errno, errno.ELOOP)
            with self.assertRaises(OSError) as ctx5:
                rtl._read_lock_hold_age(main_lock_link)
            self.assertEqual(ctx5.exception.errno, errno.ELOOP)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

            # 4. tx.json symlink
            real_lock = root / "real-train.lock"
            tx_link = rtl._tx_checkpoint_path(real_lock)
            tx_link.symlink_to(sentinel)
            with self.assertRaises(OSError) as ctx6:
                rtl._write_tx_checkpoint(real_lock, {"target_sha": "c" * 40})
            self.assertEqual(ctx6.exception.errno, errno.ELOOP)
            with self.assertRaises(OSError) as ctx7:
                rtl._load_tx_checkpoint(real_lock)
            self.assertEqual(ctx7.exception.errno, errno.ELOOP)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), sentinel_text)

    def test_corrupt_json_and_invalid_schema_fail_closed_with_state_io_error(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw_reason = "merge_back_conflict_with_release_branch: conflict"
            fp = icg._conflict_detail_fingerprint(raw_reason)
            bad_cases = (
                ("truncated.json", b'{"1": {"count": '),
                ("non_dict.json", b'["not", "an", "object"]'),
                ("invalid_utf8.json", b"\xff\xfe\x00\x80"),
                ("bad_entry.json", b'{"10": "not-a-dict"}'),
                ("bool_count.json", json.dumps({"10": {"main_sha": "a" * 40, "fingerprint": fp, "count": True}}).encode()),
            )
            for name, payload in bad_cases:
                with self.subTest(case=name):
                    p = root / name
                    p.write_bytes(payload)
                    with self.assertRaises(sio.StateIOError):
                        icg._record_integrated_conflict_hit(p, pr_number=10, main_sha="a" * 40, fingerprint=fp)
                    with self.assertRaises(sio.StateIOError):
                        icg._eject_integrated_pr(
                            object(), 10, "release/2026-12-15",
                            raw_reason, "prepare: conflict",
                            main_sha="a" * 40, conflict_state_path=p,
                        )

            # Corrupt tx checkpoint also fails closed with StateIOError
            lp = root / "tx-corrupt.lock"
            rtl._tx_checkpoint_path(lp).write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(sio.StateIOError):
                rtl._load_tx_checkpoint(lp)

    def test_companion_lock_released_during_network_api_and_tier1_to_tier2_no_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            main_lock = root / "release-train.lock"
            state_file = root / "integrated_conflict_replay_state.json"
            comp_lock = sio.companion_lock_path(state_file)
            observed_lock_states: list[tuple[str, str]] = []

            class _ProbeGH:
                def add_pr_label(self, pr_number: int, label: str) -> None:
                    observed_lock_states.append(("add_pr_label", _probe_nonblocking_flock_in_subprocess(comp_lock)))

                def comment_pr(self, pr_number: int, body: str) -> None:
                    observed_lock_states.append(("comment_pr", _probe_nonblocking_flock_in_subprocess(comp_lock)))

            # Hold Tier-1 main lock while executing checkpoint I/O and conflict guard (Tier-1 -> Tier-2)
            main_fd = rtl._open_lock_file(main_lock)
            try:
                fcntl.flock(main_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                rtl._write_tx_checkpoint(main_lock, {"target_sha": "d" * 40, "main_before": "e" * 40})
                loaded = rtl._load_tx_checkpoint(main_lock)
                self.assertEqual(loaded["target_sha"], "d" * 40)

                gh = _ProbeGH()
                raw = "merge_back_conflict_with_release_branch: conflict in crates/x.rs"
                for _ in range(2):
                    icg._eject_integrated_pr(
                        gh, 9001, "release/2026-12-15", raw, f"prepare: {raw}",
                        stage="prepare", main_sha="a" * 40, conflict_state_path=state_file,
                    )
                self.assertEqual(observed_lock_states, [("add_pr_label", "ACQUIRED"), ("comment_pr", "ACQUIRED")])
                rtl._clear_tx_checkpoint(main_lock)
                self.assertIsNone(rtl._load_tx_checkpoint(main_lock))
            finally:
                fcntl.flock(main_fd, fcntl.LOCK_UN)
                os.close(main_fd)


class TestWave1CRetryMatrixAndAstGuards(unittest.TestCase):
    def test_retry_classification_matrix_and_run_cancelled_passthrough(self) -> None:
        never_retry = (
            "HTTP 400: Bad Request",
            "HTTP 401: Unauthorized",
            "HTTP 403: Resource not accessible by integration",
            "HTTP 404: Not Found",
            "HTTP 422: Unprocessable Entity",
            "x509: certificate signed by unknown authority",
            "remote: Permission to oahcom/repo.git denied",
            "failed to push some refs: non-fast-forward",
            "rejected: stale info",
            "GH006: Protected branch update failed",
            "Expecting value: line 1 column 1 (char 0)",
            "HTTP 404: branch fix/rate-limit-bug not found",
            "error: non-fast-forward on branch rate-limit-test",
        )
        for msg in never_retry:
            with self.subTest(msg=msg):
                exc = RuntimeError(msg)
                self.assertFalse(gtr.is_transient_error(exc))
                self.assertFalse(gtr.is_rate_limit_error(exc))

        rl_exc = RuntimeError("HTTP 429: Too Many Requests")
        self.assertTrue(gtr.is_rate_limit_error(rl_exc))
        self.assertFalse(gtr.is_transient_error(rl_exc))

        self.assertTrue(gtr.is_not_found_error("HTTP 404: Not Found"))
        for non_404 in ("HTTP 502: Not Found", "HTTP 429: Not Found", "connection reset by peer: Not Found"):
            self.assertFalse(gtr.is_not_found_error(non_404))

        for bad_attempts in (True, False, 0, -1, 101, 1.5):
            with self.assertRaises(ValueError):
                gtr.run_with_transient_retry(lambda: "ok", attempts=bad_attempts)  # type: ignore[arg-type]

        # RunCancelledError(BaseException) must propagate immediately without retry or fallback
        calls = 0

        def _cancelled() -> str:
            nonlocal calls
            calls += 1
            raise _RunCancelledError("cancelled")

        with self.assertRaises(_RunCancelledError):
            gtr.run_with_transient_retry(_cancelled, attempts=5, sleep_fn=lambda _s: None)
        self.assertEqual(calls, 1)

        fallback_called = False

        def _fallback() -> dict[str, object]:
            nonlocal fallback_called
            fallback_called = True
            return {}

        with self.assertRaises(_RunCancelledError):
            gtr.enrich_pr_with_rest_fallback(_cancelled, _fallback)
        self.assertFalse(fallback_called)

    def test_wave1c_ast_and_line_budget_guards(self) -> None:
        gtr_path = CI_DIR / "gh_transient_retry.py"
        helpers_path = CI_DIR / "gh_transient_retry_helpers.py"
        locking_path = CI_DIR / "release_train_locking.py"
        icg_path = CI_DIR / "_release_train_integrated_conflict_guard.py"

        self.assertFalse(helpers_path.exists(), "gh_transient_retry_helpers.py must be deleted")
        self.assertLessEqual(len(gtr_path.read_text(encoding="utf-8").splitlines()), 550)
        self.assertLessEqual(len(icg_path.read_text(encoding="utf-8").splitlines()), 300)
        self.assertLess(len(locking_path.read_text(encoding="utf-8").splitlines()), 600)

        # No runtime file under scripts/ci/ may import gh_transient_retry_helpers
        for py_file in sorted(CI_DIR.glob("*.py")):
            if py_file.name.startswith("test_"):
                continue
            src = py_file.read_text(encoding="utf-8")
            self.assertNotIn("gh_transient_retry_helpers", src, f"Stale helper reference in {py_file.name}")

        # release_train_locking.py must have NO top-level release_train_phase2 import
        locking_tree = ast.parse(locking_path.read_text(encoding="utf-8"))
        for node in locking_tree.body:
            if isinstance(node, ast.ImportFrom) and node.module and "release_train_phase2" in node.module:
                self.fail("release_train_locking.py must not import release_train_phase2 at module top level")
            if isinstance(node, ast.Import) and any("release_train_phase2" in a.name for a in node.names):
                self.fail("release_train_locking.py must not import release_train_phase2 at module top level")

        # _release_train_integrated_conflict_guard.py must not define legacy Fail-Open helpers
        icg_tree = ast.parse(icg_path.read_text(encoding="utf-8"))
        icg_defs = {n.name for n in icg_tree.body if isinstance(n, ast.FunctionDef)}
        self.assertNotIn("_load_conflict_state", icg_defs)
        self.assertNotIn("_write_conflict_state_atomic", icg_defs)


    def test_phase3_ack_fail_closed_on_eloop_and_corrupt_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1c-phase3-fc-") as td:
            root = Path(td)
            sentinel = root / "external_sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH", encoding="utf-8")

            # Case A: state_path becomes symlink during Phase 2 -> Phase 3 must raise ELOOP
            state_eloop = root / "state_eloop.json"

            class _SwapToSymlinkGh:
                def add_pr_label(self, pr_number: int, label: str) -> None:
                    state_eloop.unlink()
                    os.symlink(sentinel, state_eloop)

                def comment_pr(self, pr_number: int, body: str) -> None:
                    return None

            with self.assertRaises(OSError) as cm:
                icg._eject_integrated_pr(
                    _SwapToSymlinkGh(),
                    pr_number=501,
                    today_branch="release/2026-12-15",
                    raw_reason="merge_back_conflict_with_release_branch: conflict",
                    reason="conflict",
                    main_sha="a" * 40,
                    conflict_state_path=state_eloop,
                    escalation_threshold=1,
                )
            self.assertEqual(cm.exception.errno, errno.ELOOP)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO_NOT_TOUCH")

            # Case B: state_path becomes corrupted JSON during Phase 2 -> Phase 3 must raise StateIOError
            state_corrupt = root / "state_corrupt.json"

            class _CorruptDuringPhase2Gh:
                def add_pr_label(self, pr_number: int, label: str) -> None:
                    state_corrupt.write_text("{truncated_json", encoding="utf-8")

                def comment_pr(self, pr_number: int, body: str) -> None:
                    return None

            with self.assertRaises(sio.StateIOError):
                icg._eject_integrated_pr(
                    _CorruptDuringPhase2Gh(),
                    pr_number=502,
                    today_branch="release/2026-12-15",
                    raw_reason="merge_back_conflict_with_release_branch: conflict",
                    reason="conflict",
                    main_sha="b" * 40,
                    conflict_state_path=state_corrupt,
                    escalation_threshold=1,
                )

    def test_clear_tx_checkpoint_symlink_eloop_and_non_enoent_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1c-clear-cp-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_ME", encoding="utf-8")

            # Case 1: missing checkpoint is ignored cleanly
            lp_missing = root / "missing.lock"
            rtl._clear_tx_checkpoint(lp_missing)

            # Case 2: symlink checkpoint raises ELOOP and leaves sentinel untouched
            lp_sym = root / "sym.lock"
            cp_sym = rtl._tx_checkpoint_path(lp_sym)
            os.symlink(sentinel, cp_sym)
            with self.assertRaises(OSError) as cm:
                rtl._clear_tx_checkpoint(lp_sym)
            self.assertEqual(cm.exception.errno, errno.ELOOP)
            self.assertTrue(cp_sym.is_symlink())
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "KEEP_ME")

            # Case 3: non-ENOENT OSError (checkpoint path is a directory) propagates explicitly
            lp_dir = root / "dir.lock"
            cp_dir = rtl._tx_checkpoint_path(lp_dir)
            cp_dir.mkdir()
            with self.assertRaises(OSError) as cm_dir:
                rtl._clear_tx_checkpoint(lp_dir)
            self.assertNotEqual(cm_dir.exception.errno, errno.ENOENT)

    def test_open_nofollow_lock_file_tightens_existing_wide_mode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1c-fchmod-") as td:
            lock_path = Path(td) / "legacy.lock"
            lock_path.write_text("legacy", encoding="utf-8")
            os.chmod(lock_path, 0o644)
            self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o644)

            fd = sio.open_nofollow_lock_file(lock_path)
            try:
                self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o600)
            finally:
                os.close(fd)
            self.assertEqual(stat.S_IMODE(lock_path.stat().st_mode), 0o600)

    def test_read_text_nofollow_fifo_fails_closed_without_blocking(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1c-fifo-") as td:
            fifo_path = Path(td) / "state.fifo"
            os.mkfifo(fifo_path)
            probe = (
                "import sys\n"
                "from scripts.ci._release_train_state_io import StateIOError, read_text_nofollow\n"
                "try:\n"
                "    read_text_nofollow(sys.argv[1])\n"
                "except StateIOError:\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n"
            )
            proc = subprocess.run(
                [sys.executable, "-c", probe, str(fifo_path)],
                cwd=str(REPO_ROOT),
                env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"FIFO probe failed: stdout={proc.stdout!r} stderr={proc.stderr!r}")

    def test_load_tx_checkpoint_absent_skips_stray_lock_while_symlink_raises_eloop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1c-load-cp-") as td:
            root = Path(td)
            lp = root / "release-train.lock"
            cp = rtl._tx_checkpoint_path(lp)
            cp_lock = sio.companion_lock_path(cp)

            self.assertIsNone(rtl._load_tx_checkpoint(lp))
            self.assertFalse(cp_lock.exists(), "absent checkpoint probe must not create stray .tx.json.lock")

            # Dangling or live symlink must still raise ELOOP
            sentinel = root / "sentinel.json"
            sentinel.write_text('{"target_sha": "abc"}', encoding="utf-8")
            os.symlink(sentinel, cp)
            with self.assertRaises(OSError) as cm:
                rtl._load_tx_checkpoint(lp)
            self.assertEqual(cm.exception.errno, errno.ELOOP)

if __name__ == "__main__":
    unittest.main()

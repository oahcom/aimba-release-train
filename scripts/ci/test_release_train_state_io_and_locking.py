#!/usr/bin/env python3
"""Real-OS-primitive behavioral contract tests for state I/O, POSIX flock, FIFO/O_NONBLOCK, and Wave 1C guards."""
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
import scripts.ci.release_train_locking as rtl


def _probe_nonblocking_flock(lock_path: Path) -> str:
    code = (
        "import fcntl, os, sys\n"
        "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600)\n"
        "try:\n"
        "    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB); print('ACQUIRED'); fcntl.flock(fd, fcntl.LOCK_UN)\n"
        "except BlockingIOError:\n"
        "    print('BLOCKED')\n"
        "finally:\n"
        "    os.close(fd)\n"
    )
    return subprocess.run([sys.executable, "-c", code, str(lock_path)], capture_output=True, text=True, check=True, timeout=15).stdout.strip()


@unittest.skipUnless(os.name == "posix", "Real flock/O_NOFOLLOW/FIFO/mode tests require POSIX")
class TestStateIOAndPosixLockContracts(unittest.TestCase):
    def test_concurrent_conflict_rmw_and_checkpoint_real_flock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_file = root / "integrated_conflict_replay_state.json"
            worker = (
                f"import sys; from pathlib import Path; sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                "import scripts.ci._release_train_integrated_conflict_guard as icg\n"
                "p = Path(sys.argv[1])\n"
                "for _ in range(5): icg._record_integrated_conflict_hit(p, pr_number=777, main_sha='a'*40, fingerprint='fp1234567890abcd', threshold=20)\n"
            )
            procs = [subprocess.Popen([sys.executable, "-c", worker, str(state_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(8)]
            for p in procs:
                out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, f"worker failed: {out} {err}")
            self.assertEqual(json.loads(state_file.read_text(encoding="utf-8"))["777"]["count"], 40)
            self.assertEqual(stat.S_IMODE(state_file.lstat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(sio.companion_lock_path(state_file).lstat().st_mode), 0o600)
            self.assertEqual([f.name for f in root.iterdir() if f.name.endswith(".tmp")], [])

            lock_file = root / "release-train.lock"
            w_code = (
                f"import sys; from pathlib import Path; sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                "import scripts.ci.release_train_locking as rtl\n"
                "lp, wid = Path(sys.argv[1]), int(sys.argv[2])\n"
                "for i in range(10): rtl._write_tx_checkpoint(lp, {'target_sha': f'{wid:02d}' + 'b'*38, 'seq': i})\n"
            )
            r_code = (
                f"import sys; from pathlib import Path; sys.path.insert(0, {str(REPO_ROOT)!r})\n"
                "import scripts.ci.release_train_locking as rtl\n"
                "lp = Path(sys.argv[1])\n"
                "for _ in range(25):\n"
                "    cp = rtl._load_tx_checkpoint(lp)\n"
                "    assert cp is None or (isinstance(cp, dict) and len(cp['target_sha']) == 40)\n"
            )
            procs = [subprocess.Popen([sys.executable, "-c", w_code, str(lock_file), str(w)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for w in range(4)] + [
                subprocess.Popen([sys.executable, "-c", r_code, str(lock_file)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(4)
            ]
            for p in procs:
                out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, f"checkpoint worker failed: {out} {err}")
            self.assertEqual(stat.S_IMODE(rtl._tx_checkpoint_path(lock_file).lstat().st_mode), 0o600)
            self.assertEqual([f.name for f in root.iterdir() if f.name.endswith(".tmp")], [])

    def test_symlinks_trigger_eloop_and_preserve_external_sentinel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sentinel = root / "external_sentinel.txt"
            sentinel.write_text("DO-NOT-TOUCH-2026", encoding="utf-8")

            state_link = root / "state_link.json"
            state_link.symlink_to(sentinel)
            state_file = root / "real_state.json"
            sio.companion_lock_path(state_file).symlink_to(sentinel)
            main_lock_link = root / "release-train.lock"
            main_lock_link.symlink_to(sentinel)
            real_lock = root / "real-train.lock"
            rtl._tx_checkpoint_path(real_lock).symlink_to(sentinel)

            ops = (
                lambda: icg._record_integrated_conflict_hit(state_link, pr_number=1, main_sha="a" * 40, fingerprint="fp1"),
                lambda: icg._eject_integrated_pr(object(), 1, "release/2026-12-15", "merge_back_conflict_with_release_branch: c", "prepare: c", main_sha="a" * 40, conflict_state_path=state_link),
                lambda: icg._record_integrated_conflict_hit(state_file, pr_number=2, main_sha="a" * 40, fingerprint="fp2"),
                lambda: rtl._open_lock_file(main_lock_link),
                lambda: rtl._read_lock_hold_age(main_lock_link),
                lambda: rtl._write_tx_checkpoint(real_lock, {"target_sha": "c" * 40}),
                lambda: rtl._load_tx_checkpoint(real_lock),
            )
            for idx, op in enumerate(ops):
                with self.subTest(op=idx), self.assertRaises(OSError) as ctx:
                    op()
                self.assertEqual(ctx.exception.errno, errno.ELOOP)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "DO-NOT-TOUCH-2026")

    def test_corrupt_json_and_invalid_schema_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            raw = "merge_back_conflict_with_release_branch: conflict"
            fp = icg._conflict_detail_fingerprint(raw)
            for name, payload in (
                ("truncated.json", b'{"1": {"count": '),
                ("non_dict.json", b'["not", "an", "object"]'),
                ("invalid_utf8.json", b"\xff\xfe\x00\x80"),
                ("bad_entry.json", b'{"10": "not-a-dict"}'),
                ("bool_count.json", json.dumps({"10": {"main_sha": "a" * 40, "fingerprint": fp, "count": True}}).encode()),
            ):
                p = root / name
                p.write_bytes(payload)
                with self.subTest(case=name):
                    with self.assertRaises(sio.StateIOError):
                        icg._record_integrated_conflict_hit(p, pr_number=10, main_sha="a" * 40, fingerprint=fp)
                    with self.assertRaises(sio.StateIOError):
                        icg._eject_integrated_pr(object(), 10, "release/2026-12-15", raw, "prepare: conflict", main_sha="a" * 40, conflict_state_path=p)
            lp = root / "tx-corrupt.lock"
            rtl._tx_checkpoint_path(lp).write_text("{corrupt", encoding="utf-8")
            with self.assertRaises(sio.StateIOError):
                rtl._load_tx_checkpoint(lp)

    def test_companion_lock_released_during_network_api_and_tier1_to_tier2_no_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            main_lock, state_file = root / "release-train.lock", root / "integrated_conflict_replay_state.json"
            comp_lock = sio.companion_lock_path(state_file)
            observed: list[tuple[str, str]] = []

            class _ProbeGH:
                def add_pr_label(self, pr_number: int, label: str) -> None:
                    observed.append(("add_pr_label", _probe_nonblocking_flock(comp_lock)))

                def comment_pr(self, pr_number: int, body: str) -> None:
                    observed.append(("comment_pr", _probe_nonblocking_flock(comp_lock)))

            main_fd = rtl._open_lock_file(main_lock)
            try:
                fcntl.flock(main_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                rtl._write_tx_checkpoint(main_lock, {"target_sha": "d" * 40, "main_before": "e" * 40})
                self.assertEqual(rtl._load_tx_checkpoint(main_lock)["target_sha"], "d" * 40)
                raw = "merge_back_conflict_with_release_branch: conflict in crates/x.rs"
                for _ in range(2):
                    icg._eject_integrated_pr(_ProbeGH(), 9001, "release/2026-12-15", raw, f"prepare: {raw}", stage="prepare", main_sha="a" * 40, conflict_state_path=state_file)
                self.assertEqual(observed, [("add_pr_label", "ACQUIRED"), ("comment_pr", "ACQUIRED")])
                rtl._clear_tx_checkpoint(main_lock)
                self.assertIsNone(rtl._load_tx_checkpoint(main_lock))
            finally:
                fcntl.flock(main_fd, fcntl.LOCK_UN)
                os.close(main_fd)

    def test_phase3_ack_fail_closed_on_eloop_and_corrupt_json(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1c-phase3-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("DO_NOT_TOUCH", encoding="utf-8")
            state_eloop, state_corrupt = root / "eloop.json", root / "corrupt.json"

            class _SwapGh:
                def add_pr_label(self, _pr: int, _label: str) -> None:
                    state_eloop.unlink()
                    os.symlink(sentinel, state_eloop)

                def comment_pr(self, _pr: int, _body: str) -> None:
                    return None

            class _CorruptGh:
                def add_pr_label(self, _pr: int, _label: str) -> None:
                    state_corrupt.write_text("{truncated", encoding="utf-8")

                def comment_pr(self, _pr: int, _body: str) -> None:
                    return None

            with self.assertRaises(OSError) as cm:
                icg._eject_integrated_pr(_SwapGh(), 501, "release/2026-12-15", "merge_back_conflict_with_release_branch: c", "c", main_sha="a" * 40, conflict_state_path=state_eloop, escalation_threshold=1)
            self.assertEqual((cm.exception.errno, sentinel.read_text(encoding="utf-8")), (errno.ELOOP, "DO_NOT_TOUCH"))
            with self.assertRaises(sio.StateIOError):
                icg._eject_integrated_pr(_CorruptGh(), 502, "release/2026-12-15", "merge_back_conflict_with_release_branch: c", "c", main_sha="b" * 40, conflict_state_path=state_corrupt, escalation_threshold=1)

    def test_clear_load_checkpoint_fchmod_and_fifo_nonblock(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w1c-misc-") as td:
            root = Path(td)
            sentinel = root / "sentinel.txt"
            sentinel.write_text("KEEP_ME", encoding="utf-8")

            # clear_tx_checkpoint: missing ok, symlink ELOOP, directory non-ENOENT OSError
            rtl._clear_tx_checkpoint(root / "missing.lock")
            lp_sym = root / "sym.lock"
            os.symlink(sentinel, rtl._tx_checkpoint_path(lp_sym))
            with self.assertRaises(OSError) as cm:
                rtl._clear_tx_checkpoint(lp_sym)
            self.assertEqual((cm.exception.errno, sentinel.read_text(encoding="utf-8")), (errno.ELOOP, "KEEP_ME"))
            lp_dir = root / "dir.lock"
            rtl._tx_checkpoint_path(lp_dir).mkdir()
            with self.assertRaises(OSError) as cm_d:
                rtl._clear_tx_checkpoint(lp_dir)
            self.assertNotEqual(cm_d.exception.errno, errno.ENOENT)

            # open_nofollow_lock_file tightens wide mode 0o644 -> 0o600
            wide = root / "legacy.lock"
            wide.write_text("legacy", encoding="utf-8")
            os.chmod(wide, 0o644)
            fd = sio.open_nofollow_lock_file(wide)
            try:
                self.assertEqual(stat.S_IMODE(os.fstat(fd).st_mode), 0o600)
            finally:
                os.close(fd)
            self.assertEqual(stat.S_IMODE(wide.stat().st_mode), 0o600)

            # read_text_nofollow on FIFO fails closed without blocking (O_NONBLOCK)
            fifo = root / "state.fifo"
            os.mkfifo(fifo)
            probe = "import sys\nfrom scripts.ci._release_train_state_io import StateIOError, read_text_nofollow\ntry:\n read_text_nofollow(sys.argv[1])\nexcept StateIOError:\n sys.exit(0)\nsys.exit(2)\n"
            res = subprocess.run([sys.executable, "-c", probe, str(fifo)], cwd=str(REPO_ROOT), env={**os.environ, "PYTHONPATH": str(REPO_ROOT)}, capture_output=True, text=True, timeout=5, check=False)
            self.assertEqual(res.returncode, 0, f"FIFO probe failed: {res.stdout!r} {res.stderr!r}")

            # load_tx_checkpoint skips stray lock when absent, raises ELOOP on symlink
            lp = root / "train.lock"
            cp = rtl._tx_checkpoint_path(lp)
            self.assertIsNone(rtl._load_tx_checkpoint(lp))
            self.assertFalse(sio.companion_lock_path(cp).exists())
            os.symlink(sentinel, cp)
            with self.assertRaises(OSError) as cm_l:
                rtl._load_tx_checkpoint(lp)
            self.assertEqual(cm_l.exception.errno, errno.ELOOP)


class TestWave1CStructuralGuards(unittest.TestCase):
    def test_wave1c_structural_invariants(self) -> None:
        self.assertFalse((CI_DIR / "gh_transient_retry_helpers.py").exists())
        self.assertLessEqual(len((CI_DIR / "gh_transient_retry.py").read_text(encoding="utf-8").splitlines()), 550)
        self.assertLessEqual(len((CI_DIR / "_release_train_integrated_conflict_guard.py").read_text(encoding="utf-8").splitlines()), 300)
        self.assertLess(len((CI_DIR / "release_train_locking.py").read_text(encoding="utf-8").splitlines()), 600)
        for py_file in sorted(CI_DIR.glob("*.py")):
            if not py_file.name.startswith("test_"):
                self.assertNotIn("gh_transient_retry_helpers", py_file.read_text(encoding="utf-8"), py_file.name)
        locking_tree = ast.parse((CI_DIR / "release_train_locking.py").read_text(encoding="utf-8"))
        for node in locking_tree.body:
            if isinstance(node, ast.ImportFrom) and node.module and "release_train_phase2" in node.module:
                self.fail("release_train_locking.py must not import release_train_phase2 at top level")
            if isinstance(node, ast.Import) and any("release_train_phase2" in a.name for a in node.names):
                self.fail("release_train_locking.py must not import release_train_phase2 at top level")
        icg_defs = {n.name for n in ast.parse((CI_DIR / "_release_train_integrated_conflict_guard.py").read_text(encoding="utf-8")).body if isinstance(n, ast.FunctionDef)}
        self.assertNotIn("_load_conflict_state", icg_defs)
        self.assertNotIn("_write_conflict_state_atomic", icg_defs)


if __name__ == "__main__":
    unittest.main()

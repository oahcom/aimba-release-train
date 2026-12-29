"""Real-git & real-subprocess SIGTERM tests for PR-B (#523): patch-id revert cancellation and no-op classification."""
from __future__ import annotations

import io
import os
import signal
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci._release_train_batch_floor import BatchFloorDecision, classify_run_with_batch_floor, promotion_meta_result_fields
from scripts.ci._release_train_tree_prefix_skip import (
    DEFAULT_PATCH_ID_LOOKBACK,
    DEFAULT_PHASE0_PATCH_ID_LOOKBACK,
    PATCH_ID_LOOKBACK_ENV,
    PHASE0_PATCH_ID_LOOKBACK_ENV,
    SKIP_PATCH_ID_PROMOTED_REPLAY_ENV,
    _collect_diff_tree_patch_ids,
    _extract_combine_source_shas,
    _find_patch_id_promoted_queue_shas,
    collect_net_promoted_patch_ids,
    resolve_patch_id_lookback,
    resolve_phase0_patch_id_lookback,
    resolve_skip_patch_id_promoted_replay,
)
from scripts.ci._release_train_turbo_helpers import classify_retry_outcome_impl
from scripts.ci.release_train_evidence import compute_commit_patch_id
from scripts.ci.release_train_promotion_split import collect_promoted_patch_ids
from scripts.ci.release_train_selection_replay import _find_already_replayed_shas, _verify_partial_batch_boundary
from scripts.ci.release_train_signal_guard import RunCancelledError


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
        cwd=str(repo), capture_output=True, text=True, check=True,
    ).stdout.strip()


class _SimpleGH:
    def _run(self, args, cwd=None):
        return subprocess.run(list(args), cwd=cwd, capture_output=True, text=True, check=True).stdout


class TestPatchIdRevertCancellationRealGit(unittest.TestCase):
    def _init_repo(self) -> tuple[Path, str]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init", "-b", "main")
        (repo / "base.txt").write_text("base\n", encoding="utf-8")
        _git(repo, "add", "base.txt")
        _git(repo, "commit", "-m", "chore: base")
        return repo, _git(repo, "rev-parse", "HEAD")

    def _commit(self, repo: Path, name: str, content: str, msg: str) -> str:
        (repo / name).write_text(content, encoding="utf-8")
        _git(repo, "add", name)
        _git(repo, "commit", "-m", msg)
        return _git(repo, "rev-parse", "HEAD")

    def test_clean_apply_then_revert_on_main_does_not_skip_release_commit(self) -> None:
        repo, base = self._init_repo()
        # Diverge main tree first so this test specifically exercises patch-id (not #380 tree-prefix).
        self._commit(repo, "main_only.txt", "main-only\n", "chore: main only")
        a_main = self._commit(repo, "feat.txt", "line1\n", "feat: A (#1)")
        self._commit(repo, "bin.dat", "placeholder", "chore: bin placeholder")
        (repo / "bin.dat").write_bytes(b"\x00\x01\x02\xff")
        _git(repo, "add", "bin.dat")
        _git(repo, "commit", "-m", "feat: binary (#2)")
        b_main = _git(repo, "rev-parse", "HEAD")
        _git(repo, "revert", "--no-edit", a_main)
        _git(repo, "revert", "--no-edit", b_main)
        main_head = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "-b", "release", base)
        a_rel = self._commit(repo, "feat.txt", "line1\n", "feat: A on release (#10)")

        from scripts.ci.release_train_evidence import compute_commit_patch_id
        a_pid = compute_commit_patch_id(a_main, str(repo))
        b_pid = compute_commit_patch_id(b_main, str(repo))
        promoted = collect_promoted_patch_ids(str(repo), main_head)
        self.assertNotIn(a_pid, promoted)
        self.assertNotIn(b_pid, promoted)
        self.assertEqual(
            _find_already_replayed_shas(_SimpleGH(), str(repo), main_head, a_rel, candidate_shas={a_rel}, raw_commit_shas=[a_rel]),
            set(),
        )

    def test_conflict_edited_revert_still_clears_via_this_reverts_commit_fallback(self) -> None:
        repo, base = self._init_repo()
        a_main = self._commit(repo, "base.txt", "base\nfeatA\n", "feat: A (#1)")
        self._commit(repo, "base.txt", "base\nfeatA\nfeatB\n", "feat: B (#2)")
        # Simulate a conflict-resolved revert whose diff differs from A but keeps the trailer.
        (repo / "base.txt").write_text("base\nfeatB-only\n", encoding="utf-8")
        _git(repo, "add", "base.txt")
        _git(repo, "commit", "-m", f'Revert "feat: A (#1)"\n\nThis reverts commit {a_main}.')
        main_head = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "-b", "release", base)
        a_rel = self._commit(repo, "base.txt", "base\nfeatA\n", "feat: A retry (#11)")

        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), main_head, [a_rel], set(), candidate_shas={a_rel}),
            set(),
        )

    def test_revert_then_reapply_counts_as_net_active_and_skips(self) -> None:
        repo, base = self._init_repo()
        a1 = self._commit(repo, "x.txt", "v1\n", "feat: X (#1)")
        _git(repo, "revert", "--no-edit", a1)
        self._commit(repo, "x.txt", "v1\n", "feat: reapply X (#2)")
        main_head = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "-b", "release", base)
        a_rel = self._commit(repo, "x.txt", "v1\n", "feat: X release (#12)")
        other = self._commit(repo, "y.txt", "y\n", "feat: Y release (#13)")

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            hits = _find_patch_id_promoted_queue_shas(str(repo), main_head, [a_rel, other], set(), candidate_shas={a_rel, other})
        self.assertEqual(hits, {a_rel})
        self.assertIn("event=replay_skipped_patch_id_promoted skipped_count=1", stderr.getvalue())

    def test_empty_and_merge_commits_never_skipped(self) -> None:
        repo, base = self._init_repo()
        self._commit(repo, "main_only.txt", "m\n", "feat: main only")
        self._commit(repo, "p.txt", "payload\n", "feat: payload")
        main_head = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "-b", "side", base)
        self._commit(repo, "side.txt", "s\n", "feat: side")
        side_head = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "-b", "release", base)
        _git(repo, "commit", "--allow-empty", "-m", "chore: empty")
        empty_sha = _git(repo, "rev-parse", "HEAD")
        _git(repo, "merge", "--no-ff", "--no-edit", side_head)
        merge_sha = _git(repo, "rev-parse", "HEAD")
        dup_sha = self._commit(repo, "p.txt", "payload\n", "feat: payload dup")

        hits = _find_patch_id_promoted_queue_shas(
            str(repo), main_head, [empty_sha, merge_sha, dup_sha], set(),
            candidate_shas={empty_sha, merge_sha, dup_sha},
        )
        self.assertEqual(hits, {dup_sha})

    def test_partial_batch_boundary_preserves_mixed_case_shas(self) -> None:
        repo, base = self._init_repo()
        self._commit(repo, "main_only.txt", "m\n", "feat: main only")
        self._commit(repo, "p.txt", "payload\n", "feat: payload")
        main_head = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "-b", "release", base)
        c1 = self._commit(repo, "p.txt", "payload\n", "feat: payload dup").upper()
        c2 = self._commit(repo, "q.txt", "q\n", "feat: q")
        raw = [c1, c2]
        already = _find_already_replayed_shas(_SimpleGH(), str(repo), main_head, c1, candidate_shas=set(raw), raw_commit_shas=raw)
        self.assertEqual(already, {c1})
        # Exact original-case match required by _verify_partial_batch_boundary.
        _verify_partial_batch_boundary(_SimpleGH(), str(repo), main_head, c2, raw, [c2], already)

    def test_rename_commit_matches_diff_tree_and_revert_preserves_duplicate_net_count(self) -> None:
        repo, base = self._init_repo()
        self._commit(repo, "main_only.txt", "m\n", "chore: main only")
        _git(repo, "mv", "base.txt", "renamed.txt")
        _git(repo, "commit", "-m", "refactor: rename base")
        ren_main = _git(repo, "rev-parse", "HEAD")
        # A1(P) -> A2(same P via revert A1 + reapply) -> Revert(A1)? Build explicit A1 -> revert -> A2 -> revert(A1) pattern:
        a1 = self._commit(repo, "dup.txt", "v1\n", "feat: dup1")
        _git(repo, "revert", "--no-edit", a1)
        a2 = self._commit(repo, "dup.txt", "v1\n", "feat: dup2")
        main_head = _git(repo, "rev-parse", "HEAD")

        # Release: rename identical to ren_main (mixed-case candidate_shas + raw_commit_shas check).
        _git(repo, "checkout", "-q", "-b", "release", base)
        _git(repo, "mv", "base.txt", "renamed.txt")
        _git(repo, "commit", "-m", "refactor: rename base on rel")
        ren_rel = _git(repo, "rev-parse", "HEAD")
        dup_rel = self._commit(repo, "dup.txt", "v1\n", "feat: dup rel")

        # Lowercase candidate_shas matching uppercase raw_commit_shas must still hit (P1-2).
        hits = _find_patch_id_promoted_queue_shas(
            str(repo), main_head, [ren_rel.upper(), ren_rel.lower(), dup_rel], set(),
            candidate_shas={ren_rel.lower(), dup_rel.lower()},
        )
        self.assertEqual(hits, {ren_rel.upper(), ren_rel.lower(), dup_rel})

        # Clean revert when two non-merge commits share patch P (P2-3): net_count stays 1, not cleared to 0.
        _git(repo, "checkout", "-q", "-b", "main_dup", ren_main)
        d1 = self._commit(repo, "d.txt", "val\n", "feat: d1")
        _git(repo, "checkout", "-q", "-b", "side_dup", ren_main)
        d2 = self._commit(repo, "d.txt", "val\n", "feat: d2")
        _git(repo, "checkout", "-q", "main_dup")
        _git(repo, "merge", "--no-ff", "--no-edit", "side_dup")
        _git(repo, "revert", "--no-edit", d1)
        head_dup = _git(repo, "rev-parse", "HEAD")
        self.assertNotEqual(d1, d2)
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), head_dup, [d1], set(), candidate_shas={d1}),
            {d1},
        )

    def test_env_bounds_kill_switch_and_timeout_fallback(self) -> None:
        repo, base = self._init_repo()
        self._commit(repo, "p.txt", "payload\n", "feat: payload")
        main_head = _git(repo, "rev-parse", "HEAD")
        _git(repo, "checkout", "-q", "-b", "release", base)
        dup = self._commit(repo, "p.txt", "payload\n", "feat: payload dup")

        with mock.patch.dict(os.environ, {PATCH_ID_LOOKBACK_ENV: "0"}):
            self.assertEqual(resolve_patch_id_lookback(), 1)
        with mock.patch.dict(os.environ, {PATCH_ID_LOOKBACK_ENV: "-5"}):
            self.assertEqual(resolve_patch_id_lookback(), 1)
        with mock.patch.dict(os.environ, {PATCH_ID_LOOKBACK_ENV: "99999"}):
            self.assertEqual(resolve_patch_id_lookback(), 2000)
        with mock.patch.dict(os.environ, {PATCH_ID_LOOKBACK_ENV: "abc"}):
            self.assertEqual(resolve_patch_id_lookback(), 200)
        with self.assertRaises(ValueError):
            resolve_patch_id_lookback(explicit=0)
        with self.assertRaises(ValueError):
            resolve_patch_id_lookback(explicit=True)
        with self.assertRaises(ValueError):
            resolve_patch_id_lookback(explicit="5000")  # type: ignore[arg-type]
        self.assertEqual(resolve_patch_id_lookback(explicit=5000), 5000)
        self.assertFalse(resolve_skip_patch_id_promoted_replay({SKIP_PATCH_ID_PROMOTED_REPLAY_ENV: "0"}))

        with mock.patch.dict(os.environ, {SKIP_PATCH_ID_PROMOTED_REPLAY_ENV: "0"}):
            self.assertEqual(_find_patch_id_promoted_queue_shas(str(repo), main_head, [dup], set()), set())

        # Tiny timeout forces real subprocess timeout -> fail-closed empty set + fallback log.
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            hits = _find_patch_id_promoted_queue_shas(str(repo), main_head, [dup], set(), timeout=1e-6)
        self.assertEqual(hits, set())
        self.assertIn("event=replay_patch_id_promoted_scan_fallback", stderr.getvalue())

        # RunCancelledError (BaseException) must NOT be swallowed.
        with mock.patch("scripts.ci._release_train_tree_prefix_skip.collect_net_promoted_patch_ids", side_effect=RunCancelledError("sigterm")):
            with self.assertRaises(RunCancelledError):
                _find_patch_id_promoted_queue_shas(str(repo), main_head, [dup], set())

    def test_conflict_edited_revert_preserves_duplicate_active_sha(self) -> None:
        repo, _ = self._init_repo()
        self._commit(repo, "main_only.txt", "m\n", "chore: main only")
        split_base = _git(repo, "rev-parse", "HEAD")
        a1 = self._commit(repo, "dup.txt", "dup-line\n", "feat: A1")
        _git(repo, "checkout", "-q", "-b", "side_dup", split_base)
        a2 = self._commit(repo, "dup.txt", "dup-line\n", "feat: A2")
        _git(repo, "checkout", "-q", "main")
        _git(repo, "merge", "--no-ff", "--no-edit", "side_dup")
        # Conflict-edited revert of A1 whose diff differs from reverse(A1) (fwd != rev, rev != A1.pid).
        (repo / "dup.txt").write_text("resolved-conflict\n", encoding="utf-8")
        _git(repo, "add", "dup.txt")
        _git(repo, "commit", "-m", f'Revert "feat: A1"\n\nThis reverts commit {a1}.')
        r1 = _git(repo, "rev-parse", "HEAD")
        # Repeating the same conflict-edited trailer touching dup.txt for already-removed A1 must still leave A2 active.
        (repo / "dup.txt").write_text("resolved-conflict-2\n", encoding="utf-8")
        _git(repo, "add", "dup.txt")
        _git(repo, "commit", "-m", f'Revert "feat: A1" (dup)\n\nThis reverts commit {a1}.')
        r2 = _git(repo, "rev-parse", "HEAD")
        main_head = _git(repo, "rev-parse", "HEAD")

        a1_pid = compute_commit_patch_id(a1, str(repo))
        a2_pid = compute_commit_patch_id(a2, str(repo))
        r1_pid = compute_commit_patch_id(r1, str(repo))
        r2_pid = compute_commit_patch_id(r2, str(repo))
        r1_rev = _collect_diff_tree_patch_ids(str(repo), [r1], reverse=True).get(r1)
        self.assertTrue(a1_pid and a1_pid == a2_pid)
        self.assertNotEqual(r1_rev, a1_pid)
        promoted = collect_net_promoted_patch_ids(str(repo), main_head)
        self.assertIn(a2_pid, promoted)
        self.assertNotIn(r1_pid, promoted)
        self.assertNotIn(r2_pid, promoted)
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), main_head, [a2], set(), candidate_shas={a2}),
            {a2},
        )

    def test_out_of_window_revert_does_not_mark_revert_fwd_as_promoted(self) -> None:
        repo, base = self._init_repo()
        c_sha = self._commit(repo, "c.txt", "c-payload\n", "feat: C (#1)")
        _git(repo, "revert", "--no-edit", c_sha)
        rev_c = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "-b", "release", base)
        _git(repo, "commit", "--allow-empty", "-m", "chore: seed")
        # Construct a release commit with the exact same patch as Revert(C).
        self._commit(repo, "c.txt", "c-payload\n", "chore: pre-c")
        _git(repo, "revert", "--no-edit", "HEAD")
        rel_rev_c = _git(repo, "rev-parse", "HEAD")

        rev_c_pid = compute_commit_patch_id(rev_c, str(repo))
        self.assertTrue(rev_c_pid)
        self.assertEqual(rev_c_pid, compute_commit_patch_id(rel_rev_c, str(repo)))
        # lookback=1 keeps Revert(C) inside the window and pushes C outside.
        promoted = collect_net_promoted_patch_ids(str(repo), rev_c, lookback=1)
        self.assertEqual(promoted, set())
        self.assertNotIn(rev_c_pid, promoted)
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), rev_c, [rel_rev_c], set(), candidate_shas={rel_rev_c}, lookback=1),
            set(),
        )

    def test_compute_commit_patch_id_matches_batch_helper_for_normal_rename_binary(self) -> None:
        repo, base = self._init_repo()
        ordinary = self._commit(repo, "base.txt", "base\nmodified\n", "feat: edit")
        _git(repo, "mv", "base.txt", "moved.txt")
        _git(repo, "commit", "-m", "refactor: rename")
        renamed = _git(repo, "rev-parse", "HEAD")
        (repo / "blob.bin").write_bytes(b"\x00\x01\x02\xff\xfe")
        _git(repo, "add", "blob.bin")
        _git(repo, "commit", "-m", "feat: binary")
        binary = _git(repo, "rev-parse", "HEAD")
        _git(repo, "commit", "--allow-empty", "-m", "chore: empty")
        empty = _git(repo, "rev-parse", "HEAD")
        _git(repo, "checkout", "-q", "-b", "side", base)
        self._commit(repo, "side.txt", "s\n", "feat: side")
        _git(repo, "checkout", "-q", "main")
        _git(repo, "merge", "--no-ff", "--no-edit", "side")
        merge = _git(repo, "rev-parse", "HEAD")

        all_shas = [ordinary, renamed, binary, empty, merge]
        batch = _collect_diff_tree_patch_ids(str(repo), all_shas)
        for sha in (ordinary, renamed, binary):
            single = compute_commit_patch_id(sha, str(repo))
            self.assertTrue(single)
            self.assertEqual(single, batch.get(sha))
            self.assertEqual(single, _collect_diff_tree_patch_ids(str(repo), [sha]).get(sha))
        for sha in (empty, merge):
            self.assertIsNone(compute_commit_patch_id(sha, str(repo)))
            self.assertNotIn(sha, batch)
        self.assertIsNone(compute_commit_patch_id("--upload-pack=touch", str(repo)))

    def test_non_utf8_diff_and_message_do_not_crash_or_collide_patch_id(self) -> None:
        from scripts.ci.release_train_signal_guard import run_cancellable_subprocess
        repo, base = self._init_repo()
        # Real AMBA regression: truncated UTF-8 sequence (e2 80 3f) in tracked text diff + non-UTF-8 commit msg.
        (repo / "bad_utf8.md").write_bytes(b"prefix \xe2\x80?suffix\n")
        _git(repo, "add", "bad_utf8.md")
        msg_file = repo / ".git" / "non_utf8_msg.txt"
        msg_file.write_bytes(b"docs: legacy \xff\xfe msg\n")
        _git(repo, "commit", "--no-verify", "-F", str(msg_file))
        c1 = _git(repo, "rev-parse", "HEAD")

        # Distinct invalid UTF-8 sequence must yield a DIFFERENT raw-bytes patch-id (no U+FFFD collision).
        _git(repo, "checkout", "-q", "-b", "alt", base)
        (repo / "bad_utf8.md").write_bytes(b"prefix \xe2\x81?suffix\n")
        _git(repo, "add", "bad_utf8.md")
        _git(repo, "commit", "-m", "docs: distinct non-utf8")
        c2 = _git(repo, "rev-parse", "HEAD")

        p1 = compute_commit_patch_id(c1, str(repo))
        p2 = compute_commit_patch_id(c2, str(repo))
        self.assertTrue(p1 and p2)
        self.assertNotEqual(p1, p2)
        promoted = collect_net_promoted_patch_ids(str(repo), c1, lookback=10)
        self.assertIn(p1, promoted)
        self.assertNotIn(p2, promoted)

        # Invalid text/input_bytes combinations and wrong types must fail before spawning.
        with self.assertRaises(ValueError):
            run_cancellable_subprocess([sys.executable, "-c", "pass"], input_bytes=b"x", text=True)
        with self.assertRaises(ValueError):
            run_cancellable_subprocess([sys.executable, "-c", "pass"], input_text="x", text=False)
        with self.assertRaises(ValueError):
            run_cancellable_subprocess([sys.executable, "-c", "pass"], text="false")  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            run_cancellable_subprocess([sys.executable, "-c", "pass"], input_bytes="x", text=False)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            run_cancellable_subprocess([sys.executable, "-c", "pass"], input_text=b"x", text=True)  # type: ignore[arg-type]

        # >256KB binary stream with delayed chunked reader across multiple poll_interval
        # windows must not deadlock (CPython communicate(input=None) bug) or truncate.
        payload = (b"\x00\xff\xe2\x80?chunk!" * 32768)
        delayed_reader = (
            "import sys, time; time.sleep(0.08); chunks = []; "
            "[chunks.append(c) for c in iter(lambda: (time.sleep(0.005) or sys.stdin.buffer.read(32768)), b'')]; "
            "sys.stdout.buffer.write(b''.join(chunks))"
        )
        proc = run_cancellable_subprocess(
            [sys.executable, "-c", delayed_reader],
            input_bytes=payload, text=False, poll_interval=0.02, timeout=30.0,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, payload)

        # >256KB text=True stream with delayed reader (ASCII-safe across non-UTF-8 locales).
        text_payload = ("line-abc-" * 35000) + "\n"
        proc_txt = run_cancellable_subprocess(
            [sys.executable, "-c", "import sys, time; time.sleep(0.08); sys.stdout.write(sys.stdin.read())"],
            input_text=text_payload, text=True, poll_interval=0.02, timeout=30.0,
        )
        self.assertEqual(proc_txt.returncode, 0)
        self.assertEqual(proc_txt.stdout, text_payload)

        # Non-POSIX feeder path must detach proc.stdin before communicate(input=None).
        from scripts.ci import release_train_signal_guard as sg_mod
        seen_stdin: list[object] = []
        orig_loop = sg_mod._run_communicate_loop
        def _spy_loop(proc_obj, *args, **kwargs):
            seen_stdin.append(proc_obj.stdin)
            return orig_loop(proc_obj, *args, **kwargs)
        with mock.patch.object(sg_mod, "_IS_POSIX", False), mock.patch.object(sg_mod, "_run_communicate_loop", side_effect=_spy_loop):
            proc_win = run_cancellable_subprocess(
                [sys.executable, "-c", delayed_reader],
                input_bytes=payload, text=False, poll_interval=0.02, timeout=30.0,
            )
            proc_win_empty = run_cancellable_subprocess(
                [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok:' + sys.stdin.buffer.read())"],
                input_bytes=b"", text=False, poll_interval=0.02, timeout=10.0,
            )
        self.assertEqual(seen_stdin, [None, None])
        self.assertEqual(proc_win.returncode, 0)
        self.assertEqual(proc_win.stdout, payload)
        self.assertEqual(proc_win_empty.returncode, 0)
        self.assertEqual(proc_win_empty.stdout, b"ok:")

        # Early-exit child ignoring >256KB stdin (BrokenPipeError) must still preserve rc & stderr.
        proc_epipe = run_cancellable_subprocess(
            [sys.executable, "-c", "import sys; sys.stderr.buffer.write(b'boom\\n'); sys.stderr.buffer.flush(); sys.exit(17)"],
            input_bytes=payload, text=False, poll_interval=0.02, timeout=10.0,
        )
        self.assertEqual(proc_epipe.returncode, 17)
        self.assertEqual(proc_epipe.stderr, b"boom\n")

        # Empty stdin must still send EOF cleanly.
        proc_empty = run_cancellable_subprocess(
            [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'ok:' + sys.stdin.buffer.read())"],
            input_bytes=b"", text=False, poll_interval=0.02, timeout=10.0,
        )
        self.assertEqual(proc_empty.returncode, 0)
        self.assertEqual(proc_empty.stdout, b"ok:")

    def test_combined_multi_target_revert_same_patch_id_removes_all_duplicates(self) -> None:
        repo, _ = self._init_repo()
        split_base = _git(repo, "rev-parse", "HEAD")
        a1 = self._commit(repo, "dup_multi.txt", "same-line\n", "feat: A1")
        _git(repo, "checkout", "-q", "-b", "side_multi", split_base)
        a2 = self._commit(repo, "dup_multi.txt", "same-line\n", "feat: A2")
        _git(repo, "checkout", "-q", "main")
        _git(repo, "merge", "--no-ff", "--no-edit", "side_multi")
        # Single revert commit removing the content with rev(R) == A1.pid and BOTH trailers.
        _git(repo, "rm", "dup_multi.txt")
        _git(
            repo, "commit", "-m",
            f"Revert A1 and A2\n\nThis reverts commit {a1}.\nThis reverts commit {a2}.",
        )
        r_sha = _git(repo, "rev-parse", "HEAD")
        a1_pid = compute_commit_patch_id(a1, str(repo))
        a2_pid = compute_commit_patch_id(a2, str(repo))
        r_rev = _collect_diff_tree_patch_ids(str(repo), [r_sha], reverse=True).get(r_sha)
        self.assertTrue(a1_pid and a1_pid == a2_pid == r_rev)
        promoted = collect_net_promoted_patch_ids(str(repo), r_sha)
        self.assertNotIn(a1_pid, promoted)

    def test_in_window_second_and_third_order_revert_chain(self) -> None:
        repo, _ = self._init_repo()
        a_sha = self._commit(repo, "chain.txt", "payload\n", "feat: A")
        _git(repo, "revert", "--no-edit", a_sha)
        r1 = _git(repo, "rev-parse", "HEAD")
        _git(repo, "revert", "--no-edit", r1)
        r2 = _git(repo, "rev-parse", "HEAD")
        _git(repo, "revert", "--no-edit", r2)
        r3 = _git(repo, "rev-parse", "HEAD")

        a_pid = compute_commit_patch_id(a_sha, str(repo))
        self.assertTrue(a_pid)
        self.assertNotIn(a_pid, collect_net_promoted_patch_ids(str(repo), r1))
        self.assertIn(a_pid, collect_net_promoted_patch_ids(str(repo), r2))
        self.assertNotIn(a_pid, collect_net_promoted_patch_ids(str(repo), r3))

    def test_manual_no_trailer_revert_chain_tracks_effective_revert(self) -> None:
        repo, _ = self._init_repo()
        a_sha = self._commit(repo, "manual_chain.txt", "payload\n", "feat: A")
        _git(repo, "rm", "manual_chain.txt")
        _git(repo, "commit", "-m", "chore: remove manual_chain without revert trailer")
        r1 = _git(repo, "rev-parse", "HEAD")
        _git(repo, "revert", "--no-edit", r1)
        r2 = _git(repo, "rev-parse", "HEAD")
        _git(repo, "revert", "--no-edit", r2)
        r3 = _git(repo, "rev-parse", "HEAD")

        a_pid = compute_commit_patch_id(a_sha, str(repo))
        r1_rev = _collect_diff_tree_patch_ids(str(repo), [r1], reverse=True).get(r1)
        self.assertTrue(a_pid and a_pid == r1_rev)
        self.assertNotIn("This reverts commit", _git(repo, "log", "-1", "--format=%B", r1))
        self.assertNotIn(a_pid, collect_net_promoted_patch_ids(str(repo), r1))
        self.assertIn(a_pid, collect_net_promoted_patch_ids(str(repo), r2))
        self.assertNotIn(a_pid, collect_net_promoted_patch_ids(str(repo), r3))

    def test_trailer_revert_whose_reverse_matches_unrelated_commit_no_double_cancel(self) -> None:
        repo, _ = self._init_repo()
        # Overlapping file (b.txt) validates the trailer against A while rev(R1) == B.fwd exactly.
        (repo / "a.txt").write_text("alpha\n", encoding="utf-8")
        (repo / "b.txt").write_text("base_b\n", encoding="utf-8")
        _git(repo, "add", "a.txt", "b.txt")
        _git(repo, "commit", "-m", "feat: A")
        a_sha = _git(repo, "rev-parse", "HEAD")
        b_sha = self._commit(repo, "b.txt", "base_b\nbeta\n", "feat: B")
        self._commit(repo, "b.txt", "base_b\n", f'Revert "feat: A"\n\nThis reverts commit {a_sha}.')
        r1 = _git(repo, "rev-parse", "HEAD")

        a_pid = compute_commit_patch_id(a_sha, str(repo))
        b_pid = compute_commit_patch_id(b_sha, str(repo))
        r1_pid = compute_commit_patch_id(r1, str(repo))
        r1_rev = _collect_diff_tree_patch_ids(str(repo), [r1], reverse=True).get(r1)
        self.assertTrue(a_pid and b_pid and a_pid != b_pid)
        self.assertEqual(r1_rev, b_pid)
        promoted = collect_net_promoted_patch_ids(str(repo), r1)
        self.assertNotIn(a_pid, promoted)
        self.assertIn(b_pid, promoted)
        self.assertNotIn(r1_pid, promoted)

    def test_unrelated_commit_mentioning_revert_in_body_or_footer_keeps_both_active(self) -> None:
        repo, _ = self._init_repo()
        a_sha = self._commit(repo, "a.txt", "alpha\n", "feat: A")
        b_body = self._commit(
            repo, "b_body.txt", "beta-body\n",
            f"chore: B body\n\nThis reverts commit {a_sha}.\n\nNot actually reverting A, just prose context.",
        )
        b_same_file_prose = self._commit(
            repo, "a.txt", "alpha\nfollow-up\n",
            f"fix: follow up on a.txt\n\nThis reverts commit {a_sha}.\n\nContext paragraph after quote.",
        )
        b_footer = self._commit(
            repo, "b_footer.txt", "beta-footer\n",
            f'Revert "feat: A"\n\nThis reverts commit {a_sha}.',
        )
        b_footer_trailer = self._commit(
            repo, "b_trailer.txt", "beta-trailer\n",
            f"chore: B trailer\n\nThis reverts commit {a_sha}.\n\nSigned-off-by: dev <dev@local>",
        )
        head = _git(repo, "rev-parse", "HEAD")

        pids = {
            name: compute_commit_patch_id(sha, str(repo))
            for name, sha in (
                ("a", a_sha),
                ("b_body", b_body),
                ("b_same", b_same_file_prose),
                ("b_footer", b_footer),
                ("b_trailer", b_footer_trailer),
            )
        }
        self.assertTrue(all(pids.values()))
        promoted = collect_net_promoted_patch_ids(str(repo), head)
        for name, pid in pids.items():
            self.assertIn(pid, promoted, f"{name} ({pid}) was wrongly dropped/cancelled")

        # Real revert with Signed-off-by and cherry-pick footer still cancels A.
        _git(repo, "checkout", "-q", "-b", "real_rev", a_sha)
        (repo / "a.txt").unlink()
        _git(repo, "add", "-u", "a.txt")
        _git(
            repo, "commit", "-m",
            f'Revert "feat: A"\n\nThis reverts commit {a_sha}.\n\nSigned-off-by: dev <dev@local>\n(cherry picked from commit {b_footer})',
        )
        r_real = _git(repo, "rev-parse", "HEAD")
        self.assertNotIn(pids["a"], collect_net_promoted_patch_ids(str(repo), r_real))

    def test_conflict_edited_revert_cancels_a_and_preserves_duplicate_a2(self) -> None:
        repo, _ = self._init_repo()
        split_base = _git(repo, "rev-parse", "HEAD")
        a1 = self._commit(repo, "a.txt", "feat-line\n", "feat: A1")
        _git(repo, "checkout", "-q", "-b", "side_a2", split_base)
        a2 = self._commit(repo, "a.txt", "feat-line\n", "feat: A2")
        _git(repo, "checkout", "-q", "main")
        _git(repo, "merge", "--no-ff", "--no-edit", "side_a2")
        # Conflict-edited revert touching a.txt (partial edit, rev(R) != fwd(A1)) keeping A2 semantics.
        r_sha = self._commit(
            repo, "a.txt", "feat-line-conflict-resolved\n",
            f'Revert "feat: A1"\n\nThis reverts commit {a1}.\n\nSigned-off-by: dev <dev@local>',
        )

        a1_pid = compute_commit_patch_id(a1, str(repo))
        a2_pid = compute_commit_patch_id(a2, str(repo))
        r_pid = compute_commit_patch_id(r_sha, str(repo))
        r_rev = _collect_diff_tree_patch_ids(str(repo), [r_sha], reverse=True).get(r_sha)
        self.assertTrue(a1_pid and a1_pid == a2_pid)
        self.assertNotEqual(r_rev, a1_pid)
        promoted_with_a2 = collect_net_promoted_patch_ids(str(repo), r_sha)
        self.assertIn(a2_pid, promoted_with_a2)
        self.assertNotIn(r_pid, promoted_with_a2)

        # Without A2, the same conflict-edited revert cancels A completely.
        _git(repo, "checkout", "-q", "-b", "single_a", a1)
        r_single = self._commit(
            repo, "a.txt", "feat-line-conflict-resolved\n",
            f'Revert "feat: A1"\n\nThis reverts commit {a1}.\n\nSigned-off-by: dev <dev@local>',
        )
        promoted_single = collect_net_promoted_patch_ids(str(repo), r_single)
        self.assertNotIn(a1_pid, promoted_single)
        self.assertNotIn(compute_commit_patch_id(r_single, str(repo)), promoted_single)

    def test_revert_subject_scans_all_paragraphs_and_root_commit_overlap(self) -> None:
        # 1. Revert subject with reason text, Conflicts: block, and GitHub squash paragraph after revert line.
        cases = (
            ("reason", "Revert \"feat: A\"\n\nThis reverts commit {a}.\n\nRollback due to regression in staging."),
            ("conflicts", "Revert \"feat: A\"\n\nThis reverts commit {a}.\n\nConflicts:\n\ta.txt"),
            ("squash", "Revert \"feat: A\" (#99)\n\nThis reverts commit {a}.\n\n* fix: adjust revert conflict"),
        )
        for label, tpl in cases:
            repo, _ = self._init_repo()
            a_sha = self._commit(repo, "a.txt", f"payload-{label}\n", "feat: A")
            a_pid = compute_commit_patch_id(a_sha, str(repo))
            self.assertTrue(a_pid)
            r_sha = self._commit(repo, "a.txt", f"resolved-{label}\n", tpl.format(a=a_sha))
            promoted = collect_net_promoted_patch_ids(str(repo), r_sha)
            self.assertNotIn(a_pid, promoted, f"{label} revert failed to cancel A")
            self.assertNotIn(compute_commit_patch_id(r_sha, str(repo)), promoted, f"{label} revert leaked r_sha")

        # 2. Root commit file-overlap collection requires diff-tree --root.
        from scripts.ci._release_train_tree_prefix_skip import _collect_diff_tree_changed_files
        root_repo = Path(tempfile.mkdtemp(prefix="art_root_rev_"))
        self.addCleanup(lambda: __import__("shutil").rmtree(root_repo, ignore_errors=True))
        _git(root_repo, "init", "-q", "-b", "main")
        _git(root_repo, "config", "user.email", "test@local")
        _git(root_repo, "config", "user.name", "test")
        root_a = self._commit(root_repo, "root.txt", "v1\n", "feat: root A")
        root_files = _collect_diff_tree_changed_files(str(root_repo), [root_a])
        self.assertEqual(root_files.get(root_a), {b"root.txt"})

    def test_cross_window_double_revert_stays_fail_safe(self) -> None:
        repo, _ = self._init_repo()
        a_sha = self._commit(repo, "cw.txt", "cw-payload\n", "feat: A")
        _git(repo, "revert", "--no-edit", a_sha)
        r1 = _git(repo, "rev-parse", "HEAD")
        _git(repo, "revert", "--no-edit", r1)
        r2 = _git(repo, "rev-parse", "HEAD")
        _git(repo, "revert", "--no-edit", r2)
        r3 = _git(repo, "rev-parse", "HEAD")

        a_pid = compute_commit_patch_id(a_sha, str(repo))
        r2_pid = compute_commit_patch_id(r2, str(repo))
        self.assertTrue(a_pid and a_pid == r2_pid)
        # Full window recovers A/R2 at even parity (r2) and cancels at odd parity (r3).
        self.assertIn(a_pid, collect_net_promoted_patch_ids(str(repo), r2, lookback=3))
        self.assertNotIn(a_pid, collect_net_promoted_patch_ids(str(repo), r3, lookback=4))
        # Bounded lookback=2 makes [r1, r2] (even parity) and [r2, r3] (odd parity) indistinguishable;
        # fail-safe contract omits r2/r3 so an odd-parity revert is never falsely skipped.
        self.assertEqual(collect_net_promoted_patch_ids(str(repo), r2, lookback=2), set())
        self.assertEqual(collect_net_promoted_patch_ids(str(repo), r3, lookback=2), set())

    def test_explicit_trailer_miss_never_falls_back_to_unrelated_patch_id_cancel(self) -> None:
        # Case 1: R2 = revert(R1) whose reverse matches unrelated active X must keep BOTH A and X.
        repo, _ = self._init_repo()
        a_sha = self._commit(repo, "a_re.txt", "alpha\n", "feat: A")
        _git(repo, "revert", "--no-edit", a_sha)
        r1 = _git(repo, "rev-parse", "HEAD")
        x_sha = self._commit(repo, "x_keep.txt", "alpha-keep\n", "feat: X")
        # Construct R2 with explicit trailer for R1 (in effective_revert_shas) while rev(R2) == X.fwd.
        _git(repo, "rm", "x_keep.txt")
        _git(repo, "commit", "-m", f'Revert "Revert A"\n\nThis reverts commit {r1}.')
        r2 = _git(repo, "rev-parse", "HEAD")
        a_pid = compute_commit_patch_id(a_sha, str(repo))
        x_pid = compute_commit_patch_id(x_sha, str(repo))
        r2_pid = compute_commit_patch_id(r2, str(repo))
        r2_rev = _collect_diff_tree_patch_ids(str(repo), [r2], reverse=True).get(r2)
        self.assertTrue(a_pid and x_pid and r2_pid and r2_rev == x_pid)
        promoted = collect_net_promoted_patch_ids(str(repo), r2)
        self.assertEqual(promoted, {x_pid, r2_pid})

        # Case 2: Out-of-window revert(C) whose rev(R) == B.fwd must NOT pop unrelated active B.
        repo2, _ = self._init_repo()
        c_sha = self._commit(repo2, "c_out.txt", "c-val\n", "feat: C")
        b_sha = self._commit(repo2, "b_in.txt", "b-val\n", "feat: B")
        _git(repo2, "rm", "b_in.txt")
        _git(repo2, "commit", "-m", f'Revert "feat: C"\n\nThis reverts commit {c_sha}.')
        r_out = _git(repo2, "rev-parse", "HEAD")
        b_pid = compute_commit_patch_id(b_sha, str(repo2))
        r_out_rev = _collect_diff_tree_patch_ids(str(repo2), [r_out], reverse=True).get(r_out)
        self.assertEqual(r_out_rev, b_pid)
        # lookback=2 keeps B and r_out inside window, pushing C outside.
        promoted2 = collect_net_promoted_patch_ids(str(repo2), r_out, lookback=2)
        self.assertEqual(promoted2, {b_pid})

    def test_compute_commit_patch_id_propagates_run_cancelled_error(self) -> None:
        repo, _ = self._init_repo()
        sha = self._commit(repo, "cancel.txt", "x\n", "feat: cancel")
        with mock.patch("scripts.ci.release_train_evidence._collect_diff_tree_patch_ids", side_effect=RunCancelledError("stop")):
            with self.assertRaises(RunCancelledError):
                compute_commit_patch_id(sha, str(repo))


class TestIdempotentNoopClassificationStrict(unittest.TestCase):
    def _dec(self) -> BatchFloorDecision:
        return BatchFloorDecision(allow_promotion=True, reason="exhausted_with_blockers", net_effective_commits=1, effective_min_commits=50, effective_max_commits=50)

    def test_four_quadrant_classification(self) -> None:
        boom = SimpleNamespace(classify_execute_outcome=lambda **_k: (_ for _ in ()).throw(AssertionError("should not run")))
        # 1. Pure noop + empty ejected + approved -> idle
        self.assertEqual(
            classify_run_with_batch_floor(self._dec(), boom, promoted=False, main_sha="m", last_good_sha="m", approval_decision=None, ejected=[], idempotent_noop=True),
            ("idle", False, "", None),
        )
        self.assertEqual(promotion_meta_result_fields({"promotion_diagnostics": ["a"], "promotion_idempotent_noop": True}), {"promotion_diagnostics": ["a"], "promotion_idempotent_noop": True})

        real_cls = SimpleNamespace(classify_execute_outcome=lambda **_k: ("blocked", True, "#7: audit"))
        # 2. Non-empty real ejected -> MUST stay blocked permanent, NEVER idle
        ej_real = [{"number": 7, "reason": "audit"}]
        res_real = classify_run_with_batch_floor(self._dec(), real_cls, promoted=False, main_sha="m", last_good_sha="m", approval_decision=None, ejected=ej_real, idempotent_noop=True)
        self.assertEqual(res_real, ("blocked", True, "#7: audit", None))
        self.assertEqual(classify_retry_outcome_impl(status=res_real[0], promoted=False, main_before="m", main_after="m", ejected=ej_real, blocking_reason=res_real[2]), ("blocked_permanent", 120, "ejected_prs"))

        # 3. Only transient deferred ejected -> blocked_transient (not swallowed, no permanent latch)
        ej_tr = [{"number": 9, "reason": "atomic_unit_blocked_by_unverified_sibling:unit:issue:1", "deferred": True, "transient": True}]
        res_tr = classify_run_with_batch_floor(self._dec(), real_cls, promoted=False, main_sha="m", last_good_sha="m", approval_decision=None, ejected=ej_tr, idempotent_noop=True)
        self.assertEqual(res_tr[0], "blocked")
        self.assertEqual(classify_retry_outcome_impl(status=res_tr[0], promoted=False, main_before="m", main_after="m", ejected=ej_tr, blocking_reason=res_tr[2]), ("blocked_transient", 120, "transient_replay_blocked"))

        # 4. Rejected approval -> MUST stay blocked even when ejected is empty
        rej = SimpleNamespace(approved=False)
        res_rej = classify_run_with_batch_floor(self._dec(), real_cls, promoted=False, main_sha="m", last_good_sha="m", approval_decision=rej, ejected=[], idempotent_noop=True)
        self.assertEqual(res_rej[0], "blocked")


class TestPatchIdSubprocessSigtermReaping(unittest.TestCase):
    def test_real_sigterm_cancels_patch_id_git_child_and_grandchild(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX SIGTERM test")
        with tempfile.TemporaryDirectory() as td:
            ready = Path(td) / "ready.txt"
            fake_bin = Path(td) / "bin"
            fake_bin.mkdir()
            fake_git = fake_bin / "git"
            fake_git.write_text(textwrap.dedent(f"""\
                #!/usr/bin/env python3
                import os, subprocess, sys, time
                gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
                open({str(ready)!r}, "w").write(f"{{os.getpid()}} {{gc.pid}}\\n")
                time.sleep(60)
            """), encoding="utf-8")
            fake_git.chmod(0o755)
            child_script = Path(td) / "runner.py"
            child_script.write_text(textwrap.dedent(f"""\
                import os, sys, time
                sys.path.insert(0, {_REPO_ROOT!r})
                from scripts.ci.release_train_signal_guard import ShutdownSignalGuard, RunCancelledError
                from scripts.ci._release_train_tree_prefix_skip import collect_net_promoted_patch_ids
                os.environ["PATH"] = {str(fake_bin)!r} + os.pathsep + os.environ.get("PATH", "")
                guard = ShutdownSignalGuard()
                with guard:
                    try:
                        collect_net_promoted_patch_ids({td!r}, "HEAD", lookback=5, timeout=30.0)
                    except RunCancelledError:
                        sys.exit(42)
                sys.exit(1)
            """), encoding="utf-8")
            proc = subprocess.Popen([sys.executable, str(child_script)])
            deadline = time.monotonic() + 10.0
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(ready.exists(), "fake git child did not start")
            git_pid, gc_pid = (int(x) for x in ready.read_text().strip().split())
            os.kill(proc.pid, signal.SIGTERM)
            rc = proc.wait(timeout=15.0)
            self.assertEqual(rc, 42)
            # Poll up to 2s to confirm both child git and grandchild sleep are dead.
            kill_deadline = time.monotonic() + 2.0
            for pid in (git_pid, gc_pid):
                stat_path = Path(f"/proc/{pid}/stat")
                while stat_path.exists() and time.monotonic() < kill_deadline:
                    try:
                        state = stat_path.read_text().split(") ", 1)[1][0]
                    except FileNotFoundError:
                        break
                    if state == "Z":
                        break
                    time.sleep(0.05)
                try:
                    state = stat_path.read_text().split(") ", 1)[1][0]
                except FileNotFoundError:
                    continue
                self.assertEqual(state, "Z", f"pid {pid} still alive in state {state}")

    def test_real_sigterm_cancels_blocked_large_stdin_writer_and_grandchild(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX SIGTERM test")
        with tempfile.TemporaryDirectory() as td:
            ready = Path(td) / "ready.txt"
            ready_tmp = Path(td) / "ready.txt.tmp"
            blocker = Path(td) / "blocker.py"
            blocker.write_text(textwrap.dedent(f"""\
                import os, subprocess, sys, time
                gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
                with open({str(ready_tmp)!r}, "w") as fh:
                    fh.write(f"{{os.getpid()}} {{gc.pid}}\\n")
                os.replace({str(ready_tmp)!r}, {str(ready)!r})
                time.sleep(60)
            """), encoding="utf-8")
            runner = Path(td) / "runner.py"
            runner.write_text(textwrap.dedent(f"""\
                import sys
                sys.path.insert(0, {_REPO_ROOT!r})
                from scripts.ci.release_train_signal_guard import (
                    RunCancelledError, ShutdownSignalGuard, run_cancellable_subprocess,
                )
                payload = b"Z" * (352 * 1024)
                with ShutdownSignalGuard():
                    try:
                        run_cancellable_subprocess(
                            [sys.executable, {str(blocker)!r}],
                            input_bytes=payload, text=False, poll_interval=0.02, timeout=30.0,
                        )
                    except RunCancelledError:
                        sys.exit(42)
                sys.exit(1)
            """), encoding="utf-8")
            proc = subprocess.Popen([sys.executable, str(runner)])
            try:
                deadline = time.monotonic() + 10.0
                while not ready.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(ready.exists(), "blocked stdin child did not start")
                child_pid, gc_pid = (int(x) for x in ready.read_text().strip().split())
                # Let the 64KB pipe fill so selector is blocked on EVENT_WRITE.
                time.sleep(0.1)
                t0 = time.monotonic()
                os.kill(proc.pid, signal.SIGTERM)
                rc = proc.wait(timeout=10.0)
                self.assertEqual(rc, 42)
                self.assertLess(time.monotonic() - t0, 5.0)
                kill_deadline = time.monotonic() + 2.0
                for pid in (child_pid, gc_pid):
                    stat_path = Path(f"/proc/{pid}/stat")
                    while stat_path.exists() and time.monotonic() < kill_deadline:
                        try:
                            state = stat_path.read_text().split(") ", 1)[1][0]
                        except FileNotFoundError:
                            break
                        if state == "Z":
                            break
                        time.sleep(0.05)
                    try:
                        state = stat_path.read_text().split(") ", 1)[1][0]
                    except FileNotFoundError:
                        continue
                    self.assertEqual(state, "Z", f"pid {pid} still alive in state {state}")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)


class TestPhase0CombineLookbackAndSafetyRealGit(unittest.TestCase):
    def _init_repo(self) -> tuple[Path, str]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init", "-b", "main")
        (repo / "base.txt").write_text("base\n", encoding="utf-8")
        _git(repo, "add", "base.txt")
        _git(repo, "commit", "-m", "chore: base")
        return repo, _git(repo, "rev-parse", "HEAD")

    def _commit(self, repo: Path, filename: str, content: str, msg: str) -> str:
        (repo / filename).write_text(content, encoding="utf-8")
        _git(repo, "add", filename)
        _git(repo, "commit", "-m", msg)
        return _git(repo, "rev-parse", "HEAD")

    def test_phase0_lookback_env_precedence_and_bounds(self) -> None:
        self.assertEqual(DEFAULT_PATCH_ID_LOOKBACK, 200)
        self.assertEqual(DEFAULT_PHASE0_PATCH_ID_LOOKBACK, 600)
        self.assertEqual(resolve_patch_id_lookback(), 200)
        self.assertEqual(resolve_phase0_patch_id_lookback(env={}), 600)
        self.assertEqual(resolve_phase0_patch_id_lookback(env={PATCH_ID_LOOKBACK_ENV: "350"}), 350)
        self.assertEqual(
            resolve_phase0_patch_id_lookback(env={PATCH_ID_LOOKBACK_ENV: "350", PHASE0_PATCH_ID_LOOKBACK_ENV: "900"}),
            900,
        )
        self.assertEqual(resolve_phase0_patch_id_lookback(env={PHASE0_PATCH_ID_LOOKBACK_ENV: "99999"}), 2000)
        self.assertEqual(resolve_phase0_patch_id_lookback(env={PHASE0_PATCH_ID_LOOKBACK_ENV: "0"}), 1)
        self.assertEqual(resolve_phase0_patch_id_lookback(env={PHASE0_PATCH_ID_LOOKBACK_ENV: "bad"}), 600)
        self.assertEqual(resolve_phase0_patch_id_lookback(explicit=42), 42)
        with self.assertRaises(ValueError):
            resolve_phase0_patch_id_lookback(explicit=0)

    def test_extract_combine_source_shas_strict_grammar_and_anti_spoof(self) -> None:
        s1, s2, s3 = "a" * 40, "B" * 40, "c" * 40
        valid_msg = (
            "feat(combine): combine net diff (#10, #20)\n\n"
            f"Aimba-Combine-With-Commit: {s1}\n"
            f"(cherry picked from commit {s1})\n"
            f"(cherry picked from commit {s2})\n"
            f"(cherry picked from commit {s2})\n"
        )
        self.assertEqual(_extract_combine_source_shas(valid_msg), [s1, "b" * 40])
        # Declared target not in footers -> reject (declared must be subset of footers).
        partial_overlap = (
            "feat(combine): combine net diff (#10, #20)\n\n"
            f"Aimba-Combine-With-Commit: {s1}\n"
            f"Aimba-Combine-With-Commit: {s3}\n"
            f"(cherry picked from commit {s1})\n"
            f"(cherry picked from commit {s2})\n"
        )
        self.assertEqual(_extract_combine_source_shas(partial_overlap), [])
        # Free-text prose in body -> reject.
        prose_msg = (
            "feat(combine): combine net diff (#10, #20)\n\n"
            "Some pasted log prose\n"
            f"Aimba-Combine-With-Commit: {s1}\n"
            f"(cherry picked from commit {s1})\n"
            f"(cherry picked from commit {s2})\n"
        )
        self.assertEqual(_extract_combine_source_shas(prose_msg), [])
        # Combine trailer after cherry-pick footer -> reject.
        out_of_order = (
            "feat(combine): combine net diff (#10, #20)\n\n"
            f"(cherry picked from commit {s1})\n"
            f"Aimba-Combine-With-Commit: {s1}\n"
            f"(cherry picked from commit {s2})\n"
        )
        self.assertEqual(_extract_combine_source_shas(out_of_order), [])
        # Single footer -> reject.
        single_footer = (
            "feat(combine): combine net diff (#10)\n\n"
            f"Aimba-Combine-With-Commit: {s1}\n"
            f"(cherry picked from commit {s1})\n"
        )
        self.assertEqual(_extract_combine_source_shas(single_footer), [])
        # Too many footers (> MAX_COMBINE_UNIT_COMMITS=6) -> reject.
        too_many = (
            "feat(combine): combine net diff (#1..#7)\n\n"
            f"Aimba-Combine-With-Commit: {s1}\n"
            + "\n".join(f"(cherry picked from commit {str(i) * 40})" for i in range(1, 8))
            + f"\n(cherry picked from commit {s1})\n"
        )
        self.assertEqual(_extract_combine_source_shas(too_many), [])
        # Short / invalid SHA -> reject.
        short_sha = (
            "feat(combine): combine net diff (#10, #20)\n\n"
            "Aimba-Combine-With-Commit: abcdef1\n"
            "(cherry picked from commit abcdef1)\n"
            f"(cherry picked from commit {s2})\n"
        )
        self.assertEqual(_extract_combine_source_shas(short_sha), [])

    def test_combine_sources_skipped_after_two_parent_merge_back_and_reverted_unskips(self) -> None:
        repo, base = self._init_repo()
        _git(repo, "checkout", "-q", "-b", "release", base)
        a_sha = self._commit(repo, "a.txt", "from-a\n", "feat: A (#1)")
        b_sha = self._commit(repo, "b.txt", "from-b\n", "feat: B (#2)")
        # Also create a 2-parent merge commit in release to verify non-single-parent commits are never skipped.
        _git(repo, "checkout", "-q", "-b", "rel_side", base)
        self._commit(repo, "side.txt", "side\n", "feat: side")
        _git(repo, "checkout", "-q", "release")
        _git(repo, "merge", "--no-ff", "--no-edit", "rel_side")
        merge_in_rel = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-q", "main")
        # Diverge main tree from release prefix so tree-equivalent prefix skip cannot mask combine-source dedup.
        self._commit(repo, "main_only.txt", "main-diverged\n", "chore: main-only divergence")
        combine_msg = (
            "feat(combine): combine net diff (#1, #2)\n\n"
            f"Aimba-Combine-With-Commit: {a_sha}\n"
            f"(cherry picked from commit {a_sha})\n"
            f"(cherry picked from commit {b_sha})\n"
            f"(cherry picked from commit {merge_in_rel})\n"
        )
        (repo / "a.txt").write_text("from-a\n", encoding="utf-8")
        (repo / "b.txt").write_text("from-b\n", encoding="utf-8")
        _git(repo, "add", "a.txt", "b.txt")
        _git(repo, "commit", "-m", combine_msg)
        comb1 = _git(repo, "rev-parse", "HEAD")

        # Simulate PR #542 2-parent merge-back so merge-base(main, release) == main.
        _git(repo, "checkout", "-q", "release")
        rel_tree = _git(repo, "rev-parse", "HEAD^{tree}")
        merged_rel = _git(repo, "commit-tree", rel_tree, "-p", merge_in_rel, "-p", comb1, "-m", "chore: merge main")
        _git(repo, "reset", "--hard", merged_rel)
        self.assertEqual(_git(repo, "merge-base", comb1, merged_rel), comb1)

        stderr = io.StringIO()
        with redirect_stderr(stderr):
            replayed = _find_already_replayed_shas(
                _SimpleGH(), str(repo), comb1, merged_rel,
                candidate_shas={a_sha, b_sha, merge_in_rel},
                raw_commit_shas=[a_sha, b_sha, merge_in_rel],
            )
        self.assertEqual(replayed, {a_sha, b_sha})
        self.assertNotIn(merge_in_rel, replayed)
        self.assertIn("skipped_count=2 patch_id_count=0 combine_source_count=2", stderr.getvalue())

        # candidate_shas filter respected & kill-switch disables both patch-id and combine skipping.
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(
                str(repo), comb1, [a_sha, b_sha], set(), candidate_shas={a_sha},
            ),
            {a_sha},
        )
        with mock.patch.dict(os.environ, {SKIP_PATCH_ID_PROMOTED_REPLAY_ENV: "0"}):
            self.assertEqual(
                _find_patch_id_promoted_queue_shas(str(repo), comb1, [a_sha, b_sha], set()),
                set(),
            )

        # 1. Exact git revert of combine -> neither A nor B is skipped.
        _git(repo, "checkout", "-q", "main")
        _git(repo, "revert", "--no-edit", comb1)
        rev_exact = _git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), rev_exact, [a_sha, b_sha], set()),
            set(),
        )

        # 2. Double revert (combine -> R1 -> R2): R2 subject is Revert "...", stays Fail-Closed.
        _git(repo, "revert", "--no-edit", rev_exact)
        rev_double = _git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), rev_double, [a_sha, b_sha], set()),
            set(),
        )

        # 3. Re-combine after revert -> A and B skipped again.
        (repo / "a.txt").write_text("from-a-v2\n", encoding="utf-8")
        (repo / "b.txt").write_text("from-b-v2\n", encoding="utf-8")
        _git(repo, "add", "a.txt", "b.txt")
        _git(repo, "commit", "-m", combine_msg)
        comb2 = _git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), comb2, [a_sha, b_sha], set()),
            {a_sha, b_sha},
        )

        # 4. Conflict-edited partial-overlap trailer revert of comb2 -> unskips both A and B.
        (repo / "a.txt").write_text("manual-partial-rollback\n", encoding="utf-8")
        _git(repo, "add", "a.txt")
        _git(repo, "commit", "-m", f'Revert "feat(combine): combine net diff (#1, #2)"\n\nThis reverts commit {comb2}.')
        rev_partial = _git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), rev_partial, [a_sha, b_sha], set()),
            set(),
        )

        # 5. Out-of-window combine with in-window revert -> Fail-Closed (empty).
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), rev_partial, [a_sha, b_sha], set(), lookback=1),
            set(),
        )

    def test_manual_single_member_revert_of_combine_unskips_only_reverted_member(self) -> None:
        repo, base = self._init_repo()
        _git(repo, "checkout", "-q", "-b", "release", base)
        a_sha = self._commit(repo, "a.txt", "from-a\n", "feat: A (#1)")
        b_sha = self._commit(repo, "b.txt", "from-b\n", "feat: B (#2)")

        _git(repo, "checkout", "-q", "main")
        (repo / "a.txt").write_text("from-a\n", encoding="utf-8")
        (repo / "b.txt").write_text("from-b\n", encoding="utf-8")
        _git(repo, "add", "a.txt", "b.txt")
        _git(
            repo, "commit", "-m",
            "feat(combine): combine net diff (#1, #2)\n\n"
            f"Aimba-Combine-With-Commit: {a_sha}\n"
            f"(cherry picked from commit {a_sha})\n"
            f"(cherry picked from commit {b_sha})\n",
        )
        # Manual hotfix removes a.txt WITHOUT any This reverts commit trailer -> reverse patch-id == patch_id(A).
        _git(repo, "rm", "a.txt")
        _git(repo, "commit", "-m", "hotfix: drop a.txt manually")
        hotfix_sha = _git(repo, "rev-parse", "HEAD")

        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), hotfix_sha, [a_sha, b_sha], set()),
            {b_sha},
        )
        # Reverting that manual hotfix restores A as skipped again.
        _git(repo, "revert", "--no-edit", hotfix_sha)
        restored_sha = _git(repo, "rev-parse", "HEAD")
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), restored_sha, [a_sha, b_sha], set()),
            {a_sha, b_sha},
        )

    def test_combine_source_skip_protects_downstream_combine_targets_and_retro_attestors(self) -> None:
        repo, base = self._init_repo()
        _git(repo, "checkout", "-q", "-b", "release", base)
        x_sha = self._commit(repo, "x.txt", "bare-x\n", "chore: bare X")
        a_sha = self._commit(repo, "a.txt", "from-a\n", "feat: A (#1)")
        b_sha = self._commit(
            repo, "b.txt", "from-b\n",
            "feat: B (#2)\n\n"
            f'<!-- aimba-retroactive-attestation: {{"version":1,"attested_commits":["{x_sha}"]}} -->\n',
        )
        c_sha = self._commit(repo, "c.txt", "from-c\n", "feat: C (#3)")
        d_sha = self._commit(
            repo, "d.txt", "from-d\n",
            f"feat: D (#4)\n\nAimba-Combine-With-Commit: {a_sha}\n",
        )
        e_sha = self._commit(
            repo, "e.txt", "from-e\n",
            f"feat: E (#5)\n\n<!-- aimba-combine-with-commit: {c_sha} -->\n",
        )

        _git(repo, "checkout", "-q", "main")
        (repo / "a.txt").write_text("from-a\n", encoding="utf-8")
        (repo / "b.txt").write_text("from-b\n", encoding="utf-8")
        (repo / "c.txt").write_text("from-c\n", encoding="utf-8")
        _git(repo, "add", "a.txt", "b.txt", "c.txt")
        _git(
            repo, "commit", "-m",
            "feat(combine): combine net diff (#1, #2, #3)\n\n"
            f"Aimba-Combine-With-Commit: {a_sha}\n"
            f"(cherry picked from commit {a_sha})\n"
            f"(cherry picked from commit {b_sha})\n"
            f"(cherry picked from commit {c_sha})\n",
        )
        main_head = _git(repo, "rev-parse", "HEAD")

        # A is protected by D (trailer), C is protected by E (HTML comment), B is protected by unskipped bare X.
        queue = [x_sha, a_sha, b_sha, c_sha, d_sha, e_sha]
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), main_head, queue, set()),
            set(),
        )
        # Once X is already_replayed, B no longer protects any unskipped commit -> B is safely skipped; A & C stay protected.
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), main_head, queue, {x_sha}),
            {b_sha},
        )
        # Once D and E are also already_replayed, A, B, and C are all safely skipped.
        self.assertEqual(
            _find_patch_id_promoted_queue_shas(str(repo), main_head, queue, {x_sha, d_sha, e_sha}),
            {a_sha, b_sha, c_sha},
        )


if __name__ == "__main__":
    unittest.main()

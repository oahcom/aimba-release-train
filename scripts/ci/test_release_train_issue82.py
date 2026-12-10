"""Regression tests for Issue #82: P0-2 deadlock, P1-2 SIGTERM/stale PID, P1-3 fail-closed & dedup."""
from __future__ import annotations

import json, os, signal, subprocess, sys, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI = str(Path(__file__).resolve().parent)
if _CI not in sys.path:
    sys.path.insert(0, _CI)

import release_train
import release_train_forward_fix as ff
import release_train_owner_rejection as rej
import release_train_promotion_split as ps
import release_train_status as rts


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True).stdout.strip()


def _init_repo(root: Path) -> tuple[str, list[str]]:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "T")
    _git(root, "config", "user.email", "t@e.com")
    (root / "f.txt").write_text("base\n", encoding="utf-8")
    _git(root, "add", "f.txt")
    _git(root, "commit", "-m", "base")
    base, shas = _git(root, "rev-parse", "HEAD"), []
    for i in range(4):
        (root / "f.txt").write_text(f"v{i}\n", encoding="utf-8")
        _git(root, "commit", "-am", f"c{i}")
        shas.append(_git(root, "rev-parse", "HEAD"))
    return base, shas


def _marker(sha: str, sup: list[str]) -> str:
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps({'schema_version': 1, 'self_sha': sha, 'supersedes_commits': sup})} -->"


class Issue82Tests(unittest.TestCase):
    def test_p0_2_auto_expand_and_cap_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            _, shas = _init_repo(Path(td))
            c0, c1, c2, _ = shas
            cm = {c2: [_marker(c2, [c0])]}
            self.assertEqual(ff.enforce_atomic_max_commits_prefix(shas, 1, repo_dir=td, fetch_commit_comments=lambda s: cm.get(s, [])), [c0, c1, c2])
            with mock.patch.dict(os.environ, {"AIMBA_ATOMIC_BUNDLE_MAX_COMMITS": "2"}):
                with self.assertRaises(ff.AtomicBundleBlockedError) as ctx:
                    ff.enforce_atomic_max_commits_prefix(shas, 1, repo_dir=td, fetch_commit_comments=lambda s: cm.get(s, []))
                self.assertEqual(ctx.exception.train_state, "blocked")

    def test_p0_2_main_blocked_status(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lf, sf = Path(td) / "t.lock", Path(td) / "s.json"

            def _boom(*_a, **_kw):
                with rts.train_status_scope(str(lf), status_file=str(sf)) as st:
                    st.mark_running("release/2026-12-10", "release/2026-12-11")
                    raise ff.AtomicBundleBlockedError("cap exceeded")

            with mock.patch.object(release_train, "check_github_rate_limit_budget"), mock.patch.object(release_train, "run_release_train", side_effect=_boom), mock.patch("builtins.print") as pm:
                self.assertEqual(release_train.main(["--repo", "o/r", "--status-file", str(sf)]), 1)
            out = json.loads(pm.call_args[0][0])
            self.assertEqual((out["status"], out["blocked"]), ("blocked", True))
            self.assertEqual(json.loads(sf.read_text(encoding="utf-8"))["state"], "blocked")

    def test_p1_2_sigterm_sigint_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sf, lf = Path(td) / "s.json", Path(td) / "t.lock"
            pt, pi = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
            for sig, exp in ((signal.SIGTERM, "aborted"), (signal.SIGINT, "interrupted")):
                with self.subTest(sig=sig), self.assertRaises(SystemExit if sig == signal.SIGTERM else KeyboardInterrupt):
                    with rts.train_status_scope(str(lf), status_file=str(sf)) as st:
                        st.mark_running("release/2026-12-10", "release/2026-12-11")
                        os.kill(os.getpid(), sig)
                self.assertEqual(json.loads(sf.read_text(encoding="utf-8"))["state"], exp)
            self.assertIs(signal.getsignal(signal.SIGTERM), pt)
            self.assertIs(signal.getsignal(signal.SIGINT), pi)

    def test_p1_2_stale_pid_reconcile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sf, lf = Path(td) / "s.json", Path(td) / "t.lock"
            rts.write_train_status(sf, state="running", phase="started", today_branch="release/2026-12-10", next_branch="release/2026-12-11", pid=999999)
            with mock.patch.object(rts, "_is_pid_alive", return_value=False):
                rd = rts.read_train_status(sf)
                self.assertEqual((rd["state"], rd["phase"]), ("aborted", "stale_pid"))
                with rts.train_status_scope(str(lf), status_file=str(sf)):
                    pass
                dd = json.loads(sf.read_text(encoding="utf-8"))
                self.assertEqual((dd["state"], dd["phase"]), ("aborted", "stale_pid"))

    def test_p1_3_fail_closed_and_dedup(self) -> None:
        self.assertIs(ps._require_hex40, rej._require_hex40)
        self.assertIs(ps._run_git, rej._run_git)

        def _run(td: str, base: str, gm: mock.Mock):
            gh = SimpleNamespace(_run=lambda a, cwd=None: base if "FETCH_HEAD" in a else "", _git_remote=gm)
            with mock.patch.object(ps, "_load_tx_checkpoint", return_value=None), mock.patch.object(ps, "assert_not_future_release_branch"), mock.patch.object(ps, "collect_promoted_patch_ids", return_value=set()):
                return ps.promote_decoupled_batch(gh, repo="o/r", repo_dir=td, today_branch="release/2026-12-10", tag_base="v2026.12.10", candidates=[], lock_path=Path(td) / "l", required_checks=(), review_verifier=lambda *_a, **_k: (True, "ok"), verify_candidate_ci=lambda *_a, **_k: (True, []))

        with tempfile.TemporaryDirectory() as td:
            base, _ = _init_repo(Path(td))
            with self.assertRaises(RuntimeError) as ctx:
                _run(td, base, mock.Mock(side_effect=["", RuntimeError("ls-remote fail")]))
            self.assertIn("ls-remote fail", str(ctx.exception))
            self.assertEqual(_run(td, base, mock.Mock(return_value="")).accepted_prs, ())


if __name__ == "__main__":
    unittest.main()

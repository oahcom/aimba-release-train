"""Real-git regression tests: missing-ancestor conflicts always eject, supersedes text or not."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Sequence, Tuple

from scripts.ci.release_train_git_utils import (
    _is_missing_ancestor_cherry_pick_conflict,
    _replay_one_commit,
    replay_verified_commits,
)


def _run_git(repo: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(repo: Path, *args: str) -> str:
    proc = _run_git(repo, args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(tmp: Path) -> Tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir()
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.name", "Tester")
    _ok(repo, "config", "user.email", "tester@example.invalid")
    (repo / "base.txt").write_text("A\n", encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", "commit A on main")
    return repo, _ok(repo, "rev-parse", "HEAD")


def _build_missing_ancestor_history(
    repo: Path,
    *,
    a_prime_extra_file: bool = False,
    b_message_template: str = "patch B (#7002)",
) -> Tuple[str, str, str, str]:
    """Create release branch with omitted ancestor R0 -> A' -> B."""
    _ok(repo, "checkout", "-b", "release/2026-12-16")
    (repo / "dep.txt").write_text("r0-v1\n", encoding="utf-8")
    _ok(repo, "add", "dep.txt")
    _ok(repo, "commit", "-m", "release-only ancestor R0 (#7000)")
    r0_sha = _ok(repo, "rev-parse", "HEAD")

    (repo / "dep.txt").write_text("a-prime-v2\n", encoding="utf-8")
    if a_prime_extra_file:
        (repo / "clean.txt").write_text("clean-change\n", encoding="utf-8")
        _ok(repo, "add", "clean.txt")
    _ok(repo, "commit", "-am", "commit A' depending on R0 (#7001)")
    a_prime_sha = _ok(repo, "rev-parse", "HEAD")

    (repo / "dep.txt").write_text("b-v3\n", encoding="utf-8")
    b_msg = b_message_template.format(r0=r0_sha, a_prime=a_prime_sha)
    _ok(repo, "commit", "-am", b_msg)
    b_sha = _ok(repo, "rev-parse", "HEAD")
    return r0_sha, a_prime_sha, b_sha, b_sha


class MissingAncestorSupersedesReconciliationTests(unittest.TestCase):
    def test_missing_ancestor_with_marker_supersedes_still_ejects_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-ma-sup-skip-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _, a_prime_sha, b_sha, release_sha = _build_missing_ancestor_history(
                repo,
                b_message_template="fix(dep): supersede A' (#7002)\n\n<!-- aimba-supersedes-commit: {a_prime} -->",
            )
            run_git = lambda args: _run_git(repo, args)

            # Confirm real cherry-pick of A' onto main is indeed a missing-ancestor conflict.
            _ok(repo, "checkout", "-b", "probe-missing-anc", main_sha)
            cp = run_git(["cherry-pick", "--no-edit", a_prime_sha])
            self.assertNotEqual(cp.returncode, 0)
            self.assertTrue(_is_missing_ancestor_cherry_pick_conflict(a_prime_sha, run_git))
            _ok(repo, "cherry-pick", "--abort")

            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status, err = _replay_one_commit(
                    {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                    run_git,
                    later_items=[{"commit": {"sha": b_sha}, "pr_number": 7002}],
                    convergence_ref=release_sha,
                )

            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(err.get("transient"))
            self.assertNotIn("conflict_reconciliation_drop", buf.getvalue())
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_missing_ancestor_with_trailer_supersedes_ejects_without_partial_replay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-ma-sup-replay-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _, a_prime_sha, b_sha, release_sha = _build_missing_ancestor_history(
                repo,
                a_prime_extra_file=True,
                b_message_template="fix(dep): supersede A' (#7002)\n\nAimba-Supersedes-Commit: {a_prime}",
            )
            run_git = lambda args: _run_git(repo, args)

            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status, err = _replay_one_commit(
                    {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                    run_git,
                    later_items=[{"commit": {"sha": b_sha}, "pr_number": 7002}],
                    convergence_ref=release_sha,
                )

            # The clean file in the same commit must not be half-replayed either: eject, don't split.
            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertNotIn("conflict_reconciliation_drop", buf.getvalue())
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), main_sha)
            self.assertFalse((repo / "clean.txt").exists())
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_missing_ancestor_without_supersedes_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-ma-nosup-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _, a_prime_sha, b_sha, release_sha = _build_missing_ancestor_history(
                repo,
                b_message_template="fix(dep): later edit without supersedes (#7002)",
            )
            run_git = lambda args: _run_git(repo, args)

            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status, err = _replay_one_commit(
                    {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                    run_git,
                    later_items=[{"commit": {"sha": b_sha}, "pr_number": 7002}],
                    convergence_ref=release_sha,
                )

            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["number"], 7001)
            self.assertEqual(err["commit"], a_prime_sha)
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(err.get("transient"))
            self.assertNotIn("conflict_reconciliation_drop", buf.getvalue())
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_missing_ancestor_supersedes_pointing_to_other_commit_still_fails(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-ma-wrong-sup-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _, a_prime_sha, b_sha, release_sha = _build_missing_ancestor_history(
                repo,
                b_message_template="fix(dep): supersede R0 not A' (#7002)\n\n<!-- aimba-supersedes-commit: {r0} -->",
            )
            run_git = lambda args: _run_git(repo, args)

            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status, err = _replay_one_commit(
                    {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                    run_git,
                    later_items=[{"commit": {"sha": b_sha}, "pr_number": 7002}],
                    convergence_ref=release_sha,
                )

            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(err.get("transient"))
            self.assertNotIn("conflict_reconciliation_drop", buf.getvalue())
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_missing_ancestor_earlier_commit_superseding_later_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-ma-dir-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")

            (repo / "early.txt").write_text("early\n", encoding="utf-8")
            _ok(repo, "add", "early.txt")
            _ok(repo, "commit", "-m", "earlier commit (#7010)")
            early_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "dep.txt").write_text("r0-v1\n", encoding="utf-8")
            _ok(repo, "add", "dep.txt")
            _ok(repo, "commit", "-m", "release-only ancestor R0 (#7011)")

            (repo / "dep.txt").write_text("a-prime-v2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "later commit A' (#7012)")
            a_prime_sha = _ok(repo, "rev-parse", "HEAD")
            release_sha = a_prime_sha

            early_body = f"<!-- aimba-supersedes-commit: {a_prime_sha} -->"
            early_digest = hashlib.sha256(early_body.encode("utf-8")).hexdigest()
            verified = [
                {
                    "commit": {"sha": early_sha},
                    "pr_number": 7010,
                    "pr_meta": {"body": early_body, "headRefOid": early_sha},
                    "review_evidence": {
                        "verified_pr_body_sha256": early_digest,
                        "verified_head_sha": early_sha,
                    },
                },
                {"commit": {"sha": a_prime_sha}, "pr_number": 7012},
            ]

            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            replayed, ejected = replay_verified_commits(
                verified,
                lambda args: _run_git(repo, args),
                convergence_ref=release_sha,
            )

            self.assertEqual([item["pr_number"] for item in replayed], [7010])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 7012)
            self.assertEqual(ejected[0]["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(ejected[0].get("transient"))
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_missing_ancestor_tampered_pr_body_supersedes_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-ma-tampered-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _, a_prime_sha, b_sha, release_sha = _build_missing_ancestor_history(
                repo,
                b_message_template="fix(dep): no commit-msg marker (#7002)",
            )
            run_git = lambda args: _run_git(repo, args)

            tampered_body = f"<!-- aimba-supersedes-commit: {a_prime_sha} -->"
            wrong_digest = hashlib.sha256(b"original-body").hexdigest()
            later_item = {
                "commit": {"sha": b_sha},
                "pr_number": 7002,
                "pr_meta": {"body": tampered_body, "headRefOid": b_sha},
                "review_evidence": {
                    "verified_pr_body_sha256": wrong_digest,
                    "verified_head_sha": b_sha,
                },
            }

            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            status, err = _replay_one_commit(
                {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                run_git,
                later_items=[later_item],
                convergence_ref=release_sha,
            )

            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(err.get("transient"))
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_missing_ancestor_with_full_coverage_supersedes_never_reconciles(self) -> None:
        """Owner re-approval is the only unlock: even a fully covering supersede must eject."""
        with tempfile.TemporaryDirectory(prefix="art-ma-sup-audit-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _, a_prime_sha, b_sha, release_sha = _build_missing_ancestor_history(
                repo,
                b_message_template="fix(dep): supersede A' (#7002)\n\nAimba-Supersedes-Commit: {a_prime}",
            )
            run_git = lambda args: _run_git(repo, args)
            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status, err = _replay_one_commit(
                    {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                    run_git,
                    later_items=[{"commit": {"sha": b_sha}, "pr_number": 7002}],
                    convergence_ref=release_sha,
                )
            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(err.get("transient"))
            self.assertNotIn("missing_ancestor_supersede", buf.getvalue())
            self.assertNotIn("conflict_reconciliation_drop", buf.getvalue())
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_missing_ancestor_supersede_without_coverage_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-ma-sup-partial-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "dep.txt").write_text("r0-v1\n", encoding="utf-8")
            _ok(repo, "add", "dep.txt")
            _ok(repo, "commit", "-m", "release-only ancestor R0 (#7000)")
            (repo / "dep.txt").write_text("a-prime-v2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "commit A' depending on R0 (#7001)")
            a_prime_sha = _ok(repo, "rev-parse", "HEAD")
            (repo / "other.txt").write_text("later\n", encoding="utf-8")
            _ok(repo, "add", "other.txt")
            _ok(
                repo, "commit", "-m",
                f"fix: supersede A' (#7002)\n\nAimba-Supersedes-Commit: {a_prime_sha}",
            )
            b_sha = _ok(repo, "rev-parse", "HEAD")
            run_git = lambda args: _run_git(repo, args)
            _ok(repo, "checkout", "-b", "release-staging/2026-12-16", main_sha)
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                status, err = _replay_one_commit(
                    {"commit": {"sha": a_prime_sha}, "pr_number": 7001},
                    run_git,
                    later_items=[{"commit": {"sha": b_sha}, "pr_number": 7002}],
                    convergence_ref=b_sha,
                )
            self.assertEqual(status, "failed")
            self.assertIsNotNone(err)
            assert err is not None
            self.assertEqual(err["reason"], "cherry_pick_blocked_by_missing_ancestor")
            self.assertNotIn("missing_ancestor_supersede", buf.getvalue())
            self.assertNotIn("conflict_reconciliation_drop", buf.getvalue())
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")


if __name__ == "__main__":
    unittest.main()

"""Real-git subprocess unit tests for pre-cutoff Aimba-Supersedes-Commit skip on main."""
from __future__ import annotations

import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from contextlib import redirect_stderr
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts" / "ci") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))

from scripts.ci._release_train_attestation_helpers import find_precutoff_superseded_shas_on_main
from scripts.ci.release_train_selection_replay import _find_already_replayed_shas

CUTOFF = "2026-12-21T02:30:00Z"


def _git(cwd: str, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = dict(os.environ)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp: str, ts: str = "2026-12-20T00:00:00Z") -> str:
    _git(tmp, "init", "-b", "main")
    _git(tmp, "config", "user.name", "Test User")
    _git(tmp, "config", "user.email", "test@example.com")
    (Path(tmp) / "README.md").write_text("base\n", encoding="utf-8")
    _git(tmp, "add", "README.md")
    _git(
        tmp,
        "commit",
        "-m",
        "chore: base",
        env_extra={"GIT_AUTHOR_DATE": ts, "GIT_COMMITTER_DATE": ts},
    )
    return _git(tmp, "rev-parse", "HEAD").lower()


def _commit(tmp: str, rel: str, content: str, message: str, ts: str) -> str:
    p = Path(tmp) / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content, encoding="utf-8")
    _git(tmp, "add", rel)
    _git(
        tmp,
        "commit",
        "-m",
        message,
        env_extra={"GIT_AUTHOR_DATE": ts, "GIT_COMMITTER_DATE": ts},
    )
    return _git(tmp, "rev-parse", "HEAD").lower()


class _FakeGH:
    def _run(self, cmd: list[str], cwd: str | None = None) -> str:
        proc = subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True)
        return proc.stdout


class TestPrecutoffSupersedesSkip(unittest.TestCase):
    def test_precutoff_superseded_commit_skipped_and_logged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            _git(tmp, "checkout", "-b", "release/2026-12-21")
            old_sha = _commit(tmp, "a.txt", "v1\n", "feat: old commit", "2026-12-20T10:00:00Z")
            keep_sha = _commit(tmp, "b.txt", "v1\n", "feat: keep commit", "2026-12-20T11:00:00Z")

            _git(tmp, "checkout", "main")
            main_sup = _commit(
                tmp,
                "a.txt",
                "v2\n",
                f"fix: supersede old\n\nAimba-Supersedes-Commit: {old_sha}\n",
                "2026-12-21T02:29:59Z",
            )

            buf = io.StringIO()
            with redirect_stderr(buf):
                skipped = find_precutoff_superseded_shas_on_main(
                    tmp,
                    main_sup,
                    candidate_shas={old_sha, keep_sha},
                    cutoff_utc=CUTOFF,
                )
            self.assertEqual(skipped, {old_sha})
            stderr_out = buf.getvalue()
            self.assertIn("[release-train] event=skip_precutoff_superseded_commit", stderr_out)
            self.assertIn("reason=main_precutoff_supersedes", stderr_out)
            self.assertIn(old_sha, stderr_out)

            # Integration through _find_already_replayed_shas
            replayed = _find_already_replayed_shas(
                _FakeGH(),
                tmp,
                main_sup,
                old_sha,
                candidate_shas={old_sha, keep_sha},
                raw_commit_shas=[old_sha, keep_sha],
            )
            self.assertIn(old_sha, replayed)
            self.assertNotIn(keep_sha, replayed)

    def test_precutoff_before_merge_base_skipped_even_when_merge_base_equals_main(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            # Create a side commit whose SHA is referenced by an earlier main commit
            _git(tmp, "checkout", "-b", "legacy-rel")
            legacy_sha = _commit(tmp, "legacy.txt", "1\n", "feat: legacy", "2026-12-19T10:00:00Z")

            _git(tmp, "checkout", "main")
            _commit(
                tmp,
                "main1.txt",
                "1\n",
                f"fix: pre-merge-base supersedes\n\nAimba-Supersedes-Commit: {legacy_sha}\n",
                "2026-12-20T12:00:00Z",
            )
            main_head = _commit(tmp, "main2.txt", "2\n", "chore: main tip", "2026-12-20T13:00:00Z")

            # Branch directly from main_head so merge_base(main_head, rel_tip) == main_head
            _git(tmp, "checkout", "-b", "release/2026-12-21")
            rel_tip = _commit(tmp, "rel.txt", "3\n", "feat: rel tip", "2026-12-20T14:00:00Z")

            replayed = _find_already_replayed_shas(
                _FakeGH(),
                tmp,
                main_head,
                rel_tip,
                candidate_shas={legacy_sha, rel_tip},
                raw_commit_shas=[legacy_sha, rel_tip],
            )
            self.assertEqual(replayed, {legacy_sha})

    def test_cutoff_and_post_cutoff_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            sha_at = "1" * 40
            sha_after = "2" * 40
            _commit(
                tmp,
                "at.txt",
                "at\n",
                f"fix: at cutoff\n\nAimba-Supersedes-Commit: {sha_at}\n",
                CUTOFF,
            )
            main_head = _commit(
                tmp,
                "after.txt",
                "after\n",
                f"fix: after cutoff\n\nAimba-Supersedes-Commit: {sha_after}\n",
                "2026-12-21T02:30:01Z",
            )
            skipped = find_precutoff_superseded_shas_on_main(
                tmp,
                main_head,
                candidate_shas={sha_at, sha_after},
                cutoff_utc=CUTOFF,
            )
            self.assertEqual(skipped, set())

    def test_invalid_short_uppercase_and_fenced_shas_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            valid_sha = "a" * 40
            fenced_sha = "b" * 40
            inline_sha = "c" * 40
            _commit(
                tmp,
                "bad1.txt",
                "1\n",
                "fix: short\n\nAimba-Supersedes-Commit: deadbeef1234\n",
                "2026-12-20T10:00:00Z",
            )
            _commit(
                tmp,
                "bad2.txt",
                "2\n",
                f"fix: upper\n\nAimba-Supersedes-Commit: {valid_sha.upper()}\n",
                "2026-12-20T10:01:00Z",
            )
            main_head = _commit(
                tmp,
                "bad3.txt",
                "3\n",
                (
                    "docs: examples only\n\n"
                    f"```text\nAimba-Supersedes-Commit: {fenced_sha}\n```\n"
                    f"`<!-- aimba-supersedes-commit: {inline_sha} -->`\n"
                ),
                "2026-12-20T10:02:00Z",
            )
            skipped = find_precutoff_superseded_shas_on_main(
                tmp,
                main_head,
                cutoff_utc=CUTOFF,
            )
            self.assertEqual(skipped, set())

    def test_candidate_shas_and_already_replayed_filtering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            sha1 = "3" * 40
            sha2 = "4" * 40
            sha3 = "5" * 40
            main_head = _commit(
                tmp,
                "multi.txt",
                "1\n",
                (
                    "fix: multi supersede\n\n"
                    f"Aimba-Supersedes-Commit: {sha1}, {sha2}\n"
                    f"<!-- aimba-supersedes-commit: {sha3} -->\n"
                ),
                "2026-12-20T12:00:00Z",
            )
            # candidate_shas filters out sha3; already_replayed_shas filters out sha1
            skipped = find_precutoff_superseded_shas_on_main(
                tmp,
                main_head,
                candidate_shas={sha1, sha2},
                already_replayed_shas={sha1},
                cutoff_utc=CUTOFF,
            )
            self.assertEqual(skipped, {sha2})
            # Empty candidate_shas returns empty set
            self.assertEqual(
                find_precutoff_superseded_shas_on_main(tmp, main_head, candidate_shas=set(), cutoff_utc=CUTOFF),
                set(),
            )
            # Fail-closed on invalid ref
            self.assertEqual(
                find_precutoff_superseded_shas_on_main(tmp, "0" * 40, cutoff_utc=CUTOFF),
                set(),
            )


    def test_non_first_parent_merge_side_branch_supersedes_not_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            _git(tmp, "checkout", "-b", "release/2026-12-21")
            target_sha = _commit(tmp, "target.txt", "v1\n", "feat: target commit", "2026-12-20T09:00:00Z")

            _git(tmp, "checkout", "main")
            _git(tmp, "checkout", "-b", "side-feat")
            side_sha = _commit(
                tmp,
                "side.txt",
                "side\n",
                f"fix: side branch supersedes\n\nAimba-Supersedes-Commit: {target_sha}\n",
                "2026-12-20T12:00:00Z",
            )

            _git(tmp, "checkout", "main")
            _commit(tmp, "main_only.txt", "main\n", "chore: diverge main", "2026-12-20T12:05:00Z")
            _git(
                tmp,
                "merge",
                "--no-ff",
                "side-feat",
                "-m",
                "merge: bring side-feat",
                env_extra={
                    "GIT_AUTHOR_DATE": "2026-12-20T12:10:00Z",
                    "GIT_COMMITTER_DATE": "2026-12-20T12:10:00Z",
                },
            )
            main_head = _git(tmp, "rev-parse", "HEAD").lower()
            first_parents = _git(tmp, "rev-list", "--first-parent", main_head).splitlines()
            all_ancestors = _git(tmp, "rev-list", main_head).splitlines()
            self.assertNotIn(side_sha, first_parents)
            self.assertIn(side_sha, all_ancestors)

            skipped = find_precutoff_superseded_shas_on_main(
                tmp,
                main_head,
                candidate_shas={target_sha},
                cutoff_utc=CUTOFF,
            )
            self.assertEqual(skipped, set())
            replayed = _find_already_replayed_shas(
                _FakeGH(),
                tmp,
                main_head,
                target_sha,
                candidate_shas={target_sha},
                raw_commit_shas=[target_sha],
            )
            self.assertNotIn(target_sha, replayed)

    def test_subprocess_errors_and_non_utf8_bytes_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            valid_target = "7" * 40
            _commit(
                tmp,
                "valid.txt",
                "ok\n",
                f"fix: valid precutoff\n\nAimba-Supersedes-Commit: {valid_target}\n",
                "2026-12-20T11:00:00Z",
            )
            tree_sha = _git(tmp, "rev-parse", "HEAD^{tree}")
            parent_sha = _git(tmp, "rev-parse", "HEAD")
            env = dict(os.environ)
            env.update({
                "GIT_AUTHOR_DATE": "2026-12-20T11:05:00Z",
                "GIT_COMMITTER_DATE": "2026-12-20T11:05:00Z",
            })
            bad_commit = subprocess.run(
                ["git", "commit-tree", tree_sha, "-p", parent_sha],
                input=b"chore: raw non-utf8 \xff\xfe\x80 bytes\n",
                cwd=tmp,
                env=env,
                check=True,
                capture_output=True,
            ).stdout.decode("ascii").strip().lower()
            _git(tmp, "reset", "--hard", bad_commit)

            # Non-UTF-8 bytes in another commit must not raise and must still parse valid commits
            skipped = find_precutoff_superseded_shas_on_main(
                tmp,
                bad_commit,
                candidate_shas={valid_target},
                cutoff_utc=CUTOFF,
            )
            self.assertEqual(skipped, {valid_target})

            # TimeoutExpired, OSError, and UnicodeDecodeError must all fail closed cleanly
            for exc in (
                subprocess.TimeoutExpired(cmd=["git", "log"], timeout=60),
                OSError("git unavailable"),
                UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
            ):
                with mock.patch("scripts.ci._release_train_attestation_helpers.subprocess.run", side_effect=exc):
                    self.assertEqual(
                        find_precutoff_superseded_shas_on_main(
                            tmp,
                            bad_commit,
                            candidate_shas={valid_target},
                            cutoff_utc=CUTOFF,
                        ),
                        set(),
                    )

    def test_postcutoff_delimiter_and_newline_injection_not_skipped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            target_rs = "8" * 40
            target_nl = "9" * 40
            fake_sha = "f" * 40
            tree_sha = _git(tmp, "rev-parse", "HEAD^{tree}")
            parent_sha = _git(tmp, "rev-parse", "HEAD")
            env = dict(os.environ)
            env.update({
                "GIT_AUTHOR_DATE": "2026-12-21T03:00:00Z",
                "GIT_COMMITTER_DATE": "2026-12-21T03:00:00Z",
            })
            payload = (
                "fix: post-cutoff with forged records\n\n"
                f"\x1e{fake_sha}\x1f2026-12-20T00:00:00Z\x1fAimba-Supersedes-Commit: {target_rs}\n"
                f"\n{fake_sha}\n2026-12-20T00:00:00Z\nAimba-Supersedes-Commit: {target_nl}\n"
            ).encode("utf-8")
            injected_commit = subprocess.run(
                ["git", "commit-tree", tree_sha, "-p", parent_sha],
                input=payload,
                cwd=tmp,
                env=env,
                check=True,
                capture_output=True,
            ).stdout.decode("ascii").strip().lower()
            _git(tmp, "reset", "--hard", injected_commit)

            skipped = find_precutoff_superseded_shas_on_main(
                tmp,
                injected_commit,
                candidate_shas={target_rs, target_nl},
                cutoff_utc=CUTOFF,
            )
            self.assertEqual(skipped, set())


if __name__ == "__main__":
    unittest.main()

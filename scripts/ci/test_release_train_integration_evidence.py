"""Real-git regression tests for integration evidence contracts."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import tempfile
import unittest
from unittest import mock
from contextlib import closing
from pathlib import Path

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import audit_integrated_commits
from scripts.ci.release_train_integration_evidence import (
    _ensure_commit,
    _resolve_evidence_sha,
    verify_rebased_review_evidence,
    verify_replay_patch_id,
)


class GitFixture:
    def __init__(self, root: str) -> None:
        self.path = Path(root)
        self.git("init", "-q")
        self.git("config", "user.email", "evidence@example.invalid")
        self.git("config", "user.name", "Evidence Test")

    def git(self, *args: str, input: str | None = None) -> str:
        result = subprocess.run(
            ["git", *args], cwd=self.path, input=input, text=True,
            capture_output=True, check=True,
        )
        return result.stdout.strip()

    def commit_file(self, name: str, content: str, message: str) -> str:
        (self.path / name).write_text(content, encoding="utf-8")
        self.git("add", name)
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def commit_tree(self, tree: str, parent: str, message: str) -> str:
        return self.git("commit-tree", tree, "-p", parent, input=message + "\n")


class IntegrationEvidenceContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.git = GitFixture(self.temp.name)
        self.base = self.git.commit_file("base.txt", "base\n", "base")

    def tearDown(self) -> None:
        self.temp.cleanup()

    @staticmethod
    def marker(sha: str) -> str:
        return (
            '<!-- AIMBA_REVIEW_EVIDENCE: {"head_sha":"' + sha +
            '","worker_session":"worker","reviewer_1":"reviewer-a",'
            '"reviewer_2":"reviewer-b","verdict":"APPROVE_2X"} -->'
        )

    def real_session_fixture(self, head: str, *, worker_record: bool = True):
        from scripts.ci.release_train import make_sqlite_session_verifier

        db = Path(self.temp.name) / "session-provenance.sqlite3"
        worker, reviewer_a, reviewer_b = (
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
        )
        replies = (
            "Independent review completed.\nVerdict: APPROVE\n",
            "Separate adversarial review completed.\nVerdict: APPROVE\n",
        )
        digests = [hashlib.sha256(reply.encode()).hexdigest() for reply in replies]
        archives = [Path(self.temp.name) / "review-a.txt", Path(self.temp.name) / "review-b.txt"]
        for archive, reply in zip(archives, replies):
            archive.write_text(reply, encoding="utf-8")
        with closing(sqlite3.connect(db)) as con:
            con.execute(
                "CREATE TABLE chatgpt_jobs (conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
            )
            if worker_record:
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')",
                    (worker,),
                )
            for sid, digest, archive in zip((reviewer_a, reviewer_b), digests, archives):
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')",
                    (sid,),
                )
                prompt = f"Review PR #2847 for example/repo at commit {head}"
                result = {
                    "reply_state": "captured", "receipt_durable": True,
                    "reply_sha256": digest, "archive_path": str(archive),
                }
                con.execute(
                    "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                    (sid, json.dumps({"prompt": prompt}), json.dumps(result)),
                )
            con.commit()
        evidence = {
            "head_sha": head, "worker_session": worker,
            "reviewer_1": reviewer_a, "reviewer_2": reviewer_b,
            "reviewer_1_reply_sha256": digests[0],
            "reviewer_2_reply_sha256": digests[1], "verdict": "APPROVE_2X",
        }
        marker = "<!-- AIMBA_REVIEW_EVIDENCE: " + json.dumps(evidence) + " -->"
        return marker, make_sqlite_session_verifier(db, repo="example/repo")

    def test_legal_replay_patch_id_passes(self) -> None:
        commit = self.git.commit_file("change.txt", "same\n", "change")
        parent = self.git.git("rev-parse", f"{commit}^")
        tree = self.git.git("rev-parse", f"{commit}^{{tree}}")
        replay = self.git.commit_tree(tree, parent, "replayed change")
        ok, reason = verify_replay_patch_id(
            commit, replay, "MERGED", repo_dir=self.temp.name,
        )
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "verified_via=replay_patch_id")

    def test_forged_replay_one_byte_difference_is_rejected(self) -> None:
        commit = self.git.commit_file("change.txt", "same\n", "change")
        parent = self.git.git("rev-parse", f"{commit}^")
        other = self.git.commit_file("change.txt", "same!\n", "altered")
        ok, _ = verify_replay_patch_id(
            commit, other, "MERGED", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertNotEqual(parent, self.git.git("rev-parse", f"{other}^"))

    def _rebased_pair(self, after_review: bool = False):
        reviewed = self.git.commit_file("feature.txt", "reviewed\n", "reviewed")
        base = self.base
        self.git.git("checkout", "--force", base)
        parent = self.git.commit_file("upstream.txt", "upstream\n", "advance upstream")
        self.git.git("checkout", "--force", parent)
        self.git.git("cherry-pick", reviewed)
        rebased = self.git.git("rev-parse", "HEAD")
        if after_review:
            integrated = self.git.commit_file(
                "feature.txt", "reviewed\n\n", "post-review whitespace",
            )
        else:
            integrated = rebased
        merge_base = self.git.git("merge-base", f"{integrated}^", reviewed)
        self.assertEqual(self.git.git("rev-parse", f"{reviewed}^"), base)
        self.assertEqual(self.git.git("rev-parse", f"{rebased}^"), parent)
        if after_review:
            self.assertEqual(self.git.git("rev-parse", f"{integrated}^"), rebased)
        else:
            self.assertEqual(self.git.git("rev-parse", f"{integrated}^"), parent)
        self.assertNotEqual(
            self.git.git("rev-parse", f"{reviewed}^"),
            parent,
        )
        self.assertEqual(merge_base, base)
        self.assertNotEqual(merge_base, parent)
        return reviewed, integrated, parent

    def test_pure_rebase_requires_and_passes_real_three_session_callback(self) -> None:
        reviewed, integrated, _ = self._rebased_pair()
        marker, real_verifier = self.real_session_fixture(reviewed)
        calls = []

        def sessions(evidence, head):
            calls.append(head)
            return real_verifier(evidence, head)

        comments = [{"body": marker, "createdAt": "2026-12-01T00:00:00Z"}]
        ok, reason, via = verify_rebased_review_evidence(
            comments, "f" * 40, integrated,
            review_verifier=rt.verify_review_evidence, session_verifier=sessions,
            pr_number=2847, repo="example/repo", repo_dir=self.temp.name,
        )
        self.assertTrue(ok, reason)
        self.assertEqual(via, "rebase_tree_equivalence")
        self.assertIn("verified_via=rebase_tree_equivalence", reason)
        self.assertTrue(calls)

    def test_post_review_whitespace_change_is_rejected(self) -> None:
        reviewed, integrated, _ = self._rebased_pair(after_review=True)
        marker, real_verifier = self.real_session_fixture(reviewed)
        calls = []

        def sessions(evidence, head):
            calls.append(head)
            return real_verifier(evidence, head)

        ok, reason, _ = verify_rebased_review_evidence(
            [{"body": marker, "createdAt": "2026-12-01"}],
            "f" * 40, integrated, review_verifier=rt.verify_review_evidence,
            session_verifier=sessions, pr_number=2847, repo="example/repo",
            repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertIn("rebase tree mismatch", reason)
        self.assertTrue(calls)

    def test_session_verifier_rejection_blocks_equal_tree(self) -> None:
        reviewed, integrated, _ = self._rebased_pair()
        marker, sessions = self.real_session_fixture(reviewed, worker_record=False)
        ok, reason, _ = verify_rebased_review_evidence(
            [{"body": marker}], "f" * 40, integrated,
            review_verifier=rt.verify_review_evidence, session_verifier=sessions,
            pr_number=2847, repo="example/repo", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertIn("provenance failed", reason)

    def test_conflict_and_unreachable_objects_fail_closed(self) -> None:
        base = self.git.commit_file("conflict.txt", "first\nshared\nlast\n", "conflict base")
        reviewed = self.git.commit_file("conflict.txt", "first\nreviewed-line\nlast\n", "reviewed change")
        self.git.git("checkout", "--force", base)
        parent = self.git.commit_file("conflict.txt", "first\nintegrated-line\nlast\n", "upstream change")
        merge_tree = subprocess.run(
            ["git", "merge-tree", "--write-tree", f"--merge-base={base}", parent, reviewed],
            cwd=self.temp.name, capture_output=True, text=True, check=False,
        )
        self.assertNotEqual(merge_tree.returncode, 0, merge_tree.stdout + merge_tree.stderr)
        parent_tree = self.git.git("rev-parse", f"{parent}^{{tree}}")
        integrated = self.git.commit_tree(parent_tree, parent, "integrated snapshot")
        marker, real_verifier = self.real_session_fixture(reviewed)

        def sessions(evidence, head):
            return real_verifier(evidence, head)

        ok, conflict_reason, _ = verify_rebased_review_evidence(
            [{"body": marker}], "f" * 40, integrated,
            review_verifier=rt.verify_review_evidence, session_verifier=sessions,
            pr_number=2847, repo="example/repo", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertIn("merge-tree reported a conflict", conflict_reason)
        unreachable = "a" * 40
        ok, _, _ = verify_rebased_review_evidence(
            [{"body": self.marker(unreachable)}], "f" * 40, integrated,
            review_verifier=rt.verify_review_evidence, session_verifier=sessions,
            pr_number=2847, repo="example/repo", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)

    def test_audit_integrated_commits_end_to_end_and_meta_is_not_mutated(self) -> None:
        reviewed, integrated, _ = self._rebased_pair()
        marker, real_verifier = self.real_session_fixture(reviewed)

        def sessions(evidence, head):
            return real_verifier(evidence, head)

        meta = {
            "number": 2847, "state": "MERGED", "mergedAt": "2026-12-01T00:00:00Z",
            "baseRefName": "release/2026-12-06",
            "headRefOid": "f" * 40, "mergeCommit": {"oid": integrated},
            "labels": [],
            "comments": [{"body": marker}],
        }

        def evidence(value):
            ok, reason, _ = verify_rebased_review_evidence(
                value["comments"], value["headRefOid"],
                value["_integration_commit_sha"], review_verifier=rt.verify_review_evidence,
                session_verifier=sessions, pr_number=value["number"],
                repo="example/repo", repo_dir=self.temp.name,
            )
            return ok, reason

        verified, rejected = audit_integrated_commits(
            [{"sha": integrated, "subject": "integration (#2847)"}],
            lambda _number: meta, evidence, repo_dir=self.temp.name,
            integration_branch="release/2026-12-06",
        )
        self.assertEqual(rejected, [])
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["verified_via"], "rebase_tree_equivalence")
        self.assertNotIn("_integration_commit_sha", meta)

    def test_replayed_commit_sha_mismatch_is_rejected_without_patch_id_fallback(self) -> None:
        merge_commit = self.git.commit_file("change.txt", "same\n", "merge commit")
        parent = self.git.git("rev-parse", f"{merge_commit}^")
        tree = self.git.git("rev-parse", f"{merge_commit}^{{tree}}")
        replay = self.git.commit_tree(tree, parent, "replayed commit")
        evidence = mock.Mock(return_value=(True, "valid evidence"))
        with mock.patch(
            "release_train_integration_evidence.verify_replay_patch_id",
            return_value=(True, "verified_via=replay_patch_id"),
        ) as replay_mock:
            verified, rejected = audit_integrated_commits(
                [{"sha": replay, "subject": "integration (#2847)"}],
                lambda number: {
                    "number": number,
                    "state": "MERGED",
                    "mergedAt": "2026-12-06T00:00:00Z",
                    "baseRefName": "release/2026-12-06",
                    "mergeCommit": {"oid": merge_commit},
                    "labels": [],
                },
                evidence,
                repo_dir=self.temp.name,
                integration_branch="release/2026-12-06",
            )
        self.assertEqual(verified, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("does not match", rejected[0]["reason"])
        evidence.assert_not_called()
        replay_mock.assert_not_called()

    def test_flag_injection_is_rejected_without_fetch_or_execution(self) -> None:
        marker_file = Path(self.temp.name) / "injection-marker"
        payload = f"--upload-pack=touch {marker_file}"
        valid_sha = self.base
        fetch_calls = []

        def fetch_commit(sha):
            fetch_calls.append(sha)

        for commit_sha, merge_sha in (
            (payload, valid_sha),
            (valid_sha, payload),
            (payload, payload),
        ):
            with self.subTest(commit_sha=commit_sha, merge_sha=merge_sha):
                ok, _ = verify_replay_patch_id(
                    commit_sha, merge_sha, "MERGED",
                    repo_dir=self.temp.name, fetch_commit=fetch_commit,
                )
                self.assertFalse(ok)

        self.assertIsNone(
            _ensure_commit(payload, self.temp.name, fetch_commit),
        )

        reviewed = self.git.commit_file(
            "reviewed.py", "def reviewed():\n    return True\n",
            "reviewed evidence",
        )
        review_marker = self.marker(reviewed)

        def review_verifier(comments, head, **kwargs):
            if head == "f" * 40:
                return False, "head evidence unavailable"
            return (head == reviewed), "review evidence verified"

        ok, _, _ = verify_rebased_review_evidence(
            [{"body": review_marker}],
            "f" * 40,
            payload,
            review_verifier=review_verifier,
            session_verifier=None,
            pr_number=2847,
            repo="example/repo",
            repo_dir=self.temp.name,
            fetch_commit=fetch_commit,
        )
        self.assertFalse(ok)
        self.assertEqual(fetch_calls, [])
        self.assertFalse(marker_file.exists())

    def test_replay_patch_id_preserves_python_indentation(self) -> None:
        original = (
            "def run(flag):\n"
            "    if flag:\n"
            "        pass\n"
            "        value = 'inside'\n"
            "    return value\n"
        )
        tampered = (
            "def run(flag):\n"
            "    if flag:\n"
            "        pass\n"
            "    value = 'inside'\n"
            "    return value\n"
        )

        reviewed = self.git.commit_file(
            "indentation.py", original, "reviewed indentation",
        )
        parent = self.git.git("rev-parse", f"{reviewed}^")
        self.git.git("checkout", "--force", parent)
        replay = self.git.commit_file(
            "indentation.py", tampered, "tampered indentation",
        )

        self.assertEqual(
            self.git.git("rev-parse", f"{reviewed}^"),
            self.git.git("rev-parse", f"{replay}^"),
        )
        ok, reason = verify_replay_patch_id(
            reviewed, replay, "MERGED", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertEqual(
            reason, "stable patch IDs are missing or unequal",
        )

    def test_identical_sha_fast_path_requires_merged_and_valid_shas(self) -> None:
        valid_sha = self.git.commit_file(
            "identical.txt", "valid\n", "identical commit",
        )

        ok, _ = verify_replay_patch_id(
            "--evil", "--evil", "OPEN", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)

        ok, _ = verify_replay_patch_id(
            valid_sha, valid_sha, "OPEN", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)

        ok, reason = verify_replay_patch_id(
            valid_sha, valid_sha, "MERGED", repo_dir=self.temp.name,
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "verified_via=identical_commit")

    def test_empty_integrated_commit_sha_rejects_valid_review_evidence(self) -> None:
        valid_merge = self.git.commit_file(
            "integrated.txt", "reviewed\n", "integrated commit",
        )
        reviewed = self.git.commit_file(
            "reviewed.txt", "reviewed evidence\n", "reviewed head",
        )
        evidence_calls = []

        def verify_evidence(_meta):
            evidence_calls.append(True)
            return True, "valid review evidence"

        verified, rejected = audit_integrated_commits(
            [{"sha": "", "subject": "integration (#2847)"}],
            lambda _number: {"state": "MERGED", "mergeCommit": {"oid": valid_merge}},
            verify_evidence,
            repo_dir=self.temp.name,
            integration_branch="release/2026-12-06",
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(rejected), 1)
        self.assertIn("integrated commit SHA is missing or invalid", rejected[0]["reason"])
        self.assertEqual(evidence_calls, [])

        def accepts_valid_head(_comments, head, **_kwargs):
            return head == reviewed, "valid review evidence"

        ok, reason, via = verify_rebased_review_evidence(
            [], reviewed, "",
            review_verifier=accepts_valid_head,
            session_verifier=None,
            pr_number=2847,
            repo="example/repo",
            repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertEqual(via, "")
        self.assertIn("reviewed head or integrated commit object is unavailable", reason)

    def test_identical_well_formed_nonexistent_sha_is_rejected(self) -> None:
        nonexistent = "a" * 40
        self.assertNotEqual(
            subprocess.run(
                ["git", "cat-file", "-e", f"{nonexistent}^{{commit}}"],
                cwd=self.temp.name, check=False,
            ).returncode,
            0,
        )
        ok, reason = verify_replay_patch_id(
            nonexistent, nonexistent, "MERGED", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "commit object unavailable or invalid")

    def test_valid_head_evidence_with_different_integrated_tree_is_rejected(self) -> None:
        reviewed = self.git.commit_file(
            "reviewed.txt", "reviewed tree\n", "reviewed head",
        )
        integrated = self.git.commit_file(
            "integrated.txt", "different tree\n", "different integrated tree",
        )

        def accepts_reviewed_head(_comments, head, **_kwargs):
            return head == reviewed, "valid head review evidence"

        ok, reason, via = verify_rebased_review_evidence(
            [], reviewed, integrated,
            review_verifier=accepts_reviewed_head,
            session_verifier=None,
            pr_number=2847,
            repo="example/repo",
            repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertEqual(via, "")
        self.assertIn("integrated commit tree does not match reviewed head tree", reason)

    def test_whitespace_padded_sha_inputs_are_rejected(self) -> None:
        padded = f" {self.base} "
        self.assertIsNone(_ensure_commit(padded, self.temp.name, None))
        self.assertIsNone(_resolve_evidence_sha(padded, self.temp.name))

        ok, reason = verify_replay_patch_id(
            padded, padded, "MERGED", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "commit SHA or merge SHA is invalid")

        reviewed = self.git.commit_file(
            "reviewed.txt", "reviewed\n", "reviewed for whitespace test",
        )

        def accepts_only_reviewed_sha(_comments, head, **_kwargs):
            return head == reviewed, "review evidence verified"

        ok, _, _ = verify_rebased_review_evidence(
            [{"body": self.marker(padded)}], "f" * 40, reviewed,
            review_verifier=accepts_only_reviewed_sha,
            session_verifier=None,
            pr_number=2847,
            repo="example/repo",
            repo_dir=self.temp.name,
        )
        self.assertFalse(ok)

    def test_production_review_verifier_rejects_whitespace_padded_marker_sha(self) -> None:
        reviewed = self.git.commit_file(
            "reviewed-production.txt", "valid reviewed content\n", "reviewed head",
        )
        marker, session_verifier = self.real_session_fixture(reviewed)
        padded_marker = marker.replace(
            f'"head_sha": "{reviewed}"',
            f'"head_sha": " {reviewed} "',
        )
        self.assertNotEqual(padded_marker, marker)

        ok, reason = rt.verify_review_evidence(
            [padded_marker], reviewed,
            session_verifier=session_verifier,
            pr_number=2847,
            repo="example/repo",
        )

        self.assertFalse(ok)
        self.assertIn("invalid or too-short evidence head_sha", reason)

    def test_head_sha_failure_reason_preserved_when_older_fallback_mismatches_tree(self) -> None:
        reviewed_old, integrated, _ = self._rebased_pair(after_review=True)
        old_marker, old_verifier = self.real_session_fixture(reviewed_old)
        head_marker = self.marker(integrated)
        head_error = "provenance failed: reviewer_1 strict verdict check failed: non-APPROVE"

        def review_verifier(comments, head, **kwargs):
            if head == integrated:
                return False, head_error
            return rt.verify_review_evidence(comments, head, **kwargs)

        comments = [
            {"body": old_marker, "createdAt": "2026-12-07T00:00:00Z"},
            {"body": head_marker, "createdAt": "2026-12-08T00:00:00Z"},
        ]
        ok, reason, _ = verify_rebased_review_evidence(
            comments, integrated, integrated,
            review_verifier=review_verifier,
            session_verifier=old_verifier,
            pr_number=2847, repo="example/repo", repo_dir=self.temp.name,
        )
        self.assertFalse(ok)
        self.assertIn(head_error, reason)
        self.assertIn("rebase tree mismatch", reason)




    def test_ensure_git_supports_merge_tree_base_enforces_minimum_2_40(self) -> None:
        from unittest import mock
        from scripts.ci import release_train_integration_evidence as ev_mod

        for ok_out, expected in (
            ("git version 2.40.0\n", (2, 40)),
            ("git version 2.43.0\n", (2, 43)),
            ("git version 2.47.1 (Apple Git-154)\n", (2, 47)),
            ("git version 3.0.0\n", (3, 0)),
        ):
            with self.subTest(ok_out=ok_out.strip()), mock.patch.object(
                ev_mod, "_git", return_value=subprocess.CompletedProcess(["git", "--version"], 0, ok_out, "")
            ):
                self.assertEqual(ev_mod.ensure_git_supports_merge_tree_base(self.temp.name), expected)

        for bad_proc in (
            subprocess.CompletedProcess(["git", "--version"], 0, "git version 2.39.5\n", ""),
            subprocess.CompletedProcess(["git", "--version"], 0, "git version 2.34.1\n", ""),
            subprocess.CompletedProcess(["git", "--version"], 0, "git version unknown\n", ""),
            subprocess.CompletedProcess(["git", "--version"], 1, "", "git failed"),
        ):
            with self.subTest(bad=bad_proc.stdout or bad_proc.stderr), mock.patch.object(
                ev_mod, "_git", return_value=bad_proc
            ):
                with self.assertRaises(ev_mod.UnsupportedGitVersionError):
                    ev_mod.ensure_git_supports_merge_tree_base(self.temp.name)

    def test_verify_rebased_review_evidence_raises_env_error_on_old_git_instead_of_conflict(self) -> None:
        from unittest import mock
        from scripts.ci import release_train_integration_evidence as ev_mod

        reviewed, integrated, _ = self._rebased_pair()
        marker, real_verifier = self.real_session_fixture(reviewed)
        real_git = ev_mod._git

        def fake_git(repo_dir: str, *args: str) -> subprocess.CompletedProcess[str]:
            if args == ("--version",):
                return subprocess.CompletedProcess(["git", "--version"], 0, "git version 2.39.5\n", "")
            return real_git(repo_dir, *args)

        with mock.patch.object(ev_mod, "_git", side_effect=fake_git):
            with self.assertRaisesRegex(ev_mod.UnsupportedGitVersionError, r"git >= 2\.40"):
                verify_rebased_review_evidence(
                    [{"body": marker, "createdAt": "2026-12-01T00:00:00Z"}],
                    "f" * 40,
                    integrated,
                    review_verifier=rt.verify_review_evidence,
                    session_verifier=real_verifier,
                    pr_number=2847,
                    repo="example/repo",
                    repo_dir=self.temp.name,
                )

    def test_shared_evidence_primitives_and_singleton_guard(self) -> None:
        import os, sys
        from scripts.ci import release_train_evidence as ev
        s = "a" * 40
        self.assertTrue(ev.is_valid_evidence_sha(s) and ev.evidence_sha_matches(s, "A" * 12, case_insensitive=True))
        self.assertFalse(ev.evidence_sha_matches(s, "A" * 12, case_insensitive=False))
        for bad in ("abcdef12345", f" {s} ", None):
            self.assertFalse(ev.is_valid_evidence_sha(bad))
        p = {"head_sha": s, "verdict": "APPROVE_2X"}
        raw = ev.format_review_evidence_marker(p)
        self.assertEqual(list(ev.iter_review_evidence_markers(f"<!-- AIMBA_REVIEW_EVIDENCE: {{bad}} -->\n{raw}")), [(raw, p)])
        self.assertIs(rt._resolve_verified_raw_reply, ev._resolve_verified_raw_reply)
        for c in ("import scripts.ci.release_train_evidence as a, release_train_evidence as b; assert a is b", *(f"import {x}release_{m}" for m in ("approval", "train_evidence", "train_integration_evidence", "train_owner_rejection") for x in ("scripts.ci.", ""))):
            subprocess.run([sys.executable, "-c", c], cwd=Path(__file__).resolve().parents[2], env={**os.environ, "PYTHONPATH": ".:scripts/ci"}, check=True)


if __name__ == "__main__":
    unittest.main()

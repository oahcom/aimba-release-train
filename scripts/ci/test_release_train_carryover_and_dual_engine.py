"""Unit & real-git tests for historical carry-over ancestry, dual-engine workers, and merge-head evidence."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import tempfile
import unittest
from contextlib import closing
from datetime import date
from pathlib import Path

from scripts.ci import release_train as rt
from scripts.ci.release_train_evidence import (
    NON_CHATGPT_WORKER_RE,
    make_sqlite_session_verifier,
    verify_review_evidence,
)
from scripts.ci.release_train_integration import (
    _integration_contract_violation,
    _is_allowed_integration_base,
    _parse_release_branch_date,
    audit_integrated_commits,
    fetch_release_branch,
    initialize_staging_branch,
)
from scripts.ci.release_train_integration_evidence import verify_rebased_review_evidence
from scripts.ci.release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head
from scripts.ci.release_train_selection import audit_and_replay_integration_branch


def _git(cwd: Path, *args: str, input_text: str | None = None) -> str:
    res = subprocess.run(
        ["git", *args], cwd=cwd, input=input_text, text=True,
        capture_output=True, check=True,
    )
    return res.stdout.strip()


def _commit_file(repo: Path, name: str, content: str, msg: str) -> str:
    (repo / name).write_text(content, encoding="utf-8")
    _git(repo, "add", name)
    _git(repo, "commit", "-qm", msg)
    return _git(repo, "rev-parse", "HEAD")


def _build_so_mcp_db(
    root: Path,
    head_sha: str,
    *,
    worker: str = "11111111-1111-4111-8111-111111111111",
    rev1: str = "22222222-2222-4222-8222-222222222222",
    rev2: str = "33333333-3333-4333-8333-333333333333",
    insert_worker: bool = True,
    pr_number: int = 2847,
    repo: str = "example/repo",
) -> tuple[Path, dict[str, str]]:
    db = root / "so-mcp.sqlite3"
    replies = (
        "Independent cold-start review #1.\nFinal Verdict: APPROVE\n",
        "Independent cold-start review #2.\nFinal Verdict: APPROVE\n",
    )
    digests = [hashlib.sha256(r.encode("utf-8")).hexdigest() for r in replies]
    archives = [root / "rev1.txt", root / "rev2.txt"]
    for ap, text in zip(archives, replies):
        ap.write_text(text, encoding="utf-8")
    with closing(sqlite3.connect(db)) as con:
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "conversation_id TEXT, operation TEXT, status TEXT, "
            "arguments_json TEXT, result_json TEXT)"
        )
        if insert_worker:
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')",
                (worker,),
            )
        for sid, digest, ap in zip((rev1, rev2), digests, archives):
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')",
                (sid,),
            )
            prompt = f"Review PR #{pr_number} for {repo} at commit {head_sha}"
            result = {
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": digest,
                "archive_path": str(ap),
            }
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                (sid, json.dumps({"prompt": prompt}), json.dumps(result)),
            )
        con.commit()
    evidence = {
        "head_sha": head_sha,
        "worker_session": worker,
        "reviewer_1": rev1,
        "reviewer_2": rev2,
        "reviewer_1_reply_sha256": digests[0],
        "reviewer_2_reply_sha256": digests[1],
        "verdict": "APPROVE_2X",
    }
    return db, evidence


class Fix1CarryoverAncestryTests(unittest.TestCase):
    def test_parse_release_branch_date_and_allowed_base(self) -> None:
        self.assertEqual(_parse_release_branch_date("release/2026-12-07"), date(2026, 12, 7))
        for bad in ("main", "release/2026-02-30", "release/2026-12-07\n", "release/2026-1-7", None, 42):
            self.assertIsNone(_parse_release_branch_date(bad))

        self.assertEqual(_is_allowed_integration_base("release/2026-12-08", "release/2026-12-08"), (True, False))
        self.assertEqual(_is_allowed_integration_base("release/2026-12-07", "release/2026-12-08"), (True, True))
        self.assertEqual(_is_allowed_integration_base("release/2026-12-09", "release/2026-12-08"), (False, False))
        self.assertEqual(_is_allowed_integration_base("main", "release/2026-12-08"), (False, False))
        self.assertEqual(_is_allowed_integration_base("release/2026-02-30", "release/2026-12-08"), (False, False))

    def test_contract_violation_historical_carryover_fail_closed_cases(self) -> None:
        sha = "a" * 40
        meta = {
            "number": 101,
            "state": "MERGED",
            "mergedAt": "2026-12-07T12:00:00Z",
            "baseRefName": "release/2026-12-07",
            "mergeCommit": {"oid": sha},
        }
        # Fail-Closed when verifier is None
        err = _integration_contract_violation(meta, sha, "release/2026-12-08", verify_ancestor_release_base=None)
        self.assertIsNotNone(err)
        self.assertIn("no ancestor verifier", err)

        # Fail-Closed when verifier returns False
        err = _integration_contract_violation(
            meta, sha, "release/2026-12-08",
            verify_ancestor_release_base=lambda _b, _s: (False, "not an ancestor"),
        )
        self.assertIsNotNone(err)
        self.assertIn("not an ancestor", err)

        # Pass when verifier returns (True, "")
        self.assertIsNone(
            _integration_contract_violation(
                meta, sha, "release/2026-12-08",
                verify_ancestor_release_base=lambda b, s: (b == "release/2026-12-07" and s == sha, ""),
            )
        )

        # Future branch and main are always rejected even if verifier returns True
        for forbidden_base in ("release/2026-12-09", "main"):
            bad_meta = {**meta, "baseRefName": forbidden_base}
            called = []
            err = _integration_contract_violation(
                bad_meta, sha, "release/2026-12-08",
                verify_ancestor_release_base=lambda b, s: (called.append((b, s)) or True, ""),
            )
            self.assertIsNotNone(err)
            self.assertEqual(called, [])

        # Merge commit mismatch fails before calling ancestry verifier
        called_mismatch = []
        err = _integration_contract_violation(
            {**meta, "mergeCommit": {"oid": "b" * 40}}, sha, "release/2026-12-08",
            verify_ancestor_release_base=lambda b, s: (called_mismatch.append((b, s)) or True, ""),
        )
        self.assertIsNotNone(err)
        self.assertIn("does not match", err)
        self.assertEqual(called_mismatch, [])

    def test_audit_integrated_commits_threads_verifier_through_suffix_and_reverse_paths(self) -> None:
        sha1, sha2 = "1" * 40, "2" * 40
        metas = {
            10: {
                "number": 10, "state": "MERGED", "mergedAt": "2026-12-07T08:00:00Z",
                "baseRefName": "release/2026-12-07", "mergeCommit": {"oid": sha1},
            },
            20: {
                "number": 20, "state": "MERGED", "mergedAt": "2026-12-07T09:00:00Z",
                "baseRefName": "release/2026-12-07", "mergeCommit": {"oid": sha2},
            },
        }
        calls: list[tuple[str, str]] = []

        def verifier(base: str, sha: str) -> tuple[bool, str]:
            calls.append((base, sha))
            return True, ""

        verified, unverified = audit_integrated_commits(
            [
                {"sha": sha1, "subject": "feat: carryover (#10)"},
                {"sha": sha2, "subject": "feat: reverse lookup carryover"},
            ],
            lambda n: metas[n],
            lambda _m: (True, "ok"),
            fetch_prs_for_commit=lambda s: [
                {
                    "number": 20, "state": "closed", "merged_at": "2026-12-07T09:00:00Z",
                    "base": {"ref": "release/2026-12-07"}, "merge_commit_sha": sha2,
                }
            ] if s == sha2 else [],
            integration_branch="release/2026-12-08",
            verify_ancestor_release_base=verifier,
        )
        self.assertEqual(unverified, [])
        self.assertEqual([v["pr_number"] for v in verified], [10, 20])
        self.assertIn(("release/2026-12-07", sha1), calls)
        self.assertIn(("release/2026-12-07", sha2), calls)

    def test_selection_caches_ancestor_fetch_and_verifies_real_git_ancestry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            origin = root / "origin.git"
            work = root / "work"
            clone = root / "clone"
            _git(root, "init", "--bare", "-q", str(origin))
            _git(root, "clone", "-q", str(origin), str(work))
            _git(work, "config", "user.email", "t@example.invalid")
            _git(work, "config", "user.name", "Test")
            main_sha = _commit_file(work, "README.md", "init\n", "init")
            _git(work, "branch", "-M", "main")
            _git(work, "push", "-q", "origin", "main")

            # Historical branch release/2026-12-07 with two carried-over commits
            _git(work, "checkout", "-qb", "release/2026-12-07")
            c1 = _commit_file(work, "a.txt", "a\n", "feat: a (#11)")
            c2 = _commit_file(work, "b.txt", "b\n", "feat: b (#12)")
            _git(work, "push", "-q", "origin", "release/2026-12-07")

            # Today branch release/2026-12-08 branches off release/2026-12-07 and adds c3
            _git(work, "checkout", "-qb", "release/2026-12-08")
            c3 = _commit_file(work, "c.txt", "c\n", "feat: c (#13)")
            _git(work, "push", "-q", "origin", "release/2026-12-08")

            _git(root, "clone", "-q", str(origin), str(clone))
            _git(clone, "config", "user.email", "t@example.invalid")
            _git(clone, "config", "user.name", "Test")

            metas = {
                11: {
                    "number": 11, "state": "MERGED", "mergedAt": "2026-12-07T10:00:00Z",
                    "baseRefName": "release/2026-12-07", "headRefOid": c1,
                    "mergeCommit": {"oid": c1}, "comments": [], "title": "a", "createdAt": "2026-12-07T09:00:00Z",
                },
                12: {
                    "number": 12, "state": "MERGED", "mergedAt": "2026-12-07T11:00:00Z",
                    "baseRefName": "release/2026-12-07", "headRefOid": c2,
                    "mergeCommit": {"oid": c2}, "comments": [], "title": "b", "createdAt": "2026-12-07T10:00:00Z",
                },
                13: {
                    "number": 13, "state": "MERGED", "mergedAt": "2026-12-08T10:00:00Z",
                    "baseRefName": "release/2026-12-08", "headRefOid": c3,
                    "mergeCommit": {"oid": c3}, "comments": [], "title": "c", "createdAt": "2026-12-08T09:00:00Z",
                },
            }

            class FakeGH:
                def _git_remote(self, args, cwd=None):
                    return _git(Path(cwd), *args)

                def _run(self, cmd, cwd=None):
                    res = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True)
                    return res.stdout

                def get_pr_metadata_for_integration_audit(self, number):
                    return metas[number]

                def get_check_runs(self, _sha):
                    return []

            fetched_branches: list[str] = []

            def counting_fetch(fetch_refspec, verify_ref, branch):
                fetched_branches.append(branch)
                return fetch_release_branch(fetch_refspec, verify_ref, branch)

            ejected: list[dict] = []
            _head, prs = audit_and_replay_integration_branch(
                FakeGH(), "example/repo", str(clone), main_sha,
                "release/2026-12-08", "staging/test", [],
                timeout_per_pr=60, integration_sess_verifier=None, ejected=ejected,
                push_staging_fn=lambda: None,
                fetch_release_branch_fn=counting_fetch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                verify_review_evidence_fn=lambda *_a, **_kw: (True, "ok"),
            )
            self.assertEqual([p.number for p in prs], [11, 12, 13])
            # release/2026-12-07 must be fetched exactly once (cached across c1 & c2)
            self.assertEqual(fetched_branches.count("release/2026-12-07"), 1)

            # Negative: c3 falsely claiming baseRefName=release/2026-12-07 is NOT an ancestor -> Fail-Closed
            metas[13]["baseRefName"] = "release/2026-12-07"
            with self.assertRaises(RuntimeError) as ctx:
                audit_and_replay_integration_branch(
                    FakeGH(), "example/repo", str(clone), main_sha,
                    "release/2026-12-08", "staging/test", [],
                    timeout_per_pr=60, integration_sess_verifier=None, ejected=[],
                    push_staging_fn=lambda: None,
                    fetch_release_branch_fn=counting_fetch,
                    audit_integrated_commits_fn=audit_integrated_commits,
                    invoke_audit_fn=rt._invoke_audit_integrated_commits,
                    emit_diagnostics_fn=lambda *_a, **_kw: {},
                    initialize_staging_branch_fn=initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                    resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                    wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                    verify_review_evidence_fn=lambda *_a, **_kw: (True, "ok"),
                )
            self.assertIn("not an ancestor of release/2026-12-07", str(ctx.exception))


class Fix2DualEngineWorkerTests(unittest.TestCase):
    def test_gemini_and_opencode_workers_allowed_without_chatgpt_jobs_row(self) -> None:
        head = "a" * 40
        for worker_id in ("gemini-subagent-pr42", "opencode-sess_01.fix", "GEMINI-Coding-Agent-1"):
            with self.subTest(worker_id=worker_id), tempfile.TemporaryDirectory() as td:
                self.assertIsNotNone(NON_CHATGPT_WORKER_RE.fullmatch(worker_id))
                db, ev = _build_so_mcp_db(Path(td), head, worker=worker_id, insert_worker=False)
                verifier = make_sqlite_session_verifier(db, repo="example/repo")
                comment = f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(ev)} -->"
                ok, reason = verify_review_evidence(
                    [comment], head, session_verifier=verifier, pr_number=2847, repo="example/repo",
                )
                self.assertTrue(ok, reason)

    def test_invalid_worker_and_non_uuid_reviewer_rejected_fail_closed(self) -> None:
        head = "b" * 40
        with tempfile.TemporaryDirectory() as td:
            db, base_ev = _build_so_mcp_db(Path(td), head, insert_worker=False)
            verifier = make_sqlite_session_verifier(db, repo="example/repo")

            # UUID worker without so-mcp row must STILL fail
            ok, reason = verifier(base_ev, head)
            self.assertFalse(ok)
            self.assertIn("no succeeded execution record", reason)

            # Invalid non-UUID worker strings must fail
            for bad_worker in ("gemini-", "gemini-ab", "claude-worker-1", "worker", "gemini-abc\n", "opencode-a b"):
                with self.subTest(bad_worker=bad_worker):
                    ok, reason = verifier({**base_ev, "worker_session": bad_worker}, head)
                    self.assertFalse(ok)
                    self.assertIn("worker_session", reason)

            # Reviewers MUST remain strict UUIDs (gemini-/opencode- rejected for reviewers)
            ok, reason = verifier({**base_ev, "worker_session": "gemini-worker-1", "reviewer_1": "gemini-rev-1"}, head)
            self.assertFalse(ok)
            self.assertIn("reviewer_1", reason)
            self.assertIn("not a valid UUID", reason)

            # Duplicate reviewers still rejected
            ok, reason = verifier(
                {**base_ev, "worker_session": "gemini-worker-1", "reviewer_2": base_ev["reviewer_1"]}, head
            )
            self.assertFalse(ok)
            self.assertIn("distinct", reason)


class Fix3MergeHeadAndPointerEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        _git(self.root, "init", "-q")
        _git(self.root, "config", "user.email", "t@example.invalid")
        _git(self.root, "config", "user.name", "Test")
        self.base = _commit_file(self.root, "base.txt", "base\n", "base")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_tree_identical_merge_from_and_rebase_from_pointers(self) -> None:
        reviewed = _commit_file(self.root, "feat.txt", "reviewed\n", "reviewed")
        _git(self.root, "checkout", "--force", self.base)
        parent = _commit_file(self.root, "upstream.txt", "up\n", "upstream")
        _git(self.root, "checkout", "--force", parent)
        _git(self.root, "cherry-pick", reviewed)
        integrated = _git(self.root, "rev-parse", "HEAD")

        db, ev = _build_so_mcp_db(self.root, reviewed, worker="gemini-worker-01", insert_worker=False)
        verifier = make_sqlite_session_verifier(db, repo="example/repo")

        for ptr_key in ("tree_identical_merge_from", "tree_identical_rebase_from"):
            with self.subTest(ptr_key=ptr_key):
                pointer_ev = {**ev, "head_sha": "f" * 40, ptr_key: reviewed}
                marker = f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(pointer_ev)} -->"
                ok, reason, via = verify_rebased_review_evidence(
                    [{"body": marker}], "f" * 40, integrated,
                    review_verifier=rt.verify_review_evidence,
                    session_verifier=verifier,
                    pr_number=2847, repo="example/repo", repo_dir=str(self.root),
                )
                self.assertTrue(ok, reason)
                self.assertEqual(via, "rebase_tree_equivalence")

        # Negative: short (non-40-hex) pointer is ignored -> Fail-Closed
        bad_ptr_ev = {**ev, "head_sha": "f" * 40, "tree_identical_merge_from": reviewed[:12]}
        ok, _, _ = verify_rebased_review_evidence(
            [{"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(bad_ptr_ev)} -->"}],
            "f" * 40, integrated,
            review_verifier=rt.verify_review_evidence,
            session_verifier=verifier,
            pr_number=2847, repo="example/repo", repo_dir=str(self.root),
        )
        self.assertFalse(ok)

    def test_two_parent_sync_merge_reviewed_commit_matching_vs_tampered(self) -> None:
        # Feature commit on base
        feat = _commit_file(self.root, "feat.txt", "feature-v1\n", "feature")
        # Upstream advances to b1
        _git(self.root, "checkout", "--force", self.base)
        b1 = _commit_file(self.root, "up1.txt", "up1\n", "upstream 1")
        # Sync-merge b1 into feature -> 2-parent reviewed commit
        _git(self.root, "checkout", "--force", feat)
        _git(self.root, "merge", "--no-ff", "-m", "sync release", b1)
        reviewed_merge = _git(self.root, "rev-parse", "HEAD")
        parents = _git(self.root, "rev-list", "--parents", "-n", "1", reviewed_merge).split()
        self.assertEqual(len(parents), 3)  # commit + 2 parents

        # Upstream advances again to b2, then PR is squash-merged onto b2
        _git(self.root, "checkout", "--force", b1)
        b2 = _commit_file(self.root, "up2.txt", "up2\n", "upstream 2")
        _git(self.root, "checkout", "--force", b2)
        _git(self.root, "merge", "--squash", reviewed_merge)
        _git(self.root, "commit", "-qm", "squash feature (#2847)")
        integrated = _git(self.root, "rev-parse", "HEAD")

        db, ev = _build_so_mcp_db(self.root, reviewed_merge, worker="opencode-worker-01", insert_worker=False)
        verifier = make_sqlite_session_verifier(db, repo="example/repo")
        marker = f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(ev)} -->"

        # Matching tree -> PASS
        ok, reason, via = verify_rebased_review_evidence(
            [{"body": marker}], "f" * 40, integrated,
            review_verifier=rt.verify_review_evidence,
            session_verifier=verifier,
            pr_number=2847, repo="example/repo", repo_dir=str(self.root),
        )
        self.assertTrue(ok, reason)
        self.assertEqual(via, "rebase_tree_equivalence")

        # Tampered integrated commit (1-byte change after review) -> Fail-Closed
        tampered = _commit_file(self.root, "feat.txt", "feature-v1!\n", "tampered")
        ok, reason, _ = verify_rebased_review_evidence(
            [{"body": marker}], "f" * 40, tampered,
            review_verifier=rt.verify_review_evidence,
            session_verifier=verifier,
            pr_number=2847, repo="example/repo", repo_dir=str(self.root),
        )
        self.assertFalse(ok)
        self.assertIn("rebase tree mismatch", reason)

        # Multi-parent integrated commit MUST still be rejected
        ok, reason, _ = verify_rebased_review_evidence(
            [{"body": marker}], "f" * 40, reviewed_merge,
            review_verifier=rt.verify_review_evidence,
            session_verifier=verifier,
            pr_number=2847, repo="example/repo", repo_dir=str(self.root),
        )
        self.assertFalse(ok)
        self.assertIn("integrated commit is not a single-parent commit", reason)

    def test_valid_head_evidence_falls_through_on_moved_base_and_rejects_tamper(self) -> None:
        # PR head reviewed on self.base, then integration branch advances before squash-merge (PR #2963 pattern)
        head = _commit_file(self.root, "pr2963.txt", "reviewed-content\n", "pr head")
        _git(self.root, "checkout", "--force", self.base)
        moved_base = _commit_file(self.root, "other.txt", "moved-base\n", "advance integration")
        _git(self.root, "checkout", "--force", moved_base)
        _git(self.root, "cherry-pick", head)
        integrated = _git(self.root, "rev-parse", "HEAD")
        self.assertNotEqual(
            _git(self.root, "rev-parse", f"{head}^{{tree}}"),
            _git(self.root, "rev-parse", f"{integrated}^{{tree}}"),
        )

        db, ev = _build_so_mcp_db(self.root, head, worker="gemini-worker-2963", insert_worker=False)
        verifier = make_sqlite_session_verifier(db, repo="example/repo")
        marker = f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(ev)} -->"

        # (a) Positive: valid headRefOid evidence falls through to merge-tree equivalence and passes
        ok, reason, via = verify_rebased_review_evidence(
            [{"body": marker}], head, integrated,
            review_verifier=rt.verify_review_evidence,
            session_verifier=verifier,
            pr_number=2847, repo="example/repo", repo_dir=str(self.root),
        )
        self.assertTrue(ok, reason)
        self.assertEqual(via, "rebase_tree_equivalence")
        self.assertIn("verified_via=rebase_tree_equivalence", reason)

        # (b) Negative Fail-Closed: 1-byte tamper in integrated commit fails merge-tree after fallthrough
        tampered = _commit_file(self.root, "pr2963.txt", "reviewed-content!\n", "tampered squash")
        ok, reason, via = verify_rebased_review_evidence(
            [{"body": marker}], head, tampered,
            review_verifier=rt.verify_review_evidence,
            session_verifier=verifier,
            pr_number=2847, repo="example/repo", repo_dir=str(self.root),
        )
        self.assertFalse(ok)
        self.assertEqual(via, "")
        self.assertIn("rebase tree mismatch", reason)

        # (c) Uppercase 40-hex tree_identical_merge_from pointer is normalized and verified
        upper_ev = {**ev, "head_sha": "f" * 40, "tree_identical_merge_from": head.upper()}
        ok, reason, via = verify_rebased_review_evidence(
            [{"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(upper_ev)} -->"}],
            "f" * 40, integrated,
            review_verifier=rt.verify_review_evidence,
            session_verifier=verifier,
            pr_number=2847, repo="example/repo", repo_dir=str(self.root),
        )
        self.assertTrue(ok, reason)
        self.assertEqual(via, "rebase_tree_equivalence")



class Fix4BridgeMergeTests(unittest.TestCase):
    def _setup_bridge_repo(self, root: Path, *, mode: str = "clean"):
        origin, work, clone = root / "origin.git", root / "work", root / "clone"
        _git(root, "init", "--bare", "-q", str(origin))
        _git(root, "clone", "-q", str(origin), str(work))
        _git(work, "config", "user.email", "t@example.invalid"); _git(work, "config", "user.name", "Test")
        main_sha = _commit_file(work, "README.md", "init\n", "init")
        _git(work, "branch", "-M", "main")
        _git(work, "push", "-q", "origin", "main")
        _git(work, "checkout", "-qb", "release/2026-12-09")
        c1 = _commit_file(work, "a.txt", "a\n", "feat: a (#11)")
        c2 = _commit_file(work, "b.txt", "b\n", "feat: b (#12)")
        _git(work, "push", "-q", "origin", "release/2026-12-09")
        if mode in ("non_release", "octopus"):
            _git(work, "checkout", "-qb", "feature/rogue", main_sha)
            rogue = _commit_file(work, "r.txt", "r\n", "feat: rogue (#99)")
            _git(work, "push", "-q", "origin", "feature/rogue")
            _git(work, "checkout", "-qb", "release/2026-12-10", main_sha)
            if mode == "non_release":
                _git(work, "merge", "--no-ff", "-m", "bridge rogue", rogue)
            else:
                tree = _git(work, "rev-parse", f"{c2}^{{tree}}")
                octo = _git(work, "commit-tree", tree, "-p", main_sha, "-p", c2, "-p", rogue, "-m", "octopus bridge")
                _git(work, "reset", "--hard", octo)
            c3 = _git(work, "rev-parse", "HEAD")
        else:
            _git(work, "checkout", "-qb", "release/2026-12-10", main_sha)
            _git(work, "merge", "--no-ff", "-m", "chore: bridge release/2026-12-09", "release/2026-12-09")
            if mode == "tampered":
                (work / "stealth.txt").write_text("evil\n", encoding="utf-8")
                _git(work, "add", "stealth.txt")
                _git(work, "commit", "--amend", "--no-edit")
            c3 = _commit_file(work, "c.txt", "c\n", "feat: c (#13)")
        _git(work, "push", "-q", "origin", "release/2026-12-10")
        _git(root, "clone", "-q", str(origin), str(clone))
        _git(clone, "config", "user.email", "t@example.invalid"); _git(clone, "config", "user.name", "Test")
        meta = lambda n, b, s: {"number": n, "state": "MERGED", "mergedAt": "2026-12-09T10:00:00Z", "baseRefName": b, "headRefOid": s, "mergeCommit": {"oid": s}, "comments": [], "title": f"p{n}", "createdAt": "2026-12-09T09:00:00Z"}
        return clone, main_sha, c3, {11: meta(11, "release/2026-12-09", c1), 12: meta(12, "release/2026-12-09", c2), 13: meta(13, "release/2026-12-10", c3)}

    def _run_audit(self, clone: Path, main_sha: str, metas: dict, out_shas: dict, *, max_commits: int = 0):
        class FakeGH:
            def _git_remote(self, args, cwd=None): return _git(Path(cwd), *args)
            def _run(self, cmd, cwd=None): return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=True).stdout
            def get_pr_metadata_for_integration_audit(self, n): return metas[n]
            def get_check_runs(self, _sha): return []
        return audit_and_replay_integration_branch(
            FakeGH(), "example/repo", str(clone), main_sha, "release/2026-12-10", "staging/test", [],
            timeout_per_pr=60, integration_sess_verifier=None, ejected=[], push_staging_fn=lambda: None,
            fetch_release_branch_fn=fetch_release_branch, audit_integrated_commits_fn=audit_integrated_commits,
            invoke_audit_fn=rt._invoke_audit_integrated_commits, emit_diagnostics_fn=lambda *_a, **_kw: {},
            initialize_staging_branch_fn=initialize_staging_branch, eject_replay_failures_fn=lambda *_a, **_kw: None,
            resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None, wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            verify_review_evidence_fn=lambda *_a, **_kw: (True, "ok"), integrated_commit_shas_out=out_shas,
            max_commits=max_commits,
        )

    def test_zero_diff_bridge_merge_passes_audit_replay_and_linear_promotion(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clone, main_sha, c3, metas = self._setup_bridge_repo(Path(td), mode="clean")
            out_shas: dict[int, str] = {}
            staging_sha, prs = self._run_audit(clone, main_sha, metas, out_shas)
            self.assertEqual([p.number for p in prs], [11, 12, 13])
            self.assertEqual(_git(clone, "rev-list", "--merges", f"{main_sha}..{staging_sha}"), "")
            self.assertEqual(_git(clone, "rev-parse", f"{staging_sha}^{{tree}}"), _git(clone, "rev-parse", f"{c3}^{{tree}}"))
            cands = [PromotionCandidate(sha=out_shas[p.number], pr_number=p.number, head_sha=p.head_sha, is_open_pr=False) for p in prs]
            promo_sha, accepted, ejected = isolate_and_build_promotion_head(
                cands, base_sha=main_sha, staging_branch="staging/promo", repo_dir=str(clone), verify_candidate_ci=lambda *_a: (True, []),
            )
            self.assertEqual(([c.pr_number for c in accepted], ejected), ([11, 12, 13], []))
            self.assertEqual(_git(clone, "rev-list", "--merges", f"{main_sha}..{promo_sha}"), "")
            self.assertEqual(_git(clone, "rev-parse", f"{promo_sha}^{{tree}}"), _git(clone, "rev-parse", f"{c3}^{{tree}}"))

    def test_invalid_bridge_merges_fail_closed(self) -> None:
        for mode in ("tampered", "non_release", "octopus"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                clone, main_sha, _c3, metas = self._setup_bridge_repo(Path(td), mode=mode)
                with self.assertRaises(RuntimeError) as ctx:
                    self._run_audit(clone, main_sha, metas, {})
                self.assertIn("Fail-Closed integration-branch evidence audit failed", str(ctx.exception))

    def test_max_commits_truncation_skips_verified_bridge_in_tail_and_rejects_tampered(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            clone, main_sha, _c3, metas = self._setup_bridge_repo(Path(td), mode="clean")
            out_shas: dict[int, str] = {}
            staging_sha, prs = self._run_audit(clone, main_sha, metas, out_shas, max_commits=2)
            self.assertEqual([p.number for p in prs], [11, 12])
            self.assertEqual(_git(clone, "rev-list", "--merges", f"{main_sha}..{staging_sha}"), "")

        with tempfile.TemporaryDirectory() as td:
            clone, main_sha, _c3, metas = self._setup_bridge_repo(Path(td), mode="tampered")
            # Insert a valid PR commit before the tampered merge so tampered merge sits in the max_commits=1 tail
            work = Path(td) / "work"
            _git(work, "checkout", "-qB", "release/2026-12-10", main_sha)
            c0 = _commit_file(work, "pre.txt", "pre\n", "feat: pre (#10)")
            _git(work, "merge", "--no-ff", "-m", "chore: bridge release/2026-12-09", "release/2026-12-09")
            (work / "stealth.txt").write_text("evil\n", encoding="utf-8")
            _git(work, "add", "stealth.txt")
            _git(work, "commit", "--amend", "--no-edit")
            tampered_sha = _git(work, "rev-parse", "HEAD")
            _git(work, "push", "-q", "--force", "origin", "release/2026-12-10")
            clone2 = Path(td) / "clone2"
            _git(Path(td), "clone", "-q", str(Path(td) / "origin.git"), str(clone2))
            _git(clone2, "config", "user.email", "t@example.invalid")
            _git(clone2, "config", "user.name", "Test")
            clone = clone2
            metas[10] = {
                "number": 10, "state": "MERGED", "mergedAt": "2026-12-10T09:00:00Z",
                "baseRefName": "release/2026-12-10", "headRefOid": c0,
                "mergeCommit": {"oid": c0}, "comments": [], "title": "p10", "createdAt": "2026-12-10T08:00:00Z",
            }
            with self.assertRaises(RuntimeError) as ctx:
                self._run_audit(clone, main_sha, metas, {}, max_commits=1)
            self.assertIn(f"cannot resolve PR metadata for tail commit {tampered_sha[:12]}", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()

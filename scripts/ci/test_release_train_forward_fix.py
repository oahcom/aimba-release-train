"""Unit and integration tests for Fail-Closed Forward-Fix Superseding Bundles."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.release_train_evidence import (
    make_sqlite_session_verifier,
    parse_strict_final_verdict,
    verify_review_evidence,
)
from scripts.ci.release_train_forward_fix import (
    AtomicBundleBlockedError,
    chunk_atomic_units,
    enforce_atomic_max_commits_prefix,
    fetch_tail_commit_comments,
    expand_rejected_prs_for_atomic_bundles,
    group_atomic_candidate_units,
    parse_supersedes_commits,
)
from scripts.ci.release_train_integration import (
    audit_integrated_commits,
    eject_replay_failures,
    fetch_release_branch,
    initialize_staging_branch,
)
from scripts.ci.release_train_promotion_split import (
    PromotionCandidate,
    isolate_and_build_promotion_head,
    verify_candidate_evidence,
)
from scripts.ci.release_train_selection import audit_and_replay_integration_branch


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, text=True, capture_output=True)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


def _commit(cwd: Path, filename: str, content: str, message: str) -> str:
    (cwd / filename).write_text(content, encoding="utf-8")
    _git(cwd, "add", filename)
    _git(cwd, "commit", "-m", message)
    return _git(cwd, "rev-parse", "HEAD")


def _marker_comment(payload: Dict[str, Any]) -> str:
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {json.dumps(payload, ensure_ascii=False)} -->"


def _create_so_mcp_db(
    db_path: Path,
    *,
    worker: str,
    rev1: str,
    rev2: str,
    r1_prompt: str,
    r2_prompt: str,
    r1_reply: str,
    r2_reply: str,
) -> Tuple[str, str]:
    archive_dir = db_path.parent / "archives"
    archive_dir.mkdir(parents=True, exist_ok=True)
    r1_file = archive_dir / f"{rev1}.txt"
    r2_file = archive_dir / f"{rev2}.txt"
    r1_file.write_text(r1_reply, encoding="utf-8")
    r2_file.write_text(r2_reply, encoding="utf-8")
    r1_sha = hashlib.sha256(r1_reply.encode("utf-8")).hexdigest()
    r2_sha = hashlib.sha256(r2_reply.encode("utf-8")).hexdigest()

    con = sqlite3.connect(str(db_path))
    try:
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "conversation_id TEXT, operation TEXT, status TEXT, arguments_json TEXT, result_json TEXT)"
        )
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', '{}', '{}')",
            (worker,),
        )
        for sid, prompt, r_sha, a_path in (
            (rev1, r1_prompt, r1_sha, str(r1_file)),
            (rev2, r2_prompt, r2_sha, str(r2_file)),
        ):
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.create', 'succeeded', '{}', '{}')",
                (sid,),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, 'session.send', 'succeeded', ?, ?)",
                (
                    sid,
                    json.dumps({"prompt": prompt}),
                    json.dumps({"reply_state": "captured", "receipt_durable": True, "reply_sha256": r_sha, "archive_path": a_path}),
                ),
            )
        con.commit()
    finally:
        con.close()
    return r1_sha, r2_sha


class ForwardFixSchemaAndVerdictTest(unittest.TestCase):
    def test_parse_supersedes_commits_valid_and_fail_closed_cases(self) -> None:
        sha1 = "A" * 40
        sha2 = "b" * 40
        self.assertEqual(parse_supersedes_commits(None), (None, None))
        self.assertEqual(parse_supersedes_commits([sha1, sha2]), (("a" * 40, "b" * 40), None))

        for bad in ([], "a" * 40, {}, ["deadbeef"], ["z" * 40], [sha1, sha1.lower()], [123]):
            parsed, err = parse_supersedes_commits(bad)
            self.assertIsNone(parsed)
            self.assertIsNotNone(err, f"Expected error for {bad!r}")

        parsed_self, err_self = parse_supersedes_commits([sha1], self_sha=sha1.lower())
        self.assertIsNone(parsed_self)
        self.assertIn("self commit", err_self or "")

    def test_parse_strict_final_verdict_preserves_fail_closed_on_parenthetical_suffix(self) -> None:
        ok, _ = parse_strict_final_verdict("All 6 dimensions verified.\nVERDICT: APPROVE (0 P0 / 0 P1)\n")
        self.assertFalse(ok)
        ok_clean, _ = parse_strict_final_verdict("All 6 dimensions verified.\nVERDICT: APPROVE\n")
        self.assertTrue(ok_clean)


class ForwardFixSqliteProvenanceTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="amba-ff-sql-")
        self.db_path = Path(self.temp.name) / "work-items.sqlite3"
        self.c_old = "1" * 40
        self.c_fix = "2" * 40
        self.worker = "11111111-1111-4111-8111-111111111111"
        self.rev1 = "22222222-2222-4222-8222-222222222222"
        self.rev2 = "33333333-3333-4333-8333-333333333333"
        self.repo = "oahcom/AiMemoryBrainArchitecture"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _evidence_comment(self, r1_sha: str, r2_sha: str) -> str:
        return _marker_comment({
            "head_sha": self.c_fix,
            "worker_session": self.worker,
            "reviewer_1": self.rev1,
            "reviewer_2": self.rev2,
            "verdict": "APPROVE_2X",
            "reviewer_1_reply_sha256": r1_sha,
            "reviewer_2_reply_sha256": r2_sha,
            "supersedes_commits": [self.c_old],
        })

    def test_joint_2x_approve_binding_both_shas_passes(self) -> None:
        prompt = f"Review {self.repo} PR #3139 forward-fix {self.c_fix} superseding {self.c_old}."
        r1_sha, r2_sha = _create_so_mcp_db(
            self.db_path,
            worker=self.worker,
            rev1=self.rev1,
            rev2=self.rev2,
            r1_prompt=prompt,
            r2_prompt=prompt + " (independent)",
            r1_reply="Reviewer 1 joint net-change audit.\nFinal Verdict: APPROVE\n",
            r2_reply="Reviewer 2 joint net-change audit.\nFinal Verdict: APPROVE\n",
        )
        verifier = make_sqlite_session_verifier(self.db_path, repo=self.repo)
        ok, reason = verify_review_evidence(
            [self._evidence_comment(r1_sha, r2_sha)],
            self.c_fix,
            session_verifier=verifier,
            pr_number=3139,
            repo=self.repo,
        )
        self.assertTrue(ok, reason)

    def test_missing_c_old_sha_in_one_reviewer_prompt_fails_closed(self) -> None:
        p1 = f"Review {self.repo} PR #3139 forward-fix {self.c_fix} superseding {self.c_old}."
        p2 = f"Review {self.repo} PR #3139 commit {self.c_fix} only."  # missing c_old!
        r1_sha, r2_sha = _create_so_mcp_db(
            self.db_path,
            worker=self.worker,
            rev1=self.rev1,
            rev2=self.rev2,
            r1_prompt=p1,
            r2_prompt=p2,
            r1_reply="Reviewer 1 ok.\nFinal Verdict: APPROVE\n",
            r2_reply="Reviewer 2 ok.\nFinal Verdict: APPROVE\n",
        )
        verifier = make_sqlite_session_verifier(self.db_path, repo=self.repo)
        ok, reason = verify_review_evidence(
            [self._evidence_comment(r1_sha, r2_sha)],
            self.c_fix,
            session_verifier=verifier,
            pr_number=3139,
            repo=self.repo,
        )
        self.assertFalse(ok)
        self.assertIn("not bound to superseded commit", reason)

    def test_non_approve_verdict_on_forward_fix_fails_closed(self) -> None:
        prompt = f"Review {self.repo} PR #3139 forward-fix {self.c_fix} superseding {self.c_old}."
        r1_sha, r2_sha = _create_so_mcp_db(
            self.db_path,
            worker=self.worker,
            rev1=self.rev1,
            rev2=self.rev2,
            r1_prompt=prompt,
            r2_prompt=prompt + " (r2)",
            r1_reply="Reviewer 1 ok.\nFinal Verdict: APPROVE\n",
            r2_reply="Reviewer 2 found P1.\nFinal Verdict: REJECT\n",
        )
        verifier = make_sqlite_session_verifier(self.db_path, repo=self.repo)
        ok, reason = verify_review_evidence(
            [self._evidence_comment(r1_sha, r2_sha)],
            self.c_fix,
            session_verifier=verifier,
            pr_number=3139,
            repo=self.repo,
        )
        self.assertFalse(ok)
        self.assertIn("strict verdict check failed", reason)


class ForwardFixTopologyAndAtomicityTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="amba-ff-git-")
        self.root = Path(self.temp.name)
        self.bare = self.root / "origin.git"
        self.work = self.root / "work"
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        _git(self.work, "config", "user.name", "AMBA Test")
        _git(self.work, "config", "user.email", "amba-test@example.invalid")
        self.main_sha = _commit(self.work, "base.txt", "base\n", "base commit")
        _git(self.work, "remote", "add", "origin", str(self.bare))
        _git(self.work, "push", "origin", "main")

        self.today = "release/2026-12-10"
        _git(self.work, "checkout", "-b", self.today)
        self.c0 = _commit(self.work, "c0.txt", "c0\n", "feat: clean (#3060)")
        self.c_old = _commit(self.work, "bug.txt", "buggy\n", "feat: buggy (#3066)")
        self.c_fix = _commit(self.work, "bug.txt", "fixed\n", "fix: forward-fix (#3139)")
        _git(self.work, "push", "origin", self.today)

        # Diverged side branch commit (not an ancestor of c_fix, and not on release branch)
        _git(self.work, "checkout", "-b", "side-branch", self.main_sha)
        self.c_side = _commit(self.work, "side.txt", "side\n", "feat: side (#3999)")
        _git(self.work, "checkout", "main")

        self.worker = "11111111-1111-4111-8111-111111111111"
        self.rev1 = "22222222-2222-4222-8222-222222222222"
        self.rev2 = "33333333-3333-4333-8333-333333333333"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _pr_meta(self, number: int, sha: str, comments: Sequence[str], base: str = "") -> Dict[str, Any]:
        return {
            "number": number,
            "title": f"PR #{number}",
            "state": "MERGED",
            "mergedAt": "2026-12-10T01:00:00Z",
            "baseRefName": base or self.today,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "createdAt": "2026-12-10T01:00:00Z",
            "labels": [],
            "comments": [{"body": c} for c in comments],
            "statusCheckRollup": [],
        }

    def _good_marker(self, head_sha: str, supersedes: Sequence[str] | None = None) -> str:
        payload: Dict[str, Any] = {
            "head_sha": head_sha,
            "worker_session": self.worker,
            "reviewer_1": self.rev1,
            "reviewer_2": self.rev2,
            "verdict": "APPROVE_2X",
        }
        if supersedes is not None:
            payload["supersedes_commits"] = list(supersedes)
        return _marker_comment(payload)

    def _ok_session_verifier(self, _ev: Dict[str, Any], _head: str) -> Tuple[bool, str]:
        return True, "ok"

    def test_audit_integrated_commits_promotes_superseded_c_old_in_order(self) -> None:
        metas = {
            3060: self._pr_meta(3060, self.c0, [self._good_marker(self.c0)]),
            3066: self._pr_meta(3066, self.c_old, []),  # missing own evidence
            3139: self._pr_meta(3139, self.c_fix, [self._good_marker(self.c_fix, [self.c_old])]),
        }
        commits = [
            {"sha": self.c0, "subject": "feat: clean (#3060)"},
            {"sha": self.c_old, "subject": "feat: buggy (#3066)"},
            {"sha": self.c_fix, "subject": "fix: forward-fix (#3139)"},
        ]

        def verify_ev(meta: Dict[str, Any]) -> Tuple[bool, str]:
            bodies = [c["body"] for c in meta.get("comments") or []]
            return verify_review_evidence(bodies, meta["headRefOid"], session_verifier=self._ok_session_verifier)

        verified, unverified = audit_integrated_commits(
            commits,
            lambda n: metas[n],
            verify_ev,
            repo_dir=str(self.work),
            integration_branch=self.today,
        )
        self.assertEqual(unverified, [])
        self.assertEqual([r["pr_number"] for r in verified], [3060, 3066, 3139])
        self.assertEqual(verified[1]["verified_via"], "superseded_by_forward_fix")
        self.assertEqual(verified[1]["superseded_by_commit"], self.c_fix)
        self.assertEqual(verified[1]["superseded_by_pr"], 3139)

    def test_audit_rejects_non_ancestor_and_cross_branch_and_spoofed_marker(self) -> None:
        # 1) Non-ancestor: c_side is not an ancestor of c_fix
        metas = {
            3999: self._pr_meta(3999, self.c_side, []),
            3139: self._pr_meta(3139, self.c_fix, [self._good_marker(self.c_fix, [self.c_side])]),
        }
        commits = [
            {"sha": self.c_side, "subject": "feat: side (#3999)"},
            {"sha": self.c_fix, "subject": "fix: forward-fix (#3139)"},
        ]
        verified, unverified = audit_integrated_commits(
            commits,
            lambda n: metas[n],
            lambda m: verify_review_evidence([c["body"] for c in m.get("comments") or []], m["headRefOid"], session_verifier=self._ok_session_verifier),
            repo_dir=str(self.work),
            integration_branch=self.today,
        )
        self.assertEqual([r["pr_number"] for r in verified], [3139])
        self.assertEqual([r["pr_number"] for r in unverified], [3999])

        # 2) Missing c_fix in current batch (truncated / not in main..release) -> Fail-Closed
        metas_trunc = {3066: self._pr_meta(3066, self.c_old, [])}
        v2, u2 = audit_integrated_commits(
            [{"sha": self.c_old, "subject": "feat: buggy (#3066)"}],
            lambda n: metas_trunc[n],
            lambda m: verify_review_evidence([c["body"] for c in m.get("comments") or []], m["headRefOid"], session_verifier=self._ok_session_verifier),
            repo_dir=str(self.work),
            integration_branch=self.today,
        )
        self.assertEqual(v2, [])
        self.assertEqual([r["pr_number"] for r in u2], [3066])

        # 3) Spoofed marker: older unverified marker has supersedes_commits, newer verified marker does NOT
        spoofed = _marker_comment({
            "head_sha": self.c_fix,
            "worker_session": self.worker,
            "reviewer_1": self.rev1,
            "reviewer_2": self.rev2,
            "verdict": "REJECT",
            "supersedes_commits": [self.c_old],
        })
        legit_no_sup = self._good_marker(self.c_fix)
        metas_spoof = {
            3066: self._pr_meta(3066, self.c_old, []),
            3139: self._pr_meta(3139, self.c_fix, [spoofed, legit_no_sup]),
        }
        v3, u3 = audit_integrated_commits(
            [
                {"sha": self.c_old, "subject": "feat: buggy (#3066)"},
                {"sha": self.c_fix, "subject": "fix: forward-fix (#3139)"},
            ],
            lambda n: metas_spoof[n],
            lambda m: verify_review_evidence([c["body"] for c in m.get("comments") or []], m["headRefOid"], session_verifier=self._ok_session_verifier),
            repo_dir=str(self.work),
            integration_branch=self.today,
        )
        self.assertEqual([r["pr_number"] for r in v3], [3139])
        self.assertEqual([r["pr_number"] for r in u3], [3066])

    def test_max_commits_never_splits_atomic_bundle(self) -> None:
        comments_by_sha = {
            self.c0: [self._good_marker(self.c0)],
            self.c_old: [],
            self.c_fix: [self._good_marker(self.c_fix, [self.c_old])],
        }
        # [c0, c_old, c_fix] with max_commits=2 shrinks cleanly to [c0]
        selected = enforce_atomic_max_commits_prefix(
            [self.c0, self.c_old, self.c_fix],
            2,
            repo_dir=str(self.work),
            fetch_commit_comments=lambda sha: comments_by_sha.get(sha, []),
        )
        self.assertEqual(selected, [self.c0])

        # [c_old, c_fix] with max_commits=1 auto-expands to the full atomic bundle within default hard cap
        expanded = enforce_atomic_max_commits_prefix(
            [self.c_old, self.c_fix],
            1,
            repo_dir=str(self.work),
            fetch_commit_comments=lambda sha: comments_by_sha.get(sha, []),
        )
        self.assertEqual(expanded, [self.c_old, self.c_fix])

        # When the minimal atomic bundle exceeds atomic_bundle_max_commits -> Fail-Closed AtomicBundleBlockedError
        with self.assertRaises(AtomicBundleBlockedError) as ctx:
            enforce_atomic_max_commits_prefix(
                [self.c_old, self.c_fix],
                1,
                repo_dir=str(self.work),
                fetch_commit_comments=lambda sha: comments_by_sha.get(sha, []),
                atomic_bundle_max_commits=1,
            )
        self.assertEqual(ctx.exception.bundle_size, 2)
        self.assertEqual(ctx.exception.hard_cap, 1)
        self.assertIn("exceeding hard cap 1", str(ctx.exception))

    def test_promotion_split_evidence_chunking_bisect_and_owner_reject_atomicity(self) -> None:
        cand0 = PromotionCandidate(sha=self.c0, pr_number=3060, head_sha=self.c0, comments=[self._good_marker(self.c0)], is_open_pr=False)
        cand_old = PromotionCandidate(sha=self.c_old, pr_number=3066, head_sha=self.c_old, comments=[], is_open_pr=False)
        cand_fix = PromotionCandidate(
            sha=self.c_fix, pr_number=3139, head_sha=self.c_fix,
            comments=[self._good_marker(self.c_fix, [self.c_old])], is_open_pr=False,
        )

        # 1) verify_candidate_evidence resolves C_old via C_fix (requires session_verifier)
        verified, failures = verify_candidate_evidence(
            [cand0, cand_old, cand_fix],
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            review_verifier=verify_review_evidence,
            session_verifier=self._ok_session_verifier,
        )
        self.assertEqual(failures, [])
        self.assertEqual([c.pr_number for c in verified], [3060, 3066, 3139])

        # 2) Atomic grouping + chunking with batch_size=2 never splits [cand_old, cand_fix]
        units = group_atomic_candidate_units([cand0, cand_old, cand_fix], repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[3060], [3066, 3139]])
        chunks = chunk_atomic_units(units, batch_size=2)
        self.assertEqual(len(chunks), 2)
        self.assertEqual([[c.pr_number for c in u] for u in chunks[0]], [[3060]])
        self.assertEqual([[c.pr_number for c in u] for u in chunks[1]], [[3066, 3139]])

        # 3) bisect_batch inside isolate_and_build_promotion_head NEVER tests cand_old alone
        tested_subsets: List[Tuple[int, ...]] = []

        def fake_ci(_sha: str, subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
            prs = tuple(c.pr_number for c in subset)
            tested_subsets.append(prs)
            # Fail the bundle [3066, 3139], pass 3060 alone (and would pass 3066 alone if ever split!)
            if 3139 in prs:
                return False, ["bundle CI failure"]
            return True, []

        _head, accepted, ejected = isolate_and_build_promotion_head(
            [cand0, cand_old, cand_fix],
            base_sha=self.main_sha,
            staging_branch="release-staging/test-ff-atomic",
            repo_dir=str(self.work),
            verify_candidate_ci=fake_ci,
            batch_size=2,
        )
        self.assertNotIn((3066,), tested_subsets)
        self.assertEqual([c.pr_number for c in accepted], [3060])
        self.assertEqual([f.pr_number for f in ejected], [3066, 3139])

        # 4) Owner A-I reject of ONLY #3139 (C_fix) expands to eject #3066 (C_old) too
        expanded = expand_rejected_prs_for_atomic_bundles(
            [3139], [cand0, cand_old, cand_fix], repo_dir=str(self.work)
        )
        self.assertEqual(expanded, [3066, 3139])

        # 5) Open PR (is_open_pr=True) is NOT in main..release and MUST NOT supersede integrated C_old
        open_fix = PromotionCandidate(
            sha=self.c_fix, pr_number=3140, head_sha=self.c_fix,
            comments=[self._good_marker(self.c_fix, [self.c_old])], is_open_pr=True,
        )
        v_open, f_open = verify_candidate_evidence(
            [cand_old, open_fix],
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            review_verifier=verify_review_evidence,
            session_verifier=self._ok_session_verifier,
        )
        self.assertEqual([c.pr_number for c in v_open], [3140])
        self.assertEqual([f.pr_number for f in f_open], [3066])

        # 6) Omitting session_verifier MUST fail closed on supersedes_commits (cannot authorize supersession)
        ok_no_sv, reason_no_sv = verify_review_evidence(
            [self._good_marker(self.c_fix, [self.c_old])],
            self.c_fix,
            session_verifier=None,
        )
        self.assertFalse(ok_no_sv)
        self.assertIn("session_verifier", reason_no_sv)
        v_no_sv, f_no_sv = verify_candidate_evidence(
            [cand_old, cand_fix],
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_dir=str(self.work),
            review_verifier=verify_review_evidence,
            session_verifier=None,
        )
        self.assertEqual(v_no_sv, [])
        self.assertEqual([f.pr_number for f in f_no_sv], [3066, 3139])

        # 7) If C_fix fails commit resolution in isolate_and_build_promotion_head, C_old MUST be ejected too
        from scripts.ci import release_train_promotion_split as rtps

        orig_resolve = rtps._resolve_candidate_commit_shas

        def fail_c_fix_resolve(repo_dir: str, cand: PromotionCandidate, base_sha: str, **kw: Any) -> Tuple[List[str], Any]:
            if cand.pr_number == 3139:
                return [], "simulated resolution failure on C_fix"
            return orig_resolve(repo_dir, cand, base_sha, **kw)

        with mock.patch.object(rtps, "_resolve_candidate_commit_shas", side_effect=fail_c_fix_resolve):
            _head2, accepted2, ejected2 = isolate_and_build_promotion_head(
                [cand0, cand_old, cand_fix],
                base_sha=self.main_sha,
                staging_branch="release-staging/test-ff-resolve-fail",
                repo_dir=str(self.work),
                verify_candidate_ci=lambda _sha, _sub: (True, []),
                batch_size=4,
            )
        self.assertEqual([c.pr_number for c in accepted2], [3060])
        self.assertEqual([f.pr_number for f in ejected2], [3066, 3139])
        self.assertIn("atomic_bundle_aborted", ejected2[0].reason)



    def test_fetch_tail_commit_comments_fail_closed_and_fallback(self) -> None:
        from scripts.ci.release_train_integration import extract_pr_numbers_from_commits

        # 1) Transient GitHub error on primary + reverse lookup fails closed
        with self.assertRaises(RuntimeError) as ctx1:
            fetch_tail_commit_comments(
                self.c_fix,
                get_subject=lambda _s: "fix: forward-fix (#3139)",
                extract_pr_numbers=extract_pr_numbers_from_commits,
                get_pr_metadata=lambda _n: (_ for _ in ()).throw(RuntimeError("gh 502")),
                resolve_pr_number=lambda _s: 3139,
            )
        self.assertIn("Fail-Closed", str(ctx1.exception))

        # 2) Mismatched mergeCommit.oid fails closed (cannot silently return empty comments)
        wrong_meta = self._pr_meta(3139, self.c0, [])
        with self.assertRaises(RuntimeError) as ctx2:
            fetch_tail_commit_comments(
                self.c_fix,
                get_subject=lambda _s: "fix: forward-fix (#3139)",
                extract_pr_numbers=extract_pr_numbers_from_commits,
                get_pr_metadata=lambda _n: wrong_meta,
                resolve_pr_number=lambda _s: 3139,
            )
        self.assertIn("metadata mismatch", str(ctx2.exception))

        # 3) Unresolved reverse lookup fails closed
        with self.assertRaises(RuntimeError) as ctx3:
            fetch_tail_commit_comments(
                self.c_fix,
                get_subject=lambda _s: "fix: forward-fix without suffix",
                extract_pr_numbers=extract_pr_numbers_from_commits,
                get_pr_metadata=lambda _n: self._pr_meta(3139, self.c_fix, []),
                resolve_pr_number=lambda _s: None,
            )
        self.assertIn("cannot resolve PR metadata", str(ctx3.exception))

        # 4) Issue suffix (#999) falls back cleanly to authoritative reverse lookup (#3139)
        fix_marker = self._good_marker(self.c_fix, [self.c_old])
        metas = {3139: self._pr_meta(3139, self.c_fix, [fix_marker])}
        comments = fetch_tail_commit_comments(
            self.c_fix,
            get_subject=lambda _s: "fix: resolve issue (#999)",
            extract_pr_numbers=extract_pr_numbers_from_commits,
            get_pr_metadata=lambda n: metas[n],
            resolve_pr_number=lambda _s: 3139,
        )
        self.assertEqual(len(comments), 1)
        self.assertIn(self.c_old, comments[0]["body"])

        # 5) Missing or null comments field on matching mergeCommit MUST fail closed
        for bad_meta in (
            {k: v for k, v in self._pr_meta(3139, self.c_fix, []).items() if k != "comments"},
            {**self._pr_meta(3139, self.c_fix, []), "comments": None},
        ):
            with self.assertRaises(RuntimeError) as ctx_mc:
                enforce_atomic_max_commits_prefix(
                    [self.c_old, self.c_fix],
                    1,
                    repo_dir=str(self.work),
                    fetch_commit_comments=lambda s, m=bad_meta: fetch_tail_commit_comments(
                        s,
                        get_subject=lambda _x: "fix: forward-fix (#3139)",
                        extract_pr_numbers=extract_pr_numbers_from_commits,
                        get_pr_metadata=lambda _n, _m=m: _m,
                        resolve_pr_number=lambda _x: 3139,
                    ),
                )
            self.assertIn("missing comments metadata", str(ctx_mc.exception))


    def test_supersedes_prompt_requires_integration_c_fix_when_distinct_from_head(self) -> None:
        c_old = "a" * 40
        pr_head = "d" * 40
        c_fix = "b" * 40
        w = "11111111-1111-4111-8111-111111111111"
        r1 = "22222222-2222-4222-8222-222222222222"
        r2 = "33333333-3333-4333-8333-333333333333"
        reply1 = "Reviewer-1 audit: 0 P0 / 0 P1.\nFinal Verdict: APPROVE"
        reply2 = "Reviewer-2 audit: 0 P0 / 0 P1.\nFinal Verdict: APPROVE"
        with tempfile.TemporaryDirectory() as td:
            # Case 1: Prompts bind pr_head and c_old, but omit integration merge commit c_fix -> Fail-Closed
            db_missing = Path(td) / "missing_cfix.sqlite3"
            r1_sha, r2_sha = _create_so_mcp_db(
                db_missing,
                worker=w, rev1=r1, rev2=r2,
                r1_prompt=f"Review PR #3139 in oahcom/AiMemoryBrainArchitecture head {pr_head} superseding {c_old}",
                r2_prompt=f"Audit PR #3139 in oahcom/AiMemoryBrainArchitecture head {pr_head} superseding {c_old}",
                r1_reply=reply1, r2_reply=reply2,
            )
            comment = _marker_comment({
                "head_sha": pr_head,
                "worker_session": w,
                "reviewer_1": r1,
                "reviewer_2": r2,
                "verdict": "APPROVE_2X",
                "reviewer_1_reply_sha256": r1_sha,
                "reviewer_2_reply_sha256": r2_sha,
                "supersedes_commits": [c_old],
            })
            ok, reason = verify_review_evidence(
                [comment],
                pr_head,
                session_verifier=make_sqlite_session_verifier(db_missing, repo="oahcom/AiMemoryBrainArchitecture"),
                pr_number=3139,
                repo="oahcom/AiMemoryBrainArchitecture",
                integration_commit_sha=c_fix,
            )
            self.assertFalse(ok)
            self.assertIn(c_fix[:12], reason)

            # Case 2: Prompts bind pr_head, c_old, AND integration merge commit c_fix -> PASS
            db_ok = Path(td) / "with_cfix.sqlite3"
            r1_sha2, r2_sha2 = _create_so_mcp_db(
                db_ok,
                worker=w, rev1=r1, rev2=r2,
                r1_prompt=f"Review PR #3139 in oahcom/AiMemoryBrainArchitecture head {pr_head} merge {c_fix} superseding {c_old}",
                r2_prompt=f"Audit PR #3139 in oahcom/AiMemoryBrainArchitecture head {pr_head} merge {c_fix} superseding {c_old}",
                r1_reply=reply1, r2_reply=reply2,
            )
            comment_ok = _marker_comment({
                "head_sha": pr_head,
                "worker_session": w,
                "reviewer_1": r1,
                "reviewer_2": r2,
                "verdict": "APPROVE_2X",
                "reviewer_1_reply_sha256": r1_sha2,
                "reviewer_2_reply_sha256": r2_sha2,
                "supersedes_commits": [c_old],
            })
            ok2, reason2 = verify_review_evidence(
                [comment_ok],
                pr_head,
                session_verifier=make_sqlite_session_verifier(db_ok, repo="oahcom/AiMemoryBrainArchitecture"),
                pr_number=3139,
                repo="oahcom/AiMemoryBrainArchitecture",
                integration_commit_sha=c_fix,
            )
            self.assertTrue(ok2, reason2)

    def test_fetch_tail_commit_comments_skips_verified_zero_diff_bridge_and_rejects_forged(self) -> None:
        from scripts.ci.release_train_integration import _zero_diff_bridge_release_parent, extract_pr_numbers_from_commits

        def _commit_file(repo_path: Path, name: str, content: str, msg: str) -> str:
            (repo_path / name).write_text(content, encoding="utf-8")
            _git(repo_path, "add", name)
            _git(repo_path, "commit", "-q", "-m", msg)
            return _git(repo_path, "rev-parse", "HEAD")

        def _mk_bridge_repo(root: Path, *, tampered: bool) -> tuple[Path, str, list[str], str]:
            origin, work = root / "origin.git", root / "work"
            _git(root, "init", "--bare", "-q", str(origin))
            _git(root, "clone", "-q", str(origin), str(work))
            _git(work, "config", "user.email", "t@example.invalid")
            _git(work, "config", "user.name", "Test")
            main_sha = _commit_file(work, "README.md", "init\n", "init")
            _git(work, "branch", "-M", "main")
            _git(work, "push", "-q", "origin", "main")
            _git(work, "checkout", "-qb", "release/2026-12-09")
            c1 = _commit_file(work, "a.txt", "a\n", "feat: a (#11)")
            c2 = _commit_file(work, "b.txt", "b\n", "feat: b (#12)")
            _git(work, "push", "-q", "origin", "release/2026-12-09")
            _git(work, "checkout", "-qb", "release/2026-12-10", main_sha)
            _git(
                work,
                "merge",
                "--no-ff",
                "-m",
                "chore(release): merge release/2026-12-09 into release/2026-12-10",
                "release/2026-12-09",
            )
            if tampered:
                (work / "stealth.txt").write_text("tampered\n", encoding="utf-8")
                _git(work, "add", "stealth.txt")
                _git(work, "commit", "--amend", "--no-edit")
            bridge_sha = _git(work, "rev-parse", "HEAD")
            c3 = _commit_file(work, "c.txt", "c\n", "feat: c (#13)")
            _git(work, "push", "-q", "origin", "release/2026-12-10")
            _git(work, "fetch", "origin", "release/2026-12-09", "release/2026-12-10")
            return work, main_sha, [c1, c2, bridge_sha, c3], bridge_sha

        def _make_bridge_predicate(work: Path, main_sha: str):
            def _verify_anc(base_branch: str, commit_sha: str) -> tuple[bool, str]:
                rc = subprocess.run(
                    ["git", "merge-base", "--is-ancestor", commit_sha, f"refs/remotes/origin/{base_branch}"],
                    cwd=work, capture_output=True, text=True, check=False,
                ).returncode
                return (rc == 0, "")

            return lambda sha: (
                _zero_diff_bridge_release_parent(
                    sha,
                    repo_dir=str(work),
                    main_sha=main_sha,
                    integration_branch="release/2026-12-10",
                    list_earlier_release_bases=lambda: ["release/2026-12-09"],
                    verify_ancestor_release_base=_verify_anc,
                )
                is not None
            )

        with tempfile.TemporaryDirectory() as td:
            work, main_sha, shas, bridge_sha = _mk_bridge_repo(Path(td), tampered=False)
            c1, c2, _b, c3 = shas
            metas = {13: self._pr_meta(13, c3, [])}
            resolve_calls: list[str] = []

            selected = enforce_atomic_max_commits_prefix(
                shas,
                2,
                repo_dir=str(work),
                fetch_commit_comments=lambda s: fetch_tail_commit_comments(
                    s,
                    get_subject=lambda x: _git(work, "show", "-s", "--format=%s", x),
                    extract_pr_numbers=extract_pr_numbers_from_commits,
                    get_pr_metadata=lambda n: metas[n],
                    resolve_pr_number=lambda x: (resolve_calls.append(x) or None),
                    is_zero_diff_bridge_commit=_make_bridge_predicate(work, main_sha),
                ),
            )
            self.assertEqual(selected, [c1, c2])
            self.assertNotIn(bridge_sha, resolve_calls)

        with tempfile.TemporaryDirectory() as td:
            work, main_sha, shas, bridge_sha = _mk_bridge_repo(Path(td), tampered=True)
            c3 = shas[3]
            metas = {13: self._pr_meta(13, c3, [])}
            with self.assertRaises(RuntimeError) as ctx_tampered:
                enforce_atomic_max_commits_prefix(
                    shas,
                    2,
                    repo_dir=str(work),
                    fetch_commit_comments=lambda s: fetch_tail_commit_comments(
                        s,
                        get_subject=lambda x: _git(work, "show", "-s", "--format=%s", x),
                        extract_pr_numbers=extract_pr_numbers_from_commits,
                        get_pr_metadata=lambda n: metas[n],
                        resolve_pr_number=lambda _x: None,
                        is_zero_diff_bridge_commit=_make_bridge_predicate(work, main_sha),
                    ),
                )
            self.assertIn(f"cannot resolve PR metadata for tail commit {bridge_sha[:12]}", str(ctx_tampered.exception))

        # Non-bool truthy return and predicate exceptions MUST fail closed
        with self.assertRaises(RuntimeError) as ctx_nonbool:
            fetch_tail_commit_comments(
                self.c_fix,
                get_subject=lambda _x: "chore: no pr",
                extract_pr_numbers=extract_pr_numbers_from_commits,
                get_pr_metadata=lambda _n: None,
                resolve_pr_number=lambda _x: None,
                is_zero_diff_bridge_commit=lambda _x: "yes",  # type: ignore[return-value]
            )
        self.assertIn("cannot resolve PR metadata for tail commit", str(ctx_nonbool.exception))

        with self.assertRaises(RuntimeError) as ctx_err:
            fetch_tail_commit_comments(
                self.c_fix,
                get_subject=lambda _x: "chore: no pr",
                extract_pr_numbers=extract_pr_numbers_from_commits,
                get_pr_metadata=lambda _n: None,
                resolve_pr_number=lambda _x: None,
                is_zero_diff_bridge_commit=lambda _x: (_ for _ in ()).throw(OSError("git failed")),
            )
        self.assertIn("zero-diff bridge check failed", str(ctx_err.exception))


    def test_union_find_atomic_grouping_does_not_entangle_unrelated_middle_pr(self) -> None:
        # Build main -> c_old -> c_mid (unrelated) -> c_fix (supersedes c_old)
        _git(self.work, "checkout", self.c_old)
        (self.work / "mid_unrelated.txt").write_text("mid\n", encoding="utf-8")
        _git(self.work, "add", "mid_unrelated.txt")
        _git(self.work, "commit", "-m", "feat: middle unrelated (#3099)")
        c_old_mid = _git(self.work, "rev-parse", "HEAD")
        (self.work / "fix_after_mid.txt").write_text("fixed2\n", encoding="utf-8")
        _git(self.work, "add", "fix_after_mid.txt")
        _git(self.work, "commit", "-m", "fix: supersede old after mid (#3141)")
        c_fix2 = _git(self.work, "rev-parse", "HEAD")
        cand_old = PromotionCandidate(sha=self.c_old, pr_number=3066, head_sha=self.c_old, comments=[], is_open_pr=False)
        cand_mid = PromotionCandidate(sha=c_old_mid, pr_number=3099, head_sha=c_old_mid, comments=[self._good_marker(c_old_mid)], is_open_pr=False)
        cand_fix2 = PromotionCandidate(
            sha=c_fix2, pr_number=3141, head_sha=c_fix2,
            comments=[self._good_marker(c_fix2, [self.c_old])], is_open_pr=False,
        )
        cands = [cand_old, cand_mid, cand_fix2]
        units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[3066, 3141], [3099]])
        # Rejecting unrelated middle PR #3099 MUST NOT eject #3066/#3141
        self.assertEqual(expand_rejected_prs_for_atomic_bundles([3099], cands, repo_dir=str(self.work)), [3099])
        # Rejecting #3141 MUST eject its partner #3066 without touching #3099
        self.assertEqual(expand_rejected_prs_for_atomic_bundles([3141], cands, repo_dir=str(self.work)), [3066, 3141])

    def test_chunk_atomic_units_preserves_chronological_order_across_boundaries_with_minimal_isolation(self) -> None:
        # Build main -> c0 (#401) -> c1 (#402) -> c2 (#403 supersedes c0) -> c3 (#404)
        _git(self.work, "checkout", self.main_sha)
        (self.work / "p401.txt").write_text("v401\n", encoding="utf-8")
        _git(self.work, "add", "p401.txt")
        _git(self.work, "commit", "-m", "feat: pr 401 (#401)")
        sha0 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "p402.txt").write_text("v402\n", encoding="utf-8")
        _git(self.work, "add", "p402.txt")
        _git(self.work, "commit", "-m", "feat: pr 402 (#402)")
        sha1 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "p403.txt").write_text("fix401\n", encoding="utf-8")
        _git(self.work, "add", "p403.txt")
        _git(self.work, "commit", "-m", "fix: supersede 401 (#403)")
        sha2 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "p404.txt").write_text("v404\n", encoding="utf-8")
        _git(self.work, "add", "p404.txt")
        _git(self.work, "commit", "-m", "feat: pr 404 (#404)")
        sha3 = _git(self.work, "rev-parse", "HEAD")

        c0 = PromotionCandidate(sha=sha0, pr_number=401, head_sha=sha0, comments=[], is_open_pr=False)
        c1 = PromotionCandidate(sha=sha1, pr_number=402, head_sha=sha1, comments=[self._good_marker(sha1)], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=403, head_sha=sha2, comments=[self._good_marker(sha2, [sha0])], is_open_pr=False)
        c3 = PromotionCandidate(sha=sha3, pr_number=404, head_sha=sha3, comments=[self._good_marker(sha3)], is_open_pr=False)
        cands = [c0, c1, c2, c3]

        # Union-Find keeps exact minimal connected components
        units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[401, 403], [402], [404]])

        # Chunking with batch_size=2 MUST NOT push #402 (index 1) into a later chunk after #403 (index 2)!
        chunks = chunk_atomic_units(units, batch_size=2)
        self.assertEqual(len(chunks), 2)
        self.assertEqual([[c.pr_number for c in u] for u in chunks[0]], [[401, 403], [402]])
        self.assertEqual([[c.pr_number for c in u] for u in chunks[1]], [[404]])

        # Verify strictly monotonic replay across chunks AND minimal unit isolation on CI failure
        seen_chunks: List[Tuple[int, ...]] = []

        def ci_all_pass(_sha: str, subset: Sequence[PromotionCandidate]) -> Tuple[bool, List[str]]:
            seen_chunks.append(tuple(c.pr_number for c in subset))
            return True, []

        _h, acc, ej = isolate_and_build_promotion_head(
            cands, base_sha=self.main_sha, staging_branch="release-staging/test-order-ok",
            repo_dir=str(self.work), verify_candidate_ci=ci_all_pass, batch_size=2,
        )
        self.assertEqual(seen_chunks, [(401, 402, 403), (404,)])
        self.assertEqual([c.pr_number for c in acc], [401, 402, 403, 404])
        self.assertEqual(ej, [])

        # If #402 fails CI, ONLY #402 is isolated; atomic bundle (401, 403) and #404 still promote!
        _h2, acc2, ej2 = isolate_and_build_promotion_head(
            cands, base_sha=self.main_sha, staging_branch="release-staging/test-order-iso",
            repo_dir=str(self.work),
            verify_candidate_ci=lambda _s, sub: (402 not in {c.pr_number for c in sub}, ["bad 402"]),
            batch_size=2,
        )
        self.assertEqual([c.pr_number for c in acc2], [401, 403, 404])
        self.assertEqual([f.pr_number for f in ej2], [402])

    def test_group_atomic_candidate_units_merges_overlapping_intermediate_commit(self) -> None:
        # Build main -> c0 (#501) -> c1 (#502 touches shared.txt) -> c2 (#503 supersedes c0, touches shared.txt)
        _git(self.work, "checkout", self.main_sha)
        (self.work / "shared.txt").write_text("v1\n", encoding="utf-8")
        _git(self.work, "add", "shared.txt")
        _git(self.work, "commit", "-m", "feat: pr 501 (#501)")
        sha0 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "shared.txt").write_text("v1\nv2\n", encoding="utf-8")
        _git(self.work, "add", "shared.txt")
        _git(self.work, "commit", "-m", "feat: pr 502 modifies shared (#502)")
        sha1 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "shared.txt").write_text("v1\nv2\nv3\n", encoding="utf-8")
        _git(self.work, "add", "shared.txt")
        _git(self.work, "commit", "-m", "fix: pr 503 supersedes 501 (#503)")
        sha2 = _git(self.work, "rev-parse", "HEAD")

        c0 = PromotionCandidate(sha=sha0, pr_number=501, head_sha=sha0, comments=[], is_open_pr=False)
        c1 = PromotionCandidate(sha=sha1, pr_number=502, head_sha=sha1, comments=[self._good_marker(sha1)], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=503, head_sha=sha2, comments=[self._good_marker(sha2, [sha0])], is_open_pr=False)
        cands = [c0, c1, c2]

        units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[501, 502, 503]])
        self.assertEqual(expand_rejected_prs_for_atomic_bundles([502], cands, repo_dir=str(self.work)), [501, 502, 503])

    def test_group_atomic_candidate_units_fail_closed_when_changed_files_unavailable(self) -> None:
        # Disjoint commits, but git diff-tree fails -> Fail-Closed merges intermediate commit
        _git(self.work, "checkout", self.main_sha)
        (self.work / "fc511.txt").write_text("1\n", encoding="utf-8")
        _git(self.work, "add", "fc511.txt")
        _git(self.work, "commit", "-m", "feat: pr 511 (#511)")
        sha0 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "fc512.txt").write_text("2\n", encoding="utf-8")
        _git(self.work, "add", "fc512.txt")
        _git(self.work, "commit", "-m", "feat: pr 512 (#512)")
        sha1 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "fc513.txt").write_text("3\n", encoding="utf-8")
        _git(self.work, "add", "fc513.txt")
        _git(self.work, "commit", "-m", "fix: pr 513 supersedes 511 (#513)")
        sha2 = _git(self.work, "rev-parse", "HEAD")

        c0 = PromotionCandidate(sha=sha0, pr_number=511, head_sha=sha0, comments=[], is_open_pr=False)
        c1 = PromotionCandidate(sha=sha1, pr_number=512, head_sha=sha1, comments=[self._good_marker(sha1)], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=513, head_sha=sha2, comments=[self._good_marker(sha2, [sha0])], is_open_pr=False)
        cands = [c0, c1, c2]

        real_popen = subprocess.Popen

        def _fail_diff_tree_popen(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and "diff-tree" in cmd:
                raise OSError("git diff-tree unavailable")
            return real_popen(cmd, *args, **kwargs)

        with unittest.mock.patch(
            "release_train_forward_fix.subprocess.Popen",
            side_effect=_fail_diff_tree_popen,
        ):
            units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[511, 512, 513]])

    def test_group_atomic_candidate_units_transitive_overlap_fixed_point(self) -> None:
        # c0(a) -> c1(b) -> c2(b,c) -> c3(c, supersedes c0):
        # Pass 1: c3 overlaps c2 on c.txt -> merges c2; Pass 2: c2 overlaps c1 on b.txt -> merges c1
        _git(self.work, "checkout", self.main_sha)
        (self.work / "fp_a.txt").write_text("a1\n", encoding="utf-8")
        _git(self.work, "add", "fp_a.txt")
        _git(self.work, "commit", "-m", "feat: pr 521 (#521)")
        sha0 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "fp_b.txt").write_text("b1\n", encoding="utf-8")
        _git(self.work, "add", "fp_b.txt")
        _git(self.work, "commit", "-m", "feat: pr 522 (#522)")
        sha1 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "fp_b.txt").write_text("b2\n", encoding="utf-8")
        (self.work / "fp_c.txt").write_text("c1\n", encoding="utf-8")
        _git(self.work, "add", "fp_b.txt", "fp_c.txt")
        _git(self.work, "commit", "-m", "feat: pr 523 (#523)")
        sha2 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "fp_c.txt").write_text("c2\n", encoding="utf-8")
        _git(self.work, "add", "fp_c.txt")
        _git(self.work, "commit", "-m", "fix: pr 524 supersedes 521 (#524)")
        sha3 = _git(self.work, "rev-parse", "HEAD")

        c0 = PromotionCandidate(sha=sha0, pr_number=521, head_sha=sha0, comments=[], is_open_pr=False)
        c1 = PromotionCandidate(sha=sha1, pr_number=522, head_sha=sha1, comments=[self._good_marker(sha1)], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=523, head_sha=sha2, comments=[self._good_marker(sha2)], is_open_pr=False)
        c3 = PromotionCandidate(sha=sha3, pr_number=524, head_sha=sha3, comments=[self._good_marker(sha3, [sha0])], is_open_pr=False)
        cands = [c0, c1, c2, c3]

        units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[521, 522, 523, 524]])


    def test_group_atomic_candidate_units_merges_overlapping_merge_commit(self) -> None:
        # Build main -> c0 (#531) -> c1 (merge commit touching m_shared.txt) -> c2 (#533 supersedes c0, touches m_shared.txt)
        _git(self.work, "checkout", self.main_sha)
        (self.work / "m_base.txt").write_text("b1\n", encoding="utf-8")
        _git(self.work, "add", "m_base.txt")
        _git(self.work, "commit", "-m", "feat: pr 531 (#531)")
        sha0 = _git(self.work, "rev-parse", "HEAD")

        # Create a side branch from sha0 that modifies m_shared.txt and merge with --no-ff
        _git(self.work, "checkout", "-b", "side-merge-532", sha0)
        (self.work / "m_shared.txt").write_text("side1\n", encoding="utf-8")
        _git(self.work, "add", "m_shared.txt")
        _git(self.work, "commit", "-m", "feat: side change for 532")
        side_sha = _git(self.work, "rev-parse", "HEAD")

        _git(self.work, "checkout", sha0)
        _git(self.work, "merge", "--no-ff", side_sha, "-m", "Merge pull request #532 from side")
        sha1 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "m_shared.txt").write_text("side1\nfix2\n", encoding="utf-8")
        _git(self.work, "add", "m_shared.txt")
        _git(self.work, "commit", "-m", "fix: pr 533 supersedes 531 (#533)")
        sha2 = _git(self.work, "rev-parse", "HEAD")

        c0 = PromotionCandidate(sha=sha0, pr_number=531, head_sha=sha0, comments=[], is_open_pr=False)
        c1 = PromotionCandidate(sha=sha1, pr_number=532, head_sha=sha1, comments=[self._good_marker(sha1)], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=533, head_sha=sha2, comments=[self._good_marker(sha2, [sha0])], is_open_pr=False)
        cands = [c0, c1, c2]

        units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[531, 532, 533]])
        self.assertEqual(expand_rejected_prs_for_atomic_bundles([532], cands, repo_dir=str(self.work)), [531, 532, 533])

    def test_group_atomic_candidate_units_handles_non_utf8_filename_bytes(self) -> None:
        _git(self.work, "checkout", self.main_sha)
        (self.work / "u1.txt").write_text("1\n", encoding="utf-8")
        _git(self.work, "add", "u1.txt")
        _git(self.work, "commit", "-m", "feat: pr 541 (#541)")
        sha0 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "u2.txt").write_text("2\n", encoding="utf-8")
        _git(self.work, "add", "u2.txt")
        _git(self.work, "commit", "-m", "feat: pr 542 (#542)")
        sha1 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "u3.txt").write_text("3\n", encoding="utf-8")
        _git(self.work, "add", "u3.txt")
        _git(self.work, "commit", "-m", "fix: pr 543 supersedes 541 (#543)")
        sha2 = _git(self.work, "rev-parse", "HEAD")

        c0 = PromotionCandidate(sha=sha0, pr_number=541, head_sha=sha0, comments=[], is_open_pr=False)
        c1 = PromotionCandidate(sha=sha1, pr_number=542, head_sha=sha1, comments=[self._good_marker(sha1)], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=543, head_sha=sha2, comments=[self._good_marker(sha2, [sha0])], is_open_pr=False)
        cands = [c0, c1, c2]

        real_popen = subprocess.Popen

        def _non_utf8_popen(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and "diff-tree" in cmd:
                self.assertIn("-m", cmd)
                return real_popen(
                    [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'bad_\\xff_shared.txt\\x00')"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            return real_popen(cmd, *args, **kwargs)

        with unittest.mock.patch("release_train_forward_fix.subprocess.Popen", side_effect=_non_utf8_popen):
            units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[541, 542, 543]])

    def test_group_atomic_candidate_units_fail_closed_on_streaming_output_and_timeout(self) -> None:
        _git(self.work, "checkout", self.main_sha)
        (self.work / "ov1.txt").write_text("1\n", encoding="utf-8")
        _git(self.work, "add", "ov1.txt")
        _git(self.work, "commit", "-m", "feat: pr 551 (#551)")
        sha0 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "ov2.txt").write_text("2\n", encoding="utf-8")
        _git(self.work, "add", "ov2.txt")
        _git(self.work, "commit", "-m", "feat: pr 552 (#552)")
        sha1 = _git(self.work, "rev-parse", "HEAD")

        (self.work / "ov3.txt").write_text("3\n", encoding="utf-8")
        _git(self.work, "add", "ov3.txt")
        _git(self.work, "commit", "-m", "fix: pr 553 supersedes 551 (#553)")
        sha2 = _git(self.work, "rev-parse", "HEAD")

        c0 = PromotionCandidate(sha=sha0, pr_number=551, head_sha=sha0, comments=[], is_open_pr=False)
        c1 = PromotionCandidate(sha=sha1, pr_number=552, head_sha=sha1, comments=[self._good_marker(sha1)], is_open_pr=False)
        c2 = PromotionCandidate(sha=sha2, pr_number=553, head_sha=sha2, comments=[self._good_marker(sha2, [sha0])], is_open_pr=False)
        cands = [c0, c1, c2]

        # 1) Streaming output exceeds aggregate 4 MiB budget -> killed & Fail-Closed merge
        real_popen = subprocess.Popen

        def _streaming_huge_popen(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and "diff-tree" in cmd:
                return real_popen(
                    [sys.executable, "-c", "import sys; [sys.stdout.buffer.write(b'x' * 65536) for _ in range(80)]"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            return real_popen(cmd, *args, **kwargs)

        with unittest.mock.patch("release_train_forward_fix.subprocess.Popen", side_effect=_streaming_huge_popen):
            units = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units], [[551, 552, 553]])

        # 2) Explicit TimeoutExpired -> Fail-Closed merge
        def _timeout_diff_tree_popen(cmd, *args, **kwargs):
            if isinstance(cmd, (list, tuple)) and "diff-tree" in cmd:
                raise subprocess.TimeoutExpired(cmd=cmd, timeout=30)
            return real_popen(cmd, *args, **kwargs)

        with unittest.mock.patch(
            "release_train_forward_fix.subprocess.Popen",
            side_effect=_timeout_diff_tree_popen,
        ):
            units_timeout = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units_timeout], [[551, 552, 553]])

        # 3) Overflow on first inspection charges aggregate budget -> subsequent inspections are skipped (0 subprocesses)
        overflow_calls = 0

        def _overflow_then_skip_helper(repo_dir, sha, *, timeout_seconds, max_output_bytes):
            nonlocal overflow_calls
            overflow_calls += 1
            return (None, max_output_bytes + 65536)

        with unittest.mock.patch(
            "release_train_forward_fix._read_changed_files_bounded",
            side_effect=_overflow_then_skip_helper,
        ):
            units_agg = group_atomic_candidate_units(cands, repo_dir=str(self.work))
        self.assertEqual([[c.pr_number for c in u] for u in units_agg], [[551, 552, 553]])
        self.assertEqual(overflow_calls, 1)

        # 4) Real child-process timeout inside _read_changed_files_bounded kills and reaps subprocess
        from release_train_forward_fix import _read_changed_files_bounded

        spawned = []

        def _sleeping_popen(cmd, *args, **kwargs):
            proc = real_popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            spawned.append(proc)
            return proc

        with unittest.mock.patch("release_train_forward_fix.subprocess.Popen", side_effect=_sleeping_popen):
            files_res, bytes_res = _read_changed_files_bounded(
                str(self.work),
                sha1,
                timeout_seconds=0.15,
                max_output_bytes=1024,
            )
        self.assertIsNone(files_res)
        self.assertEqual(bytes_res, 0)
        self.assertEqual(len(spawned), 1)
        self.assertIsNotNone(spawned[0].poll())

    def test_chunk_atomic_units_merges_inclusive_equal_boundary_spans(self) -> None:
        from release_train_forward_fix import _AtomicUnit

        # Equal-boundary spans [0, 2] and [2, 3] touch inclusively at index 2 and MUST stay
        # in the same block even when batch_size=2 would otherwise split them across chunks.
        u_ab = _AtomicUnit(("a", "c"), min_idx=0, max_idx=2)
        u_cd = _AtomicUnit(("c_partner", "d"), min_idx=2, max_idx=3)
        u_e = _AtomicUnit(("e",), min_idx=4, max_idx=4)

        chunks = chunk_atomic_units([u_ab, u_cd, u_e], batch_size=2)
        self.assertEqual(len(chunks), 2)
        self.assertEqual(chunks[0], [u_ab, u_cd])
        self.assertEqual(chunks[1], [u_e])

        # Same invariant via custom item_order producing inclusive boundary-touching spans [0, 2] & [2, 3]
        order = {"x0": 0, "x2a": 2, "x2b": 2, "x3": 3, "x4": 4}
        chunks_ordered = chunk_atomic_units(
            [("x0", "x2a"), ("x2b", "x3"), ("x4",)],
            batch_size=2,
            item_order=order.__getitem__,
        )
        self.assertEqual(chunks_ordered, [[("x0", "x2a"), ("x2b", "x3")], [("x4",)]])

        # Strictly disjoint spans [0, 0], [1, 1], [2, 2] still split cleanly on batch_size=2
        disjoint = chunk_atomic_units([("p0",), ("p1",), ("p2",)], batch_size=2)
        self.assertEqual(disjoint, [[("p0",), ("p1",)], [("p2",)]])


if __name__ == "__main__":
    unittest.main()

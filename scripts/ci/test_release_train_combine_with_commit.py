"""Comprehensive tests for Aimba-Combine-With-Commit, #4432 guard, and supersedes cutoff."""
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

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import publish_review_evidence as pub
import release_train_evidence as ev
import release_train_pr_gate as pr_gate
from _release_train_auto_merge import _prepare_and_validate_merge_body
from _release_train_combine_commit import (
    DEFAULT_SUPERSEDES_CUTOFF_UTC,
    MAX_COMBINE_UNIT_COMMITS,
    parse_combine_with_commit_refs,
    validate_retroactive_attestation_scope,
)
from _release_train_issue_bundle import collect_squash_preserved_markers
from release_train_git_utils import replay_verified_commits

REPO = "oahcom/AiMemoryBrainArchitecture"
WORKER_UUID = "11111111-1111-4111-8111-111111111111"
REV1_UUID = "22222222-2222-4222-8222-222222222222"
REV2_UUID = "33333333-3333-4333-8333-333333333333"
PRE_CUTOFF_TS = "2026-12-20T23:00:00Z"
POST_CUTOFF_TS = "2026-12-21T03:00:00Z"


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _git_ok(cwd: Path, *args: str) -> str:
    proc = _git(cwd, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(root: Path) -> Tuple[Path, str]:
    _git_ok(root, "init", "-b", "main")
    _git_ok(root, "config", "user.name", "tester")
    _git_ok(root, "config", "user.email", "tester@example.com")
    (root / "shared.txt").write_text("base-shared\n", encoding="utf-8")
    (root / "keep.txt").write_text("base-keep\n", encoding="utf-8")
    _git_ok(root, "add", "shared.txt", "keep.txt")
    _git_ok(root, "commit", "-m", "chore: base")
    return root, _git_ok(root, "rev-parse", "HEAD")


def _create_so_mcp_db(
    db_path: Path,
    *,
    head_sha: str,
    pr_number: int,
    extra_prompt_shas: Sequence[str] = (),
) -> None:
    extra = " ".join(extra_prompt_shas)
    p1 = f"Independent PR review for {REPO} PR #{pr_number} head {head_sha} {extra}".strip()
    p2 = f"Second blind audit for {REPO} PR #{pr_number} commit {head_sha} {extra}".strip()
    r1_reply = f"Reviewer 1 blind audit for {head_sha}.\nFinal Verdict: APPROVE\n"
    r2_reply = f"Reviewer 2 blind audit for {head_sha}.\nFinal Verdict: APPROVE\n"
    r1_archive = db_path.parent / f"r1-{pr_number}.txt"
    r2_archive = db_path.parent / f"r2-{pr_number}.txt"
    r1_archive.write_text(r1_reply, encoding="utf-8")
    r2_archive.write_text(r2_reply, encoding="utf-8")
    con = sqlite3.connect(str(db_path))
    try:
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "job_id TEXT PRIMARY KEY, conversation_id TEXT, operation TEXT, "
            "status TEXT, arguments_json TEXT, result_json TEXT)"
        )
        con.execute(
            "CREATE TABLE chatgpt_conversation_snapshots ("
            "conversation_id TEXT PRIMARY KEY, messages_json TEXT NOT NULL)"
        )
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?, ?, 'session.send', 'succeeded', ?, ?)",
            ("job-w", WORKER_UUID, json.dumps({"prompt": f"implement {head_sha}"}), json.dumps({"reply_state": "captured"})),
        )
        for idx, (sid, prompt, reply_text, apath) in enumerate(
            ((REV1_UUID, p1, r1_reply, r1_archive), (REV2_UUID, p2, r2_reply, r2_archive)),
            start=1,
        ):
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, ?, 'session.create', 'succeeded', '{}', '{}')",
                (f"job-c{idx}", sid),
            )
            res_obj = {
                "reply_state": "captured",
                "receipt_durable": True,
                "reply_sha256": ev.sha256_text(reply_text),
                "archive_path": str(apath),
            }
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, ?, 'session.send', 'succeeded', ?, ?)",
                (f"job-s{idx}", sid, json.dumps({"prompt": prompt}), json.dumps(res_obj)),
            )
        con.commit()
    finally:
        con.close()


def _make_item(
    sha: str,
    pr_number: int,
    *,
    body: str = "Fix body",
    combine_with: Sequence[str] = (),
    supersedes: Sequence[str] = (),
    with_body_digest: bool = True,
    created_at: str = POST_CUTOFF_TS,
    retroactive: bool = False,
) -> Dict[str, Any]:
    review_ev: Dict[str, Any] = {"verified_head_sha": sha}
    if with_body_digest:
        review_ev["verified_pr_body_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    if combine_with:
        review_ev["combine_with_commits"] = list(combine_with)
    if supersedes:
        review_ev["supersedes_commits"] = list(supersedes)
    if retroactive:
        review_ev["verified_via"] = "retroactive_pr_attestation"
    item: Dict[str, Any] = {
        "commit": {"sha": sha},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "title": f"fix: PR #{pr_number}",
            "body": body,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "state": "MERGED",
            "createdAt": created_at,
            "mergedAt": created_at,
        },
        "review_evidence": review_ev,
    }
    if retroactive:
        item["attested_by_pr"] = pr_number + 1000
    return item


class TestCombineWithCommitReplay(unittest.TestCase):
    def test_a_plus_b_net_diff_merge_skips_standalone_cherry_pick_of_legacy_a(self) -> None:
        """A (legacy, missing verified_pr_body_sha256) + B (Aimba-Combine-With-Commit: A) lands net diff in 1 commit."""
        with tempfile.TemporaryDirectory(prefix="art-combine-ab-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-21")

            # Commit A: conflicts with main on shared.txt + adds from_a.txt
            (work / "shared.txt").write_text("a-version\n", encoding="utf-8")
            (work / "from_a.txt").write_text("content-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_a.txt")
            _git_ok(work, "commit", "-m", "feat: legacy A (#101)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            # Commit B: resolves shared.txt to match main hotfix + adds from_b.txt, declares combine with A
            (work / "shared.txt").write_text("main-hotfix\n", encoding="utf-8")
            (work / "from_b.txt").write_text("content-b\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "from_b.txt")
            _git_ok(work, "commit", "-m", f"fix: patch B (#102)\n\nAimba-Combine-With-Commit: {sha_a}")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            # Advance main with hotfix so standalone cherry-pick of A would conflict
            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-hotfix\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: main hotfix")
            head_before = _git_ok(work, "rev-parse", "HEAD")

            # Legacy A has NO verified_pr_body_sha256; trust anchor is B's verified review_evidence.
            item_a = _make_item(sha_a, 101, with_body_digest=False, created_at=PRE_CUTOFF_TS)
            item_b = _make_item(
                sha_b, 102,
                body=f"Patch B\n\nAimba-Combine-With-Commit: {sha_a}\n",
                combine_with=[sha_a],
                with_body_digest=True,
                created_at=POST_CUTOFF_TS,
            )

            landed: set[str] = set()
            replayed, ejected = replay_verified_commits(
                [item_a, item_b],
                lambda args: _git(work, *args),
                landed_shas_out=landed,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 2)
            self.assertTrue(all(r.get("combine_with_commit_replay") for r in replayed))
            self.assertEqual(landed, {sha_a, sha_b})
            # Exactly 1 combined commit added onto main.
            log_count = int(_git_ok(work, "rev-list", "--count", f"{head_before}..HEAD"))
            self.assertEqual(log_count, 1)
            self.assertEqual((work / "shared.txt").read_text(encoding="utf-8"), "main-hotfix\n")
            self.assertEqual((work / "from_a.txt").read_text(encoding="utf-8"), "content-a\n")
            self.assertEqual((work / "from_b.txt").read_text(encoding="utf-8"), "content-b\n")

    def test_a_plus_revert_a_cancels_cleanly_with_zero_commits_on_main(self) -> None:
        """A + Revert(A) yields empty net diff == HEAD tree: cleanly canceled with 0 new commits on main."""
        with tempfile.TemporaryDirectory(prefix="art-combine-revert-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-21")

            (work / "shared.txt").write_text("bad-change\n", encoding="utf-8")
            (work / "temp.txt").write_text("temporary\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt", "temp.txt")
            _git_ok(work, "commit", "-m", "feat: bad A (#201)")
            sha_a = _git_ok(work, "rev-parse", "HEAD")

            # Revert A cleanly
            _git_ok(work, "revert", "--no-edit", sha_a)
            sha_rev = _git_ok(work, "rev-parse", "HEAD")

            # Advance main with conflicting edit on shared.txt
            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-line\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: main line")
            head_before = _git_ok(work, "rev-parse", "HEAD")

            item_a = _make_item(sha_a, 201, with_body_digest=False, created_at=PRE_CUTOFF_TS)
            item_rev = _make_item(
                sha_rev, 202,
                body=f"Revert A\n\n<!-- aimba-combine-with-commit: {sha_a} -->\n",
                combine_with=[sha_a],
                created_at=POST_CUTOFF_TS,
            )

            landed: set[str] = set()
            replayed, ejected = replay_verified_commits(
                [item_a, item_rev],
                lambda args: _git(work, *args),
                landed_shas_out=landed,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 2)
            self.assertTrue(all(r.get("combined_empty_cancel") for r in replayed))
            self.assertEqual(landed, {sha_a, sha_rev})
            # Zero commits added to main!
            self.assertEqual(_git_ok(work, "rev-parse", "HEAD"), head_before)
            self.assertFalse((work / "temp.txt").exists())
            self.assertEqual((work / "shared.txt").read_text(encoding="utf-8"), "main-line\n")

    def test_over_bound_mega_bundle_rejected_in_replay(self) -> None:
        """Combining more than MAX_COMBINE_UNIT_COMMITS is fail-closed rejected."""
        with tempfile.TemporaryDirectory(prefix="art-combine-cap-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-21")
            shas: List[str] = []
            for idx in range(MAX_COMBINE_UNIT_COMMITS + 1):
                (work / f"f{idx}.txt").write_text(f"v{idx}\n", encoding="utf-8")
                _git_ok(work, "add", f"f{idx}.txt")
                _git_ok(work, "commit", "-m", f"feat: c{idx}")
                shas.append(_git_ok(work, "rev-parse", "HEAD"))
            _git_ok(work, "checkout", "main")

            items = [_make_item(s, 300 + i, with_body_digest=False) for i, s in enumerate(shas[:-1])]
            items.append(
                _make_item(
                    shas[-1],
                    399,
                    combine_with=shas[:-1],
                )
            )
            replayed, ejected = replay_verified_commits(items, lambda args: _git(work, *args))
            reasons = [e.get("reason") for e in ejected]
            self.assertIn("combine_with_commit_bundle_too_large", reasons)


class TestSupersedesCutoffAnd4432Guard(unittest.TestCase):
    def test_4432_retroactive_attestation_scope_no_label_exemption(self) -> None:
        """#4432 guard: <= 1 commit OR == 1 issue; blocks >= 2 commits with 0 or 2 issues even with exempt labels."""
        sha1, sha2 = "a" * 40, "b" * 40
        pr_base = {
            "baseRefName": "release/2026-12-21",
            "title": "chore: retro attest",
            "labels": [{"name": "no-issue-required"}, {"name": "issue-exempt"}],
            "closingIssuesReferences": [],
            "createdAt": POST_CUTOFF_TS,
        }
        # 1 commit, 0 issues -> OK
        self.assertIsNone(validate_retroactive_attestation_scope(pr_base, frozenset({sha1}), repo_name=REPO))

        # 2 commits, 0 issues, even WITH exempt labels -> REJECTED
        err_0 = validate_retroactive_attestation_scope(pr_base, frozenset({sha1, sha2}), repo_name=REPO)
        self.assertIsNotNone(err_0)
        self.assertIn("#4432", err_0 or "")

        # 2 commits, 2 issues -> REJECTED
        pr_two_issues = dict(pr_base, body="Refs #100\nRefs #200\n")
        err_2 = validate_retroactive_attestation_scope(pr_two_issues, frozenset({sha1, sha2}), repo_name=REPO)
        self.assertIsNotNone(err_2)
        self.assertIn("#4432", err_2 or "")

        # 2 commits, 1 issue -> OK
        pr_one_issue = dict(pr_base, body="Refs #4432\n")
        self.assertIsNone(validate_retroactive_attestation_scope(pr_one_issue, frozenset({sha1, sha2}), repo_name=REPO))

        # Verify auto-merge _prepare_and_validate_merge_body enforces #4432 end-to-end
        marker = f'<!-- aimba-retroactive-attestation: {json.dumps({"version": 1, "attested_commits": [sha1, sha2]})} -->'
        pr_bad = dict(pr_base, body=f"Bulk attest without issue\n\n{marker}\n")
        body_out, abort_reason = _prepare_and_validate_merge_body(4432, sha1, pr_bad, subject="chore: bulk")
        self.assertIsNone(body_out)
        self.assertIn("#4432", abort_reason or "")

    def test_auto_merge_rejects_post_cutoff_supersedes_and_allows_pre_cutoff_and_combine(self) -> None:
        sha1 = "c" * 40
        pr_post_sup = {
            "baseRefName": "release/2026-12-21",
            "title": "fix: post cutoff sup",
            "body": f"Drop old\n\nAimba-Supersedes-Commit: {sha1}\n",
            "createdAt": POST_CUTOFF_TS,
        }
        body_out, abort = _prepare_and_validate_merge_body(501, sha1, pr_post_sup, subject="fix: post")
        self.assertIsNone(body_out)
        self.assertIn("SUPERSEDES_CUTOFF_ABORT", abort or "")

        pr_pre_sup = dict(pr_post_sup, createdAt=PRE_CUTOFF_TS)
        body_ok, abort_ok = _prepare_and_validate_merge_body(502, sha1, pr_pre_sup, subject="fix: pre")
        self.assertIsNotNone(body_ok)
        self.assertIsNone(abort_ok)

        pr_combine = {
            "baseRefName": "release/2026-12-21",
            "title": "fix: combine",
            "body": f"Combine cleanly\n\nAimba-Combine-With-Commit: {sha1}\n",
            "createdAt": POST_CUTOFF_TS,
        }
        body_c, abort_c = _prepare_and_validate_merge_body(503, sha1, pr_combine, subject="fix: combine")
        self.assertIsNotNone(body_c)
        self.assertIsNone(abort_c)
        self.assertEqual(parse_combine_with_commit_refs(body_c), frozenset({sha1}))

    def test_replay_blocks_post_cutoff_ours_drop_but_preserves_pre_cutoff_legacy(self) -> None:
        """Post-cutoff Aimba-Supersedes-Commit cannot trigger `ours` silent drop; pre-cutoff still works."""
        for created_at, expect_ejected in ((POST_CUTOFF_TS, True), (PRE_CUTOFF_TS, False)):
            with tempfile.TemporaryDirectory(prefix="art-sup-cutoff-") as td:
                work, _ = _init_repo(Path(td))
                _git_ok(work, "checkout", "-b", "release/2026-12-21")
                (work / "shared.txt").write_text("old-pr-a\n", encoding="utf-8")
                _git_ok(work, "add", "shared.txt")
                _git_ok(work, "commit", "-m", "feat: old A")
                sha_a = _git_ok(work, "rev-parse", "HEAD")

                (work / "shared.txt").write_text("main-hotfix\n", encoding="utf-8")
                _git_ok(work, "add", "shared.txt")
                _git_ok(work, "commit", "-m", "fix: superseder B")
                sha_b = _git_ok(work, "rev-parse", "HEAD")
                conv_ref = sha_b

                _git_ok(work, "checkout", "main")
                (work / "shared.txt").write_text("main-hotfix\n", encoding="utf-8")
                _git_ok(work, "add", "shared.txt")
                _git_ok(work, "commit", "-m", "fix: main hotfix")

                item_a = _make_item(sha_a, 601, created_at=PRE_CUTOFF_TS)
                item_b = _make_item(sha_b, 602, supersedes=[sha_a], created_at=created_at)
                replayed, ejected = replay_verified_commits(
                    [item_a, item_b],
                    lambda args: _git(work, *args),
                    convergence_ref=conv_ref,
                )
                if expect_ejected:
                    self.assertTrue(any(e.get("commit") == sha_a for e in ejected), msg=f"expected post-cutoff eject, got {ejected}")
                else:
                    self.assertEqual(ejected, [], msg=f"expected pre-cutoff legacy compatibility, got {ejected}")

    def test_publish_review_evidence_combine_binding_and_supersedes_cutoff(self) -> None:
        """Publisher enforces supersedes cutoff, validates combine prompt binding, and forwards to PR gate."""
        with tempfile.TemporaryDirectory(prefix="art-pub-combine-") as td:
            root = Path(td)
            head_sha = "d" * 40
            target_sha = "e" * 40
            db_bound = root / "bound.sqlite3"
            _create_so_mcp_db(db_bound, head_sha=head_sha, pr_number=701, extra_prompt_shas=[target_sha])

            # 1. Post-cutoff supersedes_commits is HARD REJECTED
            with self.assertRaises(pub.PublishEvidenceError) as ctx_sup:
                pub.build_and_verify_evidence_comment(
                    db_path=db_bound, repo=REPO, pr_number=701, head_sha=head_sha,
                    worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
                    supersedes_commits=[target_sha], now_utc=POST_CUTOFF_TS,
                )
            self.assertIn("Aimba-Combine-With-Commit", str(ctx_sup.exception))

            # 2. Pre-cutoff supersedes_commits is still allowed for legacy compatibility
            payload_pre, _ = pub.build_and_verify_evidence_comment(
                db_path=db_bound, repo=REPO, pr_number=701, head_sha=head_sha,
                worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
                supersedes_commits=[target_sha], now_utc=PRE_CUTOFF_TS,
            )
            self.assertEqual(payload_pre["supersedes_commits"], [target_sha])

            # 3. Post-cutoff combine_with_commits WITH prompt binding SUCCEEDS and passes PR gate
            payload_c, comment_c = pub.build_and_verify_evidence_comment(
                db_path=db_bound, repo=REPO, pr_number=701, head_sha=head_sha,
                worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
                combine_with_commits=[target_sha], now_utc=POST_CUTOFF_TS,
            )
            self.assertEqual(payload_c["combine_with_commits"], [target_sha])
            self.assertIn(f"- Combine with commits: {target_sha}", comment_c)
            gate_payload = pr_gate._extract_evidence([comment_c], head_sha, 701)
            self.assertEqual(gate_payload["combine_with_commits"], [target_sha])

            # 4. combine_with_commits WITHOUT prompt binding FAILS CLOSED
            db_unbound = root / "unbound.sqlite3"
            _create_so_mcp_db(db_unbound, head_sha=head_sha, pr_number=702)
            with self.assertRaises(pub.PublishEvidenceError) as ctx_unb:
                pub.build_and_verify_evidence_comment(
                    db_path=db_unbound, repo=REPO, pr_number=702, head_sha=head_sha,
                    worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
                    combine_with_commits=[target_sha], now_utc=POST_CUTOFF_TS,
                )
            self.assertIn("combine_with_commit", str(ctx_unb.exception))

            # 5. Over-bound combine_with_commits FAILS CLOSED
            too_many = [f"{i:040x}" for i in range(1, MAX_COMBINE_UNIT_COMMITS + 1)]
            with self.assertRaises(pub.PublishEvidenceError) as ctx_cap:
                pub.build_and_verify_evidence_comment(
                    db_path=db_bound, repo=REPO, pr_number=701, head_sha=head_sha,
                    worker_session=WORKER_UUID, reviewer_1=REV1_UUID, reviewer_2=REV2_UUID,
                    combine_with_commits=too_many, now_utc=POST_CUTOFF_TS,
                )
            self.assertIn("bounded limit", str(ctx_cap.exception))

    def test_squash_preserves_combine_with_commit_markers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-squash-combine-") as td:
            work, base_sha = _init_repo(Path(td))
            target_sha = "f" * 40
            (work / "x.txt").write_text("x\n", encoding="utf-8")
            _git_ok(work, "add", "x.txt")
            _git_ok(
                work,
                "commit",
                "-m",
                f"fix: combine\n\nAimba-Combine-With-Commit: {target_sha}\n<!-- aimba-combine-with-commit: {target_sha} -->\n",
            )
            head_sha = _git_ok(work, "rev-parse", "HEAD")
            markers = collect_squash_preserved_markers(str(work), base_sha, head_sha)
            self.assertIn(f"Aimba-Combine-With-Commit: {target_sha}", markers)
            self.assertIn(f"<!-- aimba-combine-with-commit: {target_sha} -->", markers)

    def test_p1_missing_target_and_over_limit_eject_whole_group_and_updated_at_cutoff(self) -> None:
        """P1-1: missing target Z fails closed; P1-2: over-limit blocks B solo replay; P1-3: updatedAt/mergedAt blocks pre-cutoff createdAt bypass."""
        with tempfile.TemporaryDirectory(prefix="art-p1-missing-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-21")
            (work / "a.txt").write_text("a\n", encoding="utf-8")
            _git_ok(work, "add", "a.txt")
            _git_ok(work, "commit", "-m", "feat: A")
            sha_a = _git_ok(work, "rev-parse", "HEAD")
            (work / "a.txt").write_text("b\n", encoding="utf-8")
            _git_ok(work, "add", "a.txt")
            _git_ok(work, "commit", "-m", "fix: B")
            sha_b = _git_ok(work, "rev-parse", "HEAD")
            _git_ok(work, "checkout", "main")

            missing_z = "9" * 40
            item_a = _make_item(sha_a, 801, created_at=PRE_CUTOFF_TS)
            item_b = _make_item(sha_b, 802, combine_with=[sha_a, missing_z], created_at=POST_CUTOFF_TS)
            replayed, ejected = replay_verified_commits([item_a, item_b], lambda args: _git(work, *args))
            self.assertEqual(replayed, [])
            self.assertEqual({e.get("commit") for e in ejected}, {sha_a, sha_b})
            self.assertTrue(all(e.get("reason") == "combine_with_commit_missing_target" for e in ejected))

            item_b2 = _make_item(sha_b, 803, combine_with=[sha_a], created_at=POST_CUTOFF_TS)
            from _release_train_combine_commit import try_upfront_combine_with_commit_replay
            from _release_train_issue_bundle import _build_combined_bundle_tree
            from release_train_git_utils import _evidence_matches_item, _has_verifiable_non_retroactive_evidence
            rep_list: list = []
            ej_list: list = []
            landed: set = set()
            folded: set = set()
            handled = try_upfront_combine_with_commit_replay(
                item_a, [item_a, item_b2], 0, lambda args: _git(work, *args),
                rep_list, ej_list, landed, folded,
                has_verified_evidence_fn=_has_verifiable_non_retroactive_evidence,
                evidence_matches_fn=_evidence_matches_item,
                build_combined_tree_fn=_build_combined_bundle_tree,
                max_combine_commits=1,
            )
            self.assertTrue(handled)
            self.assertIn(sha_b, folded)
            self.assertEqual({e.get("commit") for e in ej_list}, {sha_a, sha_b})

        pr_edited = {
            "baseRefName": "release/2026-12-21",
            "title": "fix: sneaky edit",
            "body": f"Aimba-Supersedes-Commit: {'a' * 40}\n",
            "createdAt": PRE_CUTOFF_TS,
            "updatedAt": POST_CUTOFF_TS,
        }
        _, abort_ed = _prepare_and_validate_merge_body(804, "b" * 40, pr_edited, subject="fix: sneaky edit")
        self.assertIsNotNone(abort_ed)
        self.assertIn("SUPERSEDES_CUTOFF_ABORT", abort_ed)

        from _release_train_combine_commit import is_item_supersedes_disallowed
        disallowed, _ = is_item_supersedes_disallowed({
            "pr_meta": {"createdAt": PRE_CUTOFF_TS, "mergedAt": POST_CUTOFF_TS, "state": "MERGED"},
        })
        self.assertTrue(disallowed)

    def test_p1_standalone_b_missing_a_and_head_conflict_eject_whole_group(self) -> None:
        """P1-1: head conflict ejects both A and B (no solo B); P1-2: standalone B with absent A fails closed."""
        with tempfile.TemporaryDirectory(prefix="art-p1-r2-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-21")
            (work / "shared.txt").write_text("from-a\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "feat: A")
            sha_a = _git_ok(work, "rev-parse", "HEAD")
            (work / "shared.txt").write_text("from-a-and-b\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "fix: B")
            sha_b = _git_ok(work, "rev-parse", "HEAD")

            # Diverge main on shared.txt so merge-tree onto HEAD conflicts
            _git_ok(work, "checkout", "main")
            (work / "shared.txt").write_text("main-conflict\n", encoding="utf-8")
            _git_ok(work, "add", "shared.txt")
            _git_ok(work, "commit", "-m", "hotfix: main conflict")

            # P1-1: head conflict must eject BOTH A and B and replay nothing
            item_a = _make_item(sha_a, 901, created_at=PRE_CUTOFF_TS)
            item_b = _make_item(sha_b, 902, combine_with=[sha_a], created_at=POST_CUTOFF_TS)
            replayed, ejected = replay_verified_commits([item_a, item_b], lambda args: _git(work, *args))
            self.assertEqual(replayed, [])
            self.assertEqual({e.get("commit") for e in ejected}, {sha_a, sha_b})
            self.assertTrue(all(e.get("reason") == "combine_with_commit_head_conflict" for e in ejected))

            # P1-2: standalone B when A is absent from replay list must fail closed and not land solo
            replayed_solo, ejected_solo = replay_verified_commits([item_b], lambda args: _git(work, *args))
            self.assertEqual(replayed_solo, [])
            self.assertEqual([e.get("commit") for e in ejected_solo], [sha_b])
            self.assertEqual(ejected_solo[0].get("reason"), "combine_with_commit_missing_target")


    def test_midline_triple_backticks_do_not_hide_supersedes_or_combine_markers(self) -> None:
        sha = "a" * 40
        sneaky_sup = f"See ```foo\n<!-- aimba-supersedes-commit: {sha} -->\nbar``` end"
        import _release_train_combine_commit as _comb
        self.assertTrue(_comb.has_supersedes_commit_marker(sneaky_sup))
        sneaky_comb = f"See ```foo\n<!-- aimba-combine-with-commit: {sha} -->\nbar``` end"
        self.assertTrue(_comb.has_combine_with_commit_marker(sneaky_comb))
        self.assertEqual(_comb.parse_combine_with_commit_refs(sneaky_comb), frozenset({sha}))

    def test_combine_commit_preserves_attestation_and_supersedes_markers(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-comb-markers-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-21")
            ref_sha = "c" * 40
            (work / "m.txt").write_text("a\n", encoding="utf-8")
            _git_ok(work, "add", "m.txt")
            _git_ok(work, "commit", "-m", f"feat: A\n\n<!-- aimba-retroactive-attestation: {ref_sha} -->\n")
            sha_a = _git_ok(work, "rev-parse", "HEAD")
            (work / "m.txt").write_text("b\n", encoding="utf-8")
            _git_ok(work, "add", "m.txt")
            _git_ok(work, "commit", "-m", f"fix: B\n\nAimba-Supersedes-Commit: {ref_sha}\n")
            sha_b = _git_ok(work, "rev-parse", "HEAD")
            _git_ok(work, "checkout", "main")
            item_a = _make_item(sha_a, 951, created_at=PRE_CUTOFF_TS)
            item_b = _make_item(sha_b, 952, combine_with=[sha_a], created_at=POST_CUTOFF_TS)
            replayed, ejected = replay_verified_commits([item_a, item_b], lambda args: _git(work, *args))
            self.assertEqual(ejected, [])
            self.assertEqual(len(replayed), 2)
            msg = _git_ok(work, "show", "-s", "--format=%B", "HEAD")
            self.assertIn(f"<!-- aimba-retroactive-attestation: {ref_sha} -->", msg)
            self.assertIn(f"Aimba-Supersedes-Commit: {ref_sha}", msg)

    def test_extract_preserved_markers_fail_closed_on_git_show_error_and_unclosed_marker(self) -> None:
        from types import SimpleNamespace
        from _release_train_issue_bundle import extract_preserved_markers_from_commits

        sha_ok = "a" * 40
        with self.assertRaises(RuntimeError) as ctx_rc:
            extract_preserved_markers_from_commits(
                [sha_ok],
                lambda _args: SimpleNamespace(returncode=128, stdout="", stderr="fatal: bad object"),
            )
        self.assertIn("git show failed", str(ctx_rc.exception))

        for bad_body, expected_token in (
            (f"feat: A\n\n<!-- aimba-retroactive-attestation: {sha_ok}\n", "aimba-retroactive-attestation"),
            (f"feat: A\n\n<!-- aimba-supersedes-commit: {sha_ok}\n", "aimba-supersedes-commit"),
        ):
            with self.subTest(marker=expected_token):
                with self.assertRaises(RuntimeError) as ctx_unclosed:
                    extract_preserved_markers_from_commits(
                        [sha_ok],
                        lambda _args, b=bad_body: SimpleNamespace(returncode=0, stdout=b, stderr=""),
                    )
                self.assertIn(expected_token, str(ctx_unclosed.exception))

        # End-to-end: unclosed marker in folded commit aborts synthetic combine commit fail-closed
        with tempfile.TemporaryDirectory(prefix="art-comb-unclosed-") as td:
            work, _ = _init_repo(Path(td))
            _git_ok(work, "checkout", "-b", "release/2026-12-21")
            (work / "m.txt").write_text("a\n", encoding="utf-8")
            _git_ok(work, "add", "m.txt")
            _git_ok(work, "commit", "-m", f"feat: A\n\n<!-- aimba-retroactive-attestation: {sha_ok}\n")
            sha_a = _git_ok(work, "rev-parse", "HEAD")
            (work / "m.txt").write_text("b\n", encoding="utf-8")
            _git_ok(work, "add", "m.txt")
            _git_ok(work, "commit", "-m", "fix: B")
            sha_b = _git_ok(work, "rev-parse", "HEAD")
            _git_ok(work, "checkout", "main")
            head_before = _git_ok(work, "rev-parse", "HEAD")

            item_a = _make_item(sha_a, 961, created_at=PRE_CUTOFF_TS)
            item_b = _make_item(sha_b, 962, combine_with=[sha_a], created_at=POST_CUTOFF_TS)
            replayed, ejected = replay_verified_commits([item_a, item_b], lambda args: _git(work, *args))
            self.assertEqual(replayed, [])
            self.assertEqual({e.get("commit") for e in ejected}, {sha_a, sha_b})
            self.assertTrue(all(e.get("reason") == "combine_with_commit_git_error" for e in ejected))
            self.assertEqual(_git_ok(work, "rev-parse", "HEAD"), head_before)

    def test_pr_body_prompt_binding_two_layer_contract_fail_closed_for_directives(self) -> None:
        from _release_train_combine_commit import extract_combine_with_commit_refs
        from _release_train_conflict_reconciliation import _extract_verified_pr_body as _extract_supersedes_body
        from _release_train_issue_bundle import _has_verified_pr_body_digest
        from release_train_receipt_ledger import validate_pr_body_prompt_binding

        # Layer 1: ordinary PR without combine/supersedes directives allows empty pr_body_sha256.
        ok_empty, err_empty = validate_pr_body_prompt_binding(
            "Independent PR review for PR #100", "", role="reviewer_1", sid="s1"
        )
        self.assertTrue(ok_empty, err_empty)

        # Layer 2: PR carrying Aimba-Combine-With-Commit or Aimba-Supersedes-Commit with empty
        # verified_pr_body_sha256 must be strictly Fail-Closed rejected downstream.
        target_sha = "a" * 40
        item_sha = "b" * 40
        for directive_line in (
            f"Aimba-Combine-With-Commit: {target_sha}",
            f"Aimba-Supersedes-Commit: {target_sha}",
        ):
            with self.subTest(directive=directive_line):
                item = {
                    "commit": {"sha": item_sha},
                    "pr_number": 999,
                    "pr_meta": {"body": f"fix\n\n{directive_line}\n", "headRefOid": item_sha},
                    "review_evidence": {
                        "verified_head_sha": item_sha,
                        "verified_pr_body_sha256": "",
                    },
                }
                self.assertFalse(_has_verified_pr_body_digest(item, item_sha))
                self.assertEqual(
                    extract_combine_with_commit_refs(
                        item,
                        has_verified_evidence_fn=lambda _it, _sha: True,
                        evidence_matches_fn=lambda _it, _sha, **_kw: True,
                    ),
                    (),
                )
                self.assertEqual(_extract_supersedes_body(item, item_sha), "")


if __name__ == "__main__":
    unittest.main()

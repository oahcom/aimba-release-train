"""Regression tests for Stage 0B-4: cross-wave bidirectional Aimba-Combine-With-Commit pull & unified atomic units."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci._release_train_attested_replay import (
    prepare_staging_attested_batch,
    truncate_prepared_batch,
)
from scripts.ci._release_train_batch_floor import pack_stream_atomic_units
from scripts.ci.release_train_git_utils import replay_verified_commits

REPO_NAME = "oahcom/AiMemoryBrainArchitecture"


def _git(repo: Path, *args: str) -> str:
    p = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
        cwd=str(repo), capture_output=True, text=True, check=True,
    )
    return p.stdout.strip()


def _make_run_git(repo: Path):
    def _run(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
            cwd=str(repo), capture_output=True, text=True, check=False,
        )
    return _run


def _make_verified_record(
    sha: str,
    pr_number: int,
    *,
    body: str,
    labels: Sequence[str] = ("ready-for-release", "no-issue-required"),
    closing_issues: Sequence[int] = (),
    combine_with_commits: Optional[Sequence[str]] = None,
    comments: Sequence[Dict[str, Any]] = (),
    include_evidence: bool = True,
    verified_body_override: Optional[str] = None,
    reason: str = "",
    blocked_attestor: bool = False,
) -> Dict[str, Any]:
    rec: Dict[str, Any] = {
        "commit": {"sha": sha, "subject": f"PR #{pr_number}", "message": f"PR #{pr_number}\n\n{body}"},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "mergedAt": "2026-12-26T00:00:00Z",
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "title": f"PR #{pr_number}",
            "body": body,
            "labels": [{"name": lb} for lb in labels],
            "closingIssuesReferences": [
                {"number": n, "repository": {"nameWithOwner": REPO_NAME}} for n in closing_issues
            ],
            "comments": list(comments),
        },
    }
    if include_evidence:
        digest_src = body if verified_body_override is None else verified_body_override
        ev: Dict[str, Any] = {
            "verified_head_sha": sha,
            "verified_pr_body_sha256": hashlib.sha256(digest_src.encode("utf-8")).hexdigest(),
        }
        if combine_with_commits is not None:
            ev["combine_with_commits"] = list(combine_with_commits)
        rec["review_evidence"] = ev
    if reason:
        rec["reason"] = reason
    if blocked_attestor:
        rec["blocked_attestor"] = True
    return rec


class TestCombineCrossWaveBidirectionalPull(unittest.TestCase):
    def _init_repo(self) -> Tuple[Path, str]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init", "-b", "main")
        (repo / "shared.txt").write_text("v1\n", encoding="utf-8")
        _git(repo, "add", "shared.txt")
        _git(repo, "commit", "-m", "chore: base")
        return repo, _git(repo, "rev-parse", "HEAD")

    def test_a_no_issue_conflicting_target_pulls_tail_combiner_and_replays_zero_conflict(self) -> None:
        repo, base_sha = self._init_repo()
        # Hotfix on main that conflicts with target A alone
        (repo / "shared.txt").write_text("hotfix\n", encoding="utf-8")
        _git(repo, "add", "shared.txt")
        _git(repo, "commit", "-m", "fix: main hotfix")
        main_sha = _git(repo, "rev-parse", "HEAD")

        # Release branch from base_sha
        _git(repo, "checkout", "-b", "release", base_sha)
        (repo / "shared.txt").write_text("a-conflict\n", encoding="utf-8")
        (repo / "feature.txt").write_text("feature-a\n", encoding="utf-8")
        _git(repo, "add", "shared.txt", "feature.txt")
        _git(repo, "commit", "-m", "feat: target A (#4400)\n\nno-issue change")
        sha_a = _git(repo, "rev-parse", "HEAD")

        (repo / "other.txt").write_text("unrelated\n", encoding="utf-8")
        _git(repo, "add", "other.txt")
        _git(repo, "commit", "-m", "chore: unrelated (#4401)")
        sha_x = _git(repo, "rev-parse", "HEAD")

        body_b = f"Reconcile with main hotfix.\n\nAimba-Combine-With-Commit: {sha_a}"
        (repo / "shared.txt").write_text("hotfix\n", encoding="utf-8")
        (repo / "feature.txt").write_text("feature-a+b\n", encoding="utf-8")
        _git(repo, "add", "shared.txt", "feature.txt")
        _git(repo, "commit", "-m", f"fix: combine A (#4858)\n\n{body_b}")
        sha_b = _git(repo, "rev-parse", "HEAD")

        rec_a = _make_verified_record(sha_a, 4400, body="no-issue change")
        rec_b = _make_verified_record(sha_b, 4858, body=body_b, combine_with_commits=[sha_a])

        audited_calls: List[Tuple[Tuple[str, ...], Tuple[str, ...]]] = []

        def run_audit_fn(shas: Sequence[str], *, tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            audited_calls.append((tuple(shas), tuple(tail_shas)))
            return ([dict(rec_b)] if sha_b in shas else []), []

        ejected: List[Dict[str, Any]] = []
        bundled = prepare_staging_attested_batch(
            verified_integrated=[rec_a],
            raw_commit_shas=[sha_a, sha_x, sha_b],
            already_replayed_shas=set(),
            run_audit_fn=run_audit_fn,
            ejected=ejected,
            batch_state={},
            repo_dir=str(repo),
            repo_name=REPO_NAME,
        )
        self.assertEqual([it["pr_number"] for it in bundled], [4400, 4858])
        self.assertEqual(ejected, [])
        self.assertEqual(bundled[0]["atomic_unit_id"], bundled[1]["atomic_unit_id"])
        self.assertEqual(len(audited_calls), 1)
        self.assertEqual(audited_calls[0][0], (sha_b,))

        # Replay on staging branched from main_sha -> zero conflict via upfront combine
        _git(repo, "checkout", "-B", "staging", main_sha)
        replayed, replay_ejected = replay_verified_commits(bundled, _make_run_git(repo))
        self.assertEqual(replay_ejected, [])
        self.assertEqual([it["pr_number"] for it in replayed], [4400, 4858])
        self.assertTrue(all(it.get("combine_with_commit_replay") for it in replayed))
        self.assertEqual((repo / "shared.txt").read_text(encoding="utf-8"), "hotfix\n")
        self.assertEqual((repo / "feature.txt").read_text(encoding="utf-8"), "feature-a+b\n")

    def test_b_dual_targets_tail_combiner_and_attestor_unified_atomic_unit_not_split(self) -> None:
        repo, base_sha = self._init_repo()
        _git(repo, "checkout", "-b", "release", base_sha)

        (repo / "a1.txt").write_text("a1\n", encoding="utf-8")
        _git(repo, "add", "a1.txt")
        _git(repo, "commit", "-m", "feat: target A (#4400)")
        sha_a = _git(repo, "rev-parse", "HEAD")

        (repo / "a2.txt").write_text("a2\n", encoding="utf-8")
        _git(repo, "add", "a2.txt")
        _git(repo, "commit", "-m", "fix: target A2 (#4429)\n\nCloses #4409")
        sha_a2 = _git(repo, "rev-parse", "HEAD")

        att_block = json.dumps({"version": 1, "attested_commits": [sha_a2], "reason": "1-to-1 attest"})
        body_c = f"<!-- aimba-retroactive-attestation: {att_block} -->"
        (repo / "c.txt").write_text("c\n", encoding="utf-8")
        _git(repo, "add", "c.txt")
        _git(repo, "commit", "-m", f"docs: attest A2 (#4857)\n\n{body_c}")
        sha_c = _git(repo, "rev-parse", "HEAD")

        body_b = f"Combine A and A2.\n\nAimba-Combine-With-Commit: {sha_a}, {sha_a2}"
        (repo / "b.txt").write_text("b\n", encoding="utf-8")
        _git(repo, "add", "b.txt")
        _git(repo, "commit", "-m", f"fix: combine A+A2 (#4858)\n\n{body_b}")
        sha_b = _git(repo, "rev-parse", "HEAD")

        rec_a = _make_verified_record(sha_a, 4400, body="target A")
        rec_a2_blocked = _make_verified_record(
            sha_a2, 4429, body="Closes #4409", labels=("release-ejected",),
            closing_issues=(4409,), include_evidence=False,
            reason="blocked_attestor:release-ejected", blocked_attestor=True,
        )
        rec_a2_attested = _make_verified_record(
            sha_a2, 4429, body="Closes #4409", labels=("release-ejected",),
            closing_issues=(4409,), include_evidence=False,
        )
        rec_a2_attested["attested_by_pr"] = 4857
        rec_a2_attested["verified_via"] = "retroactive_pr_attestation"
        rec_c = _make_verified_record(sha_c, 4857, body=body_c)
        rec_b = _make_verified_record(sha_b, 4858, body=body_b, combine_with_commits=[sha_a, sha_a2])

        meta_map = {4400: rec_a["pr_meta"], 4429: rec_a2_blocked["pr_meta"], 4857: rec_c["pr_meta"], 4858: rec_b["pr_meta"]}
        sha_to_pr = {sha_a: 4400, sha_a2: 4429, sha_c: 4857, sha_b: 4858}

        def run_audit_fn(shas: Sequence[str], *, tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            v, u = [], []
            for s in shas:
                if s == sha_b:
                    v.append(dict(rec_b))
                elif s == sha_c:
                    v.append(dict(rec_c))
                elif s == sha_a2:
                    if sha_c in tail_shas:
                        v.append(dict(rec_a2_attested))
                    else:
                        u.append(dict(rec_a2_blocked))
            return v, u

        ejected: List[Dict[str, Any]] = []
        bundled = prepare_staging_attested_batch(
            verified_integrated=[rec_a],
            raw_commit_shas=[sha_a, sha_a2, sha_c, sha_b],
            already_replayed_shas=set(),
            run_audit_fn=run_audit_fn,
            ejected=ejected,
            batch_state={},
            repo_dir=str(repo),
            repo_name=REPO_NAME,
            get_pr_meta=lambda n: meta_map.get(n),
            resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        self.assertEqual([it["pr_number"] for it in bundled], [4400, 4429, 4857, 4858])
        self.assertEqual(ejected, [])
        unit_ids = {it["atomic_unit_id"] for it in bundled}
        self.assertEqual(len(unit_ids), 1)

        # pack_stream_atomic_units & truncate_prepared_batch must never split the 4-commit unit
        packed_all, rem_all = pack_stream_atomic_units(bundled, [], effective_max=1, hard_cap=10)
        self.assertEqual([it["pr_number"] for it in packed_all], [4400, 4429, 4857, 4858])
        self.assertEqual(rem_all, [])
        packed_none, rem_none = pack_stream_atomic_units(bundled, [], effective_max=1, hard_cap=3)
        self.assertEqual(packed_none, [])
        self.assertEqual([it["pr_number"] for it in rem_none], [4400, 4429, 4857, 4858])
        kept_trunc, def_trunc = truncate_prepared_batch(bundled, effective_max=1)
        self.assertEqual([it["pr_number"] for it in kept_trunc], [4400, 4429, 4857, 4858])
        self.assertEqual(def_trunc, [])

    def test_c_combiner_scanned_first_pulls_target_from_unseen_tail_eliminating_missing_target(self) -> None:
        repo, base_sha = self._init_repo()
        (repo / "shared.txt").write_text("hotfix\n", encoding="utf-8")
        _git(repo, "add", "shared.txt")
        _git(repo, "commit", "-m", "fix: main hotfix")
        main_sha = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "-b", "release", base_sha)
        (repo / "shared.txt").write_text("a-conflict\n", encoding="utf-8")
        (repo / "feature.txt").write_text("feature-a\n", encoding="utf-8")
        _git(repo, "add", "shared.txt", "feature.txt")
        _git(repo, "commit", "-m", "feat: target A (#4400)")
        sha_a = _git(repo, "rev-parse", "HEAD")

        body_b = f"Aimba-Combine-With-Commit: {sha_a}"
        (repo / "shared.txt").write_text("hotfix\n", encoding="utf-8")
        (repo / "feature.txt").write_text("feature-a+b-resolved\n", encoding="utf-8")
        _git(repo, "add", "shared.txt", "feature.txt")
        _git(repo, "commit", "-m", f"fix: combine A (#4858)\n\n{body_b}")
        sha_b = _git(repo, "rev-parse", "HEAD")

        rec_a = _make_verified_record(sha_a, 4400, body="target A")
        rec_b = _make_verified_record(sha_b, 4858, body=body_b, combine_with_commits=[sha_a])

        ejected: List[Dict[str, Any]] = []
        bundled = prepare_staging_attested_batch(
            verified_integrated=[rec_b],
            raw_commit_shas=[sha_a, sha_b],
            already_replayed_shas=set(),
            run_audit_fn=lambda shas, **kw: ([dict(rec_a)] if sha_a in shas else [], []),
            ejected=ejected,
            batch_state={},
            repo_dir=str(repo),
            repo_name=REPO_NAME,
        )
        self.assertEqual([it["pr_number"] for it in bundled], [4400, 4858])
        self.assertEqual(bundled[0]["atomic_unit_id"], bundled[1]["atomic_unit_id"])
        self.assertEqual(ejected, [])

        _git(repo, "checkout", "-B", "staging", main_sha)
        replayed, replay_ejected = replay_verified_commits(bundled, _make_run_git(repo))
        self.assertEqual(replay_ejected, [])
        self.assertEqual([it["pr_number"] for it in replayed], [4400, 4858])
        self.assertEqual((repo / "shared.txt").read_text(encoding="utf-8"), "hotfix\n")
        self.assertEqual((repo / "feature.txt").read_text(encoding="utf-8"), "feature-a+b-resolved\n")

    def test_d1_forged_or_unverified_tail_combine_message_fails_closed(self) -> None:
        repo, base_sha = self._init_repo()
        _git(repo, "checkout", "-b", "release", base_sha)
        (repo / "a.txt").write_text("a\n", encoding="utf-8")
        _git(repo, "add", "a.txt")
        _git(repo, "commit", "-m", "feat: target A (#4400)")
        sha_a = _git(repo, "rev-parse", "HEAD")

        # Unverified tail commit claiming Aimba-Combine-With-Commit: sha_a
        (repo / "u.txt").write_text("u\n", encoding="utf-8")
        _git(repo, "add", "u.txt")
        _git(repo, "commit", "-m", f"chore: unverified (#4901)\n\nAimba-Combine-With-Commit: {sha_a}")
        sha_u = _git(repo, "rev-parse", "HEAD")

        # Verified tail commit whose git commit message forges Aimba-Combine-With-Commit: sha_a,
        # but whose verified PR body / review_evidence does NOT declare sha_a
        (repo / "f.txt").write_text("f\n", encoding="utf-8")
        _git(repo, "add", "f.txt")
        _git(repo, "commit", "-m", f"chore: forged msg (#4902)\n\nAimba-Combine-With-Commit: {sha_a}")
        sha_f = _git(repo, "rev-parse", "HEAD")

        rec_a = _make_verified_record(sha_a, 4400, body="target A")
        rec_u = _make_verified_record(sha_u, 4901, body=f"Aimba-Combine-With-Commit: {sha_a}", include_evidence=False, reason="missing_review_evidence")
        rec_f = _make_verified_record(sha_f, 4902, body="innocent verified body without combine marker")

        def run_audit_fn(shas: Sequence[str], **kw) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            v, u = [], []
            if sha_f in shas:
                v.append(dict(rec_f))
            if sha_u in shas:
                u.append(dict(rec_u))
            return v, u

        ejected: List[Dict[str, Any]] = []
        bundled = prepare_staging_attested_batch(
            verified_integrated=[rec_a],
            raw_commit_shas=[sha_a, sha_u, sha_f],
            already_replayed_shas=set(),
            run_audit_fn=run_audit_fn,
            ejected=ejected,
            batch_state={},
            repo_dir=str(repo),
            repo_name=REPO_NAME,
        )
        # Strictly Fail-Closed: neither sha_u nor sha_f enters bundled, and A is not poisoned by forged sha_u
        self.assertEqual([it["pr_number"] for it in bundled], [4400])
        self.assertEqual(ejected, [])

    def test_d2_hard_label_and_ori_true_targets_fail_closed_and_defer_combiner(self) -> None:
        for case_name, target_labels, target_comments in (
            ("owner_reject_label", ("release-ejected", "owner-reject"), ()),
            (
                "owner_reject_isolation_comment",
                ("release-ejected",),
                ({"body": "Isolated.\n<!-- aimba-owner-reject-isolation -->"},),
            ),
        ):
            with self.subTest(case=case_name):
                repo, base_sha = self._init_repo()
                _git(repo, "checkout", "-b", "release", base_sha)

                (repo / "a.txt").write_text("a\n", encoding="utf-8")
                _git(repo, "add", "a.txt")
                _git(repo, "commit", "-m", "fix: blocked target A (#4431)")
                sha_a = _git(repo, "rev-parse", "HEAD")

                att_block = json.dumps({"version": 1, "attested_commits": [sha_a], "reason": "attempt attest"})
                body_c = f"<!-- aimba-retroactive-attestation: {att_block} -->"
                (repo / "c.txt").write_text("c\n", encoding="utf-8")
                _git(repo, "add", "c.txt")
                _git(repo, "commit", "-m", f"docs: attestor (#4857)\n\n{body_c}")
                sha_c = _git(repo, "rev-parse", "HEAD")

                body_b = f"Aimba-Combine-With-Commit: {sha_a}"
                (repo / "b.txt").write_text("b\n", encoding="utf-8")
                _git(repo, "add", "b.txt")
                _git(repo, "commit", "-m", f"fix: combiner B (#4858)\n\n{body_b}")
                sha_b = _git(repo, "rev-parse", "HEAD")

                rec_a_blocked = _make_verified_record(
                    sha_a, 4431, body="blocked target", labels=target_labels,
                    comments=target_comments, include_evidence=False,
                    reason="blocked_attestor:owner-reject", blocked_attestor=True,
                )
                rec_c = _make_verified_record(sha_c, 4857, body=body_c)
                rec_b = _make_verified_record(sha_b, 4858, body=body_b, combine_with_commits=[sha_a])

                ejected: List[Dict[str, Any]] = []
                bundled = prepare_staging_attested_batch(
                    verified_integrated=[rec_c, rec_b],
                    raw_commit_shas=[sha_a, sha_c, sha_b],
                    already_replayed_shas=set(),
                    run_audit_fn=lambda shas, **kw: ([], [dict(rec_a_blocked)] if sha_a in shas else []),
                    ejected=ejected,
                    batch_state={},
                    repo_dir=str(repo),
                    repo_name=REPO_NAME,
                )
                bundled_prs = {it["pr_number"] for it in bundled}
                self.assertNotIn(4431, bundled_prs)
                self.assertNotIn(4858, bundled_prs)
                self.assertTrue(
                    any(
                        e.get("number") == 4858 and "atomic_unit_blocked_by_unverified_sibling" in str(e.get("reason", ""))
                        for e in ejected
                    )
                )


if __name__ == "__main__":
    unittest.main()

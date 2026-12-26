"""Regression tests for Stage 0B-5b: Phase 2 evidence gate accepts promoted-main retroactive attestors."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, Sequence, Tuple

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci._release_train_integration_sync import _build_replayed_candidate_prs
from scripts.ci._release_train_promotion_split_helpers import verify_single_candidate_evidence
from scripts.ci.release_train_evidence import verify_rebased_review_evidence
from scripts.ci.release_train_git_utils import _run_git
from scripts.ci.release_train_promotion_entry import _build_promotion_candidates
from scripts.ci.release_train_promotion_split import (
    PromotionCandidate,
    _CHERRY_PICK_FOOTER_RE,
    verify_candidate_evidence,
)
from scripts.ci.release_train_selection import CandidatePR

REPO_NAME = "oahcom/AiMemoryBrainArchitecture"
RELEASE_BRANCH = "release/2026-12-26"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _attest_block(target_shas: Sequence[str], reason: str = "retroactive main attest") -> str:
    payload = {"version": 1, "attested_commits": list(target_shas), "reason": reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload, separators=(',', ':'))} -->"


def _always_reject_verifier(comments: Sequence[Any], expected_sha: str, **_kwargs: Any) -> Tuple[bool, str]:
    return False, "missing valid AIMBA_REVIEW_EVIDENCE"


class TestStage0B5bPhase2PromotedMainEvidence(unittest.TestCase):
    def _init_repo(self) -> Tuple[Path, str]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init", "-b", "main")
        (repo / "base.txt").write_text("base\n", encoding="utf-8")
        _git(repo, "add", "base.txt")
        _git(repo, "commit", "-m", "chore: base")
        return repo, _git(repo, "rev-parse", "HEAD")

    def _commit_file(self, repo: Path, filename: str, content: str, msg: str) -> str:
        (repo / filename).write_text(content, encoding="utf-8")
        _git(repo, "add", filename)
        _git(repo, "commit", "-m", msg)
        return _git(repo, "rev-parse", "HEAD")

    def _verify_single(self, repo: Path, cand: PromotionCandidate) -> Tuple[bool, str]:
        return verify_single_candidate_evidence(
            cand,
            repo=REPO_NAME,
            repo_dir=str(repo),
            review_verifier=_always_reject_verifier,
            session_verifier=None,
            fetch_commit=None,
            run_git_fn=_run_git,
            verify_evidence_fn=verify_rebased_review_evidence,
            cherry_pick_footer_re=_CHERRY_PICK_FOOTER_RE,
        )

    def test_a_replayed_and_direct_integrated_commits_accepted_via_promoted_main_attestor(self) -> None:
        repo, base_sha = self._init_repo()
        _git(repo, "checkout", "-b", "orig-release", base_sha)
        src_sha = self._commit_file(repo, "a.txt", "feat a\n", "feat: legacy PR (#4317)")

        # Replayed commit on today's branch with cherry-pick -x footer
        _git(repo, "checkout", "-b", RELEASE_BRANCH, base_sha)
        _git(repo, "cherry-pick", "-x", src_sha)
        replayed_sha = _git(repo, "rev-parse", "HEAD")

        # Direct integrated commit without cherry-pick footer
        direct_sha = self._commit_file(repo, "b.txt", "feat b\n", "feat: direct PR (#4337)")

        # Promoted attestor commit on main carrying retroactive attestation for both src_sha and direct_sha
        _git(repo, "checkout", "main")
        m_sha = self._commit_file(
            repo,
            "attest.md",
            "attested\n",
            f"docs: retroactive attest (#4857)\n\n{_attest_block([src_sha, direct_sha])}",
        )

        cand_replayed = PromotionCandidate(
            sha=replayed_sha,
            pr_number=4317,
            head_sha=src_sha,
            comments=(),
            is_open_pr=False,
            attested_by_pr=4857,
            attested_by_promoted_main_pr=True,
            attested_by_promoted_main_sha=m_sha,
        )
        cand_direct = PromotionCandidate(
            sha=direct_sha,
            pr_number=4337,
            head_sha=direct_sha,
            comments=(),
            is_open_pr=False,
            attested_by_pr=4857,
            attested_by_promoted_main_pr=True,
            attested_by_promoted_main_sha=m_sha,
        )

        ok_r, reason_r = self._verify_single(repo, cand_replayed)
        self.assertTrue(ok_r)
        self.assertEqual(reason_r, "retroactive_pr_attestation_promoted_on_main")

        ok_d, reason_d = self._verify_single(repo, cand_direct)
        self.assertTrue(ok_d)
        self.assertEqual(reason_d, "retroactive_pr_attestation_promoted_on_main")

        verified, failures = verify_candidate_evidence(
            [cand_replayed, cand_direct],
            repo=REPO_NAME,
            repo_dir=str(repo),
            review_verifier=_always_reject_verifier,
        )
        self.assertEqual([c.pr_number for c in verified], [4317, 4337])
        self.assertEqual(failures, [])

    def test_b_open_pr_strictly_rejected_even_with_forged_promoted_main_fields(self) -> None:
        repo, base_sha = self._init_repo()
        _git(repo, "checkout", "-b", "open-pr-branch", base_sha)
        open_sha = self._commit_file(repo, "open.txt", "open\n", "feat: open PR (#9001)")

        _git(repo, "checkout", "main")
        m_sha = self._commit_file(
            repo,
            "attest.md",
            "attested\n",
            f"docs: attest open (#4857)\n\n{_attest_block([open_sha])}",
        )

        forged_open = PromotionCandidate(
            sha=open_sha,
            pr_number=9001,
            head_sha=open_sha,
            comments=(),
            is_open_pr=True,
            attested_by_pr=4857,
            attested_by_promoted_main_pr=True,
            attested_by_promoted_main_sha=m_sha,
        )

        ok, reason = self._verify_single(repo, forged_open)
        self.assertFalse(ok)
        self.assertIn("missing valid AIMBA_REVIEW_EVIDENCE", reason)

        verified, failures = verify_candidate_evidence(
            [forged_open],
            repo=REPO_NAME,
            repo_dir=str(repo),
            review_verifier=_always_reject_verifier,
        )
        self.assertEqual(verified, [])
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0].pr_number, 9001)
        self.assertEqual(failures[0].stage, "evidence")

    def test_c_fail_closed_on_invalid_or_mismatched_promoted_main_attestor(self) -> None:
        repo, base_sha = self._init_repo()
        _git(repo, "checkout", "-b", RELEASE_BRANCH, base_sha)
        src_sha = self._commit_file(repo, "a.txt", "a\n", "feat: target (#4339)")
        other_sha = self._commit_file(repo, "other.txt", "other\n", "feat: other (#4340)")

        _git(repo, "checkout", "main")
        m_plain = self._commit_file(
            repo, "m1.txt", "1\n", f"docs: plain ref to {src_sha} without trailer (#4860)"
        )
        m_combine = self._commit_file(
            repo,
            "m2.txt",
            "2\n",
            f"docs: combine (#4861)\n\n<!-- aimba-combine-with-commit: {{\"version\":1,\"commits\":[\"{src_sha}\"]}} -->\nSupersedes: {src_sha}",
        )
        m_wrong_target = self._commit_file(
            repo,
            "m3.txt",
            "3\n",
            f"docs: wrong target (#4862)\n\n{_attest_block([other_sha])}",
        )
        m_valid = self._commit_file(
            repo,
            "m4.txt",
            "4\n",
            f"docs: valid (#4863)\n\n{_attest_block([src_sha])}",
        )

        bad_cases = [
            ("empty_m_sha", dict(attested_by_pr=4863, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha="")),
            ("short_m_sha", dict(attested_by_pr=4863, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha=m_valid[:12])),
            ("nonexistent_m_sha", dict(attested_by_pr=4863, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha="f" * 40)),
            ("missing_att_pr", dict(attested_by_pr=None, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha=m_valid)),
            ("zero_att_pr", dict(attested_by_pr=0, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha=m_valid)),
            ("bool_att_pr", dict(attested_by_pr=True, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha=m_valid)),
            ("flag_false", dict(attested_by_pr=4863, attested_by_promoted_main_pr=False, attested_by_promoted_main_sha=m_valid)),
            ("plain_text_mention", dict(attested_by_pr=4860, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha=m_plain)),
            ("combine_or_supersedes", dict(attested_by_pr=4861, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha=m_combine)),
            ("wrong_target_sha", dict(attested_by_pr=4862, attested_by_promoted_main_pr=True, attested_by_promoted_main_sha=m_wrong_target)),
        ]

        for label, kwargs in bad_cases:
            with self.subTest(case=label):
                cand = PromotionCandidate(
                    sha=src_sha,
                    pr_number=4339,
                    head_sha=src_sha,
                    comments=(),
                    is_open_pr=False,
                    **kwargs,  # type: ignore[arg-type]
                )
                ok, reason = self._verify_single(repo, cand)
                self.assertFalse(ok, f"Expected Fail-Closed rejection for {label}")
                self.assertIn("missing valid AIMBA_REVIEW_EVIDENCE", reason)

    def test_d_end_to_end_field_propagation_and_defaults(self) -> None:
        repo, base_sha = self._init_repo()
        _git(repo, "checkout", "-b", "orig-release", base_sha)
        src_sha = self._commit_file(repo, "a.txt", "a\n", "feat: attested (#4405)")
        plain_sha = self._commit_file(repo, "b.txt", "b\n", "feat: normal (#4406)")

        _git(repo, "checkout", "-b", RELEASE_BRANCH, base_sha)
        _git(repo, "cherry-pick", "-x", src_sha)
        replayed_src = _git(repo, "rev-parse", "HEAD")
        _git(repo, "cherry-pick", "-x", plain_sha)
        replayed_plain = _git(repo, "rev-parse", "HEAD")

        _git(repo, "checkout", "main")
        m_sha = self._commit_file(
            repo,
            "attest.md",
            "ok\n",
            f"docs: attest 4405 (#4857)\n\n{_attest_block([src_sha])}",
        )

        replayed_records: Sequence[Dict[str, Any]] = [
            {
                "replayed_sha": replayed_src,
                "commit": {"sha": src_sha},
                "pr_number": 4405,
                "attested_by_pr": 4857,
                "attested_by_promoted_main_pr": True,
                "attested_by_promoted_main_sha": m_sha,
                "pr_meta": {
                    "number": 4405,
                    "title": "feat: attested",
                    "headRefOid": src_sha,
                    "createdAt": "2026-12-25T00:00:00Z",
                    "labels": [],
                    "statusCheckRollup": [],
                    "comments": [],
                },
            },
            {
                "replayed_sha": replayed_plain,
                "commit": {"sha": plain_sha},
                "pr_number": 4406,
                "pr_meta": {
                    "number": 4406,
                    "title": "feat: normal",
                    "headRefOid": plain_sha,
                    "createdAt": "2026-12-25T00:01:00Z",
                    "labels": [],
                    "statusCheckRollup": [],
                    "comments": [],
                },
            },
        ]

        sha_map: Dict[int, str] = {}
        integrated_prs = _build_replayed_candidate_prs(
            replayed_records, RELEASE_BRANCH, sha_map, CandidatePR, repo_name=REPO_NAME
        )
        self.assertEqual(len(integrated_prs), 2)
        pr_att, pr_norm = integrated_prs[0], integrated_prs[1]

        self.assertEqual(pr_att.attested_by_pr, 4857)
        self.assertIs(pr_att.attested_by_promoted_main_pr, True)
        self.assertEqual(pr_att.attested_by_promoted_main_sha, m_sha)

        self.assertIsNone(pr_norm.attested_by_pr)
        self.assertIs(pr_norm.attested_by_promoted_main_pr, False)
        self.assertEqual(pr_norm.attested_by_promoted_main_sha, "")

        promo_cands, _pr_by_sha = _build_promotion_candidates(
            [4405, 4406], integrated_prs, [4405, 4406], sha_map
        )
        self.assertEqual(len(promo_cands), 2)
        cand_att, cand_norm = promo_cands[0], promo_cands[1]

        self.assertEqual(cand_att.attested_by_pr, 4857)
        self.assertIs(cand_att.attested_by_promoted_main_pr, True)
        self.assertEqual(cand_att.attested_by_promoted_main_sha, m_sha)
        self.assertFalse(cand_att.is_open_pr)

        self.assertIsNone(cand_norm.attested_by_pr)
        self.assertIs(cand_norm.attested_by_promoted_main_pr, False)
        self.assertEqual(cand_norm.attested_by_promoted_main_sha, "")

        verified, failures = verify_candidate_evidence(
            promo_cands,
            repo=REPO_NAME,
            repo_dir=str(repo),
            review_verifier=_always_reject_verifier,
        )
        self.assertEqual([c.pr_number for c in verified], [4405])
        self.assertEqual([f.pr_number for f in failures], [4406])


if __name__ == "__main__":
    unittest.main()

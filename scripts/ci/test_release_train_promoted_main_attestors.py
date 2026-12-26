"""Regression tests for Stage 0B-5: PR records retroactively attested by a verified PR promoted to origin/main."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci._release_train_attested_replay import (
    prepare_staging_attested_batch,
    resolve_missing_tail_attestors,
)
from scripts.ci.release_train_convergence import (
    bundle_attested_convergence_pairs,
    enforce_replayed_pair_atomicity,
)
from scripts.ci.release_train_integration import audit_integrated_commits

REPO_NAME = "oahcom/AiMemoryBrainArchitecture"
INTEGRATION_BRANCH = "release/2026-12-26"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-c", "user.name=test", "-c", "user.email=test@local", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _attest_block(target_shas: Sequence[str], reason: str = "1-to-1 attest") -> str:
    payload = {"version": 1, "attested_commits": list(target_shas), "reason": reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload, separators=(',', ':'))} -->"


def _make_pr_meta(
    pr_number: int,
    sha: str,
    *,
    body: str = "",
    labels: Sequence[str] = ("ready-for-release",),
    closing_issues: Sequence[int] = (),
    comments: Sequence[Dict[str, Any]] = (),
    base_ref: str = INTEGRATION_BRANCH,
) -> Dict[str, Any]:
    return {
        "number": pr_number,
        "state": "MERGED",
        "mergedAt": "2026-12-26T00:00:00Z",
        "baseRefName": base_ref,
        "headRefOid": sha,
        "mergeCommit": {"oid": sha},
        "title": f"PR #{pr_number}",
        "body": body,
        "labels": [{"name": lb} for lb in labels],
        "closingIssuesReferences": [
            {"number": n, "repository": {"nameWithOwner": REPO_NAME}}
            for n in closing_issues
        ],
        "comments": list(comments),
    }


def _commit_dict(repo: Path, sha: str) -> Dict[str, str]:
    msg = _git(repo, "show", "-s", "--format=%B", sha)
    subj = msg.splitlines()[0] if msg else ""
    return {"sha": sha, "subject": subj, "message": msg}


class TestPromotedMainAttestors(unittest.TestCase):
    def _init_repo(self) -> Tuple[Path, str]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        repo = Path(td.name)
        _git(repo, "init", "-b", "main")
        (repo / "base.txt").write_text("base\n", encoding="utf-8")
        _git(repo, "add", "base.txt")
        _git(repo, "commit", "-m", "chore: base")
        return repo, _git(repo, "rev-parse", "HEAD")

    def _setup_release_a_b_on_main(
        self,
        *,
        b_body_fn: Optional[Any] = None,
        a_after_b: bool = False,
    ) -> Tuple[Path, str, str, str, str]:
        """Create base -> release(A, B) and cherry-pick B onto main -> main_sha."""
        repo, base_sha = self._init_repo()
        _git(repo, "checkout", "-b", INTEGRATION_BRANCH, base_sha)

        if not a_after_b:
            (repo / "a.txt").write_text("feature-a\n", encoding="utf-8")
            _git(repo, "add", "a.txt")
            _git(repo, "commit", "-m", "feat: target A (#4429)\n\nCloses #4409")
            sha_a = _git(repo, "rev-parse", "HEAD")

            b_body = b_body_fn(sha_a) if b_body_fn else _attest_block([sha_a])
            (repo / "b.txt").write_text("attest-b\n", encoding="utf-8")
            _git(repo, "add", "b.txt")
            _git(repo, "commit", "-m", f"docs: attest A (#4857)\n\n{b_body}")
            sha_b = _git(repo, "rev-parse", "HEAD")
        else:
            # Create A on a separate sibling branch so A is NOT an ancestor of B
            _git(repo, "checkout", "-b", "sibling-a", base_sha)
            (repo / "a.txt").write_text("feature-a\n", encoding="utf-8")
            _git(repo, "add", "a.txt")
            _git(repo, "commit", "-m", "feat: target A (#4429)\n\nCloses #4409")
            sha_a = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", INTEGRATION_BRANCH)
            b_body = b_body_fn(sha_a) if b_body_fn else _attest_block([sha_a])
            (repo / "b.txt").write_text("attest-b\n", encoding="utf-8")
            _git(repo, "add", "b.txt")
            _git(repo, "commit", "-m", f"docs: attest A (#4857)\n\n{b_body}")
            sha_b = _git(repo, "rev-parse", "HEAD")

        # Cherry-pick B onto main (simulating B already promoted to origin/main)
        _git(repo, "checkout", "main")
        _git(repo, "cherry-pick", sha_b)
        m_sha = _git(repo, "rev-parse", "HEAD")
        _git(repo, "checkout", INTEGRATION_BRANCH)
        return repo, base_sha, sha_a, sha_b, m_sha

    def test_a_promoted_main_attestor_upgrades_pr_and_passes_combiner_pipeline(self) -> None:
        """(a) PR A attested by promoted-to-main PR B upgrades cleanly and lands with combiner C."""
        repo, _base, sha_a, sha_b, m_sha = self._setup_release_a_b_on_main()

        # Add combiner PR C referencing A via Aimba-Combine-With-Commit
        c_body = f"Refs #4409\nAimba-Combine-With-Commit: {sha_a}"
        (repo / "c.txt").write_text("combine-c\n", encoding="utf-8")
        _git(repo, "add", "c.txt")
        _git(repo, "commit", "-m", f"fix: combine A (#4858)\n\n{c_body}")
        sha_c = _git(repo, "rev-parse", "HEAD")

        b_body = _attest_block([sha_a])
        meta_map: Dict[int, Dict[str, Any]] = {
            4429: _make_pr_meta(4429, sha_a, body="Closes #4409", labels=("release-ejected",), closing_issues=(4409,)),
            4857: _make_pr_meta(4857, sha_b, body=b_body, labels=("ready-for-release", "no-issue-required")),
            4858: _make_pr_meta(4858, sha_c, body=c_body, labels=("ready-for-release",), closing_issues=(4409,)),
        }

        def verify_evidence(meta: Mapping[str, Any]) -> Tuple[bool, str, Dict[str, Any]]:
            num = int(meta["number"])
            if num == 4857:
                return True, "ok", {
                    "verified_head_sha": sha_b,
                    "verified_pr_body_sha256": hashlib.sha256(b_body.encode("utf-8")).hexdigest(),
                }
            if num == 4858:
                return True, "ok", {
                    "verified_head_sha": sha_c,
                    "verified_pr_body_sha256": hashlib.sha256(c_body.encode("utf-8")).hexdigest(),
                    "combine_with_commits": [sha_a],
                }
            return False, "missing review evidence", {}

        # Stage 1: audit_integrated_commits (B is in already_replayed_shas, pending=[A, C])
        verified, unverified = audit_integrated_commits(
            [_commit_dict(repo, sha_a), _commit_dict(repo, sha_c)],
            fetch_pr_meta=lambda n: meta_map.get(n),
            verify_evidence=verify_evidence,
            repo_dir=str(repo),
            integration_branch=INTEGRATION_BRANCH,
            main_sha=m_sha,
            already_replayed_shas={sha_b},
        )
        self.assertEqual(unverified, [])
        self.assertEqual([v["pr_number"] for v in verified], [4429, 4858])
        rec_a = verified[0]
        self.assertEqual(rec_a["attested_by_pr"], 4857)
        self.assertIs(rec_a["attested_by_promoted_main_pr"], True)
        self.assertEqual(rec_a["attested_by_promoted_main_sha"], m_sha)
        self.assertIn("retroactive_pr_attestation", rec_a["verified_via"])
        self.assertNotIn("reason", rec_a)
        self.assertIn("prior_reason", rec_a)

        # Stage 2: resolve_missing_tail_attestors skips promoted-main-attested A
        targets, rem_tail = resolve_missing_tail_attestors(
            verified, [], [sha_b], repo_dir=str(repo), get_pr_meta=lambda n: meta_map.get(n),
        )
        self.assertEqual((targets, rem_tail), ([], []))

        # Stage 3: bundle_attested_convergence_pairs keeps A without needing B in batch
        kept, deferred = bundle_attested_convergence_pairs(verified)
        self.assertEqual(deferred, [])
        self.assertEqual([it["pr_number"] for it in kept], [4429, 4858])

        # Stage 4: prepare_staging_attested_batch passes [A, C] together as one unified atomic unit
        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        bundled = prepare_staging_attested_batch(
            verified_integrated=verified,
            raw_commit_shas=[sha_a, sha_b, sha_c],
            already_replayed_shas={sha_b},
            run_audit_fn=lambda shas: ([], []),
            ejected=ejected,
            batch_state=batch_state,
            repo_dir=str(repo),
            repo_name=REPO_NAME,
            get_pr_meta=lambda n: meta_map.get(n),
        )
        self.assertEqual(ejected, [])
        self.assertEqual([it["pr_number"] for it in bundled], [4429, 4858])
        self.assertEqual(bundled[0]["atomic_unit_id"], bundled[1]["atomic_unit_id"])

        # Stage 5: enforce_replayed_pair_atomicity passes [A, C] with zero rollback
        expected_units = {bundled[0]["atomic_unit_id"]: {sha_a, sha_c}}
        safe, extra_ej, rollback_needed = enforce_replayed_pair_atomicity(
            bundled, [], expected_units=expected_units, landed_shas={sha_a, sha_c},
        )
        self.assertFalse(rollback_needed)
        self.assertEqual(extra_ej, [])
        self.assertEqual([it["pr_number"] for it in safe], [4429, 4858])

    def test_a_unverified_normal_pr_also_promoted_without_blocked_label(self) -> None:
        """Unverified PR A (no blocking label, failed review evidence) is also promoted via main attestor."""
        repo, _base, sha_a, sha_b, m_sha = self._setup_release_a_b_on_main()
        b_body = _attest_block([sha_a])
        meta_map = {
            4429: _make_pr_meta(4429, sha_a, body="Closes #4409", labels=("ready-for-release",), closing_issues=(4409,)),
            4857: _make_pr_meta(4857, sha_b, body=b_body, labels=("ready-for-release", "no-issue-required")),
        }

        def verify_evidence(meta: Mapping[str, Any]) -> Tuple[bool, str]:
            return (True, "ok") if int(meta["number"]) == 4857 else (False, "no review receipt")

        verified, unverified = audit_integrated_commits(
            [_commit_dict(repo, sha_a)],
            fetch_pr_meta=lambda n: meta_map.get(n),
            verify_evidence=verify_evidence,
            repo_dir=str(repo),
            integration_branch=INTEGRATION_BRANCH,
            main_sha=m_sha,
            already_replayed_shas={sha_b},
        )
        self.assertEqual(unverified, [])
        self.assertEqual(len(verified), 1)
        self.assertEqual(verified[0]["pr_number"], 4429)
        self.assertIs(verified[0]["attested_by_promoted_main_pr"], True)
        self.assertEqual(verified[0]["attested_by_pr"], 4857)
        self.assertEqual(verified[0]["attested_by_promoted_main_sha"], m_sha)

    def test_b_hard_blocked_labels_and_ori_fail_closed(self) -> None:
        """(b) needs-owner-triage / owner-reject / ori=True MUST strictly fail-closed."""
        cases = [
            ("needs-owner-triage", ("needs-owner-triage",), ()),
            ("owner-reject", ("owner-reject",), ()),
            (
                "ori=True",
                ("ready-for-release",),
                ({"body": "<!-- aimba-owner-reject-isolation: blocked by owner -->"},),
            ),
        ]
        for label_desc, labels, comments in cases:
            with self.subTest(case=label_desc):
                repo, _base, sha_a, sha_b, m_sha = self._setup_release_a_b_on_main()
                meta_map = {
                    4429: _make_pr_meta(4429, sha_a, body="Closes #4409", labels=labels, comments=comments),
                    4857: _make_pr_meta(4857, sha_b, body=_attest_block([sha_a])),
                }
                verified, unverified = audit_integrated_commits(
                    [_commit_dict(repo, sha_a)],
                    fetch_pr_meta=lambda n: meta_map.get(n),
                    verify_evidence=lambda m: (True, "ok") if int(m["number"]) == 4857 else (False, "unverified"),
                    repo_dir=str(repo),
                    integration_branch=INTEGRATION_BRANCH,
                    main_sha=m_sha,
                    already_replayed_shas={sha_b},
                )
                self.assertEqual(verified, [], f"{label_desc} must NOT be promoted")
                self.assertEqual(len(unverified), 1)
                self.assertEqual(unverified[0]["pr_number"], 4429)

    def test_c_plain_mention_combine_supersedes_unverified_source_and_non_ancestor_fail_closed(self) -> None:
        """(c) Plain text / Combine / Supersedes on main, unverified s_sha, or non-ancestor A must fail-closed."""
        # (c1) Non-attestation carriers on main (plain mention, Combine-With-Commit, Supersedes-Commit)
        non_attest_carriers = [
            ("plain_text", lambda sha: f"Mentions commit {sha} in release notes"),
            ("combine_trailer", lambda sha: f"Aimba-Combine-With-Commit: {sha}"),
            ("supersedes_trailer", lambda sha: f"Aimba-Supersedes-Commit: {sha}"),
        ]
        for name, body_fn in non_attest_carriers:
            with self.subTest(carrier=name):
                repo, _base, sha_a, sha_b, m_sha = self._setup_release_a_b_on_main(b_body_fn=body_fn)
                meta_map = {
                    4429: _make_pr_meta(4429, sha_a, body="Closes #4409"),
                    4857: _make_pr_meta(4857, sha_b, body=body_fn(sha_a)),
                }
                verified, unverified = audit_integrated_commits(
                    [_commit_dict(repo, sha_a)],
                    fetch_pr_meta=lambda n: meta_map.get(n),
                    verify_evidence=lambda m: (True, "ok") if int(m["number"]) == 4857 else (False, "unverified"),
                    repo_dir=str(repo),
                    integration_branch=INTEGRATION_BRANCH,
                    main_sha=m_sha,
                    already_replayed_shas={sha_b},
                )
                self.assertEqual(verified, [], f"{name} must NOT act as attestation")
                self.assertEqual(len(unverified), 1)

        # (c2) s_sha fails _audit_one (verify_evidence rejects B)
        with self.subTest(case="source_b_fails_audit_one"):
            repo, _base, sha_a, sha_b, m_sha = self._setup_release_a_b_on_main()
            meta_map = {
                4429: _make_pr_meta(4429, sha_a, body="Closes #4409"),
                4857: _make_pr_meta(4857, sha_b, body=_attest_block([sha_a])),
            }
            verified, unverified = audit_integrated_commits(
                [_commit_dict(repo, sha_a)],
                fetch_pr_meta=lambda n: meta_map.get(n),
                verify_evidence=lambda _m: (False, "B missing approval"),
                repo_dir=str(repo),
                integration_branch=INTEGRATION_BRANCH,
                main_sha=m_sha,
                already_replayed_shas={sha_b},
            )
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 1)

        # (c3) A is NOT a strict ancestor of s_sha
        with self.subTest(case="a_not_strict_ancestor_of_s_sha"):
            repo, _base, sha_a, sha_b, m_sha = self._setup_release_a_b_on_main(a_after_b=True)
            meta_map = {
                4429: _make_pr_meta(4429, sha_a, body="Closes #4409"),
                4857: _make_pr_meta(4857, sha_b, body=_attest_block([sha_a])),
            }
            verified, unverified = audit_integrated_commits(
                [_commit_dict(repo, sha_a)],
                fetch_pr_meta=lambda n: meta_map.get(n),
                verify_evidence=lambda m: (True, "ok") if int(m["number"]) == 4857 else (False, "unverified"),
                repo_dir=str(repo),
                integration_branch=INTEGRATION_BRANCH,
                main_sha=m_sha,
                already_replayed_shas={sha_b},
            )
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 1)

    def test_d_regular_non_promoted_attested_pr_preserves_strict_atomicity(self) -> None:
        """(d) Regular attested PR A (without attested_by_promoted_main_pr=True) still defers/rolls back when B is absent or ejected."""
        sha_a = "a" * 40
        sha_b = "b" * 40
        rec_a = {
            "commit": {"sha": sha_a},
            "pr_number": 4429,
            "attested_by_pr": 4857,
            "verified_via": "retroactive_pr_attestation",
        }
        # Missing B -> bundle_attested_convergence_pairs defers A
        kept, deferred = bundle_attested_convergence_pairs([rec_a])
        self.assertEqual(kept, [])
        self.assertEqual([it["pr_number"] for it in deferred], [4429])

        # Missing or ejected B -> enforce_replayed_pair_atomicity rolls back A
        safe, extra_ej, rollback_needed = enforce_replayed_pair_atomicity(
            [rec_a], [{"number": 4857, "commit": sha_b, "reason": "cherry_pick_conflict"}],
        )
        self.assertTrue(rollback_needed)
        self.assertEqual(safe, [])
        self.assertEqual(len(extra_ej), 1)
        self.assertEqual(extra_ej[0]["number"], 4429)

        # Missing B in tail -> resolve_missing_tail_attestors still looks up B
        targets, _rem = resolve_missing_tail_attestors(
            [rec_a], [], [sha_b],
            get_pr_meta=lambda n: {"mergeCommit": {"oid": sha_b}} if n == 4857 else None,
        )
        self.assertEqual(targets, [sha_b])


if __name__ == "__main__":
    unittest.main()

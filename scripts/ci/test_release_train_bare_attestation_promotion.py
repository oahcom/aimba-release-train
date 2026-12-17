"""Real-git tests: bare (PR-less) commits promoted only by a verified merged retroactive attestor."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from scripts.ci._release_train_attestation_helpers import _collect_verified_attestors
from scripts.ci._release_train_attested_replay import (
    _append_verified_via,
    _promote_bare_attested_ancestors,
    prepare_staging_attested_batch,
)
from scripts.ci.release_train_git_utils import replay_verified_commits
from scripts.ci.release_train_integration import audit_integrated_commits, initialize_staging_branch

ATTESTOR_PR = 4187


def _attestation_block(shas: List[str]) -> str:
    payload = {"version": 1, "attested_commits": list(shas)}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _sha_of(item: Dict[str, Any]) -> str:
    commit = item.get("commit")
    return str(commit.get("sha") or "") if isinstance(commit, dict) else ""


class _RealGitRepo:
    """Minimal real git repository (no mocks) for ancestor/cherry-pick assertions."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.work = root / "work"
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git("config", "user.name", "ART Bare Attestation Test")
        self.git("config", "user.email", "art-bare-attest@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.main_sha = self.commit("base.txt", "base\n", "chore: base")

    def git(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
        return proc.stdout.strip()

    def run_git(self, args: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True)

    def commit(self, filename: str, content: str, message: str) -> str:
        target = self.work / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.git("add", filename)
        self.git("commit", "-m", message)
        return self.git("rev-parse", "HEAD")


class BareAttestationPromotionRealGitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="art-bare-attestation-")
        self.repo = _RealGitRepo(Path(self._tmp.name))
        self.zero_sha = self.repo.commit("zero.txt", "zero\n", "feat: historical bare change")
        self.attestor_sha = self.repo.commit(
            "attestor.txt",
            "attestor\n",
            "chore(convergence): attest bare commit (#4187)\n\n" + _attestation_block([self.zero_sha]),
        )
        self.unverified_sha = self.repo.commit("unverified.txt", "unverified\n", "feat: unattested change")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _attestor_record(
        self, sha: Optional[str] = None, *, state: str = "MERGED", pr_number: int = ATTESTOR_PR,
    ) -> Dict[str, Any]:
        attestor_sha = sha or self.attestor_sha
        return {
            "pr_number": pr_number,
            "commit": {"sha": attestor_sha},
            "pr_meta": {
                "number": pr_number,
                "state": state,
                "mergedAt": "2026-12-14T16:35:52Z" if state == "MERGED" else None,
                "mergeCommit": {"oid": attestor_sha},
                "labels": [],
                "comments": [],
            },
        }

    def _prepare(
        self,
        verified: List[Dict[str, Any]],
        isolated: List[Dict[str, Any]],
        *,
        raw: Optional[List[str]] = None,
        already_replayed: Optional[set] = None,
        ejected: Optional[List[Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        return prepare_staging_attested_batch(
            verified_integrated=verified,
            raw_commit_shas=raw if raw is not None else [self.zero_sha, self.attestor_sha, self.unverified_sha],
            already_replayed_shas=already_replayed or set(),
            run_audit_fn=lambda shas: ([], []),
            ejected=ejected if ejected is not None else [],
            batch_state={},
            isolated_unverified=isolated,
            repo_dir=str(self.repo.work),
        )

    def _bare_isolated(self, sha: str) -> Dict[str, Any]:
        return {
            "commit": {"sha": sha},
            "pr_number": None,
            "confirmed_bare_commit": True,
            "reason": "commit subject has no (#PR) reference",
        }

    def _ejected_entry(self, sha: str, number: int = 0) -> Dict[str, Any]:
        return {"number": number, "commit": sha, "reason": "evidence: commit subject has no (#PR) reference"}

    def test_bare_commit_promoted_by_real_verified_merge_commit_attestor(self) -> None:
        ejected = [self._ejected_entry(self.zero_sha)]
        prepared = self._prepare([self._attestor_record()], [self._bare_isolated(self.zero_sha)], ejected=ejected)

        self.assertEqual([_sha_of(item) for item in prepared], [self.zero_sha, self.attestor_sha])
        promoted = prepared[0]
        self.assertEqual(promoted["attested_by_pr"], ATTESTOR_PR)
        self.assertIn("retroactive_pr_attestation", promoted["verified_via"])
        self.assertNotIn("reason", promoted)
        self.assertEqual(ejected, [])
        self.assertNotIn(self.unverified_sha, [_sha_of(item) for item in prepared])

    def test_uppercase_bare_commit_sha_is_promoted(self) -> None:
        """An upper-case bare SHA must be case-normalized before the hex40/attestation match."""
        attestors = _collect_verified_attestors([self._attestor_record()], repo_dir=str(self.repo.work))
        upper_sha = self.zero_sha.upper()
        promoted = _promote_bare_attested_ancestors(
            [self._bare_isolated(upper_sha)], attestors,
            repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
        )
        self.assertEqual([_sha_of(item) for item in promoted], [upper_sha])
        self.assertEqual(promoted[0]["attested_by_pr"], ATTESTOR_PR)
        self.assertIn("retroactive_pr_attestation", promoted[0]["verified_via"])
        # The uppercase spelling is not a different commit: the real-git batch promotes it too.
        ejected = [self._ejected_entry(self.zero_sha)]
        prepared = self._prepare(
            [self._attestor_record()], [self._bare_isolated(upper_sha)], ejected=ejected,
        )
        self.assertEqual([_sha_of(item).lower() for item in prepared], [self.zero_sha, self.attestor_sha])
        self.assertEqual(ejected, [])

    def test_attestor_that_is_not_a_strict_ancestor_does_not_promote(self) -> None:
        self.repo.git("checkout", "-b", "side", self.repo.main_sha)
        side_sha = self.repo.commit(
            "side.txt",
            "side\n",
            "chore: attest from unrelated base (#4190)\n\n" + _attestation_block([self.zero_sha]),
        )
        self.repo.git("checkout", "main")

        ejected = [self._ejected_entry(self.zero_sha)]
        prepared = self._prepare([self._attestor_record(side_sha, pr_number=4190)], [self._bare_isolated(self.zero_sha)], ejected=ejected)

        self.assertEqual([_sha_of(item) for item in prepared], [side_sha])
        self.assertEqual(ejected, [self._ejected_entry(self.zero_sha)])

    def test_unmerged_attestor_does_not_promote(self) -> None:
        ejected = [self._ejected_entry(self.zero_sha)]
        prepared = self._prepare(
            [self._attestor_record(state="OPEN")], [self._bare_isolated(self.zero_sha)], ejected=ejected,
        )

        self.assertEqual([_sha_of(item) for item in prepared], [self.attestor_sha])
        self.assertEqual(ejected, [self._ejected_entry(self.zero_sha)])

    def test_malformed_attestation_block_does_not_promote(self) -> None:
        bad_sha = self.repo.commit(
            "bad.txt",
            "bad\n",
            "chore: attest (#4191)\n\n<!-- aimba-retroactive-attestation: {oops} -->",
        )
        ejected = [self._ejected_entry(self.zero_sha)]
        prepared = self._prepare([self._attestor_record(bad_sha, pr_number=4191)], [self._bare_isolated(self.zero_sha)], ejected=ejected)

        self.assertEqual([_sha_of(item) for item in prepared], [bad_sha])
        self.assertEqual(ejected, [self._ejected_entry(self.zero_sha)])

    def test_bare_record_with_metadata_validation_error_is_not_promoted(self) -> None:
        ejected = [self._ejected_entry(self.zero_sha)]
        isolated = [{
            "commit": {"sha": self.zero_sha},
            "pr_number": None,
            "confirmed_bare_commit": True,
            "reason": "PR labels metadata is missing or malformed",
            "metadata_validation_error": "PR labels metadata is missing or malformed",
        }]
        prepared = self._prepare([self._attestor_record()], isolated, ejected=ejected)

        self.assertEqual([_sha_of(item) for item in prepared], [self.attestor_sha])
        self.assertEqual(ejected, [self._ejected_entry(self.zero_sha)])

    def test_lookup_failed_pr_number_none_record_is_not_promoted(self) -> None:
        """Real-git negative test: pr_number=None from a failed/unconfirmed lookup is never promoted."""
        attestors = _collect_verified_attestors([self._attestor_record()], repo_dir=str(self.repo.work))
        self.assertEqual(len(attestors), 1)
        unconfirmed_cases = [
            {"commit": {"sha": self.zero_sha}, "pr_number": None, "reason": "audit error: gh 502 bad gateway"},
            {
                "commit": {"sha": self.zero_sha},
                "pr_number": None,
                "confirmed_bare_commit": False,
                "reason": "commit subject has no (#PR) reference; reverse lookup: no authoritative commit-to-PR resolver is configured",
            },
            {
                "commit": {"sha": self.zero_sha},
                "pr_number": None,
                "confirmed_bare_commit": "yes",
                "reason": "commit subject has no (#PR) reference",
            },
        ]
        for record in unconfirmed_cases:
            with self.subTest(record=record):
                promoted = _promote_bare_attested_ancestors(
                    [record], attestors, repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
                )
                self.assertEqual(promoted, [])
                ejected = [self._ejected_entry(self.zero_sha)]
                prepared = self._prepare([self._attestor_record()], [record], ejected=ejected)
                self.assertEqual([_sha_of(item) for item in prepared], [self.attestor_sha])
                self.assertEqual(ejected, [self._ejected_entry(self.zero_sha)])

    def test_audit_integrated_commits_positive_bare_vs_lookup_failure_fail_closed(self) -> None:
        """End-to-end real-git audit -> bare promotion: only authoritative 0-PR proof promotes."""
        branch = "release/2026-12-17"
        attestors = _collect_verified_attestors([self._attestor_record()], repo_dir=str(self.repo.work))
        commit_entry = {"sha": self.zero_sha, "subject": "feat: historical bare change"}

        # 1) Authoritative resolve_pr_number returns None -> confirmed_bare_commit=True -> promoted
        _, unv_confirmed = audit_integrated_commits(
            [commit_entry], lambda _n: None, lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work), resolve_pr_number=lambda _sha: None, integration_branch=branch,
        )
        self.assertEqual(len(unv_confirmed), 1)
        self.assertIs(unv_confirmed[0].get("confirmed_bare_commit"), True)
        self.assertNotIn("metadata_validation_error", unv_confirmed[0])
        promoted_ok = _promote_bare_attested_ancestors(
            unv_confirmed, attestors, repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
        )
        self.assertEqual([_sha_of(item) for item in promoted_ok], [self.zero_sha])

        # 2) API error during resolve_pr_number -> metadata_validation_error set, NOT bare -> not promoted
        def _raise_api(_sha: str) -> Optional[int]:
            raise RuntimeError("gh 502 bad gateway")

        _, unv_api_err = audit_integrated_commits(
            [commit_entry], lambda _n: None, lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work), resolve_pr_number=_raise_api, integration_branch=branch,
        )
        self.assertEqual(len(unv_api_err), 1)
        self.assertIsNone(unv_api_err[0].get("pr_number"))
        self.assertNotIn("confirmed_bare_commit", unv_api_err[0])
        self.assertIn("audit error: gh 502 bad gateway", unv_api_err[0].get("metadata_validation_error", ""))
        self.assertEqual(
            _promote_bare_attested_ancestors(
                unv_api_err, attestors, repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
            ),
            [],
        )

        # 3) Resolved PR metadata missing/mismatch -> metadata_validation_error set, NOT bare -> not promoted
        _, unv_meta_missing = audit_integrated_commits(
            [commit_entry], lambda _n: None, lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work), resolve_pr_number=lambda _sha: 4190, integration_branch=branch,
        )
        self.assertEqual(len(unv_meta_missing), 1)
        self.assertIsNone(unv_meta_missing[0].get("pr_number"))
        self.assertNotIn("confirmed_bare_commit", unv_meta_missing[0])
        self.assertTrue(unv_meta_missing[0].get("metadata_validation_error"))
        self.assertEqual(
            _promote_bare_attested_ancestors(
                unv_meta_missing, attestors, repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
            ),
            [],
        )

        # 4) No resolver configured -> NOT confirmed bare -> not promoted
        _, unv_no_resolver = audit_integrated_commits(
            [commit_entry], lambda _n: None, lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work), integration_branch=branch,
        )
        self.assertEqual(len(unv_no_resolver), 1)
        self.assertIsNone(unv_no_resolver[0].get("pr_number"))
        self.assertNotIn("confirmed_bare_commit", unv_no_resolver[0])
        self.assertEqual(
            _promote_bare_attested_ancestors(
                unv_no_resolver, attestors, repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
            ),
            [],
        )

        # 5) fetch_prs_for_commit invalid response vs empty list []
        _, unv_bad_rest = audit_integrated_commits(
            [commit_entry], lambda _n: None, lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work), fetch_prs_for_commit=lambda _sha: {"error": "bad gateway"},
            integration_branch=branch,
        )
        self.assertNotIn("confirmed_bare_commit", unv_bad_rest[0])
        self.assertTrue(unv_bad_rest[0].get("metadata_validation_error"))
        self.assertEqual(
            _promote_bare_attested_ancestors(
                unv_bad_rest, attestors, repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
            ),
            [],
        )

        _, unv_empty_rest = audit_integrated_commits(
            [commit_entry], lambda _n: None, lambda _m: (True, "ok"),
            repo_dir=str(self.repo.work), fetch_prs_for_commit=lambda _sha: [],
            integration_branch=branch,
        )
        self.assertIs(unv_empty_rest[0].get("confirmed_bare_commit"), True)
        self.assertNotIn("metadata_validation_error", unv_empty_rest[0])
        self.assertEqual(
            [_sha_of(item) for item in _promote_bare_attested_ancestors(
                unv_empty_rest, attestors, repo_dir=str(self.repo.work), append_verified_via_fn=_append_verified_via,
            )],
            [self.zero_sha],
        )

    def test_pr_backed_record_hard_label_gate_still_rejects(self) -> None:
        blocked = {
            "pr_number": 4190,
            "commit": {"sha": self.zero_sha},
            "pr_meta": {"labels": [{"name": "do-not-merge"}], "comments": []},
        }
        ejected = [self._ejected_entry(self.zero_sha)]
        prepared = self._prepare([self._attestor_record()], [blocked], ejected=ejected)
        self.assertEqual([_sha_of(item) for item in prepared], [self.attestor_sha])
        self.assertEqual(ejected, [self._ejected_entry(self.zero_sha)])

        clean = {
            "pr_number": 4190,
            "commit": {"sha": self.zero_sha},
            "pr_meta": {"labels": [], "comments": []},
        }
        ejected_clean = [self._ejected_entry(self.zero_sha, 4190)]
        prepared_clean = self._prepare([self._attestor_record()], [clean], ejected=ejected_clean)
        self.assertEqual([_sha_of(item) for item in prepared_clean], [self.zero_sha, self.attestor_sha])
        self.assertEqual(prepared_clean[0]["attested_by_pr"], ATTESTOR_PR)
        self.assertEqual(ejected_clean, [])

    def test_prepare_is_idempotent_with_already_replayed_and_zero_max_commits(self) -> None:
        """effective_max=0 (no prefix cut) plus non-empty already_replayed_shas must stay stable."""
        isolated = [self._bare_isolated(self.zero_sha), self._bare_isolated(self.unverified_sha)]

        def run_once() -> Any:
            ejected = [self._ejected_entry(self.zero_sha), self._ejected_entry(self.unverified_sha)]
            prepared = self._prepare(
                [self._attestor_record()],
                list(isolated),
                already_replayed={self.attestor_sha},
                ejected=ejected,
            )
            return prepared, ejected

        first, first_ejected = run_once()
        second, second_ejected = run_once()

        self.assertEqual([_sha_of(item) for item in first], [self.zero_sha, self.attestor_sha])
        self.assertEqual(first, second)
        self.assertEqual(first_ejected, second_ejected)
        self.assertEqual([entry["commit"] for entry in first_ejected], [self.unverified_sha])

        head, replayed, ejections = initialize_staging_branch(
            "release-staging/bare-attestation", self.repo.main_sha, first, self.repo.run_git,
            integration_ref=None, has_unverified=True,
        )
        self.assertEqual(ejections, [])
        self.assertEqual(len(replayed), 2)
        self.assertTrue(head)
        self.assertEqual(self.repo.git("show", "release-staging/bare-attestation:zero.txt").strip(), "zero")
        self.assertEqual(self.repo.git("show", "release-staging/bare-attestation:attestor.txt").strip(), "attestor")
        missing = subprocess.run(
            ["git", "cat-file", "-e", "release-staging/bare-attestation:unverified.txt"],
            cwd=self.repo.work, capture_output=True,
        )
        self.assertNotEqual(missing.returncode, 0)

    def test_real_cherry_pick_replays_bare_commit_then_attestor(self) -> None:
        ejected = [self._ejected_entry(self.zero_sha)]
        prepared = self._prepare(
            [self._attestor_record()],
            [self._bare_isolated(self.zero_sha)],
            raw=[self.zero_sha, self.attestor_sha],
            ejected=ejected,
        )
        self.repo.git("checkout", "-B", "replay-target", self.repo.main_sha)

        replayed, replay_ejections = replay_verified_commits(prepared, self.repo.run_git)

        self.assertEqual(replay_ejections, [])
        self.assertEqual([_sha_of(item) for item in replayed], [self.zero_sha, self.attestor_sha])
        self.assertEqual((self.repo.work / "zero.txt").read_text(encoding="utf-8"), "zero\n")
        self.assertEqual((self.repo.work / "attestor.txt").read_text(encoding="utf-8"), "attestor\n")


if __name__ == "__main__":
    unittest.main()

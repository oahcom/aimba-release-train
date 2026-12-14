"""Real-Git integration tests for Fail-Closed cross-batch retroactive PR attestation tail lookahead."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci import release_train_selection_replay as replay_mod
from scripts.ci.release_train_integration import (
    IntegrationAuditBlockedError,
    audit_integrated_commits,
    fetch_release_branch,
    initialize_staging_branch,
)
from scripts.ci.release_train_selection import audit_and_replay_integration_branch


def _attestation_block(shas: List[str], *, reason: str = "cross-batch retro-audit") -> str:
    payload = {"version": 1, "attested_commits": shas, "reason": reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


class _RealGitRepo:
    def __init__(self, root: Path, today_branch: str = "release/2026-12-15") -> None:
        self.root = root
        self.bare = root / "origin.git"
        self.work = root / "work"
        self.today = today_branch
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git("config", "user.name", "AIMBA Lookahead Test")
        self.git("config", "user.email", "aimba-lookahead@example.invalid")
        self.main_sha = self.commit("base.txt", "base\n", "chore: base")
        self.git("remote", "add", "origin", str(self.bare))
        self.git("push", "origin", "main")

    def git(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
        return proc.stdout.strip()

    def commit(self, filename: str, content: str, message: str) -> str:
        target = self.work / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self.git("add", filename)
        self.git("commit", "-m", message)
        return self.git("rev-parse", "HEAD")

    def make_pr_meta(
        self,
        pr_num: int,
        sha: str,
        *,
        title: str = "feat: pr",
        body: str = "",
        base_branch: Optional[str] = None,
        state: str = "MERGED",
        merged_at: Optional[str] = "2026-12-15T01:00:00Z",
        labels: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        return {
            "number": pr_num,
            "title": title,
            "body": body,
            "state": state,
            "mergedAt": merged_at,
            "baseRefName": base_branch or self.today,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "createdAt": "2026-12-15T00:30:00Z",
            "labels": [{"name": lb} for lb in (labels or [])],
            "comments": [],
            "statusCheckRollup": [{"name": "rt-gates", "conclusion": "SUCCESS"}],
            "closingIssuesReferences": [
                {"number": 9000 + pr_num, "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}}
            ],
        }


class _TrackingLocalGH:
    def __init__(self, cwd: Path, pr_meta: Dict[int, Dict[str, Any]]) -> None:
        self.cwd = cwd
        self.pr_meta = pr_meta
        self.fetched_pr_numbers: List[int] = []

    def _git_remote(self, args: List[str], *, cwd: Optional[str] = None, timeout: int = 120) -> str:
        proc = subprocess.run(["git", *args], cwd=cwd or str(self.cwd), text=True, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def _run(self, args: List[str], *, cwd: Optional[str] = None, **kwargs: Any) -> str:
        proc = subprocess.run(args, cwd=cwd or str(self.cwd), text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Optional[Dict[str, Any]]:
        self.fetched_pr_numbers.append(pr_number)
        return self.pr_meta.get(pr_number)

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []

    def verify_issue_exists(self, _issue_number: int) -> tuple[bool, str]:
        return (True, "ok")


class RetroactiveTailLookaheadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="aimba-tail-lookahead-")
        self.repo = _RealGitRepo(Path(self.temp.name))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run_branch_audit(
        self,
        gh: _TrackingLocalGH,
        *,
        max_commits: int,
        isolate_unverified: bool,
        batch_state: Dict[str, Any],
        ejected: List[Dict[str, Any]],
    ) -> tuple[str, List[Any]]:
        staging = self.repo.today.replace("release/", "release-staging/", 1)
        return audit_and_replay_integration_branch(
            gh,
            "oahcom/AiMemoryBrainArchitecture",
            str(self.repo.work),
            self.repo.main_sha,
            self.repo.today,
            staging,
            ("rt-gates",),
            timeout_per_pr=60,
            integration_sess_verifier=None,
            ejected=ejected,
            push_staging_fn=lambda: None,
            fetch_release_branch_fn=fetch_release_branch,
            audit_integrated_commits_fn=audit_integrated_commits,
            invoke_audit_fn=rt._invoke_audit_integrated_commits,
            emit_diagnostics_fn=lambda *_a, **_kw: {},
            initialize_staging_branch_fn=initialize_staging_branch,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
            resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
            wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            max_commits=max_commits,
            batch_state=batch_state,
            isolate_unverified=isolate_unverified,
            defer_ci_to_promotion=True,
        )

    def test_cross_batch_valid_tail_attestation_promotes_without_early_replay(self) -> None:
        """index 0 unverified, index 4 valid 2/2 attestor with effective_max=2 -> index 0 promoted, index 4 not replayed."""
        self.repo.git("checkout", "-b", self.repo.today)
        c0 = self.repo.commit("f0.txt", "c0\n", "chore: direct unverified commit")
        c1 = self.repo.commit("f1.txt", "c1\n", "feat: batch pr (#101)")
        c2 = self.repo.commit("f2.txt", "c2\n", "feat: tail pr 2 (#102)")
        c3 = self.repo.commit("f3.txt", "c3\n", "feat: tail pr 3 (#103)")
        c4 = self.repo.commit(
            "f4.txt",
            "c4\n",
            f"chore(audit): retroactive attestation (#4187)\n\n{_attestation_block([c0])}",
        )
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            101: self.repo.make_pr_meta(101, c1, title="feat: batch pr"),
            102: self.repo.make_pr_meta(102, c2, title="feat: tail pr 2"),
            103: self.repo.make_pr_meta(103, c3, title="feat: tail pr 3"),
            4187: self.repo.make_pr_meta(4187, c4, title="chore(audit): retroactive attestation"),
        }
        gh = _TrackingLocalGH(self.repo.work, pr_meta)
        batch_state: Dict[str, Any] = {}
        ejected: List[Dict[str, Any]] = []

        with mock.patch(
            "release_train_integration_evidence.verify_rebased_review_evidence",
            return_value=(True, "valid 2/2 review evidence", "exact"),
        ):
            base_sha, prs = self._run_branch_audit(
                gh,
                max_commits=2,
                isolate_unverified=True,
                batch_state=batch_state,
                ejected=ejected,
            )

        # c0 promoted and included in staging up to c1; c4 NOT replayed early
        self.assertEqual(base_sha, c1)
        self.assertEqual([p.number for p in prs], [101])
        self.assertEqual(ejected, [])
        self.assertEqual(batch_state.get("selected_commits"), 2)
        self.assertTrue(batch_state.get("partial_batch"))
        self.assertFalse(batch_state.get("has_isolated_commits", False))
        self.assertEqual(self.repo.git("show", f"{base_sha}:f0.txt"), "c0")
        self.assertEqual(self.repo.git("show", f"{base_sha}:f1.txt"), "c1")
        # Tail commits c2, c3, c4 must NOT be in staging
        for absent in ("f2.txt", "f3.txt", "f4.txt"):
            res = subprocess.run(["git", "cat-file", "-e", f"{base_sha}:{absent}"], cwd=self.repo.work, capture_output=True)
            self.assertNotEqual(res.returncode, 0, f"{absent} must not be replayed early")
        # Zero network waste: PR #102 and #103 were never fetched from GitHub
        self.assertNotIn(102, gh.fetched_pr_numbers)
        self.assertNotIn(103, gh.fetched_pr_numbers)
        self.assertIn(4187, gh.fetched_pr_numbers)

    def test_tail_attestor_failing_evidence_audit_stays_fail_closed_isolated(self) -> None:
        """Tail commit declares index 0 SHA but lacks valid 2/2 evidence -> never promoted, stays isolated/blocked."""
        self.repo.git("checkout", "-b", self.repo.today)
        c0 = self.repo.commit("f0.txt", "c0\n", "chore: direct unverified commit")
        c1 = self.repo.commit("f1.txt", "c1\n", "feat: batch pr (#201)")
        c2 = self.repo.commit("f2.txt", "c2\n", "feat: tail pr 2 (#202)")
        c3 = self.repo.commit("f3.txt", "c3\n", "feat: tail pr 3 (#203)")
        c4 = self.repo.commit(
            "f4.txt",
            "c4\n",
            f"chore(audit): forged or unreviewed attestation (#4188)\n\n{_attestation_block([c0])}",
        )
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            201: self.repo.make_pr_meta(201, c1, title="feat: batch pr"),
            202: self.repo.make_pr_meta(202, c2, title="feat: tail pr 2"),
            203: self.repo.make_pr_meta(203, c3, title="feat: tail pr 3"),
            4188: self.repo.make_pr_meta(4188, c4, title="chore(audit): unreviewed attestation"),
        }

        def _fake_verify(*_args: Any, **kwargs: Any) -> tuple[bool, str, str]:
            if kwargs.get("pr_number") == 4188:
                return (False, "missing 2/2 review evidence", "")
            return (True, "valid 2/2 review evidence", "exact")

        # 1) isolate_unverified=True -> c0 remains isolated (never promoted into staging)
        gh_iso = _TrackingLocalGH(self.repo.work, pr_meta)
        batch_state: Dict[str, Any] = {}
        ejected: List[Dict[str, Any]] = []
        with mock.patch("release_train_integration_evidence.verify_rebased_review_evidence", side_effect=_fake_verify):
            base_sha, prs = self._run_branch_audit(
                gh_iso,
                max_commits=2,
                isolate_unverified=True,
                batch_state=batch_state,
                ejected=ejected,
            )
        self.assertTrue(batch_state.get("has_isolated_commits"))
        self.assertEqual([p.number for p in prs], [201, 202])
        res = subprocess.run(["git", "cat-file", "-e", f"{base_sha}:f0.txt"], cwd=self.repo.work, capture_output=True)
        self.assertNotEqual(res.returncode, 0, "unverified c0 must remain isolated when tail attestor fails audit")

        # 2) isolate_unverified=False -> raises IntegrationAuditBlockedError (Fail-Closed)
        gh_block = _TrackingLocalGH(self.repo.work, pr_meta)
        with mock.patch("release_train_integration_evidence.verify_rebased_review_evidence", side_effect=_fake_verify):
            with self.assertRaises((IntegrationAuditBlockedError, replay_mod.IntegrationAuditBlockedError)):
                self._run_branch_audit(
                    gh_block,
                    max_commits=2,
                    isolate_unverified=False,
                    batch_state={},
                    ejected=[],
                )

    def test_tail_attestor_not_strict_descendant_is_rejected_fail_closed(self) -> None:
        """Tail commit passes full audit and declares target SHA, but is NOT a strict descendant -> never promoted."""
        self.repo.git("checkout", "-b", "side-unmerged")
        unrelated_unverified = self.repo.commit("side.txt", "side\n", "chore: side branch commit")

        self.repo.git("checkout", "-b", self.repo.today, "main")
        c1 = self.repo.commit("f1.txt", "c1\n", "feat: batch pr (#301)")
        c2 = self.repo.commit("f2.txt", "c2\n", "feat: tail pr (#302)")
        c3 = self.repo.commit(
            "f3.txt",
            "c3\n",
            f"chore(audit): attest non-ancestor (#4189)\n\n{_attestation_block([unrelated_unverified])}",
        )

        pr_meta = {
            301: self.repo.make_pr_meta(301, c1, title="feat: batch pr"),
            4189: self.repo.make_pr_meta(4189, c3, title="chore(audit): attest non-ancestor"),
        }

        def _run_audit(shas: List[str]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            commits = [
                {"sha": s, "subject": self.repo.git("show", "-s", "--format=%s", s)}
                for s in shas
            ]
            return audit_integrated_commits(
                commits,
                lambda n: pr_meta.get(n),
                lambda _m: (True, "valid 2/2 review evidence"),
                repo_dir=str(self.repo.work),
                integration_branch=self.repo.today,
            )

        batch_shas = [unrelated_unverified, c1]
        raw_commit_shas = [unrelated_unverified, c1, c2, c3]
        verified_in, unverified_in = _run_audit(batch_shas)
        self.assertEqual([v["commit"]["sha"] for v in verified_in], [c1])
        self.assertEqual([u["commit"]["sha"] for u in unverified_in], [unrelated_unverified])

        verified_out, unverified_out = replay_mod._apply_tail_retroactive_attestation_lookahead(
            str(self.repo.work),
            batch_shas,
            raw_commit_shas,
            verified_in,
            unverified_in,
            run_audit_fn=_run_audit,
        )
        self.assertEqual([v["commit"]["sha"] for v in verified_out], [c1])
        self.assertEqual([u["commit"]["sha"] for u in unverified_out], [unrelated_unverified])

    def test_zero_prescan_overhead_when_no_unverified_commits(self) -> None:
        """When batch has zero unverified commits, tail pre-scan is never invoked."""
        self.repo.git("checkout", "-b", self.repo.today)
        c0 = self.repo.commit("f0.txt", "c0\n", "feat: pr 0 (#500)")
        c1 = self.repo.commit("f1.txt", "c1\n", "feat: pr 1 (#501)")
        c2 = self.repo.commit("f2.txt", "c2\n", "feat: pr 2 (#502)")
        c3 = self.repo.commit("f3.txt", "c3\n", "feat: pr 3 (#503)")
        self.repo.git("push", "origin", self.repo.today)
        self.repo.git("checkout", "main")

        pr_meta = {
            500: self.repo.make_pr_meta(500, c0, title="feat: pr 0"),
            501: self.repo.make_pr_meta(501, c1, title="feat: pr 1"),
            502: self.repo.make_pr_meta(502, c2, title="feat: pr 2"),
            503: self.repo.make_pr_meta(503, c3, title="feat: pr 3"),
        }
        gh = _TrackingLocalGH(self.repo.work, pr_meta)
        batch_state: Dict[str, Any] = {}

        with (
            mock.patch(
                "release_train_integration_evidence.verify_rebased_review_evidence",
                return_value=(True, "valid 2/2 review evidence", "exact"),
            ),
            mock.patch.object(
                replay_mod,
                "_find_tail_attestation_candidates",
                wraps=replay_mod._find_tail_attestation_candidates,
            ) as prescan_spy,
        ):
            base_sha, prs = self._run_branch_audit(
                gh,
                max_commits=2,
                isolate_unverified=True,
                batch_state=batch_state,
                ejected=[],
            )

        prescan_spy.assert_not_called()
        self.assertEqual(base_sha, c1)
        self.assertEqual([p.number for p in prs], [500, 501])
        self.assertNotIn(502, gh.fetched_pr_numbers)
        self.assertNotIn(503, gh.fetched_pr_numbers)


if __name__ == "__main__":
    unittest.main()

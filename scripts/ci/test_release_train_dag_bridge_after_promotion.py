"""Real-git E2E: post-promotion DAG bridge (bare #0 promoted) and fail-closed negatives."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional

from scripts.ci._release_train_attested_replay import (
    _can_bridge_already_replayed_commits,
    filter_remaining_isolated,
    prepare_staging_attested_batch,
    resolve_effective_commit_shas,
    resolve_staging_integration_ref,
)
from scripts.ci.release_train_integration import (
    _is_clean_main_convergence_merge,
    initialize_staging_branch,
)
from scripts.ci.release_train_selection_replay import _find_already_replayed_shas

REL_BRANCH = "release/2026-12-17"
REL_REF = f"refs/heads/{REL_BRANCH}"
ATTESTOR_PR = 4187


def _attestation_block(shas: List[str]) -> str:
    payload = {"version": 1, "attested_commits": list(shas)}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _sha_of(item: Dict[str, Any]) -> str:
    commit = item.get("commit")
    return str(commit.get("sha") or "") if isinstance(commit, dict) else ""


class _RealGitRepo:
    def __init__(self, root: Path) -> None:
        self.work = root / "work"
        subprocess.run(["git", "init", "-q", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git("config", "user.name", "ART DAG Bridge Test")
        self.git("config", "user.email", "art-dag-bridge@example.invalid")
        self.git("config", "commit.gpgsign", "false")
        self.base = self.commit("base.txt", "base\n", "chore: base")
        self.git("checkout", "-q", "-b", REL_BRANCH)
        self.release_a = self.commit("release_a.txt", "a\n", "feat: release side change (#4100)")
        self.git("checkout", "-q", "main")
        self.git("cherry-pick", "-x", self.release_a)
        self.main_after_cherry_pick = self.git("rev-parse", "HEAD")
        self.git("checkout", "-q", REL_BRANCH)
        self.zero = self.commit("zero.txt", "zero\n", "feat: historical bare change")
        self.attestor = self.commit(
            "attestor.txt", "attestor\n",
            "chore(convergence): attest bare commit (#4187)\n\n" + _attestation_block([self.zero]),
        )
        self.git("merge", "--no-ff", "-q", "-m", "chore(release-train): merge main into release/2026-12-17", "main")
        self.release_tip = self.git("rev-parse", "HEAD")

    def git(self, *args: str) -> str:
        proc = subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True)
        if proc.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
        return proc.stdout.strip()

    def run_git(self, args: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["git", *args], cwd=self.work, text=True, capture_output=True, timeout=120)

    def commit(self, filename: str, content: str, message: str) -> str:
        (self.work / filename).write_text(content, encoding="utf-8")
        self.git("add", filename)
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")


class _GhLocal:
    def __init__(self, work: str) -> None:
        self.work = work

    def _run(self, args: Any, cwd: Optional[str] = None, **_kw: Any) -> str:
        proc = subprocess.run(list(args), cwd=cwd or self.work, text=True, capture_output=True, timeout=120)
        if proc.returncode != 0:
            raise RuntimeError(f"{args}: {proc.stderr}")
        return proc.stdout


class DagBridgeAfterPromotionRealGitTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="art-dag-bridge-")
        self.repo = _RealGitRepo(Path(self._tmp.name))
        self.work = str(self.repo.work)
        self.gh = _GhLocal(self.work)
        self.main = self.repo.main_after_cherry_pick

        self.raw = [
            s for s in self.repo.git("rev-list", "--first-parent", "--reverse", f"{self.main}..{REL_REF}").splitlines()
            if s
        ]
        self.already = _find_already_replayed_shas(
            self.gh, self.work, self.main, self.raw[0], candidate_shas=set(self.raw),
        )
        for sha in self.raw:
            if sha not in self.already and _is_clean_main_convergence_merge(
                sha, repo_dir=self.work, main_sha=self.main,
            ):
                self.already.add(sha)
        self.commit_shas = [s for s in self.raw if s not in self.already]

        self.verified = [{
            "pr_number": ATTESTOR_PR,
            "commit": {"sha": self.repo.attestor},
            "pr_meta": {
                "number": ATTESTOR_PR,
                "state": "MERGED",
                "mergedAt": "2026-12-14T16:35:52Z",
                "mergeCommit": {"oid": self.repo.attestor},
                "labels": [],
                "comments": [],
            },
        }]
        self.isolated = [{
            "commit": {"sha": self.repo.zero},
            "pr_number": None,
            "reason": "commit subject has no (#PR) reference",
        }]
        self.ejected: List[Dict[str, Any]] = [
            {"number": 0, "commit": self.repo.zero, "reason": "evidence: commit subject has no (#PR) reference"},
        ]
        self.batch_state: Dict[str, Any] = {}
        self.prepared = prepare_staging_attested_batch(
            self.verified, self.raw, self.already,
            run_audit_fn=lambda shas: ([], []),
            ejected=self.ejected, batch_state=self.batch_state,
            isolated_unverified=self.isolated, repo_dir=self.work,
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _resolve(self, **overrides: Any) -> Optional[str]:
        kwargs: Dict[str, Any] = {
            "initial_verified": self.verified,
            "prepared_verified": self.prepared,
            "commit_shas": self.commit_shas,
            "commit_shas_count": len(self.commit_shas),
            "already_replayed_shas": self.already,
            "isolated_unverified": self.isolated,
            "unverified_integrated": [],
        }
        kwargs.update(overrides)
        return resolve_staging_integration_ref(
            self.repo.run_git, self.main, REL_REF, **kwargs,
        )

    def test_fixture_has_pending_promotion_match_and_bridge_returns_release_ref(self) -> None:
        self.assertEqual(self.raw, [self.repo.release_a, self.repo.zero, self.repo.attestor, self.repo.git("rev-parse", REL_REF)])
        self.assertEqual(self.already, {self.repo.release_a, self.repo.git("rev-parse", REL_REF)})
        self.assertEqual(self.commit_shas, [self.repo.zero, self.repo.attestor])
        self.assertEqual([_sha_of(i) for i in self.prepared], self.commit_shas)
        self.assertEqual(self.prepared[0]["attested_by_pr"], ATTESTOR_PR)
        self.assertIn("retroactive_pr_attestation", self.prepared[0]["verified_via"])
        self.assertEqual(self.ejected, [])
        self.assertEqual(filter_remaining_isolated(self.isolated, self.prepared), [])
        self.assertEqual(
            resolve_effective_commit_shas(self.commit_shas, self.raw, self.already, len(self.commit_shas)),
            self.commit_shas,
        )
        self.assertEqual(
            resolve_effective_commit_shas(None, self.raw, self.already, len(self.commit_shas)),
            self.commit_shas,
        )
        remaining = filter_remaining_isolated(self.isolated, self.prepared)
        self.assertEqual(remaining, [])
        self.assertTrue(_can_bridge_already_replayed_commits(
            self.repo.run_git, self.main, REL_REF,
            already_replayed_shas=self.already, verified_count=len(self.prepared),
            commit_shas_count=len(self.commit_shas),
            isolated_unverified=remaining, unverified_integrated=[],
        ))
        bridge_state: Dict[str, Any] = {}
        self.assertEqual(self._resolve(bridge_state=bridge_state), REL_REF)
        self.assertFalse(bridge_state["skipped_bridge"])

    def test_real_initialize_staging_branch_takes_dag_without_replay(self) -> None:
        all_commits_before = int(self.repo.git("rev-list", "--all", "--count"))
        resolved = self._resolve()
        self.assertEqual(resolved, REL_REF)

        head, replayed, ejections = initialize_staging_branch(
            "verify-staging", self.main, self.prepared, self.repo.run_git,
            integration_ref=resolved, has_unverified=False, convergence_ref=REL_REF,
        )

        self.assertEqual(ejections, [])
        self.assertEqual(head, self.repo.git("rev-parse", REL_REF))
        self.assertEqual([_sha_of(i) for i in replayed], self.commit_shas)
        self.assertEqual(self.repo.git("rev-parse", "refs/heads/verify-staging"), self.repo.release_tip)
        self.assertEqual(int(self.repo.git("rev-list", "--all", "--count")), all_commits_before)

    def test_bridge_fail_closed_on_remaining_isolated(self) -> None:
        extra = {"commit": {"sha": "e" * 40}, "pr_number": None, "reason": "another isolated commit"}
        self.assertEqual(filter_remaining_isolated([*self.isolated, extra], self.prepared), [extra])
        self.assertIsNone(self._resolve(isolated_unverified=[*self.isolated, extra]))
        self.assertFalse(_can_bridge_already_replayed_commits(
            self.repo.run_git, self.main, REL_REF,
            already_replayed_shas=self.already, verified_count=len(self.prepared),
            commit_shas_count=len(self.commit_shas),
            isolated_unverified=[*self.isolated, extra], unverified_integrated=[],
        ))

    def test_bridge_fail_closed_on_unverified_integrated(self) -> None:
        self.assertIsNone(self._resolve(unverified_integrated=[{"commit": {"sha": "f" * 40}, "reason": "bad"}]))

    def test_bridge_fail_closed_when_main_not_ancestor_of_target(self) -> None:
        self.repo.git("checkout", "-q", "main")
        self.repo.commit("main_extra.txt", "extra\n", "feat: main moved after release merge")
        new_main = self.repo.git("rev-parse", "HEAD")
        ancestry = self.repo.run_git(["merge-base", "--is-ancestor", new_main, REL_REF])
        self.assertNotEqual(ancestry.returncode, 0)
        self.assertIsNone(resolve_staging_integration_ref(
            self.repo.run_git, new_main, REL_REF,
            initial_verified=self.verified, prepared_verified=self.prepared,
            commit_shas=self.commit_shas, commit_shas_count=len(self.commit_shas),
            already_replayed_shas=self.already, isolated_unverified=self.isolated,
            unverified_integrated=[],
        ))

    def test_bridge_fail_closed_on_prepared_order_or_count_mismatch(self) -> None:
        self.assertIsNone(self._resolve(prepared_verified=self.prepared[:-1]))
        self.assertIsNone(self._resolve(prepared_verified=list(reversed(self.prepared))))
        self.assertIsNone(self._resolve(prepared_verified=[*self.prepared, {"commit": {"sha": self.repo.release_a}}]))
        self.assertIsNone(self._resolve(prepared_verified=self.prepared, commit_shas=self.commit_shas[:-1], commit_shas_count=len(self.commit_shas) - 1))
        self.assertIsNone(self._resolve(prepared_verified=[{"commit": {"sha": self.repo.zero}}]))
        mutated = [dict(self.prepared[0]), dict(self.prepared[1])]
        mutated[1] = {**mutated[1], "commit": {"sha": "0" * 40}}
        self.assertIsNone(self._resolve(prepared_verified=mutated))

    def test_bridge_fail_closed_on_deferred_orphan(self) -> None:
        orphan_verified = [{
            "pr_number": 5001,
            "commit": {"sha": self.repo.attestor},
            "attested_by_pr": 4187,
            "pr_meta": {"number": 5001, "labels": [], "comments": []},
        }]
        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        bundled = prepare_staging_attested_batch(
            orphan_verified, self.raw, self.already,
            run_audit_fn=lambda shas: ([], []),
            ejected=ejected, batch_state=batch_state,
            isolated_unverified=self.isolated, repo_dir=self.work,
        )
        self.assertEqual(bundled, [])
        self.assertEqual(batch_state.get("deferred_attested_commits"), [self.repo.attestor])
        self.assertTrue(any(e.get("reason") == "deferred_orphan_attested_commit" for e in ejected))
        self.assertIsNone(self._resolve(prepared_verified=bundled))


if __name__ == "__main__":
    unittest.main()

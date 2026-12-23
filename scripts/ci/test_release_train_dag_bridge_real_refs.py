"""Real target-repo refs regression for the post-promotion DAG bridge.

Network-free: runs the real ART helpers against an existing local clone that has the target refs
``refs/remotes/origin/main`` and ``refs/remotes/origin/release/2026-12-17``. Only the GitHub
fetch/ls-remote calls are answered from local refs; every git fact (ancestry, merge-base, patch-id,
merge-tree) is computed by real git.

``ART_REAL_REFS_REPO`` must point at that clone. An unset/missing clone (or one without the target
refs) skips with an explicit printed reason. Expected SHAs and batch sizes are resolved from the
clone at run time via ``git rev-parse`` / ``git rev-list`` instead of being pinned as constants, so
the regression no longer fails merely because main or the release branch advanced.
"""
from __future__ import annotations

import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any, Optional

import pytest

from scripts.ci._release_train_attested_replay import (
    _can_bridge_already_replayed_commits,
    resolve_staging_integration_ref,
)
from scripts.ci.release_train_integration import _is_clean_main_convergence_merge
from scripts.ci.release_train_selection_replay import (
    IntegrationLookupCache,
    _ReleaseBaseResolver,
    _collect_raw_integration_commits,
    _find_already_replayed_shas,
)

TODAY = "release/2026-12-17"
MAIN_REF = "refs/remotes/origin/main"
REL_REF = f"refs/remotes/origin/{TODAY}"


def _repo() -> str:
    """Read the clone path lazily so an env change after import is honoured."""
    return os.environ.get("ART_REAL_REFS_REPO", "").strip()


def _git(repo: str, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=repo, text=True, capture_output=True, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {proc.stderr}")
    return proc.stdout.strip()


def _skip_reason() -> Optional[str]:
    repo = _repo()
    if not repo:
        return (
            "ART_REAL_REFS_REPO is not set: point it at a local ART clone that has "
            f"{MAIN_REF} and {REL_REF}"
        )
    if not Path(repo).is_dir():
        return f"ART_REAL_REFS_REPO={repo} is not a directory"
    for ref in (MAIN_REF, REL_REF):
        proc = subprocess.run(
            ["git", "rev-parse", "--verify", "--quiet", ref],
            cwd=repo, text=True, capture_output=True, timeout=180,
        )
        if proc.returncode != 0:
            return f"ART_REAL_REFS_REPO={repo} has no {ref}"
    return None


class _LocalGh:
    """Answers git commands locally; fetch is a no-op because refs are already present."""

    def __init__(self, repo: str) -> None:
        self.repo = repo

    def _run(self, args: Any, cwd: Optional[str] = None, **_kw: Any) -> str:
        proc = subprocess.run(list(args), cwd=cwd or self.repo, text=True, capture_output=True, timeout=180)
        if proc.returncode != 0:
            raise RuntimeError(f"{args}: {proc.stderr}")
        return proc.stdout

    def _git_remote(self, args: Any, cwd: Optional[str] = None, timeout: int = 120) -> str:
        argv = list(args)
        if argv[:1] == ["fetch"]:
            return ""
        if argv[:1] == ["ls-remote"]:
            out = _git(
                self.repo, "for-each-ref", "--format=%(objectname) %(refname)",
                "refs/remotes/origin/release",
            )
            lines = []
            for line in out.splitlines():
                sha, ref = line.split()
                lines.append(f"{sha}\trefs/heads/{ref.removeprefix('refs/remotes/origin/')}")
            return "\n".join(lines) + ("\n" if lines else "")
        return self._run(argv, cwd=cwd)


@pytest.mark.external_repo
class RealRefsDagBridgeRegressionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        reason = _skip_reason()
        if reason:
            print(f"SKIP test_release_train_dag_bridge_real_refs: {reason}", file=sys.stderr)
            raise unittest.SkipTest(reason)
        cls.repo = _repo()
        cls.main_sha = _git(cls.repo, "rev-parse", MAIN_REF)
        cls.release_sha = _git(cls.repo, "rev-parse", REL_REF)
        ancestry = subprocess.run(
            ["git", "merge-base", "--is-ancestor", cls.main_sha, REL_REF],
            cwd=cls.repo, text=True, capture_output=True, timeout=180,
        )
        if ancestry.returncode != 0:
            reason = f"{REL_REF} does not descend from {MAIN_REF} in {cls.repo}: bridge precondition not representable"
            print(f"SKIP test_release_train_dag_bridge_real_refs: {reason}", file=sys.stderr)
            raise unittest.SkipTest(reason)

    def test_bridge_condition_holds_with_already_replayed_prefix(self) -> None:
        main_sha = self.main_sha
        release_sha = self.release_sha
        repo = self.repo

        gh = _LocalGh(repo)

        def fetch_release_branch(fetch_refspec: Any, verify_ref: Any, branch: str) -> str:
            ref = f"refs/remotes/origin/{branch}"
            fetch_refspec(f"refs/heads/{branch}:{ref}")
            return str(verify_ref(ref) or "").strip()

        raw, bridge_expanded = _collect_raw_integration_commits(
            gh, repo, main_sha, TODAY, REL_REF, IntegrationLookupCache(),
            _ReleaseBaseResolver(gh, repo, TODAY, fetch_release_branch),
        )
        already = _find_already_replayed_shas(gh, repo, main_sha, raw[0], candidate_shas=set(raw))
        for sha in raw:
            if sha not in already and _is_clean_main_convergence_merge(
                sha, repo_dir=repo, main_sha=main_sha,
            ):
                already.add(sha)
        pending = [sha for sha in raw if sha not in already]

        # Independent git facts (not produced by the helpers under test): the plain first-parent
        # window of the release branch, and the zero-diff bridge carry-over that must grow it.
        first_parent = [
            s for s in _git(repo, "rev-list", "--first-parent", "--reverse", f"{main_sha}..{REL_REF}").splitlines() if s
        ]
        self.assertTrue(bridge_expanded)
        self.assertGreater(len(first_parent), 0)
        self.assertGreater(len(raw), len(first_parent))
        self.assertEqual(len(set(raw)), len(raw))
        # already/pending must stay a real partition with both sides populated (the bridge is only
        # interesting when a large already-replayed prefix precedes a non-empty pending batch).
        self.assertEqual(len(already) + len(pending), len(raw))
        self.assertGreater(len(already), 0)
        self.assertGreater(len(pending), 0)
        self.assertNotEqual(main_sha, release_sha)

        # Placeholders stand for "the full audit verified every pending commit"; they are not git facts.
        prepared = [{"commit": {"sha": sha}} for sha in pending]
        run_git = lambda args: subprocess.run(["git", *args], cwd=repo, text=True, capture_output=True, timeout=180)

        self.assertTrue(_can_bridge_already_replayed_commits(
            run_git, main_sha, REL_REF,
            already_replayed_shas=already, verified_count=len(prepared),
            commit_shas_count=len(pending), isolated_unverified=[], unverified_integrated=[],
        ))
        resolved = resolve_staging_integration_ref(
            run_git, main_sha, REL_REF,
            prepared_verified=prepared, commit_shas=pending, commit_shas_count=len(pending),
            already_replayed_shas=already, isolated_unverified=[], unverified_integrated=[],
            expected_target_sha=run_git(["rev-parse", REL_REF]).stdout.strip(),
        )
        self.assertEqual(resolved, run_git(["rev-parse", REL_REF]).stdout.strip())

        # Fail-closed on real refs: unaudited commit_shas, one remaining isolated item, or a
        # non-descendant target -> None.
        self.assertIsNone(resolve_staging_integration_ref(
            run_git, main_sha, REL_REF,
            prepared_verified=prepared, commit_shas=None, commit_shas_count=len(pending),
            already_replayed_shas=already, isolated_unverified=[], unverified_integrated=[],
        ))
        self.assertIsNone(resolve_staging_integration_ref(
            run_git, main_sha, REL_REF,
            prepared_verified=prepared, commit_shas=pending, commit_shas_count=len(pending),
            already_replayed_shas=already,
            isolated_unverified=[{"commit": {"sha": "0" * 40}, "pr_number": None}],
            unverified_integrated=[],
        ))
        older_release = "refs/remotes/origin/release/2026-12-10"
        self.assertNotEqual(run_git(["merge-base", "--is-ancestor", main_sha, older_release]).returncode, 0)
        self.assertIsNone(resolve_staging_integration_ref(
            run_git, main_sha, older_release,
            prepared_verified=prepared, commit_shas=pending, commit_shas_count=len(pending),
            already_replayed_shas=already, isolated_unverified=[], unverified_integrated=[],
        ))


if __name__ == "__main__":
    unittest.main()

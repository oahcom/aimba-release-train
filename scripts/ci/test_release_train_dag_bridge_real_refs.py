"""Real target-repo refs regression for the post-promotion DAG bridge.

Network-free: runs the real ART helpers against an existing local clone that has the target refs
``refs/remotes/origin/main`` and ``refs/remotes/origin/release/2026-12-17``. Only the GitHub
fetch/ls-remote calls are answered from local refs; every git fact (ancestry, merge-base, patch-id,
merge-tree) is computed by real git. Skipped when ``ART_REAL_REFS_REPO`` is unset/missing.
"""
from __future__ import annotations

import os
import subprocess
import unittest
from pathlib import Path
from typing import Any, Optional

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

REPO = os.environ.get("ART_REAL_REFS_REPO", "")
TODAY = "release/2026-12-17"
REL_REF = f"refs/remotes/origin/{TODAY}"
EXPECTED_MAIN = "abc7c74f427b7eb59aeccd066cc89dc992a31041"
EXPECTED_RELEASE = "b11a1aa6857360e74782f6e37508080cddef3edc"
EXPECTED_ALREADY = 92


def _git(repo: str, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=repo, text=True, capture_output=True, timeout=180)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {proc.stderr}")
    return proc.stdout.strip()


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


@unittest.skipUnless(REPO and Path(REPO).is_dir(), "ART_REAL_REFS_REPO not set or missing")
class RealRefsDagBridgeRegressionTest(unittest.TestCase):
    def test_bridge_condition_holds_with_92_already_replayed(self) -> None:
        main_sha = _git(REPO, "rev-parse", "refs/remotes/origin/main")
        release_sha = _git(REPO, "rev-parse", REL_REF)
        self.assertEqual(main_sha, EXPECTED_MAIN)
        self.assertEqual(release_sha, EXPECTED_RELEASE)

        gh = _LocalGh(REPO)

        def fetch_release_branch(fetch_refspec: Any, verify_ref: Any, branch: str) -> str:
            ref = f"refs/remotes/origin/{branch}"
            fetch_refspec(f"refs/heads/{branch}:{ref}")
            return str(verify_ref(ref) or "").strip()

        raw, bridge_expanded = _collect_raw_integration_commits(
            gh, REPO, main_sha, TODAY, REL_REF, IntegrationLookupCache(),
            _ReleaseBaseResolver(gh, REPO, TODAY, fetch_release_branch),
        )
        already = _find_already_replayed_shas(gh, REPO, main_sha, raw[0], candidate_shas=set(raw))
        for sha in raw:
            if sha not in already and _is_clean_main_convergence_merge(
                sha, repo_dir=REPO, main_sha=main_sha,
            ):
                already.add(sha)
        pending = [sha for sha in raw if sha not in already]

        self.assertTrue(bridge_expanded)
        self.assertEqual(len(already), EXPECTED_ALREADY)
        self.assertEqual(len(raw), 264)
        self.assertEqual(len(pending), 172)
        # Placeholders stand for "the full audit verified every pending commit"; they are not git facts.
        prepared = [{"commit": {"sha": sha}} for sha in pending]
        run_git = lambda args: subprocess.run(["git", *args], cwd=REPO, text=True, capture_output=True, timeout=180)

        self.assertTrue(_can_bridge_already_replayed_commits(
            run_git, main_sha, REL_REF,
            already_replayed_shas=already, verified_count=len(prepared),
            commit_shas_count=len(pending), isolated_unverified=[], unverified_integrated=[],
        ))
        bridge_state: dict[str, Any] = {}
        resolved = resolve_staging_integration_ref(
            run_git, main_sha, REL_REF,
            prepared_verified=prepared, commit_shas=pending, commit_shas_count=len(pending),
            already_replayed_shas=already, isolated_unverified=[], unverified_integrated=[],
            bridge_state=bridge_state,
        )
        self.assertEqual(resolved, REL_REF)
        self.assertFalse(bridge_state["skipped_bridge"])

        # Fail-closed on real refs: one remaining isolated item or a non-descendant target -> None.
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

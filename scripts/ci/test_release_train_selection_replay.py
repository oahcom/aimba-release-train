"""Real bare-git integration regression tests for audit_and_replay_integration_branch."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import (
    audit_integrated_commits,
    fetch_release_branch,
    initialize_staging_branch,
)
from scripts.ci.release_train_selection import (
    IntegrationAuditBlockedError,
    _ReleaseBaseResolver,
    _verify_integrated_pr_evidence,
    _verify_partial_batch_boundary,
    audit_and_replay_integration_branch,
)


class _BareGitHarness:
    """Real local bare remote + working tree harness for integration replay tests."""

    def __init__(self, root: Path, today_branch: str = "release/2026-12-10") -> None:
        self.root = root
        self.bare = root / "origin.git"
        self.work = root / "work"
        self.today = today_branch
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        self.git("config", "user.name", "AMBA Replay Test")
        self.git("config", "user.email", "amba-replay-test@example.invalid")
        self.main_sha = self.commit("base.txt", "base\n", "chore: initial base")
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
        title: str,
        base_branch: Optional[str] = None,
        labels: Optional[List[str]] = None,
        checks: Optional[List[Dict[str, Any]]] = None,
        comments: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        return {
            "number": pr_num,
            "title": title,
            "state": "MERGED",
            "mergedAt": "2026-12-10T01:00:00Z",
            "baseRefName": base_branch or self.today,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "createdAt": "2026-12-10T00:30:00Z",
            "labels": [{"name": lb} for lb in (labels or [])],
            "comments": comments or [],
            "statusCheckRollup": checks or [],
            "closingIssuesReferences": [{"number": 9000 + pr_num, "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}}],
        }


class _LocalGitGH:
    """Minimal GitHub facade backed by real local git commands."""

    def __init__(self, cwd: Path, pr_meta: Dict[int, Dict[str, Any]]) -> None:
        self.cwd = cwd
        self.pr_meta = pr_meta

    def _git_remote(self, args: List[str], *, cwd: Optional[str] = None, timeout: int = 120) -> str:
        proc = subprocess.run(
            ["git", *args], cwd=cwd or str(self.cwd), text=True, capture_output=True, timeout=timeout,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def _run(self, args: List[str], *, cwd: Optional[str] = None, **kwargs: Any) -> str:
        proc = subprocess.run(args, cwd=cwd or str(self.cwd), text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Optional[Dict[str, Any]]:
        return self.pr_meta.get(pr_number)

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []

    def verify_issue_exists(self, _issue_number: int) -> tuple[bool, str]:
        return (True, "ok")


class AuditAndReplayIntegrationBranchBareGitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="amba-selection-replay-")
        self.harness = _BareGitHarness(Path(self.temp.name))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run_replay(
        self,
        gh: _LocalGitGH,
        main_sha: str,
        *,
        ejected: Optional[List[Dict[str, Any]]] = None,
        batch_state: Optional[Dict[str, Any]] = None,
        commit_shas_out: Optional[Dict[int, str]] = None,
        isolate_unverified: bool = False,
        defer_ci_to_promotion: bool = False,
        push_calls: Optional[List[bool]] = None,
        wait_result: Tuple[bool, List[str]] = (True, []),
        wait_calls: Optional[List[str]] = None,
        ejected_callback_records: Optional[List[Dict[str, Any]]] = None,
        verify_side_effect: Any = None,
    ) -> Tuple[str, List[Any]]:
        ejected_list = ejected if ejected is not None else []
        staging = self.harness.today.replace("release/", "release-staging/", 1)

        def _push() -> None:
            if push_calls is not None:
                push_calls.append(True)

        def _wait(_get_runs: Any, sha: str, **_kw: Any) -> Tuple[bool, List[str]]:
            if wait_calls is not None:
                wait_calls.append(sha)
            return wait_result

        def _eject_cb(_gh: Any, records: List[Dict[str, Any]], _branch: str) -> None:
            if ejected_callback_records is not None:
                ejected_callback_records.extend(records)

        patch_kwargs: Dict[str, Any] = (
            {"side_effect": verify_side_effect}
            if verify_side_effect is not None
            else {"return_value": (True, "ok", "exact")}
        )
        with mock.patch("release_train_evidence.verify_rebased_review_evidence", **patch_kwargs):
            return audit_and_replay_integration_branch(
                gh,
                "oahcom/AiMemoryBrainArchitecture",
                str(self.harness.work),
                main_sha,
                self.harness.today,
                staging,
                ("rt-gates",),
                timeout_per_pr=60,
                integration_sess_verifier=None,
                ejected=ejected_list,
                push_staging_fn=_push,
                fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=rt._invoke_audit_integrated_commits,
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=_eject_cb,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=_wait,
                batch_state=batch_state,
                integrated_commit_shas_out=commit_shas_out,
                isolate_unverified=isolate_unverified,
                defer_ci_to_promotion=defer_ci_to_promotion,
            )

    def test_normal_replay_populates_candidates_shas_and_runs_phase0_ci(self) -> None:
        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("a.txt", "alpha\n", "feat: alpha (#201)")
        c2 = self.harness.commit("b.txt", "beta\n", "feat: beta (#202)")
        self.harness.git("push", "origin", self.harness.today)
        self.harness.git("checkout", "main")

        pr_meta = {
            201: self.harness.make_pr_meta(
                201, c1, title="feat: alpha", labels=["ready-for-release"],
                checks=[{"name": "rt-gates", "conclusion": "SUCCESS"}],
                comments=[{"body": "lgtm"}],
            ),
            202: self.harness.make_pr_meta(
                202, c2, title="feat: beta",
                checks=[{"context": "rt-gates", "state": "SUCCESS"}],
            ),
        }
        gh = _LocalGitGH(self.harness.work, pr_meta)
        batch_state: Dict[str, Any] = {}
        commit_shas_out: Dict[int, str] = {}
        push_calls: List[bool] = []
        wait_calls: List[str] = []

        base_sha, prs = self._run_replay(
            gh, self.harness.main_sha,
            batch_state=batch_state, commit_shas_out=commit_shas_out,
            push_calls=push_calls, wait_calls=wait_calls,
        )
        self.assertEqual(base_sha, c2)
        self.assertEqual([p.number for p in prs], [201, 202])
        self.assertEqual(prs[0].labels, ["ready-for-release"])
        self.assertEqual(prs[0].checks, {"rt-gates": "success"})
        self.assertEqual(prs[0].comments, ["lgtm"])
        self.assertEqual(prs[1].checks, {"rt-gates": "success"})
        self.assertEqual(commit_shas_out, {201: c1, 202: c2})
        self.assertEqual(
            batch_state,
            {
                "partial_batch": False, "total_pending_commits": 2, "selected_commits": 2,
                "structural_skip_commits": 0, "structural_skip_shas": [],
            },
        )
        self.assertEqual(push_calls, [True])
        self.assertEqual(wait_calls, [c2])

    def test_already_replayed_verbatim_cherry_pick_is_skipped(self) -> None:
        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("a.txt", "alpha\n", "feat: alpha (#301)")
        c2 = self.harness.commit("b.txt", "beta\n", "feat: beta (#302)")
        self.harness.git("push", "origin", self.harness.today)

        # Replay c1 verbatim onto main via cherry-pick -x; main advances past merge-base.
        self.harness.git("checkout", "main")
        self.harness.git("cherry-pick", "-x", c1)
        new_main = self.harness.git("rev-parse", "HEAD")
        self.harness.git("push", "origin", "main")

        pr_meta = {
            301: self.harness.make_pr_meta(301, c1, title="feat: alpha"),
            302: self.harness.make_pr_meta(302, c2, title="feat: beta"),
        }
        gh = _LocalGitGH(self.harness.work, pr_meta)
        batch_state: Dict[str, Any] = {}
        base_sha, prs = self._run_replay(gh, new_main, batch_state=batch_state)

        self.assertEqual([p.number for p in prs], [302])
        self.assertEqual(
            batch_state,
            {
                "partial_batch": False, "total_pending_commits": 1, "selected_commits": 1,
                "structural_skip_commits": 0, "structural_skip_shas": [],
            },
        )
        self.assertEqual(self.harness.git("show", f"{base_sha}:b.txt"), "beta")

    def test_unverified_isolation_and_fail_closed_modes(self) -> None:
        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("good.txt", "good\n", "feat: good (#401)")
        c2 = self.harness.commit("bad.txt", "bad\n", "feat: bad (#402)")
        self.harness.git("push", "origin", self.harness.today)
        self.harness.git("checkout", "main")

        pr_meta = {
            401: self.harness.make_pr_meta(401, c1, title="feat: good"),
            402: self.harness.make_pr_meta(402, c2, title="feat: bad"),
        }
        gh = _LocalGitGH(self.harness.work, pr_meta)

        def _verify_only_401(_comments, head, *_a, **_kw):
            if head == c1:
                return (True, "ok", "exact")
            return (False, "missing reviewer 2", "")

        # Fail-Closed when isolate_unverified=False
        with self.assertRaises(IntegrationAuditBlockedError):
            self._run_replay(gh, self.harness.main_sha, isolate_unverified=False, verify_side_effect=_verify_only_401)

        # Fail-Closed when isolate_unverified=True but ZERO verified commits survive
        with self.assertRaises(IntegrationAuditBlockedError):
            self._run_replay(
                gh,
                self.harness.main_sha,
                isolate_unverified=True,
                verify_side_effect=lambda *_a, **_kw: (False, "all unverified", ""),
            )

        # Isolates #402 when isolate_unverified=True and replays #401 cleanly
        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        base_sha, prs = self._run_replay(
            gh, self.harness.main_sha,
            ejected=ejected, batch_state=batch_state,
            isolate_unverified=True, defer_ci_to_promotion=True,
            verify_side_effect=_verify_only_401,
        )
        self.assertEqual([p.number for p in prs], [401])
        self.assertTrue(batch_state["partial_batch"])
        self.assertEqual(len(ejected), 1)
        self.assertEqual(ejected[0]["number"], 402)
        self.assertEqual(self.harness.git("show", f"{base_sha}:good.txt"), "good")
        # bad.txt must NOT exist on replayed staging tip
        proc = subprocess.run(
            ["git", "cat-file", "-e", f"{base_sha}:bad.txt"],
            cwd=self.harness.work, capture_output=True,
        )
        self.assertNotEqual(proc.returncode, 0)

    def test_conflict_replay_failure_rolls_back_and_ejects_conflicting_pr(self) -> None:
        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("clean.txt", "clean\n", "feat: clean (#501)")
        c2 = self.harness.commit("base.txt", "release-branch-edit\n", "feat: conflicting (#502)")
        self.harness.git("push", "origin", self.harness.today)

        # Advance main with a conflicting edit to base.txt
        self.harness.git("checkout", "main")
        new_main = self.harness.commit("base.txt", "main-conflicting-edit\n", "fix: main edit")
        self.harness.git("push", "origin", "main")

        pr_meta = {
            501: self.harness.make_pr_meta(501, c1, title="feat: clean"),
            502: self.harness.make_pr_meta(502, c2, title="feat: conflicting"),
        }
        gh = _LocalGitGH(self.harness.work, pr_meta)
        ejected: List[Dict[str, Any]] = []
        cb_records: List[Dict[str, Any]] = []
        base_sha, prs = self._run_replay(
            gh, new_main, ejected=ejected, ejected_callback_records=cb_records, defer_ci_to_promotion=True,
        )
        self.assertEqual([p.number for p in prs], [501])
        self.assertEqual(len(ejected), 1)
        self.assertEqual(ejected[0]["number"], 502)
        self.assertEqual(len(cb_records), 1)
        # Working tree must be clean (cherry-pick --abort succeeded) and staging tip keeps clean.txt + main base.txt
        self.assertEqual(self.harness.git("status", "--porcelain"), "")
        self.assertEqual(self.harness.git("show", f"{base_sha}:clean.txt"), "clean")
        self.assertEqual(self.harness.git("show", f"{base_sha}:base.txt"), "main-conflicting-edit")

    def test_phase0_ci_failure_raises_runtime_error_and_defer_skips_ci(self) -> None:
        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("ci.txt", "ci\n", "feat: ci (#601)")
        self.harness.git("push", "origin", self.harness.today)
        self.harness.git("checkout", "main")

        pr_meta = {601: self.harness.make_pr_meta(601, c1, title="feat: ci")}
        gh = _LocalGitGH(self.harness.work, pr_meta)

        with self.assertRaisesRegex(RuntimeError, "failed required checks: rt-gates:failure"):
            self._run_replay(gh, self.harness.main_sha, wait_result=(False, ["rt-gates:failure"]))

        push_calls: List[bool] = []
        wait_calls: List[str] = []
        _sha, prs = self._run_replay(
            gh, self.harness.main_sha,
            defer_ci_to_promotion=True, push_calls=push_calls, wait_calls=wait_calls,
        )
        self.assertEqual([p.number for p in prs], [601])
        self.assertEqual(push_calls, [])
        self.assertEqual(wait_calls, [])

    def test_helper_fail_closed_boundaries(self) -> None:
        gh = _LocalGitGH(self.harness.work, {})
        ok, reason = _verify_integrated_pr_evidence(
            {"mergedAt": None, "headRefOid": "a" * 40},
            gh=gh, repo="oahcom/repo", tmpdir=str(self.harness.work),
            verify_review_evidence_fn=lambda *_a, **_kw: (True, "ok"),
            integration_sess_verifier=None,
        )
        self.assertEqual((ok, reason), (False, "referenced PR is not recorded as merged"))

        ok2, reason2 = _verify_integrated_pr_evidence(
            {"mergedAt": "2026-12-10T01:00:00Z", "headRefOid": ""},
            gh=gh, repo="oahcom/repo", tmpdir=str(self.harness.work),
            verify_review_evidence_fn=lambda *_a, **_kw: (True, "ok"),
            integration_sess_verifier=None,
        )
        self.assertEqual((ok2, reason2), (False, "PR metadata has no headRefOid"))

        # _ReleaseBaseResolver caches fetch failure cleanly and handles non-date branches
        fetch_attempts = 0

        def _failing_fetch(*_a: Any) -> str:
            nonlocal fetch_attempts
            fetch_attempts += 1
            raise RuntimeError("remote missing")

        resolver = _ReleaseBaseResolver(gh, str(self.harness.work), "not-a-date", _failing_fetch)
        self.assertEqual(resolver.list_earlier_release_bases(), [])
        res1 = resolver.verify_ancestor_release_base("release/2026-12-09", self.harness.main_sha)
        res2 = resolver.verify_ancestor_release_base("release/2026-12-09", self.harness.main_sha)
        self.assertFalse(res1[0])
        self.assertEqual(res1, res2)
        self.assertEqual(fetch_attempts, 1)

        # _verify_partial_batch_boundary fails closed on mismatch
        class _BadCountGH:
            def _run(self, _args: List[str], cwd: Optional[str] = None) -> str:
                return "99\n"

        with self.assertRaisesRegex(RuntimeError, "Fail-Closed integration batch boundary mismatch"):
            _verify_partial_batch_boundary(
                _BadCountGH(), str(self.harness.work), self.harness.main_sha,
                "a" * 40, ["a" * 40, "b" * 40], ["a" * 40], set(),
            )


    def test_already_replayed_bridge_enabled_only_when_main_is_ancestor_and_all_verified(self) -> None:
        from release_train_selection import _initialize_and_top_up_staging_branch

        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("a.txt", "alpha\n", "feat: alpha (#701)")
        c2 = self.harness.commit("b.txt", "beta\n", "feat: beta (#702)")
        self.harness.git("push", "origin", self.harness.today)
        self.harness.git("checkout", "main")

        gh = _LocalGitGH(self.harness.work, {})
        captured: List[Optional[str]] = []

        def _capture_init(staging_branch, main_sha, verified, _run_git, *, integration_ref=None, has_unverified=False, convergence_ref=None):
            captured.append(integration_ref)
            return str(integration_ref or main_sha), [dict(item) for item in verified], []

        verified_items = [{"commit": {"sha": c2, "subject": "feat: beta (#702)"}, "pr_number": 702, "pr_meta": {"number": 702}}]

        # Positive: already_replayed_shas non-empty, main_sha is ancestor of today, all verified, no unverified/isolated
        _initialize_and_top_up_staging_branch(
            gh, str(self.harness.work), self.harness.main_sha, self.harness.today,
            "release-staging/test", f"refs/heads/{self.harness.today}",
            cut_sha=None, partial_batch=False, raw_commit_shas=[c1, c2],
            already_replayed_shas={c1}, commit_shas=[c2], commit_shas_count=1,
            verified_integrated=verified_items, unverified_integrated=[], isolated_unverified=[],
            effective_max=0, isolate_unverified=False, ejected=[], batch_state={},
            run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=_capture_init,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
        )
        # The bridge target reaches staging as an immutable SHA, never a mutable branch name.
        self.assertEqual(captured[-1], self.harness.git("rev-parse", f"refs/heads/{self.harness.today}"))

        # Positive (partial_batch): uses cut_sha when main_sha is ancestor of cut_sha
        _initialize_and_top_up_staging_branch(
            gh, str(self.harness.work), self.harness.main_sha, self.harness.today,
            "release-staging/test", f"refs/heads/{self.harness.today}",
            cut_sha=c2, partial_batch=True, raw_commit_shas=[c1, c2],
            already_replayed_shas={c1}, commit_shas=[c2], commit_shas_count=1,
            verified_integrated=verified_items, unverified_integrated=[], isolated_unverified=[],
            effective_max=1, isolate_unverified=False, ejected=[], batch_state={},
            run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=_capture_init,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
        )
        self.assertEqual(captured[-1], c2)

        # Negative 1: unverified_integrated or isolated_unverified present -> staging_integration_ref is None
        _initialize_and_top_up_staging_branch(
            gh, str(self.harness.work), self.harness.main_sha, self.harness.today,
            "release-staging/test", f"refs/heads/{self.harness.today}",
            cut_sha=None, partial_batch=False, raw_commit_shas=[c1, c2],
            already_replayed_shas={c1}, commit_shas=[c2], commit_shas_count=1,
            verified_integrated=verified_items, unverified_integrated=[{"commit": c2}], isolated_unverified=[],
            effective_max=0, isolate_unverified=False, ejected=[], batch_state={},
            run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=_capture_init,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
        )
        self.assertIsNone(captured[-1])

        _initialize_and_top_up_staging_branch(
            gh, str(self.harness.work), self.harness.main_sha, self.harness.today,
            "release-staging/test", f"refs/heads/{self.harness.today}",
            cut_sha=None, partial_batch=False, raw_commit_shas=[c1, c2],
            already_replayed_shas={c1}, commit_shas=[c2], commit_shas_count=1,
            verified_integrated=verified_items, unverified_integrated=[], isolated_unverified=[{"commit": c2}],
            effective_max=0, isolate_unverified=True, ejected=[], batch_state={},
            run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=_capture_init,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
        )
        self.assertIsNone(captured[-1])

        # Negative 2: main_sha diverged (not an ancestor of integration_ref) -> staging_integration_ref is None
        self.harness.git("cherry-pick", "-x", c1)
        diverged_main = self.harness.git("rev-parse", "HEAD")
        _initialize_and_top_up_staging_branch(
            gh, str(self.harness.work), diverged_main, self.harness.today,
            "release-staging/test", f"refs/heads/{self.harness.today}",
            cut_sha=None, partial_batch=False, raw_commit_shas=[c1, c2],
            already_replayed_shas={c1}, commit_shas=[c2], commit_shas_count=1,
            verified_integrated=verified_items, unverified_integrated=[], isolated_unverified=[],
            effective_max=0, isolate_unverified=False, ejected=[], batch_state={},
            run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=_capture_init,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
        )
        self.assertIsNone(captured[-1])

        # Negative 3: empty pending batch (commit_shas_count == 0, verified_integrated == []) -> staging_integration_ref is None
        _initialize_and_top_up_staging_branch(
            gh, str(self.harness.work), self.harness.main_sha, self.harness.today,
            "release-staging/test", f"refs/heads/{self.harness.today}",
            cut_sha=None, partial_batch=False, raw_commit_shas=[c1],
            already_replayed_shas={c1}, commit_shas=[], commit_shas_count=0,
            verified_integrated=[], unverified_integrated=[], isolated_unverified=[],
            effective_max=0, isolate_unverified=False, ejected=[], batch_state={},
            run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=_capture_init,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
        )
        self.assertIsNone(captured[-1])

    def test_convergence_merge_e2e_idle_falls_back_to_main_and_new_commit_bridges(self) -> None:
        from release_train_status import classify_execute_outcome

        # 1. C1 on today, verbatim cherry-picked to main, then clean convergence merge M_conv back to today
        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("a.txt", "alpha\n", "feat: alpha (#801)")
        self.harness.git("push", "origin", self.harness.today)

        self.harness.git("checkout", "main")
        self.harness.git("cherry-pick", "-x", c1)
        new_main = self.harness.git("rev-parse", "HEAD")
        self.harness.git("push", "origin", "main")

        self.harness.git("checkout", self.harness.today)
        self.harness.git("merge", "--no-ff", "main", "-m", "chore: converge main into release")
        m_conv = self.harness.git("rev-parse", "HEAD")
        self.harness.git("push", "origin", self.harness.today)

        pr_meta = {801: self.harness.make_pr_meta(801, c1, title="feat: alpha")}
        gh = _LocalGitGH(self.harness.work, pr_meta)

        # Empty pending commits after convergence merge -> must fall back to new_main (idle, not blocked)
        base_idle, prs_idle = self._run_replay(gh, new_main)
        self.assertEqual(base_idle, new_main)
        self.assertEqual(prs_idle, [])
        self.assertEqual(
            classify_execute_outcome(
                promoted=False,
                main_sha=new_main,
                last_good_sha=base_idle,
                approval_decision=None,
                ejected=[],
            ),
            ("idle", False, ""),
        )

        # 2. Add new verified commit C2 on top of M_conv -> must fast-forward bridge to C2
        self.harness.git("checkout", self.harness.today)
        c2 = self.harness.commit("b.txt", "beta\n", "feat: beta (#802)")
        self.harness.git("push", "origin", self.harness.today)
        pr_meta[802] = self.harness.make_pr_meta(802, c2, title="feat: beta")
        gh2 = _LocalGitGH(self.harness.work, pr_meta)

        base_bridge, prs_bridge = self._run_replay(gh2, new_main)
        self.assertEqual(base_bridge, c2)
        self.assertEqual([p.number for p in prs_bridge], [802])
        self.assertNotEqual(base_bridge, m_conv)

    def test_equal_length_attested_batch_rewrite_fails_closed_without_fast_forward(self) -> None:
        from release_train_selection import _initialize_and_top_up_staging_branch

        self.harness.git("checkout", "-b", self.harness.today)
        c0 = self.harness.commit("c0.txt", "c0\n", "feat: c0 (#900)")
        self.harness.git("push", "origin", self.harness.today)

        self.harness.git("checkout", "main")
        self.harness.git("cherry-pick", "-x", c0)
        new_main = self.harness.git("rev-parse", "HEAD")
        self.harness.git("push", "origin", "main")

        self.harness.git("checkout", self.harness.today)
        self.harness.git("merge", "--no-ff", "main", "-m", "chore: converge main into release")
        m_conv = self.harness.git("rev-parse", "HEAD")
        c1 = self.harness.commit("c1.txt", "c1\n", "feat: c1 (#901)")
        c2 = self.harness.commit("c2.txt", "c2\n", "feat: c2 orphan (#902)")
        c3 = self.harness.commit("c3.txt", "c3\n", "chore(convergence): attest c1 (#903)")
        self.harness.git("push", "origin", self.harness.today)
        self.harness.git("checkout", "main")

        item_c1 = {"commit": {"sha": c1, "subject": "feat: c1 (#901)"}, "pr_number": 901, "attested_by_pr": 903, "pr_meta": {"number": 901}}
        item_c2 = {"commit": {"sha": c2, "subject": "feat: c2 orphan (#902)"}, "pr_number": 902, "attested_by_pr": 999, "pr_meta": {"number": 902}}
        item_c3 = {"commit": {"sha": c3, "subject": "chore(convergence): attest c1 (#903)"}, "pr_number": 903, "pr_meta": {"number": 903}}

        captured_refs: List[Optional[str]] = []

        def _wrap_init(staging_branch, main_sha, verified, run_git, **kwargs):
            captured_refs.append(kwargs.get("integration_ref"))
            return initialize_staging_branch(staging_branch, main_sha, verified, run_git, **kwargs)

        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        base_sha, replayed, replay_ejections = _initialize_and_top_up_staging_branch(
            _LocalGitGH(self.harness.work, {}),
            str(self.harness.work),
            new_main,
            self.harness.today,
            "release-staging/equal-len-rewrite",
            f"refs/heads/{self.harness.today}",
            cut_sha=c2,
            partial_batch=True,
            raw_commit_shas=[c0, m_conv, c1, c2, c3],
            already_replayed_shas={c0, m_conv},
            commit_shas=[c1, c2],
            commit_shas_count=2,
            verified_integrated=[item_c1, item_c2],
            unverified_integrated=[],
            isolated_unverified=[],
            effective_max=2,
            isolate_unverified=False,
            ejected=ejected,
            batch_state=batch_state,
            run_audit_fn=lambda shas: ([item_c3] if c3 in shas else [], []),
            initialize_staging_branch_fn=_wrap_init,
            eject_replay_failures_fn=lambda *_a, **_kw: None,
        )
        self.assertEqual(captured_refs, [None])
        self.assertEqual(replay_ejections, [])
        self.assertEqual([item["pr_number"] for item in replayed], [901, 903])
        self.assertNotEqual(base_sha, c2)
        self.assertEqual(self.harness.git("show", f"{base_sha}:c0.txt"), "c0")
        self.assertEqual(self.harness.git("show", f"{base_sha}:c1.txt"), "c1")
        self.assertEqual(self.harness.git("show", f"{base_sha}:c3.txt"), "c3")
        c2_check = subprocess.run(["git", "cat-file", "-e", f"{base_sha}:c2.txt"], cwd=self.harness.work, capture_output=True)
        self.assertNotEqual(c2_check.returncode, 0)
        self.assertTrue(any(e.get("commit") == c2 and e.get("reason") == "deferred_orphan_attested_commit" for e in ejected))

    def test_tail_pull_in_pair_larger_than_cap_fails_closed_without_replay(self) -> None:
        from release_train_selection import _initialize_and_top_up_staging_branch

        self.harness.git("checkout", "-b", self.harness.today)
        c1 = self.harness.commit("c1.txt", "c1\n", "feat: c1 (#911)")
        c2 = self.harness.commit("c2.txt", "c2\n", "chore(convergence): attest c1 (#912)")
        self.harness.git("push", "origin", self.harness.today)
        self.harness.git("checkout", "main")

        item_c1 = {"commit": {"sha": c1, "subject": "feat: c1 (#911)"}, "pr_number": 911, "attested_by_pr": 912, "pr_meta": {"number": 911}}
        item_c2 = {"commit": {"sha": c2, "subject": "chore(convergence): attest c1 (#912)"}, "pr_number": 912, "pr_meta": {"number": 912}}

        captured_refs: List[Optional[str]] = []

        def _wrap_init(staging_branch, main_sha, verified, run_git, **kwargs):
            captured_refs.append(kwargs.get("integration_ref"))
            return initialize_staging_branch(staging_branch, main_sha, verified, run_git, **kwargs)

        batch_state: Dict[str, Any] = {}
        with mock.patch.dict("os.environ", {"AIMBA_HARD_MAX_COMMITS_PER_BATCH": "1"}, clear=False):
            base_sha, replayed, replay_ejections = _initialize_and_top_up_staging_branch(
                _LocalGitGH(self.harness.work, {}),
                str(self.harness.work),
                self.harness.main_sha,
                self.harness.today,
                "release-staging/tail-pull-in",
                f"refs/heads/{self.harness.today}",
                cut_sha=c1,
                partial_batch=True,
                raw_commit_shas=[c1, c2],
                already_replayed_shas=set(),
                commit_shas=[c1],
                commit_shas_count=1,
                verified_integrated=[item_c1],
                unverified_integrated=[],
                isolated_unverified=[],
                effective_max=1,
                isolate_unverified=False,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=lambda shas: ([item_c2] if c2 in shas else [], []),
                initialize_staging_branch_fn=_wrap_init,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )
        # max_commits=1 is a hard cap on replayed commits. The (A, B) pair needs two commits
        # (#911 + its tail attestor #912), so it cannot fit and the batch fails closed: nothing
        # is replayed, neither commit reaches staging, and the pair is recorded as cap-deferred.
        self.assertEqual(captured_refs, [None])
        self.assertEqual(replay_ejections, [])
        self.assertEqual(replayed, [])
        self.assertEqual(base_sha, self.harness.main_sha)
        for filename in ("c1.txt", "c2.txt"):
            check = subprocess.run(
                ["git", "cat-file", "-e", f"{base_sha}:{filename}"],
                cwd=self.harness.work, capture_output=True,
            )
            self.assertNotEqual(check.returncode, 0)
        self.assertTrue(batch_state.get("partial_batch"))
        self.assertEqual(batch_state.get("selected_commits"), 0)
        self.assertEqual(set(batch_state.get("cap_deferred_commits") or []), {c1, c2})

if __name__ == "__main__":
    unittest.main()

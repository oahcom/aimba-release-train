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
    resolve_staging_integration_ref,
)
from scripts.ci.release_train_integration import (
    _is_clean_main_convergence_merge,
    initialize_staging_branch,
)
from scripts.ci.release_train_selection import _initialize_and_top_up_staging_branch
from scripts.ci.release_train_selection_replay import (
    _find_already_replayed_shas,
    _resolve_unverified_isolation,
)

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
            "confirmed_bare_commit": True,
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
            "prepared_verified": self.prepared,
            "commit_shas": self.commit_shas,
            "commit_shas_count": len(self.commit_shas),
            "already_replayed_shas": self.already,
            "isolated_unverified": self.isolated,
            "unverified_integrated": [],
            "expected_target_sha": self.repo.git("rev-parse", REL_REF),
        }
        kwargs.update(overrides)
        # Mirrors the production caller: filter once against the prepared batch, then hand the
        # reduced sets to the bridge resolver (which no longer re-filters).
        kwargs["isolated_unverified"] = filter_remaining_isolated(
            kwargs["isolated_unverified"], kwargs["prepared_verified"],
        )
        kwargs["unverified_integrated"] = filter_remaining_isolated(
            kwargs["unverified_integrated"], kwargs["prepared_verified"],
        )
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
        remaining = filter_remaining_isolated(self.isolated, self.prepared)
        self.assertEqual(remaining, [])
        self.assertTrue(_can_bridge_already_replayed_commits(
            self.repo.run_git, self.main, REL_REF,
            already_replayed_shas=self.already, verified_count=len(self.prepared),
            commit_shas_count=len(self.commit_shas),
            isolated_unverified=remaining, unverified_integrated=[],
        ))
        self.assertEqual(self._resolve(), self.repo.git("rev-parse", REL_REF))

    def test_real_initialize_staging_branch_takes_dag_without_replay(self) -> None:
        all_commits_before = int(self.repo.git("rev-list", "--all", "--count"))
        resolved = self._resolve()
        self.assertEqual(resolved, self.repo.git("rev-parse", REL_REF))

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
            prepared_verified=self.prepared,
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

    def test_bridge_fail_closed_without_commit_shas(self) -> None:
        """Unaudited commit_shas=None is fail-closed: no bridge, no fallback to raw_commit_shas."""
        self.assertIsNone(self._resolve(commit_shas=None))

    def test_resolver_re_filters_nothing_after_caller_filtered(self) -> None:
        """Single filtering point: the resolver consumes the caller's reduced sets verbatim."""
        # Unfiltered input (still holding the promoted bare commit) blocks the bridge instead of
        # being silently re-filtered inside the resolver...
        self.assertIsNone(resolve_staging_integration_ref(
            self.repo.run_git, self.main, REL_REF,
            prepared_verified=self.prepared, commit_shas=self.commit_shas,
            commit_shas_count=len(self.commit_shas), already_replayed_shas=self.already,
            isolated_unverified=self.isolated, unverified_integrated=[],
        ))
        # ...and the same set reduced once by the caller bridges.
        self.assertEqual(self._resolve(), self.repo.git("rev-parse", REL_REF))

    def test_filter_remaining_isolated_matches_commit_and_pr_identity(self) -> None:
        """A promoted commit only drops the isolated record of the same (SHA, PR) identity."""
        promoted = {"pr_number": 5001, "commit": {"sha": self.repo.zero}}
        same_pr = {"pr_number": 5001, "commit": {"sha": self.repo.zero}, "reason": "audit failed"}
        same_pr_upper = {"pr_number": 5001, "commit": {"sha": self.repo.zero.upper()}, "reason": "audit failed"}
        other_pr = {"pr_number": 5002, "commit": {"sha": self.repo.zero}, "reason": "other PR audit failed"}
        bare = {"pr_number": None, "commit": {"sha": self.repo.zero}, "confirmed_bare_commit": True}
        self.assertEqual(
            filter_remaining_isolated([same_pr, same_pr_upper, other_pr, bare], [promoted]),
            [other_pr, bare],
        )

    def test_real_unverified_integrated_shape_bridges_after_promotion(self) -> None:
        """The production shape: unverified_integrated still holds bare #0 after isolation."""
        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        kept, isolated, partial_batch = _resolve_unverified_isolation(
            self.verified, [dict(self.isolated[0])],
            isolate_unverified=True, get_pr_meta=lambda _n: None,
            ejected=ejected, partial_batch=False, batch_state=batch_state,
            has_candidate_prs=True,
        )
        unverified_integrated = [dict(self.isolated[0])]
        self.assertTrue(partial_batch)
        self.assertEqual([_sha_of(i) for i in kept], [self.repo.attestor])
        self.assertEqual([_sha_of(i) for i in isolated], [self.repo.zero])
        self.assertEqual([_sha_of(i) for i in unverified_integrated], [self.repo.zero])
        self.assertEqual(filter_remaining_isolated(isolated, self.prepared), [])
        self.assertEqual(filter_remaining_isolated(unverified_integrated, self.prepared), [])

        all_commits_before = int(self.repo.git("rev-list", "--all", "--count"))
        head, replayed, replay_ejections = _initialize_and_top_up_staging_branch(
            object(), self.work, self.main, REL_BRANCH, "verify-real-shape", REL_REF,
            # The audited batch was complete (no cut); isolation of a promoted bare record does
            # not turn it into a truncated prefix, so the full-batch bridge remains eligible.
            cut_sha=None, partial_batch=False, raw_commit_shas=self.raw,
            already_replayed_shas=self.already, commit_shas=self.commit_shas,
            commit_shas_count=len(self.commit_shas), verified_integrated=kept,
            unverified_integrated=unverified_integrated, isolated_unverified=isolated,
            effective_max=300, isolate_unverified=True, ejected=ejected, batch_state=batch_state,
            run_audit_fn=lambda shas: ([], []),
            initialize_staging_branch_fn=initialize_staging_branch,
            eject_replay_failures_fn=lambda *_a, **_kw: None, lock_file=None,
        )

        self.assertEqual(replay_ejections, [])
        self.assertEqual(head, self.repo.release_tip)
        self.assertEqual([_sha_of(i) for i in replayed], self.commit_shas)
        self.assertEqual(self.repo.git("rev-parse", "refs/heads/verify-real-shape"), self.repo.release_tip)
        self.assertEqual(int(self.repo.git("rev-list", "--all", "--count")), all_commits_before)

    def test_bridge_fail_closed_when_other_unverified_remains(self) -> None:
        other = {"commit": {"sha": "d" * 40}, "pr_number": 5002, "reason": "missing review evidence"}
        self.assertEqual(
            filter_remaining_isolated([self.isolated[0], other], self.prepared),
            [other],
        )
        self.assertIsNone(self._resolve(unverified_integrated=[other]))

        captured: Dict[str, Any] = {}

        def init_fn(staging_branch: str, main_sha_arg: str, verified: Any, run_git: Any, **kwargs: Any) -> Any:
            captured.update(kwargs)
            return main_sha_arg, [], []

        _initialize_and_top_up_staging_branch(
            object(), self.work, self.main, REL_BRANCH, "verify-other-unverified", REL_REF,
            cut_sha=None, partial_batch=True, raw_commit_shas=self.raw,
            already_replayed_shas=self.already, commit_shas=self.commit_shas,
            commit_shas_count=len(self.commit_shas), verified_integrated=self.verified,
            unverified_integrated=[dict(self.isolated[0]), other], isolated_unverified=[dict(self.isolated[0])],
            effective_max=300, isolate_unverified=True, ejected=[], batch_state={},
            run_audit_fn=lambda shas: ([], []), initialize_staging_branch_fn=init_fn,
            eject_replay_failures_fn=lambda *_a, **_kw: None, lock_file=None,
        )
        self.assertIsNone(captured["integration_ref"])
        self.assertTrue(captured["has_unverified"])


    def test_bridge_ancestry_guard_runs_even_without_already_replayed_prefix(self) -> None:
        """P1-1: the merge-base guard is unconditional, not short-circuited by an empty prefix."""
        bridge_state: Dict[str, Any] = {}
        self.assertEqual(
            self._resolve(already_replayed_shas=set(), bridge_state=bridge_state),
            self.repo.git("rev-parse", REL_REF),
        )
        self.assertIs(bridge_state.get("skipped_bridge"), False)
        self.assertIsNone(bridge_state.get("skip_reason"))

        self.repo.git("checkout", "-q", "main")
        self.repo.commit("main_extra_ancestry.txt", "extra\n", "feat: main moved after release merge")
        new_main = self.repo.git("rev-parse", "HEAD")
        self.assertNotEqual(
            self.repo.run_git(["merge-base", "--is-ancestor", new_main, REL_REF]).returncode, 0,
        )
        state: Dict[str, Any] = {}
        self.assertIsNone(resolve_staging_integration_ref(
            self.repo.run_git, new_main, REL_REF,
            prepared_verified=self.prepared, commit_shas=self.commit_shas,
            commit_shas_count=len(self.commit_shas), already_replayed_shas=set(),
            isolated_unverified=[], unverified_integrated=[], bridge_state=state,
            expected_target_sha=self.repo.git("rev-parse", REL_REF),
        ))
        self.assertIs(state.get("skipped_bridge"), True)
        self.assertEqual(state.get("skip_reason"), "main_not_ancestor_of_target_ref")

    def test_partial_batch_without_cut_sha_never_bridges(self) -> None:
        """P1-A: partial_batch=True with cut_sha=None must fall back to no bridge, not integration_ref."""
        captured: Dict[str, Any] = {}

        def init_fn(staging_branch: str, main_sha_arg: str, verified: Any, run_git: Any, **kwargs: Any) -> Any:
            captured.update(kwargs)
            return main_sha_arg, [], []

        _initialize_and_top_up_staging_branch(
            object(), self.work, self.main, REL_BRANCH, "verify-missing-cut", REL_REF,
            cut_sha=None, partial_batch=True, raw_commit_shas=self.raw,
            already_replayed_shas=self.already, commit_shas=self.commit_shas,
            commit_shas_count=len(self.commit_shas), verified_integrated=self.verified,
            unverified_integrated=[], isolated_unverified=self.isolated,
            effective_max=300, isolate_unverified=True, ejected=[], batch_state={},
            run_audit_fn=lambda shas: ([], []), initialize_staging_branch_fn=init_fn,
            eject_replay_failures_fn=lambda *_a, **_kw: None, lock_file=None,
        )
        self.assertIsNone(captured["integration_ref"])

    def test_bridge_state_records_skip_reason_for_every_refusal(self) -> None:
        """P0-5: a None return is never reported as skipped_bridge=False."""
        state: Dict[str, Any] = {}
        self.assertIsNone(resolve_staging_integration_ref(
            self.repo.run_git, self.main, REL_REF, prepared_verified=self.prepared,
            commit_shas=None, commit_shas_count=len(self.commit_shas),
            already_replayed_shas=self.already, isolated_unverified=[], unverified_integrated=[],
            bridge_state=state,
        ))
        self.assertIs(state.get("skipped_bridge"), True)
        self.assertEqual(state.get("skip_reason"), "missing_audited_commit_shas")

        state = {}
        self.assertIsNone(self._resolve(bridge_state=state, prepared_verified=self.prepared[:-1]))
        self.assertIs(state.get("skipped_bridge"), True)
        self.assertEqual(state.get("skip_reason"), "batch_rewritten")

        state = {}
        self.assertIsNone(self._resolve(
            bridge_state=state, unverified_integrated=[{"commit": {"sha": "f" * 40}, "reason": "bad"}],
        ))
        self.assertIs(state.get("skipped_bridge"), True)
        self.assertEqual(state.get("skip_reason"), "unverified_commits_present")

        self.repo.git("checkout", "-q", "main")
        self.repo.commit("main_extra_reason.txt", "extra\n", "feat: main moved for reason test")
        new_main = self.repo.git("rev-parse", "HEAD")
        state = {}
        self.assertIsNone(resolve_staging_integration_ref(
            self.repo.run_git, new_main, REL_REF, prepared_verified=self.prepared,
            commit_shas=self.commit_shas, commit_shas_count=len(self.commit_shas),
            already_replayed_shas=self.already, isolated_unverified=[], unverified_integrated=[],
            bridge_state=state,
        ))
        self.assertIs(state.get("skipped_bridge"), True)
        self.assertEqual(state.get("skip_reason"), "main_not_ancestor_of_target_ref")

        state = {}
        self.assertEqual(self._resolve(bridge_state=state), self.repo.git("rev-parse", REL_REF))
        self.assertIs(state.get("skipped_bridge"), False)
        self.assertIsNone(state.get("skip_reason"))

    def test_record_identity_normalizes_non_positive_pr_numbers(self) -> None:
        """P1-3: only a genuinely absent PR number maps to None; malformed values stay distinct."""
        from scripts.ci._release_train_attested_replay import _record_identity

        sha = "a" * 40
        self.assertEqual(
            _record_identity({"commit": {"sha": sha.upper() + "  "}, "pr_number": 5001}),
            (sha, 5001),
        )
        self.assertEqual(_record_identity({"commit": {"sha": sha}, "pr_number": None}), (sha, None))
        # Positive decimal strings normalize onto the same identity as the integer PR number.
        self.assertEqual(_record_identity({"commit": {"sha": sha}, "pr_number": "5001"}), (sha, 5001))
        identities = set()
        for bad in (0, -1, True, False, "", 5001.0, [5001], {"number": 5001}):
            with self.subTest(pr_number=bad):
                identity = _record_identity({"commit": {"sha": sha}, "pr_number": bad})
                self.assertNotEqual(identity, (sha, None), "malformed PR number collapsed onto None")
                self.assertEqual(identity[0], sha)
                self.assertNotIn(identity, identities, "malformed PR numbers collided")
                identities.add(identity)

    def test_uppercase_whitespace_sha_matches_audited_commit_shas(self) -> None:
        """P1-2: prepared/expected SHAs normalize identically, so case must not force a rewrite."""
        prepared = [
            {"commit": {"sha": " " + self.commit_shas[0].upper() + "  "}},
            {"commit": {"sha": self.commit_shas[1].upper()}},
        ]
        state: Dict[str, Any] = {}
        self.assertEqual(
            resolve_staging_integration_ref(
                self.repo.run_git, self.main, REL_REF, prepared_verified=prepared,
                commit_shas=[sha.upper() + "\n" for sha in self.commit_shas],
                commit_shas_count=len(self.commit_shas), already_replayed_shas=self.already,
                isolated_unverified=[], unverified_integrated=[], bridge_state=state,
                expected_target_sha=self.repo.git("rev-parse", REL_REF),
            ),
            self.repo.git("rev-parse", REL_REF),
        )
        self.assertIs(state.get("skipped_bridge"), False)

    def test_promote_isolated_keeps_ejected_of_other_pr_with_same_sha(self) -> None:
        """P1-C: ejected cleanup uses (SHA, PR) identity, not a bare SHA."""
        from scripts.ci._release_train_attested_replay import _promote_isolated_attested_ancestors

        zero = self.repo.zero
        promote = {
            "pr_number": 5001, "commit": {"sha": zero}, "reason": "missing evidence",
            "pr_meta": {"number": 5001, "labels": [], "comments": []},
        }
        blocked = {
            "pr_number": 5002, "commit": {"sha": zero.upper()}, "reason": "blocked",
            "pr_meta": {"number": 5002, "labels": [{"name": "do-not-merge"}], "comments": []},
        }
        ejected: List[Dict[str, Any]] = [
            {"number": 5001, "commit": zero, "reason": "evidence: missing evidence"},
            {"number": 5002, "commit": zero, "reason": "evidence: blocked"},
        ]
        merged = _promote_isolated_attested_ancestors(
            self.verified, [], [promote, blocked], self.raw, ejected, self.work,
        )
        self.assertEqual([item.get("pr_number") for item in merged], [5001, ATTESTOR_PR])
        self.assertEqual(
            ejected, [{"number": 5002, "commit": zero, "reason": "evidence: blocked"}],
        )

    def test_promote_bare_attested_ancestor_keeps_prior_reason(self) -> None:
        """P1-C: promotion must not discard the original audit failure reason."""
        from scripts.ci._release_train_attested_replay import (
            _append_verified_via,
            _collect_verified_attestors,
            _promote_bare_attested_ancestors,
        )

        attestors = _collect_verified_attestors(self.verified, repo_dir=self.work)
        upgraded = _promote_bare_attested_ancestors(
            self.isolated, attestors, repo_dir=self.work, append_verified_via_fn=_append_verified_via,
        )
        self.assertEqual(len(upgraded), 1)
        self.assertNotIn("reason", upgraded[0])
        self.assertEqual(upgraded[0]["prior_reason"], self.isolated[0]["reason"])
        self.assertEqual(upgraded[0]["attested_by_pr"], ATTESTOR_PR)


if __name__ == "__main__":
    unittest.main()

"""Real-Git regression tests for PR 2 Ordered Coalescing (Tier-1 Issue Bundle + Tier-2 PR Squash)."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest import mock

from scripts.ci import release_train_git_utils as rtgu
from scripts.ci._release_train_attested_replay import (
    _eject_isolated_unverified_prs,
    prepare_staging_attested_batch,
    rollback_unpaired_replayed_commits,
    truncate_prepared_batch,
)
from scripts.ci._release_train_integration_sync import initialize_staging_branch
from scripts.ci._release_train_issue_bundle import (
    build_unified_atomic_units,
    collect_expected_atomic_units,
    collect_squash_preserved_markers,
    extract_pr_issue_bundle_keys,
    find_tail_same_issue_shas,
    normalize_prior_ejection_nodes,
)
from scripts.ci.release_train_convergence import enforce_replayed_pair_atomicity
from scripts.ci.release_train_selection import _resolve_tail_pr_num
from scripts.ci.release_train_selection_replay import (
    _initialize_and_top_up_staging_branch,
    _stream_top_up_waves,
)
from scripts.ci.test_git_gh_helpers_support import commit_files, init_git_repo, run_git

REPO = "oahcom/AiMemoryBrainArchitecture"


def _run_git(repo: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return run_git(repo, *args)


def _ok(repo: Path, *args: str) -> str:
    return run_git(repo, *args, check=True).stdout.strip()


def _init_repo(tmp: Path) -> tuple[Path, str]:
    repo = init_git_repo(tmp / "repo", name="test", email="test@local", initial_files={"base.txt": "base\n"})
    return repo, _ok(repo, "rev-parse", "HEAD")


_commit = commit_files


def _issue_refs(issues: Sequence[int], *, repo_name: str = REPO) -> List[Dict[str, Any]]:
    return [{"number": i, "repository": {"nameWithOwner": repo_name}} for i in issues]


def _pr_item(
    pr_num: int,
    sha: str,
    issues: Sequence[int] = (),
    *,
    labels: Sequence[str] = (),
    attested_by_pr: Optional[int] = None,
    extra_refs: Sequence[Dict[str, Any]] = (),
    raw_refs: Any = None,
    omit_meta: bool = False,
) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "pr_number": pr_num,
        "commit": {"sha": sha, "subject": f"feat: pr #{pr_num}"},
    }
    if attested_by_pr is not None:
        item["attested_by_pr"] = attested_by_pr
    if not omit_meta:
        refs = raw_refs if raw_refs is not None else [*_issue_refs(issues), *extra_refs]
        item["pr_meta"] = {
            "number": pr_num,
            "state": "MERGED",
            "mergedAt": "2026-12-18T00:00:00Z",
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "labels": [{"name": lb} for lb in labels],
            "closingIssuesReferences": refs,
        }
    return item


class OrderedCoalescingTests(unittest.TestCase):
    # 1. Same issue with unverified / blocked_attestor / malformed metadata -> deferred=True, transient=True, never release-ejected
    def test_01_same_issue_unverified_blocked_attestor_and_malformed_meta_defer_without_ejection_label(self) -> None:
        sha1, sha2, sha3, sha4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        sha5, sha6 = "5" * 40, "6" * 40
        v1 = _pr_item(101, sha1, [500])
        u2 = _pr_item(102, sha2, [500])
        v3 = _pr_item(103, sha3, [600])
        blocked4 = {**_pr_item(104, sha4, [600]), "blocked_attestor": True}
        malformed5 = _pr_item(105, sha5, raw_refs="not-a-list")
        clean6 = _pr_item(106, sha6, [700])
        structural = {"commit": {"sha": "9" * 40}, "pr_number": None, "structural_skip": True}

        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        prepared = prepare_staging_attested_batch(
            [v1, v3, malformed5, clean6],
            [sha1, sha2, sha3, sha4, sha5, sha6],
            set(),
            lambda _shas: ([], []),
            ejected,
            batch_state,
            isolated_unverified=[u2, structural],
            blocked_attestor_ledger=[blocked4],
            repo_name=REPO,
        )
        # Active malformed PR #105 has indeterminate issue ownership -> Fail-Closed defers issue-bound #106 too
        self.assertEqual(prepared, [])

        deferred_by_pr = {e["number"]: e for e in ejected}
        for pr_num in (101, 103, 105):
            self.assertIn(pr_num, deferred_by_pr)
            self.assertTrue(deferred_by_pr[pr_num].get("deferred"))
            self.assertTrue(deferred_by_pr[pr_num].get("transient"))
            self.assertTrue(str(deferred_by_pr[pr_num].get("reason", "")).startswith("atomic_unit_blocked_by_unverified_sibling:"))
        self.assertIn(106, deferred_by_pr)
        self.assertTrue(deferred_by_pr[106].get("deferred"))
        self.assertTrue(deferred_by_pr[106].get("transient"))
        self.assertEqual(deferred_by_pr[106].get("reason"), "atomic_unit_blocked_by_indeterminate_blocker")

        labeled: List[int] = []

        class _FakeGH:
            def eject_pr(self, pr_num: int, reason: str, *, is_integrated: bool = False) -> None:
                labeled.append(pr_num)

        # Deferred rows must never receive release-ejected label
        _eject_isolated_unverified_prs(_FakeGH(), ejected, "release/2026-12-18")
        self.assertEqual(labeled, [])

    # 2. Cross-PR multi-issue + (A, B) retroactive attestation mixed transitive closure
    def test_02_mixed_multi_issue_and_attestation_transitive_closure(self) -> None:
        sha_a, sha_b, sha_c, sha_d = "a" * 40, "b" * 40, "c" * 40, "d" * 40
        bare_a = {
            "commit": {"sha": sha_a, "subject": "bare A"},
            "pr_number": None,
            "confirmed_bare_commit": True,
            "attested_by_pr": 201,
        }
        pr_b = _pr_item(201, sha_b, [801, 802])
        pr_c = _pr_item(202, sha_c, [802, 803])
        pr_d = _pr_item(203, sha_d, [803])

        surviving, deferred = build_unified_atomic_units([bare_a, pr_b, pr_c, pr_d], [], REPO)
        self.assertEqual(deferred, [])
        self.assertEqual(len(surviving), 4)
        unit_ids = {it["atomic_unit_id"] for it in surviving}
        self.assertEqual(unit_ids, {"unit:issue:801,802,803"})

        # If pr_d becomes unverified, the entire transitive closure (bare_a, pr_b, pr_c) is deferred together
        surviving2, deferred2 = build_unified_atomic_units([bare_a, pr_b, pr_c], [pr_d], REPO)
        self.assertEqual(surviving2, [])
        self.assertEqual(len(deferred2), 3)
        self.assertTrue(all(d.get("deferred") and d.get("transient") for d in deferred2))

    # 3. Tail same-issue sibling under partial_batch=True is pulled forward or fails closed without jumping ahead
    def test_03_tail_same_issue_sibling_pulled_forward_or_fail_closed(self) -> None:
        sha1, sha2, sha3 = "1" * 40, "2" * 40, "3" * 40
        v1 = _pr_item(301, sha1, [900])
        v2 = _pr_item(302, sha2, [901])
        v3 = _pr_item(303, sha3, [900])
        meta_map = {301: v1["pr_meta"], 302: v2["pr_meta"], 303: v3["pr_meta"]}
        sha_to_pr = {sha1: 301, sha2: 302, sha3: 303}

        # Case A: tail sibling is verified -> pulled forward into prepared batch
        audited_tail: List[str] = []

        def _audit_ok(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            audited_tail.extend(shas)
            return ([v3] if sha3 in shas else []), []

        prepared = prepare_staging_attested_batch(
            [v1, v2],
            [sha1, sha2, sha3],
            set(),
            _audit_ok,
            [],
            {"partial_batch": True},
            repo_name=REPO,
            get_pr_meta=lambda n: meta_map[n],
            resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        self.assertEqual(audited_tail, [sha3])
        self.assertEqual([it["pr_number"] for it in prepared], [301, 302, 303])
        self.assertEqual(prepared[0]["atomic_unit_id"], prepared[2]["atomic_unit_id"])

        # Case B: tail sibling #303 (Issue #900) fails audit -> defers #301 only, keeps unrelated #302
        ejected_unv: List[Dict[str, Any]] = []
        prepared_unv = prepare_staging_attested_batch(
            [v1, v2],
            [sha1, sha2, sha3],
            set(),
            lambda shas: ([], [v3] if sha3 in shas else []),
            ejected_unv,
            {"partial_batch": True},
            repo_name=REPO,
            get_pr_meta=lambda n: meta_map[n],
            resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        self.assertEqual([it["pr_number"] for it in prepared_unv], [302])
        self.assertEqual([e["number"] for e in ejected_unv], [301])
        self.assertTrue(ejected_unv[0].get("deferred") and ejected_unv[0].get("transient"))

        # Case C: tail metadata resolution fails -> Fail-Closed defers all issue-bound PRs (#301, #302), keeps exempt #304
        sha4 = "4" * 40
        v4_exempt = _pr_item(304, sha4, [], labels=["no-issue-required"])
        ejected_fc: List[Dict[str, Any]] = []

        def _failing_meta(n: int) -> Any:
            if n == 303:
                raise RuntimeError("gh 502")
            return meta_map[n]

        prepared_fc = prepare_staging_attested_batch(
            [v1, v2, v4_exempt],
            [sha1, sha2, sha4, sha3],
            set(),
            lambda _shas: ([], []),
            ejected_fc,
            {"partial_batch": True},
            repo_name=REPO,
            get_pr_meta=_failing_meta,
            resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        self.assertEqual([it["pr_number"] for it in prepared_fc], [304])
        self.assertEqual(sorted(e["number"] for e in ejected_fc), [301, 302])
        self.assertTrue(all(e.get("deferred") and e.get("transient") for e in ejected_fc))

    # 4. Sparse Tier-1 atomic unit packs by membership within max_commits and defers unrelated interleaved commit
    def test_04_sparse_tier1_unit_packs_by_membership_and_defers_interleaved_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-cap-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            s1 = _commit(repo, {"a.txt": "1\n"}, "feat: issue 400 part 1 (#401)")
            s2 = _commit(repo, {"b.txt": "2\n"}, "feat: unrelated (#402)")
            s3 = _commit(repo, {"c.txt": "3\n"}, "feat: issue 400 part 2 (#403)")
            v1 = _pr_item(401, s1, [400])
            v2 = _pr_item(402, s2, [401])
            v3 = _pr_item(403, s3, [400])
            meta_map = {401: v1["pr_meta"], 402: v2["pr_meta"], 403: v3["pr_meta"]}
            sha_to_pr = {s1: 401, s2: 402, s3: 403}

            batch_state: Dict[str, Any] = {}
            ejected: List[Dict[str, Any]] = []
            # [401, 403] share unit:issue:400 (cost 1 == effective_max=1); 402 (unit:issue:401) is deferred.
            _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/cap", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas=set(), commit_shas=[s1, s2, s3], commit_shas_count=3,
                verified_integrated=[v1, v2, v3], unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True, ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([item["pr_number"] for item in replayed], [401, 403])
            self.assertEqual(replay_ej, [])
            self.assertFalse(batch_state.get("cap_starved"))
            self.assertEqual(batch_state.get("cap_deferred_commits"), [s2])

    # 4b. Multi-batch convergence: batch 1 skips independent deferred commit; batch 2 replays it and final tree matches
    def test_04b_sparse_tier1_multi_batch_deferred_commit_converges_tree(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr420-mb-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            s1 = _commit(repo, {"a.txt": "1\n"}, "feat: issue 400 part 1 (#401)")
            s2 = _commit(repo, {"b.txt": "2\n"}, "feat: unrelated (#402)")
            s3 = _commit(repo, {"c.txt": "3\n"}, "feat: issue 400 part 2 (#403)")
            v1, v2, v3 = _pr_item(401, s1, [400]), _pr_item(402, s2, [401]), _pr_item(403, s3, [400])
            meta_map = {401: v1["pr_meta"], 402: v2["pr_meta"], 403: v3["pr_meta"]}
            sha_to_pr = {s1: 401, s2: 402, s3: 403}

            bs1: Dict[str, Any] = {}
            head1, replayed1, ej1 = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/mb1", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas=set(), commit_shas=[s1, s2, s3], commit_shas_count=3,
                verified_integrated=[v1, v2, v3], unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True, ejected=[], batch_state=bs1,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed1], [401, 403])
            self.assertEqual(ej1, [])
            self.assertEqual(bs1.get("cap_deferred_commits"), [s2])

            bs2: Dict[str, Any] = {}
            head2, replayed2, ej2 = _initialize_and_top_up_staging_branch(
                None, str(repo), head1, "release/2026-12-18", "release-staging/mb2", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas={s1, s3}, commit_shas=[s2], commit_shas_count=1,
                verified_integrated=[v2], unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True, ejected=[], batch_state=bs2,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed2], [402])
            self.assertEqual(ej2, [])
            tree_files = _ok(repo, "ls-tree", "--name-only", head2).splitlines()
            self.assertEqual(sorted(p for p in tree_files if p in {"a.txt", "b.txt", "c.txt"}), ["a.txt", "b.txt", "c.txt"])
            self.assertEqual(_ok(repo, "rev-parse", f"{head2}^{{tree}}"), _ok(repo, "rev-parse", f"{s3}^{{tree}}"))

    # 4c. Dependency safety: if skipped commit is actually required by later unit member, whole unit rolls back atomically
    def test_04c_sparse_tier1_dependent_on_deferred_commit_rolls_back_atomically(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr420-dep-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            s1 = _commit(repo, {"a.txt": "1\n"}, "feat: issue 410 part 1 (#411)")
            s2 = _commit(repo, {"dep.txt": "line1\nline2\n"}, "feat: dependency (#412)")
            s3 = _commit(repo, {"dep.txt": "line1\nline2-updated\n"}, "feat: issue 410 part 2 (#413)")
            v1, v2, v3 = _pr_item(411, s1, [410]), _pr_item(412, s2, [411]), _pr_item(413, s3, [410])
            meta_map = {411: v1["pr_meta"], 412: v2["pr_meta"], 413: v3["pr_meta"]}
            sha_to_pr = {s1: 411, s2: 412, s3: 413}

            bs: Dict[str, Any] = {}
            head, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/dep", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas=set(), commit_shas=[s1, s2, s3], commit_shas_count=3,
                verified_integrated=[v1, v2, v3], unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True, ejected=[], batch_state=bs,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed], [412])
            ej_by_sha = {e["commit"]: e for e in replay_ej}
            self.assertIn(s1, ej_by_sha)
            self.assertIn(s3, ej_by_sha)
            self.assertNotIn(s2, ej_by_sha)
            tree_files = _ok(repo, "ls-tree", "--name-only", head).splitlines()
            self.assertNotIn("a.txt", tree_files)
            self.assertIn("dep.txt", tree_files)
            self.assertEqual(run_git(repo, "show", f"{head}:dep.txt", check=True).stdout, "line1\nline2\n")

    # 4c2. Dependency safety (modify/modify): pre-existing file conflict still fails closed atomically
    def test_04c2_sparse_tier1_modify_modify_dependent_still_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr420-dep-mm-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            main_sha = _commit(repo, {"dep.txt": "line0\nline1\n"}, "chore: seed dep.txt")
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            s1 = _commit(repo, {"a.txt": "1\n"}, "feat: issue 410 part 1 (#411)")
            s2 = _commit(repo, {"dep.txt": "line0\nline1\nline2\n"}, "feat: dependency (#412)")
            s3 = _commit(repo, {"dep.txt": "line0\nline1\nline2-updated\n"}, "feat: issue 410 part 2 (#413)")
            v1, v2, v3 = _pr_item(411, s1, [410]), _pr_item(412, s2, [411]), _pr_item(413, s3, [410])
            meta_map = {411: v1["pr_meta"], 412: v2["pr_meta"], 413: v3["pr_meta"]}
            sha_to_pr = {s1: 411, s2: 412, s3: 413}

            bs: Dict[str, Any] = {}
            head, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/dep-mm", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas=set(), commit_shas=[s1, s2, s3], commit_shas_count=3,
                verified_integrated=[v1, v2, v3], unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True, ejected=[], batch_state=bs,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual(replayed, [])
            ej_by_sha = {e["commit"]: e for e in replay_ej}
            self.assertIn(s1, ej_by_sha)
            self.assertIn(s3, ej_by_sha)
            self.assertIn(s2, ej_by_sha)
            self.assertIn("merge_back_conflict_with_release_branch", ej_by_sha[s2].get("reason", ""))
            self.assertIs(ej_by_sha[s2].get("transient"), True)
            self.assertEqual(head, main_sha)
            tree_files = _ok(repo, "ls-tree", "--name-only", head).splitlines()
            self.assertNotIn("a.txt", tree_files)
            self.assertEqual(run_git(repo, "show", f"{head}:dep.txt", check=True).stdout, "line0\nline1\n")

    # 4d. P2-1 boundary: non-textual semantic dependency applies without cherry-pick conflict (guarded by post-replay CI)
    def test_04d_cross_batch_non_textual_semantic_dependency_boundary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr420-sem-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            s1 = _commit(repo, {"base.txt": "ok\n"}, "feat: issue 500 part 1 (#501)")
            s2 = _commit(repo, {"lib.py": "def helper(): return 1\n"}, "feat: add lib helper (#502)")
            s3 = _commit(repo, {"app.py": "from lib import helper\nVALUE = helper()\n"}, "feat: issue 500 part 2 (#503)")
            v1, v2, v3 = _pr_item(501, s1, [500]), _pr_item(502, s2, [501]), _pr_item(503, s3, [500])
            meta_map = {501: v1["pr_meta"], 502: v2["pr_meta"], 503: v3["pr_meta"]}
            sha_to_pr = {s1: 501, s2: 502, s3: 503}

            bs1: Dict[str, Any] = {}
            head1, replayed1, ej1 = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/sem1", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas=set(), commit_shas=[s1, s2, s3], commit_shas_count=3,
                verified_integrated=[v1, v2, v3], unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True, ejected=[], batch_state=bs1,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed1], [501, 503])
            self.assertEqual(ej1, [])
            files1 = set(_ok(repo, "ls-tree", "--name-only", head1).splitlines())
            self.assertIn("app.py", files1)
            self.assertNotIn("lib.py", files1)

            bs2: Dict[str, Any] = {}
            head2, replayed2, ej2 = _initialize_and_top_up_staging_branch(
                None, str(repo), head1, "release/2026-12-18", "release-staging/sem2", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas={s1, s3}, commit_shas=[s2], commit_shas_count=1,
                verified_integrated=[v2], unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True, ejected=[], batch_state=bs2,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed2], [502])
            self.assertEqual(ej2, [])
            self.assertEqual(_ok(repo, "rev-parse", f"{head2}^{{tree}}"), _ok(repo, "rev-parse", f"{s3}^{{tree}}"))

    # 5. Replay conflict rolls back whole atomic unit in single fixed-point loop; skipped_empty stays in landed_shas
    def test_05_replay_conflict_rolls_back_unit_and_skipped_empty_counts_as_landed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-rb-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            # Create release branch with 3 commits:
            # c1 (PR #501, issue #550) - clean
            # c2 (PR #502, issue #550) - conflicts with main hotfix!
            # c3 (PR #503, issue #551) - clean unrelated
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c1 = _commit(repo, {"unit_a.txt": "from-501\n"}, "feat: part 1 (#501)")
            c2 = _commit(repo, {"shared.txt": "release-502\n"}, "feat: part 2 conflict (#502)")
            c3 = _commit(repo, {"other.txt": "from-503\n"}, "feat: unrelated (#503)")

            # Advance main with a conflicting edit on shared.txt AND an already-landed file for skipped_empty test
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "fix: main hotfix")

            v1 = _pr_item(501, c1, [550])
            v2 = _pr_item(502, c2, [550])
            v3 = _pr_item(503, c3, [551])
            meta_map = {501: v1["pr_meta"], 502: v2["pr_meta"], 503: v3["pr_meta"]}
            sha_to_pr = {c1: 501, c2: 502, c3: 503}

            batch_state: Dict[str, Any] = {}
            ejected: List[Dict[str, Any]] = []
            base_after, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/rb", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[c1, c2, c3],
                already_replayed_shas=set(), commit_shas=[c1, c2, c3], commit_shas_count=3,
                verified_integrated=[v1, v2, v3], unverified_integrated=[], isolated_unverified=[],
                effective_max=0, isolate_unverified=True, ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            # PR #502 conflicted -> PR #501 (same unit:issue:550) MUST be rolled back as transient; PR #503 survives!
            self.assertEqual([it["pr_number"] for it in replayed], [503])
            rb_501 = [e for e in replay_ej if e.get("number") == 501]
            self.assertEqual(len(rb_501), 1)
            self.assertTrue(rb_501[0].get("transient"))
            self.assertIn("atomic_unit_sibling_failed_rollback:unit:issue:550", rb_501[0].get("reason", ""))
            # Staging branch tree must NOT contain unit_a.txt (rolled back) and MUST contain other.txt
            staged_files = set(_ok(repo, "ls-tree", "-r", "--name-only", base_after).splitlines())
            self.assertNotIn("unit_a.txt", staged_files)
            self.assertIn("other.txt", staged_files)

            # Verify skipped_empty member in landed_shas does NOT falsely kill its surviving sibling
            u_item_a = {**_pr_item(510, "e" * 40, [560]), "atomic_unit_id": "unit:issue:560"}
            u_item_b = {**_pr_item(511, "f" * 40, [560]), "atomic_unit_id": "unit:issue:560"}
            expected_units = collect_expected_atomic_units([u_item_a, u_item_b])
            safe, extra, needed = enforce_replayed_pair_atomicity(
                [u_item_b], [],
                expected_units=expected_units,
                landed_shas={"e" * 40, "f" * 40},  # e*40 was skipped_empty
            )
            self.assertFalse(needed)
            self.assertEqual(extra, [])
            self.assertEqual([it["pr_number"] for it in safe], [511])

    # 6. Top-up window defers an unverified sibling instead of splitting its Issue Bundle
    def test_06_top_up_window_defers_unverified_sibling_without_splitting_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-topup-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c0 = _commit(repo, {"c0.txt": "0\n"}, "feat: initial (#600)")
            c1 = _commit(repo, {"c1.txt": "1\n"}, "feat: issue 650 part 1 (#601)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: issue 650 part 2 (#602)")

            _ok(repo, "checkout", "-B", "release-staging/topup", main_sha)
            v1 = _pr_item(601, c1, [650])
            v2 = _pr_item(602, c2, [650])
            meta_map = {601: v1["pr_meta"], 602: v2["pr_meta"]}
            sha_to_pr = {c1: 601, c2: 602}

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 600, "commit": c0, "reason": "conflict"}]
            batch_state: Dict[str, Any] = {}
            # effective_max=1 -> c1 & c2 share Issue #650; c2 is unverified -> MUST NOT split!
            _head, _ver, streamed = _stream_top_up_waves(
                "release-staging/topup", main_sha, main_sha, [c0, c1, c2], set(), 1,
                [], [], [], replayed, replay_ej, [], set(), {},
                effective_max=1, convergence_ref="release/2026-12-18",
                isolate_unverified=True, ejected=[], prior_blocking_pool=(),
                run_audit_fn=lambda shas: ([v1] if c1 in shas else [], [v2] if c2 in shas else []),
                initialize_staging_branch_fn=initialize_staging_branch,
                run_git=lambda args: _run_git(repo, args), init_kwargs={}, batch_state=batch_state,
                is_bridge=None, tmpdir=str(repo), repo_name=REPO,
                get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertFalse(streamed)
            self.assertEqual(replayed, [])
            self.assertTrue(batch_state.get("partial_batch"))

    # 7. Tier-2 PR Squash: flatten multi-commit PR, preserve markers, empty tree -> [], git failure Fail-Closed, conflict rollback clean
    def test_07_tier2_pr_squash_markers_empty_tree_fail_closed_and_clean_conflict_abort(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-squash-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))

            # (a) Multi-commit PR directly on clean main_sha (chosen_mb == clean_base) MUST squash to 1 linear commit
            # and preserve both aimba-retroactive-attestation and Supersedes-Commit markers.
            _ok(repo, "checkout", "-b", "pr-701", main_sha)
            att_block = '<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "a" * 40 + '"],"reason":"ok"} -->'
            sup_line = f"Supersedes-Commit: {'b' * 40}"
            aimba_sup_line = f"Aimba-Supersedes-Commit: {'c' * 40}"
            _commit(repo, {"p1.txt": "v1\n"}, f"feat: step 1\n\n{att_block}")
            _commit(repo, {"p2.txt": "v2\n"}, f"feat: step 2\n\n{sup_line}\n{aimba_sup_line}")
            pr_head = _ok(repo, "rev-parse", "HEAD")

            commits, err = rtgu.resolve_open_pr_replay_commits(
                str(repo), pr_head, main_sha, pr_number=701, subject="feat: multi commit pr",
            )
            self.assertIsNone(err)
            self.assertEqual(len(commits), 1)
            self.assertNotEqual(commits[0], pr_head)
            parents = _ok(repo, "rev-list", "--parents", "-n", "1", commits[0]).split()
            self.assertEqual(len(parents), 2)
            squash_msg = _ok(repo, "show", "-s", "--format=%B", commits[0])
            self.assertIn(att_block, squash_msg)
            self.assertIn(sup_line, squash_msg)
            self.assertIn(aimba_sup_line, squash_msg)

            # (b) mb_tree == pr_tree (add then revert) -> returns [] with no empty commit
            _ok(repo, "checkout", "-b", "pr-702-noop", main_sha)
            _commit(repo, {"temp.txt": "x\n"}, "add temp")
            (repo / "temp.txt").unlink()
            _ok(repo, "add", "-A")
            _ok(repo, "commit", "-m", "remove temp")
            noop_head = _ok(repo, "rev-parse", "HEAD")
            noop_commits, noop_err = rtgu.resolve_open_pr_replay_commits(
                str(repo), noop_head, main_sha, pr_number=702, subject="chore: noop",
            )
            self.assertIsNone(noop_err)
            self.assertEqual(noop_commits, [])

            # (c) git failure inside collect_squash_preserved_markers -> Fail-Closed
            with self.assertRaises(RuntimeError):
                collect_squash_preserved_markers(str(repo), "0" * 40, pr_head)
            with mock.patch(
                "scripts.ci.release_train_git_utils.collect_squash_preserved_markers",
                side_effect=RuntimeError("git show exploded"),
            ):
                fc_commits, fc_err = rtgu.resolve_open_pr_replay_commits(
                    str(repo), pr_head, main_sha, pr_number=701, subject="feat: fail closed",
                )
            self.assertEqual(fc_commits, [])
            self.assertIn("cannot collect governance markers", fc_err or "")

            # (d) Cherry-pick conflict on squashed commit aborts cleanly with zero dirty state
            _ok(repo, "checkout", "-b", "pr-703-conflict", main_sha)
            _commit(repo, {"base.txt": "pr-step-1\n"}, "step 1")
            _commit(repo, {"base.txt": "pr-step-2\n"}, "step 2")
            conflict_pr_head = _ok(repo, "rev-parse", "HEAD")
            sq_commits, sq_err = rtgu.resolve_open_pr_replay_commits(
                str(repo), conflict_pr_head, main_sha, pr_number=703, subject="fix: conflict",
            )
            self.assertIsNone(sq_err)
            self.assertEqual(len(sq_commits), 1)
            _ok(repo, "checkout", "-B", "staging-conflict", main_sha)
            _commit(repo, {"base.txt": "main-diverged\n"}, "main diverged")
            ok_apply = rtgu.cherry_pick_replay_commits(str(repo), sq_commits)
            self.assertFalse(ok_apply)
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    # 8. no-issue-required exempt PRs and confirmed_bare_commit empty-key isolation
    def test_08_no_issue_required_and_confirmed_bare_commit_empty_key_isolation(self) -> None:
        s1, s2, s3 = "1" * 40, "2" * 40, "3" * 40
        exempt1 = _pr_item(801, s1, [], labels=["no-issue-required"])
        exempt2 = _pr_item(802, s2, [], labels=["no-issue-required"])
        bare = {"commit": {"sha": s3}, "pr_number": None, "confirmed_bare_commit": True}
        unverified_exempt = _pr_item(803, "4" * 40, [], labels=["no-issue-required"])

        self.assertEqual(extract_pr_issue_bundle_keys(exempt1, None, REPO), ((), None))
        self.assertEqual(extract_pr_issue_bundle_keys(bare, None, REPO), ((), None))
        # Cross-repo refs are ignored and yield empty tuple without error
        cross_repo = _pr_item(804, "5" * 40, [], extra_refs=_issue_refs([999], repo_name="other/repo"))
        self.assertEqual(extract_pr_issue_bundle_keys(cross_repo, None, REPO), ((), None))

        # Unverified exempt PR must NOT poison other exempt PRs or bare commits (no empty-key bucket!)
        surviving, deferred = build_unified_atomic_units([exempt1, exempt2, bare], [unverified_exempt], REPO)
        self.assertEqual(deferred, [])
        self.assertEqual(len(surviving), 3)
        unit_ids = [it["atomic_unit_id"] for it in surviving]
        self.assertEqual(len(set(unit_ids)), 3)

    # 9. [P0-1] Wave-1 isolated_unverified blocks same-issue sibling PR in top-up window
    def test_09_wave1_isolated_unverified_blocks_same_issue_sibling_in_top_up(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p01-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c_iso = _commit(repo, {"iso.txt": "iso\n"}, "feat: issue 910 part 1 (#901)")
            c_conf = _commit(repo, {"shared.txt": "rel\n"}, "feat: conflict (#902)")
            c_sib = _commit(repo, {"sib.txt": "sib\n"}, "feat: issue 910 part 2 (#903)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main\n"}, "fix: main conflict")

            u_iso = _pr_item(901, c_iso, [910])
            v_conf = _pr_item(902, c_conf, [911])
            v_sib = _pr_item(903, c_sib, [910])
            meta_map = {901: u_iso["pr_meta"], 902: v_conf["pr_meta"], 903: v_sib["pr_meta"]}
            sha_to_pr = {c_iso: 901, c_conf: 902, c_sib: 903}

            batch_state: Dict[str, Any] = {}
            ejected: List[Dict[str, Any]] = []
            _base, replayed, _replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/p01", "release/2026-12-18",
                cut_sha=None, partial_batch=True, raw_commit_shas=[c_iso, c_conf, c_sib],
                already_replayed_shas=set(), commit_shas=[c_iso, c_conf], commit_shas_count=2,
                verified_integrated=[v_conf], unverified_integrated=[u_iso], isolated_unverified=[u_iso],
                effective_max=1, isolate_unverified=True, ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda shas: ([v_sib] if c_sib in shas else [], []),
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            # c_conf failed replay -> top-up scans c_sib (Issue #910), which MUST be blocked by Wave-1 u_iso (#901)!
            self.assertEqual(replayed, [])
            self.assertTrue(batch_state.get("partial_batch"))

    # 10. [P0-2 + P1-01] Body/title issue binding, missing closingIssuesReferences Fail-Closed, indeterminate blocker propagation
    def test_10_body_issue_binding_missing_key_fail_closed_and_indeterminate_blocker(self) -> None:
        s1, s2, s3, s4, s5 = "1" * 40, "2" * 40, "3" * 40, "4" * 40, "5" * 40
        pr_body = _pr_item(1001, s1, [])
        pr_body["pr_meta"]["body"] = "Part of #777\nRelated Issue: #778\nRefs other/repo#999"
        keys, err = extract_pr_issue_bundle_keys(pr_body, None, REPO)
        self.assertIsNone(err)
        self.assertEqual(keys, (777, 778))

        # Missing closingIssuesReferences key on non-exempt PR -> Fail-Closed
        pr_missing_key = _pr_item(1002, s2, [])
        del pr_missing_key["pr_meta"]["closingIssuesReferences"]
        mk_keys, mk_err = extract_pr_issue_bundle_keys(pr_missing_key, None, REPO)
        self.assertEqual(mk_keys, ())
        self.assertEqual(mk_err, "missing_closing_issues_references:#1002")

        # Exempt PR missing closingIssuesReferences still succeeds with empty keys
        pr_exempt_no_key = _pr_item(1003, s3, [], labels=["no-issue-required"])
        del pr_exempt_no_key["pr_meta"]["closingIssuesReferences"]
        self.assertEqual(extract_pr_issue_bundle_keys(pr_exempt_no_key, None, REPO), ((), None))

        # Indeterminate blocker (get_pr_meta raises / missing key) defers all issue-bound active units,
        # while leaving no-issue-required and unlinked confirmed_bare_commit untouched.
        active_issue = _pr_item(1004, s4, [880])
        active_bare = {"commit": {"sha": s5}, "pr_number": None, "confirmed_bare_commit": True}
        indeterminate_blocker = {"pr_number": 1099, "commit": {"sha": "9" * 40}}

        def _boom(_n: int) -> Any:
            raise RuntimeError("gh api 502")

        surviving, deferred = build_unified_atomic_units(
            [active_issue, pr_exempt_no_key, active_bare],
            [indeterminate_blocker],
            REPO,
            get_pr_meta=_boom,
        )
        self.assertEqual([it.get("pr_number") for it in surviving], [1003, None])
        self.assertEqual([it.get("pr_number") for it in deferred], [1004])
        self.assertTrue(deferred[0].get("deferred") and deferred[0].get("transient"))
        self.assertEqual(deferred[0].get("reason"), "atomic_unit_blocked_by_indeterminate_blocker")

    # 11. [P1-1] Tail subject (#9999) verified against PR metadata before trusting; falls back cleanly to resolve_pr_num
    def test_11_resolve_tail_pr_num_validates_sha_and_does_not_false_block_fake_pr_suffix(self) -> None:
        s1, s_fake, s_real = "1" * 40, "a" * 40, "b" * 40
        v1 = _pr_item(1101, s1, [1150])
        real_meta = _pr_item(1102, s_real, [1150])["pr_meta"]
        other_meta = _pr_item(9999, "c" * 40, [1150])["pr_meta"]  # SHA does NOT match s_fake!

        subjects = {
            s_fake: "chore: cherry-pick note (#9999)",
            s_real: "feat: real sibling (#1102)",
        }
        meta_map = {1101: v1["pr_meta"], 1102: real_meta, 9999: other_meta}
        fallback_calls: List[str] = []

        def _auth_resolve(sha: str) -> Optional[int]:
            fallback_calls.append(sha)
            return None

        resolver = lambda sha: _resolve_tail_pr_num(
            sha,
            get_subject=lambda s: subjects[s],
            get_pr_meta=lambda n: meta_map[n],
            resolve_pr_num=_auth_resolve,
        )
        # s_fake has mismatched #9999 -> falls back to authoritative lookup (None) -> NOT poisoned!
        # s_real has matching #1102 -> trusted directly without fallback!
        hits, blocked = find_tail_same_issue_shas([v1], [s_fake, s_real], resolver, lambda n: meta_map[n], REPO)
        self.assertEqual(fallback_calls, [s_fake])
        self.assertEqual(hits, [s_real])
        self.assertEqual(blocked, set())

    # 12. [P1-2] collect_squash_preserved_markers strips code blocks/inline code and fails closed on unclosed attestation
    def test_12_collect_squash_preserved_markers_strips_code_and_rejects_unclosed_attestation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p12-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "pr-code-markers", main_sha)
            real_att = '<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "a" * 40 + '"]} -->'
            fake_att = '<!-- aimba-retroactive-attestation: {"version":1,"attested_commits":["' + "f" * 40 + '"]} -->'
            real_sup = f"Supersedes-Commit: {'b' * 40}"
            fake_sup = f"Supersedes-Commit: {'e' * 40}"
            msg = (
                "feat: docs and real marker\n\n"
                "```markdown\n"
                f"{fake_att}\n"
                f"{fake_sup}\n"
                "<!-- aimba-retroactive-attestation: unclosed example inside fence\n"
                "```\n\n"
                f"Inline example: `{fake_att}` and `{fake_sup}`\n\n"
                f"{real_att}\n"
                f"{real_sup}\n"
            )
            head_ok = _commit(repo, {"doc.md": "ok\n"}, msg)
            markers = collect_squash_preserved_markers(str(repo), main_sha, head_ok)
            self.assertIn(real_att, markers)
            self.assertIn(real_sup, markers)
            self.assertNotIn(fake_att, markers)
            self.assertNotIn(fake_sup, markers)

            # Unclosed attestation comment in prose -> Fail-Closed RuntimeError
            _ok(repo, "checkout", "-b", "pr-unclosed", main_sha)
            _commit(repo, {"bad1.txt": "1\n"}, "feat: step 1")
            bad_head = _commit(
                repo,
                {"bad.txt": "x\n"},
                'feat: malformed\n\n<!-- aimba-retroactive-attestation: {"version":1',
            )
            with self.assertRaisesRegex(RuntimeError, "unclosed aimba-retroactive-attestation"):
                collect_squash_preserved_markers(str(repo), main_sha, bad_head)
            fc_commits, fc_err = rtgu.resolve_open_pr_replay_commits(
                str(repo), bad_head, main_sha, pr_number=1201, subject="feat: bad",
            )
            self.assertEqual(fc_commits, [])
            self.assertIn("unclosed aimba-retroactive-attestation", fc_err or "")

    # 13. [P1-3] rollback_unpaired_replayed_commits syncs caller landed_shas on both partial and full rollback
    def test_13_rollback_syncs_caller_landed_shas_on_partial_and_full_rollback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p13-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c1 = _commit(repo, {"u1.txt": "1\n"}, "feat: unit part 1 (#1301)")
            c2 = _commit(repo, {"u2.txt": "2\n"}, "feat: unit part 2 (#1302)")
            c3 = _commit(repo, {"solo.txt": "3\n"}, "feat: solo (#1303)")

            u1 = {**_pr_item(1301, c1, [1350]), "atomic_unit_id": "unit:issue:1350"}
            u2 = {**_pr_item(1302, c2, [1350]), "atomic_unit_id": "unit:issue:1350"}
            u3 = {**_pr_item(1303, c3, [1351]), "atomic_unit_id": "unit:issue:1351"}
            expected_units = collect_expected_atomic_units([u1, u2, u3])
            run_git = lambda args: _run_git(repo, args)

            # Case A: partial rollback (c2 failed -> c1 rolled back, c3 survives) -> landed_shas drops c1, keeps c3
            landed_partial = {c1, c3}
            _ok(repo, "checkout", "-B", "release-staging/p13", base_sha)
            _base, replayed, _ej = rollback_unpaired_replayed_commits(
                "release-staging/p13", base_sha, base_sha,
                [u1, u3], [{"number": 1302, "commit": c2, "reason": "conflict"}],
                initialize_staging_branch, run_git, {"convergence_ref": "release/2026-12-18"},
                expected_units=expected_units, landed_shas=landed_partial,
            )
            self.assertEqual([it["pr_number"] for it in replayed], [1303])
            self.assertEqual(landed_partial, {c3})

            # Case B: full rollback (only c1 was replayed, c2 failed -> reset to main) -> landed_shas cleared!
            landed_full = {c1}
            _base2, replayed2, _ej2 = rollback_unpaired_replayed_commits(
                "release-staging/p13", base_sha, base_sha,
                [u1], [{"number": 1302, "commit": c2, "reason": "conflict"}],
                initialize_staging_branch, run_git, {"convergence_ref": "release/2026-12-18"},
                expected_units=expected_units, landed_shas=landed_full,
            )
            self.assertEqual(replayed2, [])
            self.assertEqual(landed_full, set())

    # 14. [P1-A] Malformed active PR fails closed for issue-bound PRs while keeping exempt & confirmed bare commits
    def test_14_p1a_malformed_active_pr_defers_issue_bound_but_keeps_exempt_and_bare(self) -> None:
        s1, s2, s3, s4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        malformed_active = _pr_item(1401, s1, raw_refs="bad-refs")
        issue_bound = _pr_item(1402, s2, [1450])
        exempt_pr = _pr_item(1403, s3, [], labels=["no-issue-required"])
        bare_commit = {"commit": {"sha": s4}, "pr_number": None, "confirmed_bare_commit": True}

        surviving, deferred = build_unified_atomic_units(
            [malformed_active, issue_bound, exempt_pr, bare_commit], [], REPO,
        )
        self.assertEqual([it.get("pr_number") for it in surviving], [1403, None])
        def_by_pr = {d["pr_number"]: d for d in deferred}
        self.assertEqual(set(def_by_pr.keys()), {1401, 1402})
        self.assertTrue(str(def_by_pr[1401].get("reason", "")).startswith("atomic_unit_blocked_by_unverified_sibling:"))
        self.assertEqual(def_by_pr[1402].get("reason"), "atomic_unit_blocked_by_indeterminate_blocker")
        self.assertTrue(all(d.get("deferred") and d.get("transient") for d in deferred))

    # 15. [P1-B] Rollback preserves healthy unit whose sibling was skipped_empty on main
    def test_15_p1b_rollback_preserves_healthy_unit_with_skipped_empty_member(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p1b-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c1 = _commit(repo, {"already_on_main.txt": "same\n"}, "feat: issue 100 part 1 (#101)")
            c2 = _commit(repo, {"unit100_part2.txt": "healthy\n"}, "feat: issue 100 part 2 (#102)")
            c3 = _commit(repo, {"unit200_part1.txt": "ok-before-conflict\n"}, "feat: issue 200 part 1 (#201)")
            c4 = _commit(repo, {"conflict.txt": "release-202\n"}, "feat: issue 200 part 2 conflict (#202)")

            # Advance main with same content as c1 (triggers skipped_empty) + conflicting conflict.txt (fails c4)
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"already_on_main.txt": "same\n", "conflict.txt": "main-hotfix\n"},
                "fix: main already has c1 and conflicts with c4",
            )

            v1 = _pr_item(101, c1, [100])
            v2 = _pr_item(102, c2, [100])
            v3 = _pr_item(201, c3, [200])
            v4 = _pr_item(202, c4, [200])
            meta_map = {101: v1["pr_meta"], 102: v2["pr_meta"], 201: v3["pr_meta"], 202: v4["pr_meta"]}
            sha_to_pr = {c1: 101, c2: 102, c3: 201, c4: 202}

            # First test direct rollback_unpaired_replayed_commits with real git staging
            run_git = lambda args: _run_git(repo, args)
            tagged, deferred = build_unified_atomic_units([v1, v2, v3, v4], [], REPO)
            self.assertEqual(deferred, [])
            expected_units = collect_expected_atomic_units(tagged)
            landed_shas: set[str] = set()
            base1, replayed1, ej1 = initialize_staging_branch(
                "release-staging/p1b", main_sha, tagged, run_git,
                convergence_ref="release/2026-12-18", landed_shas_out=landed_shas,
            )
            # c1 was skipped_empty (in landed_shas, not in replayed1); c4 conflicted
            self.assertEqual([it["pr_number"] for it in replayed1], [102, 201])
            self.assertIn(c1, landed_shas)
            self.assertEqual([e["number"] for e in ej1], [202])

            base_after, replayed_after, ej_after = rollback_unpaired_replayed_commits(
                "release-staging/p1b", main_sha, base1, replayed1, ej1,
                initialize_staging_branch, run_git, {"convergence_ref": "release/2026-12-18"},
                expected_units=expected_units, landed_shas=landed_shas,
                original_verified=tagged,
            )
            # Only unit:issue:200 (#201 + #202) rolls back; healthy unit:issue:100 (#102) survives!
            self.assertEqual([it["pr_number"] for it in replayed_after], [102])
            self.assertEqual(landed_shas, {c1, c2})
            self.assertEqual(sorted(e["number"] for e in ej_after), [201, 202])
            staged_files = set(_ok(repo, "ls-tree", "-r", "--name-only", base_after).splitlines())
            self.assertIn("unit100_part2.txt", staged_files)
            self.assertNotIn("unit200_part1.txt", staged_files)

    # 16. [P1-C] Multi-hop same-issue <-> attestor expansion converges to fixed point in prepare_staging_attested_batch
    def test_16_p1c_prepare_staging_fixed_point_multi_hop_issue_and_attestor(self) -> None:
        s1, s2, s3, s4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40
        p1 = _pr_item(1, s1, [500])
        p2 = _pr_item(2, s2, [500], attested_by_pr=3)
        p3 = _pr_item(3, s3, [999])
        p4 = _pr_item(4, s4, [999])
        meta_map = {1: p1["pr_meta"], 2: p2["pr_meta"], 3: p3["pr_meta"], 4: p4["pr_meta"]}
        sha_to_pr = {s1: 1, s2: 2, s3: 3, s4: 4}

        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        by_sha = {s2: p2, s3: p3, s4: p4}
        audit_calls: List[Tuple[List[str], List[str]]] = []

        def _audit(shas: Sequence[str], tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            audit_calls.append((list(shas), list(tail_shas)))
            return [dict(by_sha[s]) for s in shas if s in by_sha], []

        prepared = prepare_staging_attested_batch(
            [p1],
            [s1, s2, s3, s4],
            set(),
            _audit,
            ejected,
            batch_state,
            repo_name=REPO,
            get_pr_meta=lambda n: meta_map[n],
            resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        self.assertEqual([it["pr_number"] for it in prepared], [1, 2, 3, 4])
        self.assertEqual(ejected, [])
        self.assertEqual({it["atomic_unit_id"] for it in prepared}, {"unit:issue:500,999"})
        self.assertIn(([s2], [s3, s4]), audit_calls)

    # 17. [P1-D] Bare commit ejection in Wave 1 does not starve unrelated issue-bound PR during top-up
    def test_17_p1d_top_up_bare_commit_ejection_does_not_starve_issue_bound_pr(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p1d-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c_bare = _commit(repo, {"shared.txt": "bare-conflict\n"}, "chore: bare commit without PR")
            c_ok = _commit(repo, {"pr301.txt": "ok\n"}, "feat: unrelated issue 350 (#301)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-conflict\n"}, "fix: main conflict")
            _ok(repo, "checkout", "-B", "release-staging/p1d", main_sha)

            v_ok = _pr_item(301, c_ok, [350])
            meta_map = {301: v_ok["pr_meta"]}
            sha_to_pr = {c_bare: None, c_ok: 301}

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": None, "commit": c_bare, "reason": "conflict"}]
            batch_state: Dict[str, Any] = {}
            _head, _ver, streamed = _stream_top_up_waves(
                "release-staging/p1d", main_sha, main_sha, [c_bare, c_ok], set(), 1,
                [], [], [], replayed, replay_ej, [], set(), {},
                effective_max=1, convergence_ref="release/2026-12-18",
                isolate_unverified=True, ejected=[], prior_blocking_pool=(),
                run_audit_fn=lambda shas: ([v_ok] if c_ok in shas else [], []),
                initialize_staging_branch_fn=initialize_staging_branch,
                run_git=lambda args: _run_git(repo, args), init_kwargs={}, batch_state=batch_state,
                is_bridge=None, tmpdir=str(repo), repo_name=REPO,
                get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertTrue(streamed)
            self.assertEqual([it["pr_number"] for it in replayed], [301])

            # Unit check on normalize_prior_ejection_nodes: preserves attested_by_pr and fails closed on lookup error
            nodes = normalize_prior_ejection_nodes(
                [
                    {"number": 401, "commit": "a" * 40, "attested_by_pr": 402},
                    {"number": None, "commit": "b" * 40, "confirmed_bare_commit": True},
                    {"number": None, "commit": "c" * 40},
                ],
                resolve_pr_num=lambda _s: (_ for _ in ()).throw(RuntimeError("lookup failed")),
            )
            self.assertEqual(nodes[0]["pr_number"], 401)
            self.assertEqual(nodes[0]["attested_by_pr"], 402)
            self.assertTrue(nodes[1].get("confirmed_bare_commit"))
            self.assertIsNone(nodes[2]["pr_number"])
            self.assertNotIn("confirmed_bare_commit", nodes[2])

    # 18. [P2-1] find_tail_same_issue_shas fails closed when callbacks are missing
    def test_18_p2_1_find_tail_same_issue_shas_missing_callbacks_fail_closed(self) -> None:
        v1 = _pr_item(1801, "1" * 40, [1850, 1851])
        hits1, blocked1 = find_tail_same_issue_shas([v1], ["2" * 40], None, lambda _n: {}, REPO)
        self.assertEqual(hits1, [])
        self.assertEqual(blocked1, {1850, 1851})
        hits2, blocked2 = find_tail_same_issue_shas([v1], ["2" * 40], lambda _s: None, None, REPO)
        self.assertEqual(hits2, [])
        self.assertEqual(blocked2, {1850, 1851})

    # 19. [P2-2] collect_squash_preserved_markers fails closed on bare aimba-retroactive-attestation declaration
    def test_19_p2_2_collect_squash_preserved_markers_rejects_bare_attestation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p22-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "pr-bare-att", main_sha)
            bare_head = _commit(
                repo,
                {"bare.txt": "x\n"},
                'feat: bare marker\n\naimba-retroactive-attestation: {"version":1,"attested_commits":["' + "a" * 40 + '"]}',
            )
            with self.assertRaisesRegex(RuntimeError, "unclosed aimba-retroactive-attestation"):
                collect_squash_preserved_markers(str(repo), main_sha, bare_head)

            # Bare marker inside fenced or inline code block must NOT trigger false failure
            _ok(repo, "checkout", "-b", "pr-bare-code", main_sha)
            code_head = _commit(
                repo,
                {"code.txt": "y\n"},
                'docs: example\n\n```\naimba-retroactive-attestation: {"version":1}\n```\n\n`aimba-retroactive-attestation: test`',
            )
            self.assertEqual(collect_squash_preserved_markers(str(repo), main_sha, code_head), [])

    # 20. [P0-1] Rollback re-replays originally skipped_empty commit when prior rolled-back commit provided its change
    def test_20_p0_1_rollback_replays_originally_skipped_empty_commit_without_file_loss(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p01-") as tmp:
            repo, _base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c0 = _commit(repo, {"dep.txt": "shared\n"}, "feat: issue 200 part 1 creates dep (#201)")
            c_mid = _commit(repo, {"conflict.txt": "release-202\n"}, "feat: issue 200 part 2 conflict (#202)")
            # Make c1 a real commit that adds dep.txt relative to main by committing on a branch off main
            _ok(repo, "checkout", "-b", "tmp-c1", "main")
            c1 = _commit(repo, {"dep.txt": "shared\n"}, "feat: issue 100 part 1 creates dep (#101)")
            c2 = _commit(repo, {"app.txt": "app\n"}, "feat: issue 100 part 2 creates app (#102)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"conflict.txt": "main-hotfix\n"}, "fix: main conflicts with c_mid")

            v0 = _pr_item(201, c0, [200])
            v_mid = _pr_item(202, c_mid, [200])
            v1 = _pr_item(101, c1, [100])
            v2 = _pr_item(102, c2, [100])
            tagged, deferred = build_unified_atomic_units([v0, v_mid, v1, v2], [], REPO)
            self.assertEqual(deferred, [])
            expected_units = collect_expected_atomic_units(tagged)
            run_git = lambda args: _run_git(repo, args)

            landed_shas: set[str] = set()
            base1, replayed1, ej1 = initialize_staging_branch(
                "release-staging/p01", main_sha, tagged, run_git,
                convergence_ref="release/2026-12-18", landed_shas_out=landed_shas,
            )
            # Wave 1: c0 applied dep.txt, c_mid conflicted, c1 was skipped_empty due to c0, c2 applied app.txt
            self.assertEqual([it["pr_number"] for it in replayed1], [201, 102])
            self.assertIn(c1, landed_shas)
            self.assertEqual([e["number"] for e in ej1], [202])

            base_after, replayed_after, ej_after = rollback_unpaired_replayed_commits(
                "release-staging/p01", main_sha, base1, replayed1, ej1,
                initialize_staging_branch, run_git, {"convergence_ref": "release/2026-12-18"},
                expected_units=expected_units, landed_shas=landed_shas,
                original_verified=tagged,
            )
            # unit:issue:200 (#201 + #202) rolled back; unit:issue:100 (#101 + #102) genuinely replayed!
            self.assertEqual([it["pr_number"] for it in replayed_after], [101, 102])
            self.assertEqual(landed_shas, {c1, c2})
            self.assertEqual(sorted(e["number"] for e in ej_after), [201, 202])
            staged_files = set(_ok(repo, "ls-tree", "-r", "--name-only", base_after).splitlines())
            self.assertIn("dep.txt", staged_files)
            self.assertIn("app.txt", staged_files)

    # 21. [P0-2] Top-up accumulates blocked_attestor across rounds so later same-issue sibling fails closed
    def test_21_p0_2_top_up_accumulates_blocked_attestor_across_chunks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-pr2-p02-") as tmp:
            repo, _base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-18")
            c_bad = _commit(repo, {"shared.txt": "bad\n"}, "feat: wave1 conflict (#201)")
            c_blk = _commit(repo, {"blk.txt": "blk\n"}, "feat: issue 700 blocked attestor (#202)")
            c_sib = _commit(repo, {"sib.txt": "sib\n"}, "feat: issue 700 verified sibling (#203)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main\n"}, "fix: main conflict")
            _ok(repo, "checkout", "-B", "release-staging/p02", main_sha)

            v_blk = {**_pr_item(202, c_blk, [700]), "blocked_attestor": True, "reason": "blocked_attestor:hold"}
            v_sib = _pr_item(203, c_sib, [700])
            meta_map = {202: v_blk["pr_meta"], 203: v_sib["pr_meta"]}
            sha_to_pr = {c_bad: 201, c_blk: 202, c_sib: 203}

            def _audit(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                ver, unv = [], []
                for s in shas:
                    if s == c_blk:
                        unv.append(dict(v_blk))
                    elif s == c_sib:
                        ver.append(dict(v_sib))
                return ver, unv

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 201, "commit": c_bad, "reason": "conflict"}]
            batch_state: Dict[str, Any] = {}
            _head, _ver, streamed = _stream_top_up_waves(
                "release-staging/p02", main_sha, main_sha, [c_bad, c_blk, c_sib], set(), 1,
                [], [], [], replayed, replay_ej, [], set(), {},
                effective_max=1, convergence_ref="release/2026-12-18",
                isolate_unverified=True, ejected=[], prior_blocking_pool=(),
                run_audit_fn=_audit, initialize_staging_branch_fn=initialize_staging_branch,
                run_git=lambda args: _run_git(repo, args), init_kwargs={}, batch_state=batch_state,
                is_bridge=None, tmpdir=str(repo), repo_name=REPO,
                get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertFalse(streamed)
            self.assertEqual(replayed, [])
            staged_files = set(_ok(repo, "ls-tree", "-r", "--name-only", "HEAD").splitlines())
            self.assertNotIn("sib.txt", staged_files)

    # 22. [P1-1] Orphan same-issue attested commit converges with zero oscillation and no duplicate ledger entries
    def test_22_p1_1_prepare_staging_orphan_same_issue_zero_oscillation_no_duplicates(self) -> None:
        s1, s2 = "a" * 40, "b" * 40
        p1 = _pr_item(1, s1, [500])
        p2 = _pr_item(2, s2, [500], attested_by_pr=3)
        meta_map = {1: p1["pr_meta"], 2: p2["pr_meta"]}
        sha_to_pr = {s1: 1, s2: 2}
        audit_calls: List[List[str]] = []

        def _audit(shas: Sequence[str], tail_shas: Sequence[str] = ()) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            audit_calls.append(list(shas))
            return ([dict(p2)] if s2 in shas else []), []

        ejected: List[Dict[str, Any]] = []
        batch_state: Dict[str, Any] = {}
        prepared = prepare_staging_attested_batch(
            [p1], [s1, s2], set(), _audit, ejected, batch_state,
            repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
        )
        self.assertEqual(prepared, [])
        self.assertEqual(audit_calls, [[s2]])
        self.assertEqual(batch_state.get("deferred_attested_commits"), [s2])
        orphan_ej = [e for e in ejected if e.get("reason") == "deferred_orphan_attested_commit"]
        self.assertEqual(len(orphan_ej), 1)
        self.assertEqual(orphan_ej[0]["commit"], s2)
        ej_commits = [e["commit"] for e in ejected]
        self.assertEqual(len(ej_commits), len(set(ej_commits)))


    # 23. [P0 HoL] Top-up skips poisoned atomic unit and replays later independent PR while preserving partial_batch
    def test_23_top_up_skips_poisoned_unit_and_replays_later_independent_pr(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-hol-23-") as tmp:
            repo, _base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-19")
            c_iso = _commit(repo, {"iso.txt": "iso\n"}, "feat: issue 910 poisoned (#901)")
            c_conf = _commit(repo, {"shared.txt": "rel\n"}, "feat: conflict (#902)")
            c_sib = _commit(repo, {"sib.txt": "sib\n"}, "feat: issue 910 sibling (#903)")
            c_clean = _commit(repo, {"clean.txt": "ok\n"}, "feat: independent issue 999 (#904)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main\n"}, "fix: main conflict")

            u_iso = _pr_item(901, c_iso, [910])
            v_conf = _pr_item(902, c_conf, [911])
            v_sib = _pr_item(903, c_sib, [910])
            v_clean = _pr_item(904, c_clean, [999])
            meta_map = {901: u_iso["pr_meta"], 902: v_conf["pr_meta"], 903: v_sib["pr_meta"], 904: v_clean["pr_meta"]}
            sha_to_pr = {c_iso: 901, c_conf: 902, c_sib: 903, c_clean: 904}

            def _audit(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                out = []
                for s, it in ((c_sib, v_sib), (c_clean, v_clean)):
                    if s in shas:
                        out.append(dict(it))
                return out, []

            batch_state: Dict[str, Any] = {}
            ejected: List[Dict[str, Any]] = []
            _base, replayed, _replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-19", "release-staging/hol23", "release/2026-12-19",
                cut_sha=None, partial_batch=True, raw_commit_shas=[c_iso, c_conf, c_sib, c_clean],
                already_replayed_shas=set(), commit_shas=[c_iso, c_conf], commit_shas_count=2,
                verified_integrated=[v_conf], unverified_integrated=[u_iso], isolated_unverified=[u_iso],
                effective_max=1, isolate_unverified=True, ejected=ejected, batch_state=batch_state,
                run_audit_fn=_audit, initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual([it["pr_number"] for it in replayed], [904])
            self.assertTrue(batch_state.get("partial_batch"))
            staged_files = set(_ok(repo, "ls-tree", "-r", "--name-only", "HEAD").splitlines())
            self.assertIn("clean.txt", staged_files)
            self.assertNotIn("sib.txt", staged_files)

    # 24. [P0 HoL] Wave-1 deferred_issue_bundle_commits with zero replay_ejections still triggers top-up
    def test_24_top_up_triggers_when_wave1_deferred_without_replay_ejections(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-hol-24-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-19")
            c_iso = _commit(repo, {"iso.txt": "iso\n"}, "feat: issue 920 poisoned (#921)")
            c_sib = _commit(repo, {"sib.txt": "sib\n"}, "feat: issue 920 sibling (#922)")
            c_clean = _commit(repo, {"clean.txt": "ok\n"}, "feat: independent issue 925 (#923)")

            u_iso = _pr_item(921, c_iso, [920])
            v_sib = _pr_item(922, c_sib, [920])
            v_clean = _pr_item(923, c_clean, [925])
            meta_map = {921: u_iso["pr_meta"], 922: v_sib["pr_meta"], 923: v_clean["pr_meta"]}
            sha_to_pr = {c_iso: 921, c_sib: 922, c_clean: 923}

            batch_state: Dict[str, Any] = {}
            ejected: List[Dict[str, Any]] = []
            _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-19", "release-staging/hol24", "release/2026-12-19",
                cut_sha=None, partial_batch=True, raw_commit_shas=[c_iso, c_sib, c_clean],
                already_replayed_shas=set(), commit_shas=[c_iso, c_sib], commit_shas_count=2,
                verified_integrated=[v_sib], unverified_integrated=[u_iso], isolated_unverified=[u_iso],
                effective_max=1, isolate_unverified=True, ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda shas: ([dict(v_clean)] if c_clean in shas else [], []),
                initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual(replay_ej, [])
            self.assertEqual([it["pr_number"] for it in replayed], [923])
            self.assertTrue(batch_state.get("partial_batch"))
            staged_files = set(_ok(repo, "ls-tree", "-r", "--name-only", "HEAD").splitlines())
            self.assertIn("clean.txt", staged_files)
            self.assertNotIn("sib.txt", staged_files)

    # 25. [P0 HoL] Mixed top-up chunk defers unclosed tail-issue unit intact while replaying independent clean PR
    def test_25_top_up_mixed_chunk_keeps_clean_unit_without_splitting_tail_issue(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-hol-25-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-19")
            c0 = _commit(repo, {"c0.txt": "0\n"}, "feat: initial (#950)")
            c1 = _commit(repo, {"i1.txt": "1\n"}, "feat: issue 960 part 1 (#951)")
            c_clean = _commit(repo, {"clean.txt": "ok\n"}, "feat: independent issue 961 (#952)")
            c2 = _commit(repo, {"i2.txt": "2\n"}, "feat: issue 960 part 2 (#953)")

            _ok(repo, "checkout", "-B", "release-staging/hol25", main_sha)
            v1 = _pr_item(951, c1, [960])
            v_clean = _pr_item(952, c_clean, [961])
            v2 = _pr_item(953, c2, [960])
            v0 = _pr_item(950, c0, [9500])
            meta_map = {950: v0["pr_meta"], 951: v1["pr_meta"], 952: v_clean["pr_meta"], 953: v2["pr_meta"]}
            sha_to_pr = {c1: 951, c_clean: 952, c2: 953}

            def _audit(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                out = []
                for s, it in ((c1, v1), (c_clean, v_clean), (c2, v2)):
                    if s in shas:
                        out.append(dict(it))
                return out, []

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 950, "commit": c0, "reason": "conflict"}]
            batch_state: Dict[str, Any] = {}
            _head, _ver, streamed = _stream_top_up_waves(
                "release-staging/hol25", main_sha, main_sha, [c0, c1, c_clean, c2], set(), 1,
                [], [], [], replayed, replay_ej, [], set(), {},
                effective_max=2, convergence_ref="release/2026-12-19",
                isolate_unverified=True, ejected=[], prior_blocking_pool=(),
                run_audit_fn=_audit, initialize_staging_branch_fn=initialize_staging_branch,
                run_git=lambda args: _run_git(repo, args), init_kwargs={}, batch_state=batch_state,
                is_bridge=None, tmpdir=str(repo), repo_name=REPO,
                get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertTrue(streamed)
            # Unified streaming pulls tail sibling c2 for Issue 960 and packs both Issue 960 (c1+c2) and Issue 961 (c_clean) atomically!
            self.assertEqual([it["pr_number"] for it in replayed], [951, 952, 953])
            staged_files = set(_ok(repo, "ls-tree", "-r", "--name-only", "HEAD").splitlines())
            self.assertIn("clean.txt", staged_files)
            self.assertIn("i1.txt", staged_files)
            self.assertIn("i2.txt", staged_files)

if __name__ == "__main__":
    unittest.main()

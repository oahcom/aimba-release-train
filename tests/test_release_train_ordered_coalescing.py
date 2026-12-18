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
)
from scripts.ci.release_train_convergence import enforce_replayed_pair_atomicity
from scripts.ci.release_train_selection_replay import (
    _initialize_and_top_up_staging_branch,
    _top_up_replayed_slots,
)

REPO = "oahcom/AiMemoryBrainArchitecture"


def _run_git(repo: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(repo: Path, *args: str) -> str:
    proc = _run_git(repo, args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(tmp: Path) -> Tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir()
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.name", "Tester")
    _ok(repo, "config", "user.email", "tester@example.invalid")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", "base on main")
    return repo, _ok(repo, "rev-parse", "HEAD")


def _commit(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _ok(repo, "add", "-A")
    _ok(repo, "commit", "-m", message)
    return _ok(repo, "rev-parse", "HEAD")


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
        self.assertEqual([it["pr_number"] for it in prepared], [106])
        self.assertEqual(prepared[0]["atomic_unit_id"], "unit:issue:700")
        self.assertEqual(prepared[0]["issue_bundle_issues"], [700])

        deferred_by_pr = {e["number"]: e for e in ejected}
        for pr_num in (101, 103, 105):
            self.assertIn(pr_num, deferred_by_pr)
            self.assertTrue(deferred_by_pr[pr_num].get("deferred"))
            self.assertTrue(deferred_by_pr[pr_num].get("transient"))
            self.assertTrue(str(deferred_by_pr[pr_num].get("reason", "")).startswith("atomic_unit_blocked_by_unverified_sibling:"))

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

    # 4. Single atomic unit (or interleaved closure) exceeding max_commits triggers cap_starved
    def test_04_oversized_atomic_unit_and_interleaved_closure_trigger_cap_starved(self) -> None:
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
            # Interleaved closure [401, 402, 403] has span 3 > effective_max=2 -> cap_starved=True
            _base, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                None, str(repo), main_sha, "release/2026-12-18", "release-staging/cap", "release/2026-12-18",
                cut_sha=None, partial_batch=False, raw_commit_shas=[s1, s2, s3],
                already_replayed_shas=set(), commit_shas=[s1, s2, s3], commit_shas_count=3,
                verified_integrated=[v1, v2, v3], unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True, ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda _s: ([], []), initialize_staging_branch_fn=initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_k: None,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertEqual(replayed, [])
            self.assertEqual(replay_ej, [])
            self.assertTrue(batch_state.get("cap_starved"))
            self.assertEqual(batch_state.get("cap_deferred_commits"), [s1, s2, s3])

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

    # 6. Top-up window never splits an Issue Bundle or (A, B) pair
    def test_06_top_up_window_never_splits_issue_bundle_or_attested_pair(self) -> None:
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
            # effective_max=1 -> need=1 -> raw_chunk=[c1], pending[cursor:]=[c2] shares Issue #650 -> MUST NOT split!
            head = _top_up_replayed_slots(
                None, str(repo), [c0, c1, c2], set(), 1, replayed, replay_ej,
                effective_max=1, convergence_ref="release/2026-12-18",
                run_audit_fn=lambda shas: ([v1] if c1 in shas else [], []),
                run_git=lambda args: _run_git(repo, args),
                batch_state=batch_state, isolate_unverified=True,
                repo_name=REPO, get_pr_meta=lambda n: meta_map[n], resolve_pr_num=lambda s: sha_to_pr.get(s),
            )
            self.assertIsNone(head)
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


if __name__ == "__main__":
    unittest.main()

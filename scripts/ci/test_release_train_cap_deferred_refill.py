"""Regression tests for bounded cap-deferred window refill on replay ejections / landed skips."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import scripts.ci.release_train_integration as rti
from scripts.ci._release_train_integration_sync import (
    DEFAULT_MAX_CAP_DEFERRED_REFILL_ROUNDS,
    MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR,
    resolve_max_cap_deferred_refill_rounds,
)
from scripts.ci.release_train_selection_replay import (
    _audit_with_isolation_slot_budget,
    _initialize_and_top_up_staging_branch,
    _resolve_unverified_isolation,
    _top_up_replayed_slots,
)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(repo: Path, *args: str) -> str:
    proc = _git(repo, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(repo: Path) -> None:
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.email", "ci@example.com")
    _ok(repo, "config", "user.name", "CI Bot")


def _commit(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "--allow-empty", "-m", message)
    return _ok(repo, "rev-parse", "HEAD")


def _tree_files(repo: Path, ref: str) -> set[str]:
    return set(_ok(repo, "ls-tree", "-r", "--name-only", ref).splitlines())


def _verified_item(
    sha: str,
    pr_number: int,
    *,
    issues: Optional[List[int]] = None,
    body: str = "",
    supersedes: Optional[List[str]] = None,
    merged_at: str = "2026-12-24T00:00:00Z",
) -> Dict[str, Any]:
    closing = [
        {"number": n, "repository": {"nameWithOwner": "oahcom/AiMemoryBrainArchitecture"}}
        for n in (issues or ())
    ]
    review_evidence: Dict[str, Any] = {"verified_head_sha": sha, "verified_via": "ci_gate"}
    if supersedes is not None:
        review_evidence["supersedes_commits"] = list(supersedes)
    if body:
        review_evidence["verified_pr_body_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return {
        "commit": {"sha": sha},
        "pr_number": pr_number,
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "mergedAt": merged_at,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "labels": [],
            "body": body,
            "closingIssuesReferences": closing,
        },
        "review_evidence": review_evidence,
    }


class _DummyClient:
    repo = "oahcom/AiMemoryBrainArchitecture"


def _attestation_block(shas: List[str], reason: str = "retroactive audit") -> str:
    payload = {"version": 1, "attested_commits": shas, "reason": reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload, separators=(',', ':'))} -->"


class TestCapDeferredWindowRefill(unittest.TestCase):
    """P0 Track A: bounded cap_deferred window refill without weakening fail-closed invariants."""

    def test_a_first_n_ejected_and_landed_refills_cap_deferred_cleanly(self) -> None:
        """(a) First N units all ejected or already-landed -> remaining cap_deferred units refill cleanly."""
        with tempfile.TemporaryDirectory(prefix="art-refill-a-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n", "already.txt": "v0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            c_ej1 = _commit(repo, {"shared.txt": "rel-1\n"}, "feat: conflicting 1 (#101)")
            c_landed = _commit(repo, {"already.txt": "already-on-main\n"}, "feat: already landed (#102)")
            c_ej2 = _commit(repo, {"shared.txt": "rel-2\n"}, "feat: conflicting 2 (#103)")
            c_ok1 = _commit(repo, {"ok1.txt": "ok1\n"}, "feat: clean deferred 1 (#104)")
            c_ok2 = _commit(repo, {"ok2.txt": "ok2\n"}, "feat: clean deferred 2 (#105)")
            c_ok3 = _commit(repo, {"ok3.txt": "ok3\n"}, "feat: clean deferred 3 (#106)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"shared.txt": "main-hotfix\n", "already.txt": "already-on-main\n"},
                "hotfix on main",
            )

            all_shas = [c_ej1, c_landed, c_ej2, c_ok1, c_ok2, c_ok3]
            verified = [
                _verified_item(c_ej1, 101, issues=[1001]),
                _verified_item(c_landed, 102, issues=[1002]),
                _verified_item(c_ej2, 103, issues=[1003]),
                _verified_item(c_ok1, 104, issues=[1004]),
                _verified_item(c_ok2, 105, issues=[1005]),
                _verified_item(c_ok3, 106, issues=[1006]),
            ]
            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-24", "staging/refill-a",
                "refs/heads/release/2026-12-24",
                cut_sha=c_ok3, partial_batch=True,
                raw_commit_shas=[base, *all_shas],
                already_replayed_shas={base},
                commit_shas=all_shas, commit_shas_count=len(all_shas),
                verified_integrated=verified,
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            # Pass 1 selected [c_ej1, c_landed] -> replayed=0 (1 ejected + 1 skipped_empty).
            # Refill wave 1 selects [c_ej2, c_ok1] -> c_ej2 ejected, c_ok1 replays (1/2).
            # Refill wave 2 selects [c_ok2] -> c_ok2 replays (2/2, cap full); c_ok3 stays deferred.
            self.assertEqual([it["pr_number"] for it in replayed], [104, 105])
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c_ok3])
            self.assertEqual(batch_state.get("cap_deferred_refill_rounds"), 2)
            self.assertEqual({e["commit"] for e in replay_ej}, {c_ej1, c_ej2})
            files = _tree_files(repo, base_sha)
            self.assertIn("ok1.txt", files)
            self.assertIn("ok2.txt", files)
            self.assertNotIn("ok3.txt", files)

    def test_b_cap_deferred_depending_on_ejected_ancestor_stays_blocked(self) -> None:
        """(b) cap_deferred unit depending on an ejected ancestor -> blocked with missing_ancestor, never smuggled."""
        with tempfile.TemporaryDirectory(prefix="art-refill-b-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            c_anc = _commit(repo, {"shared.txt": "rel-anc\n", "dep.txt": "line1\n"}, "feat: ancestor (#201)")
            c_dep = _commit(repo, {"dep.txt": "line1\nline2-from-dep\n"}, "feat: depends on ancestor (#202)")
            c_ok = _commit(repo, {"independent.txt": "clean\n"}, "feat: independent (#203)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "hotfix on main")

            all_shas = [c_anc, c_dep, c_ok]
            verified = [
                _verified_item(c_anc, 201, issues=[2001]),
                _verified_item(c_dep, 202, issues=[2002]),
                _verified_item(c_ok, 203, issues=[2003]),
            ]
            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-24", "staging/refill-b",
                "refs/heads/release/2026-12-24",
                cut_sha=c_ok, partial_batch=True,
                raw_commit_shas=[base, *all_shas],
                already_replayed_shas={base},
                commit_shas=all_shas, commit_shas_count=len(all_shas),
                verified_integrated=verified,
                unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            self.assertEqual([it["pr_number"] for it in replayed], [203])
            ej_by_sha = {e["commit"]: e for e in replay_ej}
            self.assertIn(c_anc, ej_by_sha)
            self.assertIn(c_dep, ej_by_sha)
            self.assertEqual(ej_by_sha[c_dep].get("reason"), "cherry_pick_blocked_by_missing_ancestor")
            self.assertTrue(ej_by_sha[c_dep].get("transient"))
            files = _tree_files(repo, base_sha)
            self.assertIn("independent.txt", files)
            self.assertNotIn("dep.txt", files)

    def test_c_atomic_issue_unit_and_pair_a_rollback_preserved_across_refill(self) -> None:
        """(c) Atomic unit:issue and Pair-A/B rollback are strictly preserved across refill waves."""
        with tempfile.TemporaryDirectory(prefix="art-refill-c-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"c_a.txt": "base\n", "c_iss.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            # Wave 0 (initial): Pair-A (bare0 conflicts) + Pair-B (attest_b clean) -> Pair-B rolled back!
            bare0 = _commit(repo, {"c_a.txt": "bare-conflict\n"}, "chore: bare A")
            att_body = _attestation_block([bare0], reason="attest bare0")
            attest_b = _commit(repo, {"att_b.txt": "b\n"}, f"chore: attest bare0 (#301)\n\n{att_body}")
            # Wave 1 (refill): atomic issue:3010 with two commits: part1 clean, part2 conflicts -> part1 rolled back!
            iss_p1 = _commit(repo, {"iss_p1.txt": "p1\n"}, "feat: issue 3010 part 1 (#302)")
            iss_p2 = _commit(repo, {"c_iss.txt": "rel-conflict\n"}, "feat: issue 3010 part 2 (#303)")
            # Wave 2 (refill): clean solo PR #304 -> replays cleanly!
            clean_c = _commit(repo, {"clean_304.txt": "ok\n"}, "feat: clean 304 (#304)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"c_a.txt": "main-conflict\n", "c_iss.txt": "main-conflict\n"},
                "hotfix on main",
            )

            bare_iso = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            all_shas = [bare0, attest_b, iss_p1, iss_p2, clean_c]
            verified = [
                _verified_item(attest_b, 301, body=att_body),
                _verified_item(iss_p1, 302, issues=[3010]),
                _verified_item(iss_p2, 303, issues=[3010]),
                _verified_item(clean_c, 304, issues=[3020]),
            ]
            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                _DummyClient(), str(repo), main_sha, "release/2026-12-24", "staging/refill-c",
                "refs/heads/release/2026-12-24",
                cut_sha=clean_c, partial_batch=True,
                raw_commit_shas=[base, *all_shas],
                already_replayed_shas={base},
                commit_shas=all_shas, commit_shas_count=len(all_shas),
                verified_integrated=verified,
                unverified_integrated=[bare_iso], isolated_unverified=[bare_iso],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name="oahcom/AiMemoryBrainArchitecture",
            )

            self.assertEqual([it["pr_number"] for it in replayed], [304])
            ej_by_sha = {e["commit"]: e for e in replay_ej}
            self.assertIn(bare0, ej_by_sha)
            self.assertIn(attest_b, ej_by_sha)
            self.assertIn("attested_pair_a_ejected_atomic_rollback", ej_by_sha[attest_b].get("reason", ""))
            self.assertIn(iss_p1, ej_by_sha)
            self.assertIn(iss_p2, ej_by_sha)
            files = _tree_files(repo, base_sha)
            self.assertIn("clean_304.txt", files)
            self.assertNotIn("att_b.txt", files)
            self.assertNotIn("iss_p1.txt", files)

    def test_d_bounded_refill_iterations_and_env_var_validation(self) -> None:
        """(d) Bounded refill stops after max_rounds when all remaining units eject; invalid env fails closed."""
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR, None)
            self.assertEqual(resolve_max_cap_deferred_refill_rounds(), DEFAULT_MAX_CAP_DEFERRED_REFILL_ROUNDS)
        for bad in ("-1", "abc", "1.5", "65", "999"):
            with mock.patch.dict(os.environ, {MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR: bad}, clear=False):
                with self.assertRaises(ValueError):
                    resolve_max_cap_deferred_refill_rounds()

        with tempfile.TemporaryDirectory(prefix="art-refill-d-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            bad_shas = [
                _commit(repo, {"shared.txt": f"rel-{i}\n"}, f"feat: conflict {i} (#{400 + i})")
                for i in range(5)
            ]
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "hotfix on main")

            verified = [_verified_item(sha, 400 + i, issues=[4000 + i]) for i, sha in enumerate(bad_shas)]

            # Bound refill to 2 rounds with effective_max=1: wave 0 tries [0], refill waves try [1], [2],
            # then stops cleanly leaving [3, 4] in cap_deferred_commits.
            batch_state: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR: "2"}, clear=False):
                base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                    object(), str(repo), main_sha, "release/2026-12-24", "staging/refill-d",
                    "refs/heads/release/2026-12-24",
                    cut_sha=bad_shas[-1], partial_batch=True,
                    raw_commit_shas=[base, *bad_shas],
                    already_replayed_shas={base},
                    commit_shas=bad_shas, commit_shas_count=len(bad_shas),
                    verified_integrated=verified,
                    unverified_integrated=[], isolated_unverified=[],
                    effective_max=1, isolate_unverified=True,
                    ejected=[], batch_state=batch_state,
                    run_audit_fn=lambda shas: ([], []),
                    initialize_staging_branch_fn=rti.initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                )
            self.assertEqual(replayed, [])
            self.assertEqual(base_sha, main_sha)
            self.assertEqual(batch_state.get("cap_deferred_refill_rounds"), 2)
            self.assertEqual(batch_state.get("cap_deferred_commits"), bad_shas[3:])
            self.assertEqual({e["commit"] for e in replay_ej}, set(bad_shas[:3]))

            # Setting env var to 0 disables refill cleanly.
            batch_state_zero: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR: "0"}, clear=False):
                _, replayed_zero, replay_ej_zero = _initialize_and_top_up_staging_branch(
                    object(), str(repo), main_sha, "release/2026-12-24", "staging/refill-d0",
                    "refs/heads/release/2026-12-24",
                    cut_sha=bad_shas[-1], partial_batch=True,
                    raw_commit_shas=[base, *bad_shas],
                    already_replayed_shas={base},
                    commit_shas=bad_shas, commit_shas_count=len(bad_shas),
                    verified_integrated=verified,
                    unverified_integrated=[], isolated_unverified=[],
                    effective_max=1, isolate_unverified=True,
                    ejected=[], batch_state=batch_state_zero,
                    run_audit_fn=lambda shas: ([], []),
                    initialize_staging_branch_fn=rti.initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                )
            self.assertEqual(replayed_zero, [])
            self.assertEqual(batch_state_zero.get("cap_deferred_commits"), bad_shas[1:])
            self.assertEqual({e["commit"] for e in replay_ej_zero}, {bad_shas[0]})

    def test_e_isolation_slot_budget_scans_by_distinct_effective_issues_bounded_by_hard_cap(self) -> None:
        """(e) _audit_with_isolation_slot_budget counts distinct effective Issues, bounded by hard_max_commits."""
        with tempfile.TemporaryDirectory(prefix="art-iso-issue-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            # 6 commits across 3 distinct Issues (2 commits per Issue)
            shas = [
                _commit(repo, {f"f{i}.txt": f"{i}\n"}, f"feat: c{i} (#{500 + i})")
                for i in range(6)
            ]
            _ok(repo, "checkout", "main")

            items_by_sha = {
                shas[i]: _verified_item(shas[i], 500 + i, issues=[9000 + (i // 2)])
                for i in range(6)
            }

            class _GitGH:
                def _run(self, cmd, cwd=None):
                    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, check=False)
                    return proc.stdout

            def _run_audit(batch_shas, **_kw):
                return [items_by_sha[s] for s in batch_shas if s in items_by_sha], []

            # With effective_max=3, initial slice has 3 commits (only 2 Issues: 9000 x2, 9001 x1).
            # Scan must continue past 3 commits until 3 distinct Issues (shas[:5]) are verified!
            batch_state: Dict[str, Any] = {}
            commit_shas, partial, _cut, verified, unverified = _audit_with_isolation_slot_budget(
                _GitGH(), str(repo), base, shas, set(),
                effective_max=3, bridge_expanded=False, isolate_unverified=True,
                get_subject=lambda _s: "", get_pr_meta=lambda _n: None,
                resolve_pr_num=lambda _s: None, is_bridge=lambda _s: False,
                batch_state=batch_state, run_audit_fn=_run_audit,
            )
            self.assertEqual(unverified, [])
            self.assertEqual(len(verified), 5)
            self.assertEqual(commit_shas, shas[:5])
            self.assertTrue(partial)

            # Bounded by AIMBA_HARD_MAX_COMMITS_PER_BATCH=4: stops at 4 commits even though only 2 Issues verified.
            batch_state_cap: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {"AIMBA_HARD_MAX_COMMITS_PER_BATCH": "4"}, clear=False):
                commit_shas_cap, _p2, _c2, verified_cap, _u2 = _audit_with_isolation_slot_budget(
                    _GitGH(), str(repo), base, shas, set(),
                    effective_max=3, bridge_expanded=False, isolate_unverified=True,
                    get_subject=lambda _s: "", get_pr_meta=lambda _n: None,
                    resolve_pr_num=lambda _s: None, is_bridge=lambda _s: False,
                    batch_state=batch_state_cap, run_audit_fn=_run_audit,
                )
            self.assertEqual(len(verified_cap), 4)
            self.assertEqual(commit_shas_cap, shas[:4])

    def test_f_top_up_replayed_slots_counts_by_distinct_effective_issues_bounded_by_hard_cap(self) -> None:
        """(f) _top_up_replayed_slots counts replayed quota by distinct Issues (not raw commits)."""
        with tempfile.TemporaryDirectory(prefix="art-topup-issue-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            c1 = _commit(repo, {"c1.txt": "1\n"}, "feat: issue 9500 part 1 (#601)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: issue 9500 part 2 (#602)")
            c3 = _commit(repo, {"c3.txt": "3\n"}, "feat: issue 9501 part 1 (#603)")
            c4 = _commit(repo, {"c4.txt": "4\n"}, "feat: issue 9501 part 2 (#604)")
            c5 = _commit(repo, {"c5.txt": "5\n"}, "feat: issue 9502 (#605)")
            _ok(repo, "checkout", "-b", "staging/topup", base)
            _ok(repo, "cherry-pick", c1, c2)

            # Already replayed: 2 commits (c1, c2) for 1 Issue (#9500). With effective_max=2,
            # 1 Issue slot remains, so _top_up_replayed_slots must pull in Issue #9501 (c3)
            # instead of stopping early because len(replayed)==2 >= effective_max(2).
            replayed = [
                _verified_item(c1, 601, issues=[9500]),
                _verified_item(c2, 602, issues=[9500]),
            ]
            items_by_sha = {
                c3: _verified_item(c3, 603, issues=[9501]),
                c4: _verified_item(c4, 604, issues=[9501]),
                c5: _verified_item(c5, 605, issues=[9502]),
            }
            batch_state: Dict[str, Any] = {}
            replay_ejections: List[Dict[str, Any]] = []
            new_head = _top_up_replayed_slots(
                object(), str(repo), [c1, c2, c3, c4, c5], set(), 2,
                replayed, replay_ejections,
                effective_max=2, convergence_ref="refs/heads/release/2026-12-24",
                run_audit_fn=lambda shas, **_kw: ([items_by_sha[s] for s in shas if s in items_by_sha], []),
                run_git=lambda args: _git(repo, *args),
                batch_state=batch_state,
            )
            self.assertIsNotNone(new_head)
            self.assertEqual([it["pr_number"] for it in replayed], [601, 602, 603])
            self.assertEqual(replay_ejections, [])

            # Respect hard_max_commits: if hard_cap == 2, top-up does not add commits beyond 2.
            replayed_capped = [
                _verified_item(c1, 601, issues=[9500]),
                _verified_item(c2, 602, issues=[9500]),
            ]
            with mock.patch.dict(os.environ, {"AIMBA_HARD_MAX_COMMITS_PER_BATCH": "2"}, clear=False):
                capped_head = _top_up_replayed_slots(
                    object(), str(repo), [c1, c2, c3, c4, c5], set(), 2,
                    replayed_capped, [],
                    effective_max=2, convergence_ref="refs/heads/release/2026-12-24",
                    run_audit_fn=lambda shas, **_kw: ([items_by_sha[s] for s in shas if s in items_by_sha], []),
                    run_git=lambda args: _git(repo, *args),
                    batch_state={},
                )
            self.assertIsNone(capped_head)
            self.assertEqual(len(replayed_capped), 2)

    def test_g_refill_draining_cap_deferred_clears_prefix_truncated_and_unblocks_batch_floor(self) -> None:
        """(g) Draining cap_deferred clears latched prefix_truncated so batch floor tail-drain does not deadlock."""
        from scripts.ci._release_train_batch_floor import REASON_TAIL_DRAIN, evaluate_run_batch_floor

        with tempfile.TemporaryDirectory(prefix="art-refill-g-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"already1.txt": "v0\n", "already2.txt": "v0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            c_landed1 = _commit(repo, {"already1.txt": "on-main-1\n"}, "feat: landed 1 (#701)")
            c_landed2 = _commit(repo, {"already2.txt": "on-main-2\n"}, "feat: landed 2 (#702)")
            c_clean = _commit(repo, {"clean_703.txt": "ok\n"}, "feat: clean deferred (#703)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"already1.txt": "on-main-1\n", "already2.txt": "on-main-2\n"},
                "main already has both",
            )

            all_shas = [c_landed1, c_landed2, c_clean]
            verified = [
                _verified_item(c_landed1, 701, issues=[7001]),
                _verified_item(c_landed2, 702, issues=[7002]),
                _verified_item(c_clean, 703, issues=[7003]),
            ]
            batch_state: Dict[str, Any] = {}
            _base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-24", "staging/refill-g",
                "refs/heads/release/2026-12-24",
                cut_sha=None, partial_batch=False,
                raw_commit_shas=[base, *all_shas],
                already_replayed_shas={base},
                commit_shas=all_shas, commit_shas_count=len(all_shas),
                verified_integrated=verified,
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            self.assertEqual([it["pr_number"] for it in replayed], [703])
            self.assertEqual(replay_ej, [])
            self.assertEqual(batch_state.get("cap_deferred_commits"), [])
            self.assertIs(batch_state.get("prefix_truncated"), False)
            self.assertIs(batch_state.get("partial_batch"), False)

            class _OldTsGH:
                def _run(self, _cmd, cwd=None):
                    return "1700000000"

            dec = evaluate_run_batch_floor(
                _OldTsGH(), str(repo), "release/2026-12-24", True,
                effective_max_commits=2, effective_min_commits=2, tail_drain_seconds=300,
                integrated_prs=replayed, surviving_prs=[], eligible=[], skipped=[],
                prefix_truncated=bool(batch_state.get("prefix_truncated")),
                batch_state=batch_state, ejected=[],
            )
            self.assertTrue(dec.allow_promotion)
            self.assertEqual(dec.reason, REASON_TAIL_DRAIN)
            self.assertEqual(dec.net_effective_issues, 1)

    def test_h_isolated_unverified_on_fully_scanned_branch_clears_prefix_truncated_after_refill(self) -> None:
        """(h) Fully scanned branch with isolated unverified commit clears prefix_truncated once cap_deferred drains."""
        from scripts.ci._release_train_batch_floor import REASON_EXHAUSTED_WITH_BLOCKERS, evaluate_run_batch_floor

        with tempfile.TemporaryDirectory(prefix="art-refill-h-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"already1.txt": "v0\n", "already2.txt": "v0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            c_unverified = _commit(repo, {"unv.txt": "unverified\n"}, "feat: unverified (#800)")
            c_landed1 = _commit(repo, {"already1.txt": "on-main-1\n"}, "feat: landed 1 (#801)")
            c_landed2 = _commit(repo, {"already2.txt": "on-main-2\n"}, "feat: landed 2 (#802)")
            c_clean = _commit(repo, {"clean_803.txt": "ok\n"}, "feat: clean deferred (#803)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"already1.txt": "on-main-1\n", "already2.txt": "on-main-2\n"},
                "main already has both",
            )

            all_shas = [c_unverified, c_landed1, c_landed2, c_clean]
            verified = [
                _verified_item(c_landed1, 801, issues=[8001]),
                _verified_item(c_landed2, 802, issues=[8002]),
                _verified_item(c_clean, 803, issues=[8003]),
            ]
            unverified_item = {
                "commit": {"sha": c_unverified},
                "pr_number": 800,
                "pr_meta": {"number": 800, "state": "MERGED", "closingIssuesReferences": []},
                "reason": "missing_review_evidence",
            }
            batch_state: Dict[str, Any] = {"partial_batch": False}
            ejected: List[Dict[str, Any]] = []
            kept_verified, isolated_unverified, partial_after_iso = _resolve_unverified_isolation(
                verified,
                [unverified_item],
                isolate_unverified=True,
                get_pr_meta=lambda _n: None,
                ejected=ejected,
                partial_batch=False,
                batch_state=batch_state,
            )
            self.assertTrue(partial_after_iso)
            self.assertIs(batch_state.get("prefix_truncated"), False)
            self.assertIs(batch_state.get("partial_batch"), True)
            self.assertIs(batch_state.get("has_isolated_commits"), True)

            _base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-24", "staging/refill-h",
                "refs/heads/release/2026-12-24",
                cut_sha=None, partial_batch=partial_after_iso,
                raw_commit_shas=[base, *all_shas],
                already_replayed_shas={base},
                commit_shas=all_shas, commit_shas_count=len(all_shas),
                verified_integrated=kept_verified,
                unverified_integrated=[unverified_item], isolated_unverified=isolated_unverified,
                effective_max=2, isolate_unverified=True,
                ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            self.assertEqual([it["pr_number"] for it in replayed], [803])
            self.assertEqual(replay_ej, [])
            self.assertEqual(batch_state.get("cap_deferred_commits"), [])
            self.assertIs(batch_state.get("prefix_truncated"), False)
            self.assertIs(batch_state.get("partial_batch"), True)
            self.assertIs(batch_state.get("has_isolated_commits"), True)

            class _OldTsGH:
                def _run(self, _cmd, cwd=None):
                    return "1700000000"

            prefix_truncated = bool(
                batch_state["prefix_truncated"]
                if "prefix_truncated" in batch_state
                else batch_state.get("partial_batch")
            )
            dec = evaluate_run_batch_floor(
                _OldTsGH(), str(repo), "release/2026-12-24", True,
                effective_max_commits=2, effective_min_commits=2, tail_drain_seconds=300,
                integrated_prs=replayed, surviving_prs=[], eligible=[], skipped=[],
                prefix_truncated=prefix_truncated,
                batch_state=batch_state, ejected=ejected,
            )
            self.assertTrue(dec.allow_promotion)
            self.assertEqual(dec.reason, REASON_EXHAUSTED_WITH_BLOCKERS)
            self.assertEqual(dec.net_effective_issues, 1)

    def test_i_wave0_pulled_superseder_filtered_from_cap_deferred_on_early_exit(self) -> None:
        """(i) Wave 0 early-exit (0 ejections) still filters already-replayed superseders from cap_deferred_commits."""
        with tempfile.TemporaryDirectory(prefix="art-refill-i-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            c1 = _commit(repo, {"f1.txt": "1\n"}, "feat: wave0 (#901)")
            c_sup = _commit(repo, {"f1.txt": "2\n"}, "feat: superseder (#902)")
            c_other = _commit(repo, {"f3.txt": "3\n"}, "feat: still deferred (#903)")
            _ok(repo, "checkout", "main")

            item1 = _verified_item(c1, 901, issues=[9101])
            item_sup = _verified_item(c_sup, 902, issues=[9102])
            item_other = _verified_item(c_other, 903, issues=[9103])

            def _fake_init_pulls_superseder(
                staging_branch, main_sha_arg, verified_items, run_git,
                external_later_items_fn=None, landed_shas_out=None, **kw,
            ):
                self.assertIsNotNone(external_later_items_fn)
                later = list(external_later_items_fn(c1))
                pulled = [it for it in later if (it.get("commit") or {}).get("sha") == c_sup]
                self.assertEqual(len(pulled), 1)
                if landed_shas_out is not None:
                    landed_shas_out.update({c1, c_sup})
                return c_sup, [*verified_items, *pulled], []

            batch_state: Dict[str, Any] = {}
            _base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-24", "staging/refill-i",
                "refs/heads/release/2026-12-24",
                cut_sha=None, partial_batch=False,
                raw_commit_shas=[base, c1, c_sup, c_other],
                already_replayed_shas={base},
                commit_shas=[c1, c_sup, c_other], commit_shas_count=3,
                verified_integrated=[item1, item_sup, item_other],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=_fake_init_pulls_superseder,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )
            self.assertEqual([it["pr_number"] for it in replayed], [901, 902])
            self.assertEqual(replay_ej, [])
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c_other])
            self.assertEqual(batch_state.get("cap_deferred_refill_rounds"), 0)
            self.assertIs(batch_state.get("prefix_truncated"), True)

            # When the pulled superseder was the only cap_deferred item on a fully scanned branch,
            # filtering it out clears cap_deferred_commits and prefix_truncated cleanly.
            batch_state_drained: Dict[str, Any] = {}
            _base_sha2, replayed2, replay_ej2 = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-24", "staging/refill-i2",
                "refs/heads/release/2026-12-24",
                cut_sha=None, partial_batch=False,
                raw_commit_shas=[base, c1, c_sup],
                already_replayed_shas={base},
                commit_shas=[c1, c_sup], commit_shas_count=2,
                verified_integrated=[item1, item_sup],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=True,
                ejected=[], batch_state=batch_state_drained,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=_fake_init_pulls_superseder,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )
            self.assertEqual([it["pr_number"] for it in replayed2], [901, 902])
            self.assertEqual(replay_ej2, [])
            self.assertEqual(batch_state_drained.get("cap_deferred_commits"), [])
            self.assertIs(batch_state_drained.get("prefix_truncated"), False)
            self.assertIs(batch_state_drained.get("partial_batch"), False)

    def test_j_refill_wave_replay_max_deducts_already_replayed_quota_with_superseder(self) -> None:
        """(j) P1-1: wave_replay_max deducts already-replayed Issue quota so pulled superseders never breach effective_max."""
        from scripts.ci._release_train_batch_floor import count_net_effective_issues

        with tempfile.TemporaryDirectory(prefix="art-refill-j-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n", "already.txt": "v0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            c1 = _commit(repo, {"c1.txt": "ok\n"}, "feat: wave0 clean (#921)")
            c_landed = _commit(repo, {"already.txt": "on-main\n"}, "feat: wave0 landed (#922)")
            c_conflict = _commit(
                repo,
                {"shared.txt": "rel-old\n", "c3_keep.txt": "keep\n"},
                "feat: wave1 conflicting (#923)",
            )
            c_sup = _commit(
                repo,
                {"shared.txt": "main-hotfix\n", "sup.txt": "sup\n"},
                "fix: tail superseder (#924)",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"shared.txt": "main-hotfix\n", "already.txt": "on-main\n"},
                "hotfix on main",
            )

            item_c1 = _verified_item(c1, 921, issues=[9201])
            item_landed = _verified_item(c_landed, 922, issues=[9202])
            item_conflict = _verified_item(c_conflict, 923, issues=[9203])
            item_sup = _verified_item(
                c_sup, 924, issues=[9204], supersedes=[c_conflict], merged_at="2026-12-18T00:00:00Z",
            )

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-24", "staging/refill-j",
                "refs/heads/release/2026-12-24",
                cut_sha=c_conflict, partial_batch=True,
                raw_commit_shas=[base, c1, c_landed, c_conflict, c_sup],
                already_replayed_shas={base},
                commit_shas=[c1, c_landed, c_conflict], commit_shas_count=3,
                verified_integrated=[item_c1, item_landed, item_conflict],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([item_sup] if c_sup in shas else [], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            self.assertLessEqual(count_net_effective_issues(replayed), 2)
            self.assertNotIn(923, [it["pr_number"] for it in replayed])
            self.assertIn(c_conflict, {e["commit"] for e in replay_ej})
            files = _tree_files(repo, base_sha)
            self.assertIn("c1.txt", files)
            self.assertNotIn("c3_keep.txt", files)

    def test_k_refill_wave_cap_deferred_merged_before_rollback_no_overlap_or_stale_truncation(self) -> None:
        """(k) P1-2: wave_cap_deferred merges before rollback so ejected and cap_deferred never overlap."""
        with tempfile.TemporaryDirectory(prefix="art-refill-k-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(
                repo,
                {
                    "w0_1.txt": "base\n",
                    "w0_2.txt": "base\n",
                    "w0_3.txt": "base\n",
                    "shared_sup.txt": "base\n",
                    "c_mid.txt": "base\n",
                    "att_bad.txt": "base\n",
                },
                "base",
            )
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            # Wave 0 (effective_max=3): all 3 conflict and eject.
            w0_1 = _commit(repo, {"w0_1.txt": "rel-1\n"}, "feat: w0 conflict 1 (#931)")
            w0_2 = _commit(repo, {"w0_2.txt": "rel-2\n"}, "feat: w0 conflict 2 (#932)")
            w0_3 = _commit(repo, {"w0_3.txt": "rel-3\n"}, "feat: w0 conflict 3 (#933)")
            # Wave 1: bare0 + attest_bad (1 Issue unit), c_s1 (pulls c_sup), c_mid (conflicts -> deferred by wave cap).
            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: bare in wave1")
            c_s1 = _commit(repo, {"shared_sup.txt": "rel-s1\n", "s1_keep.txt": "s1\n"}, "feat: s1 (#934)")
            c_mid = _commit(repo, {"c_mid.txt": "rel-mid\n"}, "feat: mid conflict (#935)")
            att_body = _attestation_block([bare0], reason="attest bare0 in wave1")
            attest_bad = _commit(
                repo,
                {"att_bad.txt": "rel-att\n"},
                f"chore: attest bare0 conflicting (#936)\n\n{att_body}",
            )
            # Tail superseder for c_s1.
            c_sup = _commit(
                repo,
                {"shared_sup.txt": "main-sup\n", "sup_937.txt": "sup\n"},
                "fix: supersede s1 (#937)",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {
                    "w0_1.txt": "main-1\n",
                    "w0_2.txt": "main-2\n",
                    "w0_3.txt": "main-3\n",
                    "shared_sup.txt": "main-sup\n",
                    "c_mid.txt": "main-mid\n",
                    "att_bad.txt": "main-att\n",
                },
                "hotfixes on main",
            )

            bare_iso = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            all_scanned = [w0_1, w0_2, w0_3, bare0, c_s1, c_mid, attest_bad]
            item_sup = _verified_item(
                c_sup, 937, issues=[9307], supersedes=[c_s1], merged_at="2026-12-18T00:00:00Z",
            )
            verified = [
                _verified_item(w0_1, 931, issues=[9301]),
                _verified_item(w0_2, 932, issues=[9302]),
                _verified_item(w0_3, 933, issues=[9303]),
                _verified_item(c_s1, 934, issues=[9304]),
                _verified_item(c_mid, 935, issues=[9305]),
                _verified_item(attest_bad, 936, body=att_body),
            ]
            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                _DummyClient(), str(repo), main_sha, "release/2026-12-24", "staging/refill-k",
                "refs/heads/release/2026-12-24",
                cut_sha=attest_bad, partial_batch=True,
                raw_commit_shas=[base, *all_scanned, c_sup],
                already_replayed_shas={base},
                commit_shas=all_scanned, commit_shas_count=len(all_scanned),
                verified_integrated=verified,
                unverified_integrated=[bare_iso], isolated_unverified=[bare_iso],
                effective_max=3, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([item_sup] if c_sup in shas else [], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name="oahcom/AiMemoryBrainArchitecture",
            )

            ejected_shas = {e["commit"] for e in replay_ej}
            cap_deferred_shas = set(batch_state.get("cap_deferred_commits") or [])
            replayed_shas = {it["commit"]["sha"] for it in replayed}
            # Zero overlap between ejected, cap_deferred, and replayed.
            self.assertEqual(ejected_shas & cap_deferred_shas, set())
            self.assertEqual(replayed_shas & cap_deferred_shas, set())
            # bare0 + attest_bad rolled back; c_s1 + c_sup replayed; c_mid stayed cleanly cap_deferred.
            self.assertEqual([it["pr_number"] for it in replayed], [934, 937])
            self.assertIn(bare0, ejected_shas)
            self.assertIn(attest_bad, ejected_shas)
            self.assertNotIn(c_mid, ejected_shas)
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c_mid])
            self.assertIs(batch_state.get("prefix_truncated"), True)
            files = _tree_files(repo, base_sha)
            self.assertIn("s1_keep.txt", files)
            self.assertIn("sup_937.txt", files)
            self.assertNotIn("bare0.txt", files)

    def test_l_rollback_clearing_cap_deferred_requeues_orphaned_clean_commit_no_trailing(self) -> None:
        """(l) P1-1 (Scenario A): rollback with safe_input==[] clearing replay_cap_deferred never drops c_mid."""
        with tempfile.TemporaryDirectory(prefix="art-refill-l-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(
                repo,
                {
                    "w0_1.txt": "base\n",
                    "w0_2.txt": "base\n",
                    "shared_bare.txt": "base\n",
                    "att_bad.txt": "base\n",
                },
                "base",
            )
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            w0_1 = _commit(repo, {"w0_1.txt": "rel-1\n"}, "feat: w0 conflict 1 (#941)")
            w0_2 = _commit(repo, {"w0_2.txt": "rel-2\n"}, "feat: w0 conflict 2 (#942)")
            bare0 = _commit(repo, {"shared_bare.txt": "rel-bare\n", "bare0.txt": "bare0\n"}, "chore: bare in wave1")
            c_mid = _commit(repo, {"c_mid.txt": "clean-mid\n"}, "feat: clean mid (#943)")
            att_body = _attestation_block([bare0], reason="attest bare0 in wave1")
            attest_bad = _commit(
                repo,
                {"att_bad.txt": "rel-att\n"},
                f"chore: attest bare0 conflicting (#944)\n\n{att_body}",
            )
            c_sup = _commit(
                repo,
                {"shared_bare.txt": "main-bare\n", "sup_945.txt": "sup\n"},
                "fix: supersede bare0 (#945)",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {
                    "w0_1.txt": "main-1\n",
                    "w0_2.txt": "main-2\n",
                    "shared_bare.txt": "main-bare\n",
                    "att_bad.txt": "main-att\n",
                },
                "hotfixes on main",
            )

            bare_iso = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            all_scanned = [w0_1, w0_2, bare0, c_mid, attest_bad]
            item_sup = _verified_item(
                c_sup, 945, issues=[9405], supersedes=[bare0], merged_at="2026-12-18T00:00:00Z",
            )
            verified = [
                _verified_item(w0_1, 941, issues=[9401]),
                _verified_item(w0_2, 942, issues=[9402]),
                _verified_item(c_mid, 943, issues=[9403]),
                _verified_item(attest_bad, 944, body=att_body),
            ]

            # Default max_rounds: Wave 1 rolls back bare0+attest_bad (safe_input==[]), requeues c_mid -> Wave 2 replays c_mid.
            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                _DummyClient(), str(repo), main_sha, "release/2026-12-24", "staging/refill-l",
                "refs/heads/release/2026-12-24",
                cut_sha=attest_bad, partial_batch=True,
                raw_commit_shas=[base, *all_scanned, c_sup],
                already_replayed_shas={base},
                commit_shas=all_scanned, commit_shas_count=len(all_scanned),
                verified_integrated=verified,
                unverified_integrated=[bare_iso], isolated_unverified=[bare_iso],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([item_sup] if c_sup in shas else [], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name="oahcom/AiMemoryBrainArchitecture",
            )
            ejected_shas = {e["commit"] for e in replay_ej}
            self.assertEqual([it["pr_number"] for it in replayed], [943])
            self.assertIn(bare0, ejected_shas)
            self.assertIn(attest_bad, ejected_shas)
            self.assertNotIn(c_mid, ejected_shas)
            self.assertEqual(batch_state.get("cap_deferred_commits"), [])
            self.assertEqual(batch_state.get("cap_deferred_refill_rounds"), 2)
            files = _tree_files(repo, base_sha)
            self.assertIn("c_mid.txt", files)
            self.assertNotIn("bare0.txt", files)

            # Bounded to 1 refill round: c_mid must remain in cap_deferred_commits with prefix_truncated=True (never dropped).
            batch_state_r1: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {MAX_CAP_DEFERRED_REFILL_ROUNDS_ENV_VAR: "1"}, clear=False):
                base_sha_r1, replayed_r1, replay_ej_r1 = _initialize_and_top_up_staging_branch(
                    _DummyClient(), str(repo), main_sha, "release/2026-12-24", "staging/refill-l-r1",
                    "refs/heads/release/2026-12-24",
                    cut_sha=attest_bad, partial_batch=True,
                    raw_commit_shas=[base, *all_scanned, c_sup],
                    already_replayed_shas={base},
                    commit_shas=all_scanned, commit_shas_count=len(all_scanned),
                    verified_integrated=verified,
                    unverified_integrated=[bare_iso], isolated_unverified=[bare_iso],
                    effective_max=2, isolate_unverified=True,
                    ejected=[], batch_state=batch_state_r1,
                    run_audit_fn=lambda shas: ([item_sup] if c_sup in shas else [], []),
                    initialize_staging_branch_fn=rti.initialize_staging_branch,
                    eject_replay_failures_fn=lambda *_a, **_kw: None,
                    repo_name="oahcom/AiMemoryBrainArchitecture",
                )
            ejected_r1 = {e["commit"] for e in replay_ej_r1}
            self.assertEqual(replayed_r1, [])
            self.assertEqual(base_sha_r1, main_sha)
            self.assertNotIn(c_mid, ejected_r1)
            self.assertEqual(batch_state_r1.get("cap_deferred_commits"), [c_mid])
            self.assertIs(batch_state_r1.get("prefix_truncated"), True)
            self.assertEqual(batch_state_r1.get("cap_deferred_refill_rounds"), 1)

    def test_m_rollback_clearing_cap_deferred_preserves_order_before_trailing_commit(self) -> None:
        """(m) P1-1 (Scenario B): orphaned c_mid is reinserted ahead of trailing c_after, preventing out-of-order replay."""
        with tempfile.TemporaryDirectory(prefix="art-refill-m-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(
                repo,
                {
                    "w0_1.txt": "base\n",
                    "w0_2.txt": "base\n",
                    "shared_bare.txt": "base\n",
                    "att_bad.txt": "base\n",
                },
                "base",
            )
            _ok(repo, "checkout", "-b", "release/2026-12-24", base)
            w0_1 = _commit(repo, {"w0_1.txt": "rel-1\n"}, "feat: w0 conflict 1 (#951)")
            w0_2 = _commit(repo, {"w0_2.txt": "rel-2\n"}, "feat: w0 conflict 2 (#952)")
            bare0 = _commit(repo, {"shared_bare.txt": "rel-bare\n", "bare0.txt": "bare0\n"}, "chore: bare in wave1")
            c_mid = _commit(repo, {"c_mid.txt": "clean-mid\n"}, "feat: clean mid (#953)")
            att_body = _attestation_block([bare0], reason="attest bare0 in wave1")
            attest_bad = _commit(
                repo,
                {"att_bad.txt": "rel-att\n"},
                f"chore: attest bare0 conflicting (#954)\n\n{att_body}",
            )
            c_after = _commit(repo, {"c_after.txt": "clean-after\n"}, "feat: clean after (#956)")
            c_sup = _commit(
                repo,
                {"shared_bare.txt": "main-bare\n", "sup_955.txt": "sup\n"},
                "fix: supersede bare0 (#955)",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {
                    "w0_1.txt": "main-1\n",
                    "w0_2.txt": "main-2\n",
                    "shared_bare.txt": "main-bare\n",
                    "att_bad.txt": "main-att\n",
                },
                "hotfixes on main",
            )

            bare_iso = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            all_scanned = [w0_1, w0_2, bare0, c_mid, attest_bad, c_after]
            item_sup = _verified_item(
                c_sup, 955, issues=[9505], supersedes=[bare0], merged_at="2026-12-18T00:00:00Z",
            )
            verified = [
                _verified_item(w0_1, 951, issues=[9501]),
                _verified_item(w0_2, 952, issues=[9502]),
                _verified_item(c_mid, 953, issues=[9503]),
                _verified_item(attest_bad, 954, body=att_body),
                _verified_item(c_after, 956, issues=[9506]),
            ]

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                _DummyClient(), str(repo), main_sha, "release/2026-12-24", "staging/refill-m",
                "refs/heads/release/2026-12-24",
                cut_sha=c_after, partial_batch=True,
                raw_commit_shas=[base, *all_scanned, c_sup],
                already_replayed_shas={base},
                commit_shas=all_scanned, commit_shas_count=len(all_scanned),
                verified_integrated=verified,
                unverified_integrated=[bare_iso], isolated_unverified=[bare_iso],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([item_sup] if c_sup in shas else [], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                repo_name="oahcom/AiMemoryBrainArchitecture",
            )
            ejected_shas = {e["commit"] for e in replay_ej}
            self.assertEqual([it["pr_number"] for it in replayed], [953, 956])
            self.assertIn(bare0, ejected_shas)
            self.assertIn(attest_bad, ejected_shas)
            self.assertNotIn(c_mid, ejected_shas)
            self.assertNotIn(c_after, ejected_shas)
            self.assertEqual(batch_state.get("cap_deferred_commits"), [])
            self.assertEqual(batch_state.get("cap_deferred_refill_rounds"), 2)
            files = _tree_files(repo, base_sha)
            self.assertIn("c_mid.txt", files)
            self.assertIn("c_after.txt", files)
            self.assertNotIn("bare0.txt", files)
            replayed_subjects = _ok(repo, "log", "--reverse", "--format=%s", f"{main_sha}..{base_sha}").splitlines()
            self.assertEqual(replayed_subjects, ["feat: clean mid (#953)", "feat: clean after (#956)"])



if __name__ == "__main__":
    unittest.main()

"""Real-git regression tests for P0 batch-30 attested-pair starvation and cross-batch supersedes."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

from scripts.ci import release_train_integration as rti
from scripts.ci._release_train_attested_replay import (
    build_tail_supersedes_provider,
    rollback_unpaired_replayed_commits,
    truncate_prepared_batch,
)
from scripts.ci._release_train_conflict_reconciliation import (
    _extract_superseded_commit_refs,
    _matches_commit_sha,
    select_conflict_reconciliation_strategy,
)
from scripts.ci.release_train_git_utils import merge_tree_conflicts, replay_verified_commits
from scripts.ci.release_train_selection_replay import _initialize_and_top_up_staging_branch


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(cwd: Path, *args: str) -> str:
    proc = _git(cwd, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(cwd: Path) -> None:
    _ok(cwd, "init", "-b", "main")
    _ok(cwd, "config", "user.name", "Test")
    _ok(cwd, "config", "user.email", "test@local")


def _commit(cwd: Path, files: Dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        p = cwd / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _ok(cwd, "add", "-A")
    _ok(cwd, "-c", "user.name=Test", "-c", "user.email=test@local", "commit", "-m", msg)
    return _ok(cwd, "rev-parse", "HEAD")


def _attestation_block(shas: List[str], reason: str = "audited") -> str:
    payload = {"version": 1, "attested_commits": shas, "reason": reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload, separators=(',', ':'))} -->"


def _verified_pr_item(sha: str, pr_number: int, *, body: str = "", supersedes: List[str] | None = None) -> Dict[str, Any]:
    review_evidence: Dict[str, Any] = {
        "verified_head_sha": sha,
        "verified_via": "ci_gate",
    }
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
            "mergedAt": "2026-12-18T00:00:00Z",
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "labels": [],
            "body": body,
        },
        "review_evidence": review_evidence,
    }


def _tree_files(repo: Path, ref: str) -> set[str]:
    return set(_ok(repo, "ls-tree", "-r", "--name-only", ref).splitlines())


class TestP0Batch30AttestedPairStarvation(unittest.TestCase):
    """P0-1: Bare commit #0 + distant attesting PR #4187 must not trigger cap_starved under max_commits=30."""

    def test_bare_commit_0_with_distant_attestor_advances_under_max_commits_30(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)

            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: bare commit at pos 0")
            mid_shas: List[str] = []
            for i in range(1, 35):
                mid_shas.append(_commit(repo, {f"f{i}.txt": f"v{i}\n"}, f"feat: pr {4000 + i} (#{4000 + i})"))
            attest_body = _attestation_block([bare0], reason="retroactive bare0 audit")
            attest_sha = _commit(
                repo,
                {"attest4187.txt": "attested\n"},
                f"chore(audit): attest bare0 (#4187)\n\n{attest_body}",
            )
            _ok(repo, "checkout", "main")

            raw_shas = [bare0, *mid_shas, attest_sha]
            bare_isolated = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            batch1_verified = [
                _verified_pr_item(mid_shas[i], 4001 + i) for i in range(29)
            ]
            attest_item = _verified_pr_item(attest_sha, 4187, body=attest_body)

            def _run_audit(shas):
                return ([attest_item] if attest_sha in shas else []), []

            batch_state: Dict[str, Any] = {}
            ejected: List[Dict[str, Any]] = []
            remaining_iso: List[Dict[str, Any]] = []
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-18", "staging/p0-batch30",
                "refs/heads/release/2026-12-18",
                cut_sha=mid_shas[28], partial_batch=True,
                raw_commit_shas=raw_shas,
                already_replayed_shas=set(),
                commit_shas=[bare0, *mid_shas[:29]],
                commit_shas_count=30,
                verified_integrated=batch1_verified,
                unverified_integrated=[bare_isolated],
                isolated_unverified=[bare_isolated],
                effective_max=30,
                isolate_unverified=True,
                ejected=ejected,
                batch_state=batch_state,
                run_audit_fn=_run_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                remaining_isolated_out=remaining_iso,
            )

            self.assertFalse(batch_state.get("cap_starved"))
            # Issue #474: (bare0, attest_sha) bills as 1 slot + 29 solo commits = 30 slots (31 commits).
            self.assertEqual(len(replayed), 31)
            self.assertEqual(replay_ej, [])
            self.assertEqual(remaining_iso, [])
            replayed_shas = [item["commit"]["sha"] for item in replayed]
            self.assertEqual(replayed_shas[0], bare0)
            self.assertEqual(replayed_shas[-1], attest_sha)
            self.assertFalse(batch_state.get("cap_deferred_commits"))
            files = _tree_files(repo, base_sha)
            self.assertIn("bare0.txt", files)
            self.assertIn("attest4187.txt", files)
            self.assertIn("f28.txt", files)
            self.assertIn("f29.txt", files)

    def test_unattested_bare_commit_0_remains_strictly_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: unattested bare")
            c1 = _commit(repo, {"f1.txt": "1\n"}, "feat: pr1 (#4001)")
            _ok(repo, "checkout", "main")

            bare_isolated = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            remaining_iso: List[Dict[str, Any]] = []
            batch_state: Dict[str, Any] = {}
            base_sha, replayed, _ = _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-18", "staging/unattested",
                "refs/heads/release/2026-12-18",
                cut_sha=c1, partial_batch=False,
                raw_commit_shas=[bare0, c1],
                already_replayed_shas=set(),
                commit_shas=[bare0, c1],
                commit_shas_count=2,
                verified_integrated=[_verified_pr_item(c1, 4001)],
                unverified_integrated=[bare_isolated],
                isolated_unverified=[bare_isolated],
                effective_max=30,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                remaining_isolated_out=remaining_iso,
            )

            self.assertEqual([item["commit"]["sha"] for item in remaining_iso], [bare0])
            self.assertEqual([item["commit"]["sha"] for item in replayed], [c1])
            self.assertNotIn("bare0.txt", _tree_files(repo, base_sha))

    def test_head_atomic_unit_exceeding_max_commits_still_triggers_cap_starved(self) -> None:
        # 31 bare commits all attested by one PR #4187 -> atomic unit size = 32 > hard_cap=30 -> fail-closed
        from unittest import mock

        items = [
            {"commit": {"sha": f"{i:040x}"}, "pr_number": None, "attested_by_pr": 4187}
            for i in range(1, 32)
        ]
        items.append({"commit": {"sha": "f" * 40}, "pr_number": 4187})
        with mock.patch.dict("os.environ", {"AIMBA_HARD_MAX_COMMITS_PER_BATCH": "30"}, clear=False):
            kept, deferred = truncate_prepared_batch(items, 30)
        self.assertEqual(kept, [])
        self.assertEqual(len(deferred), 32)

    def test_truncate_never_skips_earlier_deferred_unit_to_grab_later_unit(self) -> None:
        c0 = {"commit": {"sha": "1" * 40}, "pr_number": 100}
        ca = {"commit": {"sha": "2" * 40}, "pr_number": None, "attested_by_pr": 101, "atomic_unit_id": "unit:issue:101,102"}
        cb = {"commit": {"sha": "3" * 40}, "pr_number": 101, "atomic_unit_id": "unit:issue:101,102"}
        c3 = {"commit": {"sha": "4" * 40}, "pr_number": 102}
        kept, deferred = truncate_prepared_batch([c0, ca, cb, c3], 2)
        self.assertEqual([x["commit"]["sha"] for x in kept], ["1" * 40])
        self.assertEqual(deferred, ["2" * 40, "3" * 40, "4" * 40])

    def test_tier1_atomic_unit_does_not_swallow_interleaved_commits(self) -> None:
        items = [
            {"commit": {"sha": f"{i + 1:040x}"}, "pr_number": 5000 + i}
            for i in range(80)
        ]
        items[1]["atomic_unit_id"] = "issue:4200"
        items[79]["atomic_unit_id"] = "issue:4200"
        kept, deferred = truncate_prepared_batch(items, 30)
        kept_indices = [int(x["commit"]["sha"], 16) - 1 for x in kept]
        expected_kept = list(range(30)) + [79]
        self.assertEqual(kept_indices, expected_kept)
        self.assertEqual(len(kept), 31)
        self.assertEqual(len(deferred), 49)
        self.assertEqual(deferred[0], f"{31:040x}")
        self.assertEqual(deferred[-1], f"{79:040x}")

    def test_tier1_atomic_unit_never_splits_when_exceeding_cap(self) -> None:
        items = [
            {"commit": {"sha": "1" * 40}, "pr_number": 200},
            {"commit": {"sha": "2" * 40}, "pr_number": 201, "atomic_unit_id": "issue:4300"},
            {"commit": {"sha": "3" * 40}, "pr_number": 202, "atomic_unit_id": "issue:4300"},
            {"commit": {"sha": "4" * 40}, "pr_number": 203},
        ]
        kept, deferred = truncate_prepared_batch(items, 2)
        self.assertEqual([x["commit"]["sha"] for x in kept], ["1" * 40, "2" * 40, "3" * 40])
        self.assertEqual(deferred, ["4" * 40])

    def test_tier1_atomic_unit_preserves_chronological_order_with_multiple_units(self) -> None:
        items = [
            {"commit": {"sha": "1" * 40}, "pr_number": 300, "atomic_unit_id": "issue:4400"},
            {"commit": {"sha": "2" * 40}, "pr_number": 301, "atomic_unit_id": "issue:4401"},
            {"commit": {"sha": "3" * 40}, "pr_number": 302},
            {"commit": {"sha": "4" * 40}, "pr_number": 303, "atomic_unit_id": "issue:4401"},
            {"commit": {"sha": "5" * 40}, "pr_number": 304, "atomic_unit_id": "issue:4400"},
        ]
        kept, deferred = truncate_prepared_batch(items, 4)
        self.assertEqual(
            [x["commit"]["sha"] for x in kept],
            ["1" * 40, "2" * 40, "3" * 40, "4" * 40, "5" * 40],
        )
        self.assertEqual(deferred, [])

    def test_tail_attestor_cherry_pick_failure_atomically_rolls_back_bare_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: bare pos 0")
            c1 = _commit(repo, {"c1.txt": "1\n"}, "feat: pr1 (#4001)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: pr2 (#4002)")
            attest_body = _attestation_block([bare0], reason="audit bare0")
            attest_sha = _commit(
                repo,
                {"shared.txt": "release-conflict\n"},
                f"chore: attest bare0 (#4187)\n\n{attest_body}",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "hotfix on main")

            bare_isolated = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            attest_item = _verified_pr_item(attest_sha, 4187, body=attest_body)

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-18", "staging/rollback",
                "refs/heads/release/2026-12-18",
                cut_sha=c1, partial_batch=True,
                raw_commit_shas=[bare0, c1, c2, attest_sha],
                already_replayed_shas=set(),
                commit_shas=[bare0, c1],
                commit_shas_count=2,
                verified_integrated=[_verified_pr_item(c1, 4001)],
                unverified_integrated=[bare_isolated],
                isolated_unverified=[bare_isolated],
                effective_max=2,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=lambda shas: ([attest_item] if attest_sha in shas else [], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            # (bare0, attest_sha) rolls back atomically; independent cap-deferred c1 (#4001) refills cleanly.
            self.assertEqual([it["commit"]["sha"] for it in replayed], [c1])
            self.assertNotIn("bare0.txt", _tree_files(repo, base_sha))
            self.assertIn("c1.txt", _tree_files(repo, base_sha))
            ej_shas = {e.get("commit") for e in replay_ej}
            self.assertIn(attest_sha, ej_shas)
            self.assertIn(bare0, ej_shas)


class TestP0CrossBatchSupersedes(unittest.TestCase):
    """P0-2: Cross-batch supersedes_commits lookup and fail-closed atomic pull-in."""

    def test_cross_batch_supersedes_pulls_in_verified_tail_pr_within_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c0 = _commit(repo, {"c0.txt": "0\n"}, "feat: c0 (#5001)")
            c1 = _commit(repo, {"shared.txt": "c1-old\n", "c1_keep.txt": "keep\n"}, "feat: c1 (#5002)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: c2 (#5003)")
            c3 = _commit(repo, {"c3.txt": "3\n"}, "feat: c3 (#5004)")
            # Tail superseder c4 converges shared.txt with main so merge-tree(release, HEAD) is clean.
            c4 = _commit(repo, {"shared.txt": "main-hotfix\n", "sup.txt": "from-sup\n"}, "fix: supersede c1 (#5005)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "hotfix on main")

            batch1 = [
                _verified_pr_item(c0, 5001),
                _verified_pr_item(c1, 5002),
                _verified_pr_item(c2, 5003),
            ]
            sup_item = _verified_pr_item(c4, 5005, supersedes=[c1])

            audit_calls: List[List[str]] = []

            def _run_audit(shas):
                audit_calls.append(list(shas))
                return ([sup_item] if c4 in shas else []), []

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-18", "staging/cross-sup",
                "refs/heads/release/2026-12-18",
                cut_sha=c2, partial_batch=True,
                raw_commit_shas=[c0, c1, c2, c3, c4],
                already_replayed_shas=set(),
                commit_shas=[c0, c1, c2],
                commit_shas_count=3,
                verified_integrated=batch1,
                unverified_integrated=[],
                isolated_unverified=[],
                effective_max=3,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=_run_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            self.assertEqual(replay_ej, [])
            self.assertEqual([item["pr_number"] for item in replayed], [5001, 5002, 5005])
            self.assertEqual(len(replayed), 3)
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c2])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertTrue(batch_state.get("prefix_truncated"))
            self.assertEqual(len(audit_calls), 1)
            files = _tree_files(repo, base_sha)
            self.assertIn("c0.txt", files)
            self.assertIn("c1_keep.txt", files)
            self.assertIn("sup.txt", files)
            self.assertNotIn("c2.txt", files)
            self.assertEqual(_ok(repo, "show", f"{base_sha}:shared.txt"), "main-hotfix")

    def test_cross_batch_supersedes_fail_closed_when_tail_superseder_fails_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n", "other.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c0 = _commit(repo, {"c0.txt": "0\n"}, "feat: c0 (#5101)")
            c1 = _commit(repo, {"shared.txt": "c1-old\n", "c1_keep.txt": "keep\n"}, "feat: c1 (#5102)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: c2 (#5103)")
            # Tail superseder c3 ALSO conflicts with main on other.txt -> fails cherry-pick!
            c3 = _commit(
                repo,
                {"shared.txt": "main-hotfix\n", "other.txt": "c3-conflict\n"},
                "fix: broken superseder (#5104)",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"shared.txt": "main-hotfix\n", "other.txt": "main-other\n"},
                "hotfix on main",
            )

            batch1 = [
                _verified_pr_item(c0, 5101),
                _verified_pr_item(c1, 5102),
                _verified_pr_item(c2, 5103),
            ]
            broken_sup = _verified_pr_item(c3, 5104, supersedes=[c1])

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-18", "staging/cross-sup-fail",
                "refs/heads/release/2026-12-18",
                cut_sha=c2, partial_batch=True,
                raw_commit_shas=[c0, c1, c2, c3],
                already_replayed_shas=set(),
                commit_shas=[c0, c1, c2],
                commit_shas_count=3,
                verified_integrated=batch1,
                unverified_integrated=[],
                isolated_unverified=[],
                effective_max=3,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=lambda shas: ([broken_sup] if c3 in shas else [], []),
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            # Fail-Closed: c1 must be ejected as supersedes_commit_not_replayed and its hunks rolled back!
            self.assertEqual([item["pr_number"] for item in replayed], [5101, 5103])
            self.assertTrue(
                any(
                    e.get("commit") == c1 and e.get("reason") == "supersedes_commit_not_replayed"
                    for e in replay_ej
                ),
                f"expected supersedes_commit_not_replayed for c1, got {replay_ej}",
            )
            files = _tree_files(repo, base_sha)
            self.assertNotIn("c1_keep.txt", files)
            self.assertIn("c0.txt", files)
            self.assertIn("c2.txt", files)

    def test_cross_batch_supersedes_rejects_unverified_forged_and_earlier_claims(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"f.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            earlier = _commit(repo, {"e.txt": "e\n"}, "earlier (#6001)")
            target = _commit(repo, {"f.txt": "target\n"}, "target (#6002)")
            forged_body = _commit(repo, {"b1.txt": "1\n"}, "forged body (#6003)")
            bad_ev = _commit(repo, {"b2.txt": "2\n"}, "bad evidence (#6004)")
            retro = _commit(repo, {"b3.txt": "3\n"}, "retro (#6005)")
            _ok(repo, "checkout", "main")
            run_git = lambda args: _git(repo, *args)

            # 1. Forged PR body without matching verified_pr_body_sha256
            item_forged_body = {
                "commit": {"sha": forged_body},
                "pr_number": 6003,
                "pr_meta": {
                    "number": 6003,
                    "headRefOid": forged_body,
                    "mergeCommit": {"oid": forged_body},
                    "body": f"Supersedes-Commit: {target}",
                },
                "review_evidence": {
                    "verified_head_sha": forged_body,
                    "verified_via": "ci_gate",
                    "verified_pr_body_sha256": "0" * 64,
                },
            }
            # 2. Evidence head SHA mismatch
            item_bad_ev = {
                "commit": {"sha": bad_ev},
                "pr_number": 6004,
                "pr_meta": {"number": 6004, "headRefOid": bad_ev, "mergeCommit": {"oid": bad_ev}},
                "review_evidence": {
                    "verified_head_sha": "a" * 40,
                    "verified_via": "ci_gate",
                    "supersedes_commits": [target],
                },
            }
            # 3. Retroactively attested commit cannot supersede
            item_retro = {
                **_verified_pr_item(retro, 6005, supersedes=[target]),
                "attested_by_pr": 9999,
            }
            # 4. Self-superseding commit
            item_self = _verified_pr_item(target, 6002, supersedes=[target])
            # 5. Earlier commit claiming to supersede later target
            item_earlier = _verified_pr_item(earlier, 6001, supersedes=[target])

            # Direct strategy check rejects forged/bad/retro/self
            pulled: List[Any] = []
            credit: Dict[str, str] = {}
            strategy = select_conflict_reconciliation_strategy(
                target,
                {"f.txt"},
                [],
                "refs/heads/release/2026-12-18",
                run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                supersedes_credit_out=credit,
                external_later_items_fn=lambda _sha: [
                    item_forged_body, item_bad_ev, item_retro, item_self,
                ],
                pulled_superseder_out=pulled,
            )
            self.assertIsNone(strategy)
            self.assertEqual(pulled, [])
            self.assertEqual(credit, {})

            # Provider strictly filters out earlier commits in raw_commit_shas
            provider = build_tail_supersedes_provider(
                [earlier, target, forged_body],
                set(),
                [_verified_pr_item(target, 6002)],
                lambda shas: ([item_earlier], []),
            )
            self.assertEqual(provider(target), [])
            # Unknown SHA also fails closed
            self.assertEqual(provider("9" * 40), [])

    def test_combined_bare_commit_attestor_and_cross_batch_supersedes_in_same_batch(self) -> None:
        """Both P0 fixes together: bare0+#4187 atomic pair + c1+#4200 cross-batch supersedes in max_commits=4."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: bare pos 0")
            c1 = _commit(repo, {"shared.txt": "c1-old\n", "c1_keep.txt": "keep\n"}, "feat: c1 (#7001)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: c2 (#7002)")
            c3 = _commit(repo, {"c3.txt": "3\n"}, "feat: c3 (#7003)")
            attest_body = _attestation_block([bare0], reason="audit bare0")
            attest_sha = _commit(
                repo, {"attest4187.txt": "att\n"}, f"chore: attest bare0 (#4187)\n\n{attest_body}",
            )
            sup_sha = _commit(
                repo,
                {"shared.txt": "main-hotfix\n", "sup4200.txt": "sup\n"},
                "fix: supersede c1 (#4200)",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "hotfix on main")

            bare_isolated = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            attest_item = _verified_pr_item(attest_sha, 4187, body=attest_body)
            sup_item = _verified_pr_item(sup_sha, 4200, supersedes=[c1])

            audit_calls: List[List[str]] = []

            def _run_audit(shas):
                audit_calls.append(list(shas))
                out = []
                if attest_sha in shas:
                    out.append(attest_item)
                if sup_sha in shas:
                    out.append(sup_item)
                return out, []

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-18", "staging/combined",
                "refs/heads/release/2026-12-18",
                cut_sha=c3, partial_batch=True,
                raw_commit_shas=[bare0, c1, c2, c3, attest_sha, sup_sha],
                already_replayed_shas=set(),
                commit_shas=[bare0, c1, c2, c3],
                commit_shas_count=4,
                verified_integrated=[
                    _verified_pr_item(c1, 7001),
                    _verified_pr_item(c2, 7002),
                    _verified_pr_item(c3, 7003),
                ],
                unverified_integrated=[bare_isolated],
                isolated_unverified=[bare_isolated],
                effective_max=4,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=_run_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            self.assertFalse(batch_state.get("cap_starved"))
            self.assertEqual(replay_ej, [])
            # Local attestor prefilter audits only attest_sha up front, then supersedes lazily audits sup_sha (0 duplicate SHAs).
            all_audited = [sha for call in audit_calls for sha in call]
            self.assertEqual(len(all_audited), len(set(all_audited)))
            self.assertEqual(set(all_audited), {attest_sha, sup_sha})
            replayed_shas = [item["commit"]["sha"] for item in replayed]
            # Issue #474: (bare0, attest_sha) bills as 1 slot -> c2 also fits in max=4; c3 deferred on replay_max=5.
            self.assertEqual(replayed_shas, [bare0, c1, c2, attest_sha, sup_sha])
            self.assertEqual(set(batch_state.get("cap_deferred_commits") or []), {c3})
            files = _tree_files(repo, base_sha)
            for kept_file in ("bare0.txt", "c1_keep.txt", "c2.txt", "attest4187.txt", "sup4200.txt"):
                self.assertIn(kept_file, files)
            for deferred_file in ("c3.txt",):
                self.assertNotIn(deferred_file, files)

    def test_interleaved_external_superseders_preserve_raw_commit_topological_order(self) -> None:
        """P1-1: Multiple external superseders pulled out of order must replay in raw_commit_shas order."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(
                repo,
                {"a.txt": "base\n", "b.txt": "base\n", "seq.txt": "v0\n"},
                "base",
            )
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: bare pos 0")
            c1 = _commit(repo, {"a.txt": "c1-old\n", "c1_keep.txt": "1\n"}, "feat: c1 (#8001)")
            c2 = _commit(repo, {"b.txt": "c2-old\n", "c2_keep.txt": "2\n"}, "feat: c2 (#8002)")
            c3 = _commit(repo, {"c3.txt": "3\n"}, "feat: c3 (#8003)")
            # c4 (pos 4) supersedes c2 (pos 2) and writes seq.txt=v1; c5 (pos 5) supersedes c1 (pos 1)
            # and depends on seq.txt=v1 -> v2; attest_last (pos 6) depends on seq.txt=v2 -> v3.
            # Replaying [c5, c4] or placing c4/c5 after attest_last would both invert order and conflict.
            c4 = _commit(
                repo,
                {"b.txt": "main-b\n", "seq.txt": "v1-from-c4\n"},
                "fix: supersede c2 (#8004)",
            )
            c5 = _commit(
                repo,
                {"a.txt": "main-a\n", "seq.txt": "v2-from-c5\n"},
                "fix: supersede c1 (#8005)",
            )
            attest_body = _attestation_block([bare0], reason="audit bare0")
            attest_last = _commit(
                repo,
                {"seq.txt": "v3-from-attest\n", "attest8006.txt": "ok\n"},
                f"chore: attest bare0 (#8006)\n\n{attest_body}",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"a.txt": "main-a\n", "b.txt": "main-b\n"}, "hotfix on main")

            bare_isolated = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            c4_item = _verified_pr_item(c4, 8004, supersedes=[c2])
            c5_item = _verified_pr_item(c5, 8005, supersedes=[c1])
            attest_item = _verified_pr_item(attest_last, 8006, body=attest_body)

            def _run_audit(shas):
                out = []
                for sha, item in ((c4, c4_item), (c5, c5_item), (attest_last, attest_item)):
                    if sha in shas:
                        out.append(item)
                return out, []

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-18", "staging/p1-topo",
                "refs/heads/release/2026-12-18",
                cut_sha=c3, partial_batch=True,
                raw_commit_shas=[bare0, c1, c2, c3, c4, c5, attest_last],
                already_replayed_shas=set(),
                commit_shas=[bare0, c1, c2, c3],
                commit_shas_count=4,
                verified_integrated=[
                    _verified_pr_item(c1, 8001),
                    _verified_pr_item(c2, 8002),
                    _verified_pr_item(c3, 8003),
                ],
                unverified_integrated=[bare_isolated],
                isolated_unverified=[bare_isolated],
                effective_max=6,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=_run_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            self.assertEqual(replay_ej, [])
            self.assertEqual(
                [item["commit"]["sha"] for item in replayed],
                [bare0, c1, c2, c4, c5, attest_last],
            )
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c3])
            self.assertEqual(_ok(repo, "show", f"{base_sha}:seq.txt"), "v3-from-attest")
            self.assertNotIn("c3.txt", _tree_files(repo, base_sha))

    def test_rollback_with_surviving_commits_preserves_cap_deferred_and_blocks_top_up(self) -> None:
        """P1-2(a): Partial rollback replay must not wipe replay_cap_deferred or trigger _top_up_replayed_slots."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n", "att_conflict.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: bare pos 0")
            c1 = _commit(repo, {"shared.txt": "c1-old\n", "c1_keep.txt": "1\n"}, "feat: c1 (#8101)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: c2 (#8102)")
            attest_body = _attestation_block([bare0], reason="audit bare0")
            attest_bad = _commit(
                repo,
                {"att_conflict.txt": "release-conflict\n"},
                f"chore: conflicting attestor (#8103)\n\n{attest_body}",
            )
            sup_c4 = _commit(
                repo,
                {"shared.txt": "main-shared\n", "sup.txt": "4\n"},
                "fix: supersede c1 (#8104)",
            )
            c5_later = _commit(repo, {"c5.txt": "5\n"}, "feat: later tail commit (#8105)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"shared.txt": "main-shared\n", "att_conflict.txt": "main-conflict\n"},
                "hotfix on main",
            )

            bare_isolated = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "pr_meta": None,
                "confirmed_bare_commit": True,
                "reason": "bare_commit_no_pr",
            }
            attest_item = _verified_pr_item(attest_bad, 8103, body=attest_body)
            sup_item = _verified_pr_item(sup_c4, 8104, supersedes=[c1])
            c5_item = _verified_pr_item(c5_later, 8105)

            def _run_audit(shas):
                out = []
                for sha, item in ((attest_bad, attest_item), (sup_c4, sup_item), (c5_later, c5_item)):
                    if sha in shas:
                        out.append(item)
                return out, []

            batch_state: Dict[str, Any] = {}
            base_sha, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-18", "staging/p1-2a",
                "refs/heads/release/2026-12-18",
                cut_sha=attest_bad, partial_batch=True,
                raw_commit_shas=[bare0, c1, c2, attest_bad, sup_c4, c5_later],
                already_replayed_shas=set(),
                commit_shas=[bare0, c1, c2, attest_bad],
                commit_shas_count=4,
                verified_integrated=[
                    _verified_pr_item(c1, 8101),
                    _verified_pr_item(c2, 8102),
                    attest_item,
                ],
                unverified_integrated=[bare_isolated],
                isolated_unverified=[bare_isolated],
                effective_max=4,
                isolate_unverified=True,
                ejected=[],
                batch_state=batch_state,
                run_audit_fn=_run_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )

            # bare0 + attest_bad rolled back atomically; c1 + sup_c4 survive; c2 remains cap-deferred;
            # c5_later MUST NOT be pulled in by _top_up_replayed_slots() past deferred c2.
            self.assertEqual([item["commit"]["sha"] for item in replayed], [c1, sup_c4])
            ej_shas = {e.get("commit") for e in replay_ej}
            self.assertIn(attest_bad, ej_shas)
            self.assertIn(bare0, ej_shas)
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c2])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertTrue(batch_state.get("prefix_truncated"))
            files = _tree_files(repo, base_sha)
            self.assertIn("c1_keep.txt", files)
            self.assertIn("sup.txt", files)
            self.assertNotIn("bare0.txt", files)
            self.assertNotIn("c2.txt", files)
            self.assertNotIn("c5.txt", files)

    def test_full_atomic_rollback_clears_stale_replay_cap_deferred(self) -> None:
        """P1-2(b): Full rollback to main_sha with empty replayed must clear stale replay_cap_deferred."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"att_conflict.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            bare0 = _commit(repo, {"bare0.txt": "bare0\n"}, "chore: bare pos 0")
            c1 = _commit(repo, {"c1.txt": "1\n"}, "feat: c1 (#8201)")
            attest_body = _attestation_block([bare0], reason="audit bare0")
            attest_bad = _commit(
                repo,
                {"att_conflict.txt": "release-conflict\n"},
                f"chore: conflicting attestor (#8202)\n\n{attest_body}",
            )
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"att_conflict.txt": "main-conflict\n"}, "hotfix on main")

            run_git = lambda args: _git(repo, *args)
            bare_item = {
                "commit": {"sha": bare0},
                "pr_number": None,
                "attested_by_pr": 8202,
            }
            c1_item = _verified_pr_item(c1, 8201)
            attest_item = _verified_pr_item(attest_bad, 8202, body=attest_body)

            replay_cap_deferred: List[str] = []
            init_kwargs: Dict[str, Any] = {
                "has_unverified": True,
                "convergence_ref": "refs/heads/release/2026-12-18",
                "max_replayed": 2,
                "cap_deferred_out": replay_cap_deferred,
            }
            base_sha, replayed, replay_ej = rti.initialize_staging_branch(
                "staging/p1-2b", main_sha, [bare_item, c1_item, attest_item], run_git, **init_kwargs,
            )
            # Pass 1 deferred c1 because bare0 + required attest_bad hit max_replayed=2.
            self.assertEqual(replay_cap_deferred, [c1])
            self.assertEqual([it["commit"]["sha"] for it in replayed], [bare0])

            rolled_base, rolled_replayed, rolled_ej = rollback_unpaired_replayed_commits(
                "staging/p1-2b", main_sha, base_sha, replayed, replay_ej,
                rti.initialize_staging_branch, run_git, init_kwargs,
            )
            self.assertEqual(rolled_base, main_sha)
            self.assertEqual(rolled_replayed, [])
            self.assertEqual(replay_cap_deferred, [])
            ej_shas = {e.get("commit") for e in rolled_ej}
            self.assertIn(bare0, ej_shas)
            self.assertIn(attest_bad, ej_shas)


if __name__ == "__main__":
    unittest.main()

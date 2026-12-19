"""Regression tests: excluded/empty-replayed commits must never consume max_commits promotion slots."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import _release_train_integration_sync as rtis
import release_train_selection_replay as rtsr


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


class _FakeGH:
    def _run(self, cmd: Sequence[str], cwd: str | None = None) -> str:
        proc = subprocess.run(
            list(cmd),
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout


def _init_repo(root: Path) -> Tuple[Path, str]:
    _git(root, "init", "-b", "main")
    _git(root, "config", "user.name", "tester")
    _git(root, "config", "user.email", "tester@example.com")
    (root / "base.txt").write_text("base\n", encoding="utf-8")
    _git(root, "add", "base.txt")
    _git(root, "commit", "-m", "chore: init")
    main_sha = _git(root, "rev-parse", "HEAD")
    return root, main_sha


class TestSlotBudgetExclusions(unittest.TestCase):
    def test_prefix_with_over_30_excluded_commits_still_fills_30_promotable_slots(self) -> None:
        """Over 30 excluded commits (release-ejected, triage, bare #0) must not consume the 30-slot cap."""
        with tempfile.TemporaryDirectory(prefix="art-slot-30-") as td:
            work, main_sha = _init_repo(Path(td))
            _git(work, "checkout", "-b", "release/2026-12-19")

            # 12 skipped (e.g. release-ejected / needs-owner-triage), 12 bare unverified (#0),
            # 11 blocked_attestor -> 35 excluded commits in prefix, followed by 32 valid PRs.
            shas: List[str] = []
            for idx in range(1, 68):
                (work / f"f{idx:03d}.txt").write_text(f"val-{idx}\n", encoding="utf-8")
                _git(work, "add", f"f{idx:03d}.txt")
                if 13 <= idx <= 24:
                    msg = f"chore(ci): bare commit {idx}"
                else:
                    msg = f"feat: pr commit {idx} (#{1000 + idx})"
                _git(work, "commit", "-m", msg)
                shas.append(_git(work, "rev-parse", "HEAD"))

            skipped_set = set(shas[:12])
            bare_set = set(shas[12:24])
            blocked_att_set = set(shas[24:35])
            valid_shas = shas[35:]  # 32 valid commits

            def run_audit(
                batch: Sequence[str], *, tail_shas: Sequence[str] = ()
            ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                _ = tail_shas
                verified: List[Dict[str, Any]] = []
                unverified: List[Dict[str, Any]] = []
                for sha in batch:
                    idx = shas.index(sha) + 1
                    if sha in skipped_set:
                        # Excluded by release-ejected / triage filter (skipped in audit)
                        continue
                    if sha in bare_set:
                        unverified.append({
                            "commit": {"sha": sha},
                            "pr_number": None,
                            "confirmed_bare_commit": True,
                            "reason": "commit subject has no (#PR) reference",
                        })
                    elif sha in blocked_att_set:
                        unverified.append({
                            "commit": {"sha": sha},
                            "pr_number": 1000 + idx,
                            "blocked_attestor": True,
                            "reason": "blocked_attestor:needs-owner-triage",
                        })
                    else:
                        verified.append({
                            "commit": {"sha": sha},
                            "pr_number": 1000 + idx,
                            "pr_meta": {
                                "number": 1000 + idx,
                                "title": f"feat: pr commit {idx}",
                                "headRefOid": sha,
                                "mergeCommit": {"oid": sha},
                                "createdAt": "2026-12-19T00:00:00Z",
                                "labels": [],
                                "statusCheckRollup": [],
                                "comments": [],
                                "body": "",
                                "closingIssuesReferences": [],
                            },
                        })
                return verified, unverified

            gh = _FakeGH()
            batch_state: Dict[str, Any] = {}
            selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                gh,
                str(work),
                main_sha,
                shas,
                set(),
                effective_max=30,
                bridge_expanded=False,
                isolate_unverified=True,
                get_subject=lambda s: _git(work, "show", "-s", "--format=%s", s),
                get_pr_meta=lambda n: {},
                resolve_pr_num=lambda s: None if s in bare_set else 1000 + shas.index(s) + 1,
                is_bridge=lambda _s: False,
                batch_state=batch_state,
                run_audit_fn=run_audit,
            )

            self.assertEqual(len(verified), 30)
            self.assertEqual([v["commit"]["sha"] for v in verified], valid_shas[:30])
            self.assertEqual(len(unverified), 23)  # 12 bare + 11 blocked_attestor
            self.assertEqual(len(selected), 65)  # 35 excluded + 30 valid
            self.assertTrue(partial)
            self.assertEqual(cut_sha, valid_shas[29])

    def test_over_3x_unverified_prefix_no_longer_truncated_by_3x_cap(self) -> None:
        """Pure unverified prefix longer than effective_max * 3 must still scan to fill effective_max."""
        with tempfile.TemporaryDirectory(prefix="art-slot-3x-") as td:
            work, main_sha = _init_repo(Path(td))
            _git(work, "checkout", "-b", "release/2026-12-19")
            shas: List[str] = []
            for idx in range(1, 13):  # 9 unverified (> 2*3=6) + 3 valid
                (work / f"g{idx}.txt").write_text(f"{idx}\n", encoding="utf-8")
                _git(work, "add", f"g{idx}.txt")
                _git(work, "commit", "-m", f"feat: g{idx} (#{200 + idx})")
                shas.append(_git(work, "rev-parse", "HEAD"))

            bad = set(shas[:9])

            def run_audit(
                batch: Sequence[str], *, tail_shas: Sequence[str] = ()
            ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                _ = tail_shas
                v = [{"commit": {"sha": s}, "pr_number": 200 + shas.index(s) + 1} for s in batch if s not in bad]
                u = [{"commit": {"sha": s}, "pr_number": 200 + shas.index(s) + 1, "reason": "evidence"} for s in batch if s in bad]
                return v, u

            batch_state: Dict[str, Any] = {}
            selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                _FakeGH(),
                str(work),
                main_sha,
                shas,
                set(),
                effective_max=2,
                bridge_expanded=False,
                isolate_unverified=True,
                get_subject=lambda s: _git(work, "show", "-s", "--format=%s", s),
                get_pr_meta=lambda n: {},
                resolve_pr_num=lambda s: 200 + shas.index(s) + 1,
                is_bridge=lambda _s: False,
                batch_state=batch_state,
                run_audit_fn=run_audit,
            )
            self.assertEqual([v["commit"]["sha"] for v in verified], shas[9:11])
            self.assertEqual(len(unverified), 9)
            self.assertEqual(selected, shas[:11])
            self.assertTrue(partial)
            self.assertEqual(cut_sha, shas[10])

    def test_replay_skipped_empty_triggers_top_up_even_with_zero_replay_ejections(self) -> None:
        """When replay skips an already-equivalent commit (replay_ejections==[]), top-up must fill remaining slots."""
        with tempfile.TemporaryDirectory(prefix="art-slot-empty-replay-") as td:
            work, _ = _init_repo(Path(td))
            # Create release branch before main gets an equivalent hotfix commit
            _git(work, "checkout", "-b", "release/2026-12-19")
            # Commit 1 on release: bare unverified commit (will be isolated)
            (work / "bare.txt").write_text("bare\n", encoding="utf-8")
            _git(work, "add", "bare.txt")
            _git(work, "commit", "-m", "chore: bare unassociated")
            c_bare = _git(work, "rev-parse", "HEAD")

            # Commit 2 on release: identical change to a hotfix on main -> replay_skipped_empty!
            (work / "hotfix.txt").write_text("same-content\n", encoding="utf-8")
            _git(work, "add", "hotfix.txt")
            _git(work, "commit", "-m", "fix: hotfix equivalent (#301)")
            c_empty = _git(work, "rev-parse", "HEAD")

            # Commits 3..5 on release: real promotable PRs after c_empty
            real_shas: List[str] = []
            for idx, pr_num in enumerate((302, 303, 304), start=1):
                (work / f"real_{idx}.txt").write_text(f"real-{idx}\n", encoding="utf-8")
                _git(work, "add", f"real_{idx}.txt")
                _git(work, "commit", "-m", f"feat: real {idx} (#{pr_num})")
                real_shas.append(_git(work, "rev-parse", "HEAD"))

            rel_tip = _git(work, "rev-parse", "HEAD")
            _git(work, "update-ref", "refs/remotes/origin/release/2026-12-19", rel_tip)

            # Advance main with the exact same hotfix.txt change so cherry-picking c_empty is empty
            _git(work, "checkout", "main")
            (work / "hotfix.txt").write_text("same-content\n", encoding="utf-8")
            _git(work, "add", "hotfix.txt")
            _git(work, "commit", "-m", "fix: hotfix landed on main")
            main_sha = _git(work, "rev-parse", "HEAD")

            raw_shas = [c_bare, c_empty, *real_shas]
            pr_by_sha = {c_empty: 301, real_shas[0]: 302, real_shas[1]: 303, real_shas[2]: 304}

            def _mk_verified(sha: str) -> Dict[str, Any]:
                pr_num = pr_by_sha[sha]
                return {
                    "commit": {"sha": sha},
                    "pr_number": pr_num,
                    "pr_meta": {
                        "number": pr_num,
                        "title": f"PR #{pr_num}",
                        "headRefOid": sha,
                        "mergeCommit": {"oid": sha},
                        "createdAt": "2026-12-19T00:00:00Z",
                        "labels": [],
                        "statusCheckRollup": [],
                        "comments": [],
                        "body": "",
                        "closingIssuesReferences": [],
                    },
                }

            def run_audit(
                batch: Sequence[str], *, tail_shas: Sequence[str] = ()
            ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                _ = tail_shas
                v = [_mk_verified(s) for s in batch if s in pr_by_sha]
                u = [
                    {
                        "commit": {"sha": s},
                        "pr_number": None,
                        "confirmed_bare_commit": True,
                        "reason": "commit subject has no (#PR) reference",
                    }
                    for s in batch
                    if s == c_bare
                ]
                return v, u

            # Simulate initial prefix ending at c_empty (effective_max=2, 1 bare isolated + 1 verified c_empty)
            # where c_empty replays as skipped_empty -> replay_ejections == []!
            ejected: List[Dict[str, Any]] = []
            batch_state: Dict[str, Any] = {"partial_batch": True, "selected_commits": 2}
            isolated = [{
                "commit": {"sha": c_bare},
                "pr_number": None,
                "confirmed_bare_commit": True,
                "reason": "commit subject has no (#PR) reference",
            }]
            base_sha, replayed, replay_ejections = rtsr._initialize_and_top_up_staging_branch(
                _FakeGH(),
                str(work),
                main_sha,
                "release/2026-12-19",
                "release-staging",
                "refs/remotes/origin/release/2026-12-19",
                cut_sha=None,
                partial_batch=True,
                raw_commit_shas=raw_shas,
                already_replayed_shas=set(),
                commit_shas=[c_bare, c_empty],
                commit_shas_count=2,
                verified_integrated=[_mk_verified(c_empty)],
                unverified_integrated=isolated,
                isolated_unverified=isolated,
                effective_max=2,
                isolate_unverified=True,
                ejected=ejected,
                batch_state=batch_state,
                run_audit_fn=run_audit,
                initialize_staging_branch_fn=rtis.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                is_bridge=lambda _s: False,
                resolve_pr_num=lambda s: pr_by_sha.get(s),
            )

            self.assertEqual(replay_ejections, [])
            self.assertNotEqual(base_sha, main_sha)
            self.assertEqual([r["pr_number"] for r in replayed], [302, 303])
            self.assertEqual(batch_state["selected_commits"], 2)
            self.assertTrue(batch_state["partial_batch"])

    def test_fewer_than_effective_max_valid_commits_terminates_cleanly(self) -> None:
        """When pending has fewer than effective_max (30) valid commits total, scan and top-up terminate cleanly."""
        with tempfile.TemporaryDirectory(prefix="art-slot-under-cap-") as td:
            work, _ = _init_repo(Path(td))
            _git(work, "checkout", "-b", "release/2026-12-19")

            # 10 excluded bare commits + 1 empty-replay commit + 3 valid commits (total valid=3 < 30)
            bare_shas: List[str] = []
            for idx in range(1, 11):
                (work / f"b{idx}.txt").write_text(f"b{idx}\n", encoding="utf-8")
                _git(work, "add", f"b{idx}.txt")
                _git(work, "commit", "-m", f"chore: bare {idx}")
                bare_shas.append(_git(work, "rev-parse", "HEAD"))

            (work / "dup.txt").write_text("dup\n", encoding="utf-8")
            _git(work, "add", "dup.txt")
            _git(work, "commit", "-m", "fix: dup (#400)")
            c_dup = _git(work, "rev-parse", "HEAD")

            valid_shas: List[str] = []
            for idx, pr_num in enumerate((401, 402, 403), start=1):
                (work / f"v{idx}.txt").write_text(f"v{idx}\n", encoding="utf-8")
                _git(work, "add", f"v{idx}.txt")
                _git(work, "commit", "-m", f"feat: valid {idx} (#{pr_num})")
                valid_shas.append(_git(work, "rev-parse", "HEAD"))

            rel_tip = _git(work, "rev-parse", "HEAD")
            _git(work, "update-ref", "refs/remotes/origin/release/2026-12-19", rel_tip)

            _git(work, "checkout", "main")
            (work / "dup.txt").write_text("dup\n", encoding="utf-8")
            _git(work, "add", "dup.txt")
            _git(work, "commit", "-m", "fix: dup already on main")
            main_sha = _git(work, "rev-parse", "HEAD")

            raw_shas = [*bare_shas, c_dup, *valid_shas]
            pr_by_sha = {c_dup: 400, valid_shas[0]: 401, valid_shas[1]: 402, valid_shas[2]: 403}

            def run_audit(
                batch: Sequence[str], *, tail_shas: Sequence[str] = ()
            ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                _ = tail_shas
                v = [
                    {
                        "commit": {"sha": s},
                        "pr_number": pr_by_sha[s],
                        "pr_meta": {"number": pr_by_sha[s], "headRefOid": s, "mergeCommit": {"oid": s}},
                    }
                    for s in batch
                    if s in pr_by_sha
                ]
                u = [
                    {
                        "commit": {"sha": s},
                        "pr_number": None,
                        "confirmed_bare_commit": True,
                        "reason": "commit subject has no (#PR) reference",
                    }
                    for s in batch
                    if s not in pr_by_sha
                ]
                return v, u

            batch_state: Dict[str, Any] = {}
            selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                _FakeGH(),
                str(work),
                main_sha,
                raw_shas,
                set(),
                effective_max=30,
                bridge_expanded=False,
                isolate_unverified=True,
                get_subject=lambda s: _git(work, "show", "-s", "--format=%s", s),
                get_pr_meta=lambda n: {},
                resolve_pr_num=lambda s: pr_by_sha.get(s),
                is_bridge=lambda _s: False,
                batch_state=batch_state,
                run_audit_fn=run_audit,
            )
            self.assertEqual(selected, raw_shas)
            self.assertFalse(partial)
            self.assertIsNone(cut_sha)
            self.assertEqual([v["pr_number"] for v in verified], [400, 401, 402, 403])
            self.assertEqual(len(unverified), 10)

            ejected: List[Dict[str, Any]] = []
            base_sha, replayed, replay_ejections = rtsr._initialize_and_top_up_staging_branch(
                _FakeGH(),
                str(work),
                main_sha,
                "release/2026-12-19",
                "release-staging",
                "refs/remotes/origin/release/2026-12-19",
                cut_sha=cut_sha,
                partial_batch=partial,
                raw_commit_shas=raw_shas,
                already_replayed_shas=set(),
                commit_shas=selected,
                commit_shas_count=len(selected),
                verified_integrated=verified,
                unverified_integrated=unverified,
                isolated_unverified=unverified,
                effective_max=30,
                isolate_unverified=True,
                ejected=ejected,
                batch_state=batch_state,
                run_audit_fn=run_audit,
                initialize_staging_branch_fn=rtis.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                is_bridge=lambda _s: False,
                resolve_pr_num=lambda s: pr_by_sha.get(s),
            )
            self.assertEqual(replay_ejections, [])
            self.assertNotEqual(base_sha, main_sha)
            self.assertEqual([r["pr_number"] for r in replayed], [401, 402, 403])


    def test_non_isolated_scan_breaks_immediately_on_real_unverified_commit(self) -> None:
        """With isolate_unverified=False, hitting a real unverified commit in a later window must break early."""
        with tempfile.TemporaryDirectory(prefix="art-slot-early-stop-") as td:
            work, main_sha = _init_repo(Path(td))
            _git(work, "checkout", "-b", "release/2026-12-19")
            shas: List[str] = []
            for idx in range(1, 9):
                (work / f"e{idx}.txt").write_text(f"{idx}\n", encoding="utf-8")
                _git(work, "add", f"e{idx}.txt")
                _git(work, "commit", "-m", f"feat: e{idx} (#{500 + idx})")
                shas.append(_git(work, "rev-parse", "HEAD"))

            # Window 1 (shas[0:2]): all excluded (blocked_attestor + structural_skip).
            # Window 2 (shas[2:4]): excluded + real unverified commit -> must break immediately.
            # Tail (shas[4:8]): valid commits that must NOT be scanned after early-stop.
            excluded_blocked = {shas[0], shas[2]}
            excluded_structural = {shas[1]}
            real_unverified = {shas[3]}
            audited_batches: List[List[str]] = []

            def run_audit(
                batch: Sequence[str], *, tail_shas: Sequence[str] = ()
            ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                _ = tail_shas
                audited_batches.append(list(batch))
                v: List[Dict[str, Any]] = []
                u: List[Dict[str, Any]] = []
                for s in batch:
                    pr_num = 500 + shas.index(s) + 1
                    if s in excluded_blocked:
                        u.append({"commit": {"sha": s}, "pr_number": pr_num, "blocked_attestor": True, "reason": "blocked_attestor"})
                    elif s in excluded_structural:
                        u.append({"commit": {"sha": s}, "pr_number": pr_num, "structural_skip": True, "reason": "structural_skip"})
                    elif s in real_unverified:
                        u.append({"commit": {"sha": s}, "pr_number": pr_num, "reason": "evidence: missing review"})
                    else:
                        v.append({"commit": {"sha": s}, "pr_number": pr_num})
                return v, u

            batch_state: Dict[str, Any] = {}
            selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                _FakeGH(),
                str(work),
                main_sha,
                shas,
                set(),
                effective_max=2,
                bridge_expanded=False,
                isolate_unverified=False,
                get_subject=lambda s: _git(work, "show", "-s", "--format=%s", s),
                get_pr_meta=lambda n: {},
                resolve_pr_num=lambda s: 500 + shas.index(s) + 1,
                is_bridge=lambda _s: False,
                batch_state=batch_state,
                run_audit_fn=run_audit,
            )

            self.assertEqual(len(audited_batches), 2)
            self.assertEqual(audited_batches, [shas[:2], shas[:4]])
            self.assertEqual(selected, shas[:4])
            self.assertTrue(partial)
            self.assertEqual(cut_sha, shas[3])
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 4)
            for tail_sha in shas[4:]:
                self.assertTrue(all(tail_sha not in b for b in audited_batches))

    def test_non_isolated_scan_breaks_on_real_unverified_after_skipped_in_audit(self) -> None:
        """With isolate_unverified=False, an earlier skipped_in_audit commit must not suppress early-stop."""
        with tempfile.TemporaryDirectory(prefix="art-slot-mixed-skip-") as td:
            work, main_sha = _init_repo(Path(td))
            _git(work, "checkout", "-b", "release/2026-12-19")
            shas: List[str] = []
            for idx in range(1, 9):
                (work / f"m{idx}.txt").write_text(f"{idx}\n", encoding="utf-8")
                _git(work, "add", f"m{idx}.txt")
                _git(work, "commit", "-m", f"feat: m{idx} (#{600 + idx})")
                shas.append(_git(work, "rev-parse", "HEAD"))

            # Window 1 (shas[0:2]): shas[0] skipped in audit, shas[1] blocked_attestor.
            # Window 2 (shas[2:4]): shas[2] valid, shas[3] real unverified -> MUST break immediately.
            # Tail (shas[4:8]): must NOT be scanned after early-stop.
            skipped = {shas[0]}
            blocked = {shas[1]}
            real_unverified = {shas[3]}
            audited_batches: List[List[str]] = []

            def run_audit(
                batch: Sequence[str], *, tail_shas: Sequence[str] = ()
            ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                _ = tail_shas
                audited_batches.append(list(batch))
                v: List[Dict[str, Any]] = []
                u: List[Dict[str, Any]] = []
                for s in batch:
                    pr_num = 600 + shas.index(s) + 1
                    if s in skipped:
                        continue
                    if s in blocked:
                        u.append({"commit": {"sha": s}, "pr_number": pr_num, "blocked_attestor": True, "reason": "blocked_attestor"})
                    elif s in real_unverified:
                        u.append({"commit": {"sha": s}, "pr_number": pr_num, "reason": "evidence: missing review"})
                    else:
                        v.append({"commit": {"sha": s}, "pr_number": pr_num})
                return v, u

            batch_state: Dict[str, Any] = {}
            selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                _FakeGH(),
                str(work),
                main_sha,
                shas,
                set(),
                effective_max=2,
                bridge_expanded=False,
                isolate_unverified=False,
                get_subject=lambda s: _git(work, "show", "-s", "--format=%s", s),
                get_pr_meta=lambda n: {},
                resolve_pr_num=lambda s: 600 + shas.index(s) + 1,
                is_bridge=lambda _s: False,
                batch_state=batch_state,
                run_audit_fn=run_audit,
            )

            self.assertEqual(audited_batches, [shas[:2], shas[:4]])
            self.assertEqual(selected, shas[:4])
            self.assertTrue(partial)
            self.assertEqual(cut_sha, shas[3])
            self.assertEqual([v["commit"]["sha"] for v in verified], [shas[2]])
            self.assertEqual(len(unverified), 2)
            for tail_sha in shas[4:]:
                self.assertTrue(all(tail_sha not in b for b in audited_batches))

    def test_scan_bounded_by_safety_cap_on_large_excluded_prefix(self) -> None:
        """RELEASE_TRAIN_MAX_ISOLATION_SCAN bounds large excluded prefixes cleanly."""
        with tempfile.TemporaryDirectory(prefix="art-slot-cap-") as td:
            work, main_sha = _init_repo(Path(td))
            _git(work, "checkout", "-b", "release/2026-12-19")
            shas: List[str] = []
            for idx in range(1, 215):
                (work / f"c{idx:03d}.txt").write_text(f"{idx}\n", encoding="utf-8")
                _git(work, "add", f"c{idx:03d}.txt")
                _git(work, "commit", "-m", f"feat: c{idx} (#{700 + idx})")
                shas.append(_git(work, "rev-parse", "HEAD"))

            max_seen = 0

            def run_audit(
                batch: Sequence[str], *, tail_shas: Sequence[str] = ()
            ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                nonlocal max_seen
                _ = tail_shas
                max_seen = max(max_seen, len(batch))
                u = [{"commit": {"sha": s}, "pr_number": 700 + shas.index(s) + 1, "reason": "evidence"} for s in batch]
                return [], u

            batch_state: Dict[str, Any] = {}
            with mock.patch.dict(os.environ, {"RELEASE_TRAIN_MAX_ISOLATION_SCAN": "200"}, clear=False):
                selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                    _FakeGH(),
                    str(work),
                    main_sha,
                    shas,
                    set(),
                    effective_max=10,
                    bridge_expanded=False,
                    isolate_unverified=True,
                    get_subject=lambda s: _git(work, "show", "-s", "--format=%s", s),
                    get_pr_meta=lambda n: {},
                    resolve_pr_num=lambda s: 700 + shas.index(s) + 1,
                    is_bridge=lambda _s: False,
                    batch_state=batch_state,
                    run_audit_fn=run_audit,
                )

            self.assertEqual(max_seen, 200)
            self.assertEqual(len(selected), 200)
            self.assertTrue(partial)
            self.assertEqual(cut_sha, shas[199])
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 200)

    def test_max_isolation_scan_env_caps_prefix_expansion_and_handles_invalid_values(self) -> None:
        """RELEASE_TRAIN_MAX_ISOLATION_SCAN caps scan window; invalid/non-positive values fall back safely."""
        with tempfile.TemporaryDirectory(prefix="art-slot-scan-cap-") as td:
            work, main_sha = _init_repo(Path(td))
            _git(work, "checkout", "-b", "release/2026-12-19")
            shas: List[str] = []
            for idx in range(1, 13):  # 9 unverified + 3 valid
                (work / f"c{idx}.txt").write_text(f"{idx}\n", encoding="utf-8")
                _git(work, "add", f"c{idx}.txt")
                _git(work, "commit", "-m", f"feat: c{idx} (#{800 + idx})")
                shas.append(_git(work, "rev-parse", "HEAD"))

            bad = set(shas[:9])

            def _run(env_val: str) -> Tuple[List[str], bool, Any, List[Dict[str, Any]], List[Dict[str, Any]], List[List[str]]]:
                audited_batches: List[List[str]] = []

                def run_audit(
                    batch: Sequence[str], *, tail_shas: Sequence[str] = ()
                ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                    _ = tail_shas
                    audited_batches.append(list(batch))
                    v = [{"commit": {"sha": s}, "pr_number": 800 + shas.index(s) + 1} for s in batch if s not in bad]
                    u = [{"commit": {"sha": s}, "pr_number": 800 + shas.index(s) + 1, "reason": "evidence"} for s in batch if s in bad]
                    return v, u

                with mock.patch.dict(os.environ, {"RELEASE_TRAIN_MAX_ISOLATION_SCAN": env_val}, clear=False):
                    selected, partial, cut_sha, verified, unverified = rtsr._audit_with_isolation_slot_budget(
                        _FakeGH(),
                        str(work),
                        main_sha,
                        shas,
                        set(),
                        effective_max=2,
                        bridge_expanded=False,
                        isolate_unverified=True,
                        get_subject=lambda s: _git(work, "show", "-s", "--format=%s", s),
                        get_pr_meta=lambda n: {},
                        resolve_pr_num=lambda s: 800 + shas.index(s) + 1,
                        is_bridge=lambda _s: False,
                        batch_state={},
                        run_audit_fn=run_audit,
                    )
                return selected, partial, cut_sha, verified, unverified, audited_batches

            # 1) Explicit cap=5 stops scanning at 5 commits
            selected, partial, cut_sha, verified, unverified, batches = _run("5")
            self.assertEqual(selected, shas[:5])
            self.assertTrue(partial)
            self.assertEqual(cut_sha, shas[4])
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 5)
            self.assertTrue(all(len(b) <= 5 for b in batches))

            # 2) Below-effective_max cap=1 is clamped to effective_max=2
            selected_low, partial_low, _, _, _, batches_low = _run("1")
            self.assertEqual(selected_low, shas[:2])
            self.assertTrue(partial_low)
            self.assertEqual(len(batches_low), 1)

            # 3) Invalid / non-positive values fall back safely to default max(effective_max*20, 600)
            for invalid in ("0", "-7", "not-a-number"):
                selected_fb, partial_fb, cut_fb, verified_fb, unverified_fb, _ = _run(invalid)
                self.assertEqual([v["commit"]["sha"] for v in verified_fb], shas[9:11])
                self.assertEqual(selected_fb, shas[:11])
                self.assertTrue(partial_fb)
                self.assertEqual(cut_fb, shas[10])
                self.assertEqual(len(unverified_fb), 9)

if __name__ == "__main__":
    unittest.main()

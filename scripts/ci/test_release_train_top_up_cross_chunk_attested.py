"""Regression tests for cross-chunk attested_by_pr isolation in _top_up_replayed_slots."""
from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import release_train_integration as rti
from release_train_selection_replay import _top_up_replayed_slots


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


def _init_repo(repo: Path) -> str:
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.email", "test@example.com")
    _ok(repo, "config", "user.name", "Test User")
    (repo / "base.txt").write_text("line1\nline2\nline3\nline4\nline5\nline6\nline7\nline8\n", encoding="utf-8")
    (repo / "shared.txt").write_text("s1\ns2\ns3\ns4\ns5\ns6\ns7\ns8\ns9\ns10\n", encoding="utf-8")
    (repo / "helper.txt").write_text("h1\nh2\nh3\nh4\nh5\nh6\nh7\nh8\nh9\nh10\n", encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", "chore: initial base")
    return _ok(repo, "rev-parse", "HEAD")


def _commit(repo: Path, files: Mapping[str, str], msg: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", msg)
    return _ok(repo, "rev-parse", "HEAD")


def _pr_meta(pr_num: int, sha: str, issues: Sequence[int] = (), repo_name: str = "oahcom/test") -> Dict[str, Any]:
    return {
        "number": pr_num,
        "title": f"feat: PR #{pr_num}",
        "body": " ".join(f"Closes #{i}" for i in issues),
        "headRefOid": sha,
        "labels": [],
        "closingIssuesReferences": [
            {"number": i, "repository": {"nameWithOwner": repo_name}} for i in issues
        ],
    }


class TestTopUpCrossChunkAttestedIsolation(unittest.TestCase):
    """Verify _top_up_replayed_slots isolates cross-chunk attested items instead of breaking."""

    def test_1_cross_chunk_attested_isolates_pair_and_replays_independent_tail_pr(self) -> None:
        """Incident repro: prefix fails -> chunk 1 cross-chunk attested -> chunk 2 attestor + clean PR."""
        with tempfile.TemporaryDirectory(prefix="art-cc-1-") as tmp:
            repo = Path(tmp)
            base = _init_repo(repo)
            _ok(repo, "checkout", "-b", "release/2026-12-22", base)
            c_prefix = _commit(repo, {"base.txt": "prefix-conflict\n"}, "feat: failing prefix (#4001)")
            c_a = _commit(repo, {"a.txt": "A\n"}, "feat: attested A (#4081)")
            c_b = _commit(repo, {"b.txt": "B\n"}, "chore: attestor B (#4484)")
            c_clean = _commit(repo, {"clean.txt": "clean\n"}, "feat: independent clean (#4527)")

            _ok(repo, "checkout", "-B", "staging/cc-1", base)
            run_git = lambda args: _git(repo, *args)

            # Prefix already failed/ejected -> replayed=[] (< effective_max=2), initial_cursor=1.
            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [
                {"number": 4001, "commit": c_prefix, "reason": "cherry_pick_conflict"}
            ]
            verified_by_sha = {
                c_a: {"commit": {"sha": c_a}, "pr_number": 4081, "attested_by_pr": 4484},
                c_b: {"commit": {"sha": c_b}, "pr_number": 4484},
                c_clean: {"commit": {"sha": c_clean}, "pr_number": 4527},
            }
            audit_chunks: List[List[str]] = []

            def _audit(shas: Sequence[str], *, tail_shas: Optional[Sequence[str]] = None):
                audit_chunks.append(list(shas))
                return [dict(verified_by_sha[s]) for s in shas if s in verified_by_sha], []

            batch_state: Dict[str, Any] = {}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c_prefix, c_a, c_b, c_clean], set(), 1,
                replayed, replay_ej,
                effective_max=1, convergence_ref="refs/heads/release/2026-12-22",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/cc-1", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
            )

            self.assertIsNotNone(new_head)
            # Chunk 1=[c_a] isolated; chunk 2=[c_b] isolated by Boundary A; chunk 3=[c_clean] replayed!
            self.assertEqual(audit_chunks, [[c_a], [c_b], [c_clean]])
            self.assertEqual([it["pr_number"] for it in replayed], [4527])
            self.assertEqual([e["number"] for e in replay_ej], [4001])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertFalse((repo / "a.txt").exists())
            self.assertFalse((repo / "b.txt").exists())
            self.assertTrue((repo / "clean.txt").exists())

    def test_2_file_overlap_and_transitive_dependents_are_blocked_fail_closed(self) -> None:
        """Boundary B: later PRs overlapping files with isolated cross-chunk item (directly or transitively) are blocked."""
        with tempfile.TemporaryDirectory(prefix="art-cc-2-") as tmp:
            repo = Path(tmp)
            base = _init_repo(repo)
            _ok(repo, "checkout", "-b", "release/2026-12-22", base)
            c_prefix = _commit(repo, {"base.txt": "prefix\n"}, "feat: prefix (#5000)")
            # c_a edits line 1 of shared.txt (attested by #5099 in a later chunk)
            c_a = _commit(
                repo,
                {"shared.txt": "s1-from-A\ns2\ns3\ns4\ns5\ns6\ns7\ns8\ns9\ns10\n"},
                "feat: A touches top of shared.txt (#5001)",
            )
            # c_overlap edits line 10 of shared.txt (non-conflicting hunk!) AND line 1 of helper.txt
            c_overlap = _commit(
                repo,
                {
                    "shared.txt": "s1-from-A\ns2\ns3\ns4\ns5\ns6\ns7\ns8\ns9\ns10-from-overlap\n",
                    "helper.txt": "h1-from-overlap\nh2\nh3\nh4\nh5\nh6\nh7\nh8\nh9\nh10\n",
                },
                "feat: overlaps shared.txt and touches helper.txt (#5002)",
            )
            # c_transitive edits line 10 of helper.txt (transitive overlap via c_overlap!)
            c_transitive = _commit(
                repo,
                {"helper.txt": "h1-from-overlap\nh2\nh3\nh4\nh5\nh6\nh7\nh8\nh9\nh10-from-trans\n"},
                "feat: transitive overlap on helper.txt (#5003)",
            )
            c_clean = _commit(repo, {"independent.txt": "ok\n"}, "feat: clean independent (#5004)")
            c_b = _commit(repo, {"attest.txt": "ok\n"}, "chore: attestor (#5099)")

            _ok(repo, "checkout", "-B", "staging/cc-2", base)
            run_git = lambda args: _git(repo, *args)

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 5000, "commit": c_prefix, "reason": "conflict"}]
            verified_by_sha = {
                c_a: {"commit": {"sha": c_a}, "pr_number": 5001, "attested_by_pr": 5099},
                c_overlap: {"commit": {"sha": c_overlap}, "pr_number": 5002},
                c_transitive: {"commit": {"sha": c_transitive}, "pr_number": 5003},
                c_clean: {"commit": {"sha": c_clean}, "pr_number": 5004},
                c_b: {"commit": {"sha": c_b}, "pr_number": 5099},
            }

            def _audit(shas: Sequence[str], *, tail_shas: Optional[Sequence[str]] = None):
                return [dict(verified_by_sha[s]) for s in shas if s in verified_by_sha], []

            batch_state: Dict[str, Any] = {}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c_prefix, c_a, c_overlap, c_transitive, c_clean, c_b], set(), 1,
                replayed, replay_ej,
                effective_max=2, convergence_ref="refs/heads/release/2026-12-22",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/cc-2", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
            )

            self.assertIsNotNone(new_head)
            # Only c_clean (#5004) may replay; c_a, c_overlap, c_transitive, and orphan c_b are all blocked.
            self.assertEqual([it["pr_number"] for it in replayed], [5004])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertTrue((repo / "independent.txt").exists())
            self.assertFalse((repo / "attest.txt").exists())
            self.assertEqual(
                (repo / "shared.txt").read_text(encoding="utf-8"),
                "s1\ns2\ns3\ns4\ns5\ns6\ns7\ns8\ns9\ns10\n",
            )
            self.assertEqual(
                (repo / "helper.txt").read_text(encoding="utf-8"),
                "h1\nh2\nh3\nh4\nh5\nh6\nh7\nh8\nh9\nh10\n",
            )

    def test_3_same_chunk_attested_pair_replays_normally(self) -> None:
        """When attested_by_pr is in the current chunk's known_prs, both A and B replay normally."""
        with tempfile.TemporaryDirectory(prefix="art-cc-3-") as tmp:
            repo = Path(tmp)
            base = _init_repo(repo)
            _ok(repo, "checkout", "-b", "release/2026-12-22", base)
            c_prefix = _commit(repo, {"base.txt": "prefix\n"}, "feat: prefix (#6000)")
            c_a = _commit(repo, {"a.txt": "A\n"}, "feat: attested A (#6001)")
            c_b = _commit(repo, {"b.txt": "B\n"}, "chore: attestor B (#6002)")

            _ok(repo, "checkout", "-B", "staging/cc-3", base)
            run_git = lambda args: _git(repo, *args)

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 6000, "commit": c_prefix, "reason": "conflict"}]
            verified_by_sha = {
                c_a: {"commit": {"sha": c_a}, "pr_number": 6001, "attested_by_pr": 6002},
                c_b: {"commit": {"sha": c_b}, "pr_number": 6002},
            }

            def _audit(shas: Sequence[str], *, tail_shas: Optional[Sequence[str]] = None):
                return [dict(verified_by_sha[s]) for s in shas if s in verified_by_sha], []

            batch_state: Dict[str, Any] = {}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c_prefix, c_a, c_b], set(), 1,
                replayed, replay_ej,
                effective_max=2, convergence_ref="refs/heads/release/2026-12-22",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/cc-3", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
            )

            self.assertIsNotNone(new_head)
            self.assertEqual([it["pr_number"] for it in replayed], [6001, 6002])
            self.assertTrue((repo / "a.txt").exists())
            self.assertTrue((repo / "b.txt").exists())

    def test_4_full_chunk_isolated_advances_cursor_without_infinite_loop(self) -> None:
        """Boundary C: when every item in a chunk is isolated, cursor advances cleanly to later chunks."""
        with tempfile.TemporaryDirectory(prefix="art-cc-4-") as tmp:
            repo = Path(tmp)
            base = _init_repo(repo)
            _ok(repo, "checkout", "-b", "release/2026-12-22", base)
            c_prefix = _commit(repo, {"base.txt": "prefix\n"}, "feat: prefix (#7000)")
            # Chunk 1 (size 2): both items have cross-chunk attested_by_pr -> 100% isolated
            c_a1 = _commit(repo, {"a1.txt": "1\n"}, "feat: A1 (#7001)")
            c_a2 = _commit(repo, {"a2.txt": "2\n"}, "feat: A2 (#7002)")
            # Chunk 2 (size 2): both items are orphan attestors -> 100% isolated
            c_b1 = _commit(repo, {"b1.txt": "1\n"}, "chore: B1 (#7011)")
            c_b2 = _commit(repo, {"b2.txt": "2\n"}, "chore: B2 (#7012)")
            # Chunk 3 (size 2): two clean independent PRs -> both replayed
            c_ok1 = _commit(repo, {"ok1.txt": "1\n"}, "feat: OK1 (#7021)")
            c_ok2 = _commit(repo, {"ok2.txt": "2\n"}, "feat: OK2 (#7022)")

            _ok(repo, "checkout", "-B", "staging/cc-4", base)
            run_git = lambda args: _git(repo, *args)

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 7000, "commit": c_prefix, "reason": "conflict"}]
            verified_by_sha = {
                c_a1: {"commit": {"sha": c_a1}, "pr_number": 7001, "attested_by_pr": 7011},
                c_a2: {"commit": {"sha": c_a2}, "pr_number": 7002, "attested_by_pr": 7012},
                c_b1: {"commit": {"sha": c_b1}, "pr_number": 7011},
                c_b2: {"commit": {"sha": c_b2}, "pr_number": 7012},
                c_ok1: {"commit": {"sha": c_ok1}, "pr_number": 7021},
                c_ok2: {"commit": {"sha": c_ok2}, "pr_number": 7022},
            }
            calls = 0

            def _audit(shas: Sequence[str], *, tail_shas: Optional[Sequence[str]] = None):
                nonlocal calls
                calls += 1
                if calls > 10:
                    raise AssertionError("Infinite loop detected in _top_up_replayed_slots")
                return [dict(verified_by_sha[s]) for s in shas if s in verified_by_sha], []

            batch_state: Dict[str, Any] = {}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c_prefix, c_a1, c_a2, c_b1, c_b2, c_ok1, c_ok2], set(), 1,
                replayed, replay_ej,
                effective_max=2, convergence_ref="refs/heads/release/2026-12-22",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/cc-4", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
            )

            self.assertIsNotNone(new_head)
            self.assertEqual(calls, 3)
            self.assertEqual([it["pr_number"] for it in replayed], [7021, 7022])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertTrue((repo / "ok1.txt").exists())
            self.assertTrue((repo / "ok2.txt").exists())
            for blocked in ("a1.txt", "a2.txt", "b1.txt", "b2.txt"):
                self.assertFalse((repo / blocked).exists())

    def test_5_same_issue_bundle_sibling_of_cross_chunk_attested_is_also_isolated(self) -> None:
        """Cross-chunk attested item poisons its same-Issue-Bundle sibling while independent PR replays."""
        with tempfile.TemporaryDirectory(prefix="art-cc-5-") as tmp:
            repo = Path(tmp)
            base = _init_repo(repo)
            _ok(repo, "checkout", "-b", "release/2026-12-22", base)
            c_prefix = _commit(repo, {"base.txt": "prefix\n"}, "feat: prefix (#8000)")
            c_a = _commit(repo, {"a.txt": "A\n"}, "feat: A (#8001)")
            c_sib = _commit(repo, {"sib.txt": "S\n"}, "feat: sibling same issue (#8002)")
            c_clean = _commit(repo, {"clean.txt": "C\n"}, "feat: clean (#8003)")
            c_b = _commit(repo, {"b.txt": "B\n"}, "chore: attestor (#8099)")

            _ok(repo, "checkout", "-B", "staging/cc-5", base)
            run_git = lambda args: _git(repo, *args)

            repo_name = "oahcom/test"
            meta_map = {
                8000: _pr_meta(8000, c_prefix, [499], repo_name),
                8001: _pr_meta(8001, c_a, [500], repo_name),
                8002: _pr_meta(8002, c_sib, [500], repo_name),
                8003: _pr_meta(8003, c_clean, [501], repo_name),
                8099: _pr_meta(8099, c_b, [], repo_name),
            }
            sha_to_pr = {c_a: 8001, c_sib: 8002, c_clean: 8003, c_b: 8099}
            verified_by_sha = {
                c_a: {"commit": {"sha": c_a}, "pr_number": 8001, "attested_by_pr": 8099, "pr_meta": meta_map[8001]},
                c_sib: {"commit": {"sha": c_sib}, "pr_number": 8002, "pr_meta": meta_map[8002]},
                c_clean: {"commit": {"sha": c_clean}, "pr_number": 8003, "pr_meta": meta_map[8003]},
                c_b: {"commit": {"sha": c_b}, "pr_number": 8099, "pr_meta": meta_map[8099]},
            }

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 8000, "commit": c_prefix, "reason": "conflict"}]

            def _audit(shas: Sequence[str], *, tail_shas: Optional[Sequence[str]] = None):
                return [dict(verified_by_sha[s]) for s in shas if s in verified_by_sha], []

            batch_state: Dict[str, Any] = {}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c_prefix, c_a, c_sib, c_clean, c_b], set(), 1,
                replayed, replay_ej,
                effective_max=3, convergence_ref="refs/heads/release/2026-12-22",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/cc-5", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
                repo_name=repo_name,
                get_pr_meta=lambda n: meta_map.get(n),
                resolve_pr_num=lambda s: sha_to_pr.get(s),
            )

            self.assertIsNotNone(new_head)
            self.assertEqual([it["pr_number"] for it in replayed], [8003])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertTrue((repo / "clean.txt").exists())
            self.assertFalse((repo / "a.txt").exists())
            self.assertFalse((repo / "sib.txt").exists())
            self.assertFalse((repo / "b.txt").exists())

    def test_6_same_chunk_issue_bundle_deferred_sibling_blocks_file_dependent_pr(self) -> None:
        """Fixed point within one chunk: deferred Issue-Bundle sibling blocks downstream file-overlap PR."""
        with tempfile.TemporaryDirectory(prefix="art-cc-6-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            sib_baseline = "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n"
            base = _commit(repo, {"sib.txt": sib_baseline}, "chore: add sib baseline")
            _ok(repo, "checkout", "-b", "release/2026-12-22", base)
            c_prefix = _commit(repo, {"base.txt": "prefix\n"}, "feat: prefix (#8000)")
            c_a = _commit(repo, {"a.txt": "A\n"}, "feat: A (#8001)")
            c_sib = _commit(
                repo,
                {"sib.txt": "l1-from-sib\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n"},
                "feat: sibling edits sib.txt line 1 (#8002)",
            )
            c_dep = _commit(
                repo,
                {"sib.txt": "l1-from-sib\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10-from-dep\n"},
                "feat: dependent edits sib.txt line 10 (#8003)",
            )
            c_b = _commit(repo, {"b.txt": "B\n"}, "chore: attestor (#8099)")

            _ok(repo, "checkout", "-B", "staging/cc-6", base)
            run_git = lambda args: _git(repo, *args)

            repo_name = "oahcom/test"
            meta_map = {
                8000: _pr_meta(8000, c_prefix, [499], repo_name),
                8001: _pr_meta(8001, c_a, [500], repo_name),
                8002: _pr_meta(8002, c_sib, [500], repo_name),
                8003: _pr_meta(8003, c_dep, [501], repo_name),
                8099: _pr_meta(8099, c_b, [], repo_name),
            }
            sha_to_pr = {c_a: 8001, c_sib: 8002, c_dep: 8003, c_b: 8099}
            verified_by_sha = {
                c_a: {"commit": {"sha": c_a}, "pr_number": 8001, "attested_by_pr": 8099, "pr_meta": meta_map[8001]},
                c_sib: {"commit": {"sha": c_sib}, "pr_number": 8002, "pr_meta": meta_map[8002]},
                c_dep: {"commit": {"sha": c_dep}, "pr_number": 8003, "pr_meta": meta_map[8003]},
                c_b: {"commit": {"sha": c_b}, "pr_number": 8099, "pr_meta": meta_map[8099]},
            }

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 8000, "commit": c_prefix, "reason": "conflict"}]

            def _audit(shas: Sequence[str], *, tail_shas: Optional[Sequence[str]] = None):
                return [dict(verified_by_sha[s]) for s in shas if s in verified_by_sha], []

            batch_state: Dict[str, Any] = {}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c_prefix, c_a, c_sib, c_dep, c_b], set(), 1,
                replayed, replay_ej,
                effective_max=3, convergence_ref="refs/heads/release/2026-12-22",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/cc-6", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
                repo_name=repo_name,
                get_pr_meta=lambda n: meta_map.get(n),
                resolve_pr_num=lambda s: sha_to_pr.get(s),
            )

            self.assertIsNone(new_head)
            self.assertEqual(replayed, [])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertEqual((repo / "sib.txt").read_text(encoding="utf-8"), sib_baseline)
            self.assertFalse((repo / "a.txt").exists())
            self.assertFalse((repo / "b.txt").exists())

    def test_7_zero_file_cross_chunk_attested_tracks_later_chunk_sibling_files(self) -> None:
        """0-file cross-chunk attested commit sets has_cross_chunk_isolation=True so chunk 2 sibling files block chunk 3."""
        with tempfile.TemporaryDirectory(prefix="art-cc-7-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            sib_baseline = "l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n"
            base = _commit(repo, {"sib.txt": sib_baseline}, "chore: add sib baseline")
            _ok(repo, "checkout", "-b", "release/2026-12-22", base)
            c_prefix = _commit(repo, {"base.txt": "prefix\n"}, "feat: prefix (#9000)")
            _ok(repo, "commit", "--allow-empty", "-m", "chore: zero-file attested A (#9001)")
            c_a = _ok(repo, "rev-parse", "HEAD")
            c_sib = _commit(
                repo,
                {"sib.txt": "l1-from-sib\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10\n"},
                "feat: sibling edits sib.txt line 1 (#9002)",
            )
            c_dep = _commit(
                repo,
                {"sib.txt": "l1-from-sib\nl2\nl3\nl4\nl5\nl6\nl7\nl8\nl9\nl10-from-dep\n"},
                "feat: dependent edits sib.txt line 10 (#9003)",
            )
            c_b = _commit(repo, {"b.txt": "B\n"}, "chore: attestor (#9099)")
            c_clean = _commit(repo, {"clean.txt": "clean\n"}, "feat: clean independent (#9004)")

            _ok(repo, "checkout", "-B", "staging/cc-7", base)
            run_git = lambda args: _git(repo, *args)

            repo_name = "oahcom/test"
            meta_map = {
                9000: _pr_meta(9000, c_prefix, [699], repo_name),
                9001: _pr_meta(9001, c_a, [700], repo_name),
                9002: _pr_meta(9002, c_sib, [700], repo_name),
                9003: _pr_meta(9003, c_dep, [701], repo_name),
                9004: _pr_meta(9004, c_clean, [702], repo_name),
                9099: _pr_meta(9099, c_b, [], repo_name),
            }
            sha_to_pr = {c_a: 9001, c_sib: 9002, c_dep: 9003, c_b: 9099, c_clean: 9004}
            verified_by_sha = {
                c_a: {"commit": {"sha": c_a}, "pr_number": 9001, "attested_by_pr": 9099, "pr_meta": meta_map[9001]},
                c_sib: {"commit": {"sha": c_sib}, "pr_number": 9002, "pr_meta": meta_map[9002]},
                c_dep: {"commit": {"sha": c_dep}, "pr_number": 9003, "pr_meta": meta_map[9003]},
                c_b: {"commit": {"sha": c_b}, "pr_number": 9099, "pr_meta": meta_map[9099]},
                c_clean: {"commit": {"sha": c_clean}, "pr_number": 9004, "pr_meta": meta_map[9004]},
            }
            audit_chunks: List[List[str]] = []

            def _audit(shas: Sequence[str], *, tail_shas: Optional[Sequence[str]] = None):
                audit_chunks.append(list(shas))
                return [dict(verified_by_sha[s]) for s in shas if s in verified_by_sha], []

            replayed: List[Dict[str, Any]] = []
            replay_ej: List[Dict[str, Any]] = [{"number": 9000, "commit": c_prefix, "reason": "conflict"}]
            batch_state: Dict[str, Any] = {}
            new_head = _top_up_replayed_slots(
                None, str(repo), [c_prefix, c_a, c_sib, c_dep, c_b, c_clean], set(), 1,
                replayed, replay_ej,
                effective_max=1, convergence_ref="refs/heads/release/2026-12-22",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/cc-7", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
                repo_name=repo_name,
                get_pr_meta=lambda n: meta_map.get(n),
                resolve_pr_num=lambda s: sha_to_pr.get(s),
            )

            self.assertIsNotNone(new_head)
            self.assertEqual(audit_chunks, [[c_a], [c_sib], [c_dep], [c_b], [c_clean]])
            self.assertEqual([it["pr_number"] for it in replayed], [9004])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertEqual((repo / "sib.txt").read_text(encoding="utf-8"), sib_baseline)
            self.assertFalse((repo / "b.txt").exists())
            self.assertTrue((repo / "clean.txt").exists())


if __name__ == "__main__":
    unittest.main()

"""Real git & bare-remote integration tests for Track B PR 2 (speculative + parallel worktree splits).

Covers:
- Disjoint-path footprint extraction (rename dual-path, delete, built-in Barrier, bilingual pair, domain bucket)
- PR #256 local replay prescreen + speculative batching fast path (1 CI total)
- Disjoint parallel worktree execution + linear combined head (zero merge commits)
- Cross-split semantic conflict -> Lane-level fast-stop degradation (defers conflicting lane without ejecting)
- CIQueueTimeoutError global circuit-breaker (zero bisection, immediate worktree cleanup)
- Thread-safe _StagingRefManager concurrent pushes + lease-protected cleanup on real bare remote
- scripts/ops/verify_release_train_deploy.py hard-gate assertions
"""
from __future__ import annotations

import concurrent.futures
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence, Tuple

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
_CI_DIR = str(Path(__file__).resolve().parent)
for _p in (_CI_DIR, _REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import release_train_disjoint_planner as planner
import release_train_promotion_entry as promo_entry
import release_train_promotion_split as promo_split
import release_train_split_config as split_cfg
from release_train_promotion_isolation import CIQueueTimeoutError
from release_train_promotion_split import PromotionCandidate, isolate_and_build_promotion_head
from scripts.ops import verify_release_train_deploy as deploy_verify


def _git(cwd: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [
            "git",
            "-c", "user.name=test-bot",
            "-c", "user.email=test-bot@aimba.local",
            "-c", "gc.auto=0",
            "-c", "maintenance.auto=false",
            *args,
        ],
        cwd=str(cwd),
        text=True,
        capture_output=True,
        check=False,
        timeout=30,
    )
    if check and proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed ({proc.returncode}): {proc.stderr}")
    return proc


def _init_repo(root: Path, with_bare: bool = False) -> Tuple[Path, Optional[Path], str]:
    bare: Optional[Path] = None
    if with_bare:
        bare = root / "remote.git"
        bare.mkdir(parents=True, exist_ok=True)
        _git(bare, "init", "--bare")

    repo = root / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "checkout", "-B", "main")
    (repo / "README.md").write_text("base\n", encoding="utf-8")
    (repo / "docs").mkdir(parents=True, exist_ok=True)
    (repo / "docs" / "c.md").write_text("orig-c\n", encoding="utf-8")
    (repo / "shared.txt").write_text("line1\nline2\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial base")
    if bare is not None:
        _git(repo, "remote", "add", "origin", str(bare))
        _git(repo, "push", "-u", "origin", "main")
    base_sha = _git(repo, "rev-parse", "HEAD").stdout.strip().lower()
    return repo, bare, base_sha


def _make_commit_on_base(repo: Path, base_sha: str, files: Dict[str, Optional[str]], msg: str, rename: Optional[Tuple[str, str]] = None) -> str:
    _git(repo, "checkout", "--detach", base_sha)
    if rename is not None:
        src, dst = rename
        (repo / dst).parent.mkdir(parents=True, exist_ok=True)
        _git(repo, "mv", src, dst)
    for rel, content in files.items():
        target = repo / rel
        if content is None:
            if target.exists():
                target.unlink()
                _git(repo, "rm", "-f", rel)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            _git(repo, "add", rel)
    _git(repo, "commit", "-m", msg)
    sha = _git(repo, "rev-parse", "HEAD").stdout.strip().lower()
    _git(repo, "checkout", "main")
    return sha


def _worktree_count(repo: Path) -> int:
    out = _git(repo, "worktree", "list", "--porcelain").stdout
    return sum(1 for ln in out.splitlines() if ln.startswith("worktree "))


class _LocalBareGH:
    """Minimal real-git GH client backed by a local bare repository."""

    def __init__(self) -> None:
        self.check_runs: Dict[str, List[Dict[str, Any]]] = {}

    def _git_remote(self, subargs: Sequence[str], *, cwd: Optional[str] = None, timeout: Optional[int] = 30) -> str:
        proc = subprocess.run(
            ["git", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *subargs],
            cwd=cwd,
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout or 30,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(subargs)} failed ({proc.returncode}): {proc.stderr.strip()}")
        return proc.stdout

    def get_check_runs(self, sha: str) -> List[Dict[str, Any]]:
        return self.check_runs.get(sha, [])


class TestDisjointPlannerRealGit(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="aimba-pr2-plan-")
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_p1_rename_barrier_bilingual_and_domain_clustering(self) -> None:
        repo, _bare, base_sha = _init_repo(self.root)
        specs = [
            (1, {"docs/a.md": "pr1\n"}, None),
            (2, {"docs/a.md": "pr2\n"}, None),
            (3, {"docs/b.md": "pr3\n"}, None),
            (4, {}, ("docs/c.md", "docs/d.md")),  # rename -> Barrier + tracks c.md & d.md
            (5, {"docs/c.md": "pr5-edit-old\n"}, None),  # intersects PR4 old path!
            (6, {".github/workflows/ci.yml": "name: ci\n"}, None),  # Shared-Surface Barrier
            (7, {"02-domain/spec.en.md": "en\n"}, None),
            (8, {"02-domain/spec.zh-CN.md": "zh\n"}, None),  # bilingual pair with PR7
            (9, {"08-bmcp-protocol/a.md": "a\n"}, None),
            (10, {"08-bmcp-protocol/b.md": "b\n"}, None),  # domain bucket with PR9
        ]
        cands: List[PromotionCandidate] = []
        cand_commits: Dict[Tuple[int, str], List[str]] = {}
        for pr_num, files, ren in specs:
            sha = _make_commit_on_base(repo, base_sha, files, f"PR #{pr_num}", rename=ren)
            c = PromotionCandidate(sha=sha, pr_number=pr_num, head_sha=sha, is_open_pr=False)
            cands.append(c)
            cand_commits[(pr_num, sha)] = [sha]

        fps = [
            planner.extract_unit_footprint(i, (c,), repo_dir=str(repo), candidate_commits=cand_commits)
            for i, c in enumerate(cands)
        ]
        # Verify PR4 rename captured both old and new paths and is marked Barrier
        self.assertIn("docs/c.md", fps[3].paths)
        self.assertIn("docs/d.md", fps[3].paths)
        self.assertTrue(fps[3].is_barrier)
        self.assertTrue(fps[5].is_barrier)

        lanes = planner.plan_disjoint_splits(fps, max_splits=4)
        self.assertGreaterEqual(len(lanes), 2)
        self.assertLessEqual(len(lanes), 4)

        def _lane_of(pr_idx: int) -> int:
            for li, lane in enumerate(lanes):
                if pr_idx in lane:
                    return li
            raise AssertionError(f"missing idx {pr_idx}")

        # Must be clustered together:
        self.assertEqual(_lane_of(0), _lane_of(1))  # PR1 & PR2 same file
        self.assertEqual(_lane_of(3), _lane_of(4))  # PR4 rename old path & PR5
        self.assertEqual(_lane_of(3), _lane_of(5))  # both Barriers
        self.assertEqual(_lane_of(6), _lane_of(7))  # bilingual pair
        self.assertEqual(_lane_of(8), _lane_of(9))  # 08-bmcp-protocol domain bucket

        # Every pair of distinct lanes must have strictly empty path intersection & sorted orig_order
        lane_path_sets = [set().union(*(fps[i].paths for i in lane)) for lane in lanes]
        for i, lane in enumerate(lanes):
            self.assertEqual(lane, sorted(lane))
            for j in range(i + 1, len(lanes)):
                self.assertEqual(lane_path_sets[i] & lane_path_sets[j], set())

        # Multi-subpath prefix collision: a/b/c (0), a/b/d (1), and file a/b (2) MUST all merge into 1 lane
        pfps = [
            planner.UnitFootprint(0, (), frozenset({"a/b/c"}), frozenset(), False),
            planner.UnitFootprint(1, (), frozenset({"a/b/d"}), frozenset(), False),
            planner.UnitFootprint(2, (), frozenset({"a/b"}), frozenset(), False),
        ]
        self.assertEqual(planner.plan_disjoint_splits(pfps, max_splits=4), [[0, 1, 2]])


class TestParallelWorktreeAndSemanticDegradation(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="aimba-pr2-exec-")
        self.root = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_p2_speculative_fast_path_and_parallel_isolation_linear_head(self) -> None:
        repo, _bare, base_sha = _init_repo(self.root)
        # Create 4 disjoint PRs + 1 conflicting PR (modifies shared.txt differently from PR 101)
        s1 = _make_commit_on_base(repo, base_sha, {"shared.txt": "pr101-change\nline2\n"}, "PR #101")
        s_conflict = _make_commit_on_base(repo, base_sha, {"shared.txt": "conflict-change\nline2\n"}, "PR #102")
        s3 = _make_commit_on_base(repo, base_sha, {"mod_a/a.txt": "a\n"}, "PR #103")
        s4 = _make_commit_on_base(repo, base_sha, {"mod_b/b.txt": "b\n"}, "PR #104")
        s5 = _make_commit_on_base(repo, base_sha, {"mod_c/c.txt": "c\n"}, "PR #105")
        cands = [
            PromotionCandidate(sha=s1, pr_number=101, head_sha=s1, is_open_pr=False),
            PromotionCandidate(sha=s_conflict, pr_number=102, head_sha=s_conflict, is_open_pr=False),
            PromotionCandidate(sha=s3, pr_number=103, head_sha=s3, is_open_pr=False),
            PromotionCandidate(sha=s4, pr_number=104, head_sha=s4, is_open_pr=False),
            PromotionCandidate(sha=s5, pr_number=105, head_sha=s5, is_open_pr=False),
        ]
        cfg = split_cfg.SplitExecutionConfig(
            promotion_batch_size=16, max_parallel_splits=4, max_concurrent_ci_probes=4,
            ci_poll_stagger_seconds=0.5, speculative_mode="auto",
        )

        # Case A: PR #102 prescreened locally (0 CI), remaining 4 pass in 1 speculative CI call!
        ci_calls_a: List[Tuple[int, ...]] = []
        def _ci_all_green(sha: str, subset: Sequence[PromotionCandidate], **_kw: Any) -> Tuple[bool, List[str]]:
            ci_calls_a.append(tuple(c.pr_number for c in subset))
            return True, []

        head_a, acc_a, ej_a = isolate_and_build_promotion_head(
            cands, base_sha=base_sha, staging_branch="release-staging/split-test-a",
            repo_dir=str(repo), verify_candidate_ci=_ci_all_green, batch_size=16, split_config=cfg,
        )
        self.assertEqual([c.pr_number for c in acc_a], [101, 103, 104, 105])
        self.assertEqual([(f.pr_number, f.stage) for f in ej_a], [(102, "replay")])
        self.assertEqual(len(ci_calls_a), 1)  # 1 speculative CI call ate the whole batch!
        self.assertEqual(_git(repo, "rev-list", "--merges", f"{base_sha}..{head_a}").stdout.strip(), "")
        self.assertEqual(_worktree_count(repo), 1)

        # Case B: PR #104 fails CI -> speculative fails -> parallel disjoint worktrees isolate #104 -> linear combined head
        def _ci_fail_104(sha: str, subset: Sequence[PromotionCandidate], **_kw: Any) -> Tuple[bool, List[str]]:
            prs = {c.pr_number for c in subset}
            if 104 in prs:
                return False, ["Test reachability:failure"]
            return True, []

        head_b, acc_b, ej_b = isolate_and_build_promotion_head(
            cands, base_sha=base_sha, staging_branch="release-staging/split-test-b",
            repo_dir=str(repo), verify_candidate_ci=_ci_fail_104, batch_size=16, split_config=cfg,
        )
        self.assertEqual([c.pr_number for c in acc_b], [101, 103, 105])
        self.assertEqual({(f.pr_number, f.stage) for f in ej_b}, {(102, "replay"), (104, "ci")})
        self.assertEqual(_git(repo, "rev-list", "--merges", f"{base_sha}..{head_b}").stdout.strip(), "")
        self.assertEqual(_worktree_count(repo), 1)

    def test_p3_cross_split_semantic_conflict_lane_level_fast_stop(self) -> None:
        repo, _bare, base_sha = _init_repo(self.root)
        # 3 disjoint lanes: L0={201,202} (same domain bucket, clean replay), L1={203}, L2={204}
        s1 = _make_commit_on_base(repo, base_sha, {"08-bmcp-protocol/f1.md": "v1\n"}, "PR #201")
        s2 = _make_commit_on_base(repo, base_sha, {"08-bmcp-protocol/f2.md": "v2\n"}, "PR #202")
        s3 = _make_commit_on_base(repo, base_sha, {"lane1/g.txt": "g\n"}, "PR #203")
        s4 = _make_commit_on_base(repo, base_sha, {"lane2/h.txt": "h\n"}, "PR #204")
        cands = [
            PromotionCandidate(sha=s1, pr_number=201, head_sha=s1, is_open_pr=False),
            PromotionCandidate(sha=s2, pr_number=202, head_sha=s2, is_open_pr=False),
            PromotionCandidate(sha=s3, pr_number=203, head_sha=s3, is_open_pr=False),
            PromotionCandidate(sha=s4, pr_number=204, head_sha=s4, is_open_pr=False),
        ]
        cfg = split_cfg.SplitExecutionConfig(
            promotion_batch_size=16, max_parallel_splits=4, max_concurrent_ci_probes=4,
            ci_poll_stagger_seconds=0.5, speculative_mode="parallel_first",
        )

        # Each lane is individually green, L0+L1 is green, but L0+L2 triggers cross-split semantic conflict!
        def _ci_semantic(sha: str, subset: Sequence[PromotionCandidate], **_kw: Any) -> Tuple[bool, List[str]]:
            prs = {c.pr_number for c in subset}
            if 204 in prs and (201 in prs or 202 in prs):
                return False, ["GOV-DOC-001 structural checks:failure"]
            return True, []

        head, acc, ej = isolate_and_build_promotion_head(
            cands, base_sha=base_sha, staging_branch="release-staging/split-semantic",
            repo_dir=str(repo), verify_candidate_ci=_ci_semantic, batch_size=16, split_config=cfg,
        )
        # L0 ({201, 202}) + L1 ({203}) promoted; L2 ({204}) deferred without permanent ejection!
        self.assertEqual([c.pr_number for c in acc], [201, 202, 203])
        self.assertEqual(ej, [])
        self.assertEqual(_git(repo, "rev-list", "--merges", f"{base_sha}..{head}").stdout.strip(), "")
        self.assertEqual(_worktree_count(repo), 1)

    def test_p4_ci_queue_timeout_triggers_global_circuit_breaker(self) -> None:
        repo, _bare, base_sha = _init_repo(self.root)
        s1 = _make_commit_on_base(repo, base_sha, {"x/a.txt": "a\n"}, "PR #301")
        s2 = _make_commit_on_base(repo, base_sha, {"y/b.txt": "b\n"}, "PR #302")
        cands = [
            PromotionCandidate(sha=s1, pr_number=301, head_sha=s1, is_open_pr=False),
            PromotionCandidate(sha=s2, pr_number=302, head_sha=s2, is_open_pr=False),
        ]
        cfg = split_cfg.SplitExecutionConfig(
            promotion_batch_size=16, max_parallel_splits=2, max_concurrent_ci_probes=2,
            ci_poll_stagger_seconds=0.5, speculative_mode="parallel_first",
        )
        # Lane 1 triggers timeout while Lane 0 raises secondary RunCancelledError when cancel_event fires;
        # root-cause CIQueueTimeoutError MUST win over Lane 0's secondary RunCancelledError!
        from release_train_signal_guard import RunCancelledError
        telemetry_file = self.root / "batch_telemetry.json"
        calls = []

        def _ci_timeout(sha: str, subset: Sequence[PromotionCandidate], cancel_event: Any = None, **_kw: Any) -> Tuple[bool, List[str]]:
            prs = tuple(c.pr_number for c in subset)
            calls.append(prs)
            if 302 in prs:
                return False, ["timeout after 2700s: Test reachability:queued"]
            if cancel_event is not None and cancel_event.wait(timeout=5.0):
                raise RunCancelledError("sibling cancelled")
            return True, []

        t0 = time.monotonic()
        with self.assertRaises(CIQueueTimeoutError):
            isolate_and_build_promotion_head(
                cands, base_sha=base_sha, staging_branch="release-staging/split-timeout",
                repo_dir=str(repo), verify_candidate_ci=_ci_timeout, batch_size=16,
                split_config=cfg, telemetry_path=telemetry_file,
            )
        self.assertLess(time.monotonic() - t0, 4.0)
        self.assertLessEqual(len(calls), 2)  # Zero bisection!
        self.assertEqual(_worktree_count(repo), 1)
        saved_tel = json.loads(telemetry_file.read_text(encoding="utf-8"))
        self.assertGreaterEqual(saved_tel["cooldown_cycles"], 2)
        self.assertEqual(saved_tel["max_lanes_cap"], 1)

        # Non-throttle RuntimeError mid-cycle MUST NOT increment clean_streak or reduce cooldown_cycles
        def _ci_boom(sha: str, subset: Sequence[PromotionCandidate], **_kw: Any) -> Tuple[bool, List[str]]:
            raise RuntimeError("transient infra crash")

        with self.assertRaises(RuntimeError):
            isolate_and_build_promotion_head(
                cands, base_sha=base_sha, staging_branch="release-staging/split-boom",
                repo_dir=str(repo), verify_candidate_ci=_ci_boom, batch_size=16,
                split_config=cfg, telemetry_path=telemetry_file,
            )
        after_boom = json.loads(telemetry_file.read_text(encoding="utf-8"))
        self.assertEqual(after_boom["cooldown_cycles"], saved_tel["cooldown_cycles"])
        self.assertEqual(after_boom["clean_streak"], 0)

    def test_p5_staging_ref_manager_concurrent_push_and_lease_cleanup(self) -> None:
        repo, _bare, base_sha = _init_repo(self.root, with_bare=True)
        shas = [
            _make_commit_on_base(repo, base_sha, {f"p{i}.txt": f"v{i}\n"}, f"PR #{400 + i}")
            for i in range(3)
        ]
        gh = _LocalBareGH()
        barrier_in = threading.Barrier(3)
        barrier_out = threading.Barrier(3)

        def _fake_wait(_get_runs: Any, sha: str, **_kw: Any) -> Tuple[bool, List[str]]:
            barrier_in.wait(timeout=10.0)
            # While all 3 are in-flight simultaneously, verify all 3 remote branches exist!
            ls_out = gh._git_remote(["ls-remote", "--heads", "origin", "refs/heads/release-staging/*"], cwd=str(repo))
            self.assertEqual(len(ls_out.strip().splitlines()), 3)
            barrier_out.wait(timeout=10.0)
            return True, []

        mgr = promo_entry._StagingRefManager(
            gh,
            repo_dir=str(repo),
            staging_prefix="release-staging/split-2026-12-14",
            required_checks=("Test reachability",),
            timeout_per_pr=60,
            wait_for_checks=_fake_wait,
            preverified_ci_shas=(),
        )
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            futs = [
                ex.submit(
                    mgr.verify_candidate_ci_isolated,
                    shas[i],
                    (),
                    lane_id=f"split-{i}",
                    is_final_combined=False,
                )
                for i in range(3)
            ]
            for f in futs:
                ok, reasons = f.result()
                self.assertTrue(ok, reasons)

        mgr.cleanup(budget_seconds=10.0)
        leftover = gh._git_remote(["ls-remote", "--heads", "origin", "refs/heads/release-staging/*"], cwd=str(repo)).strip()
        self.assertEqual(leftover, "")

        # Verify ls-remote failure does NOT leak in_flight_branches, and low core quota raises RateLimitExceededError
        from gh_transient_retry import RateLimitExceededError
        class _LowQuotaGH(_LocalBareGH):
            def _run(self, _args: Sequence[str], **_kw: Any) -> str:
                return json.dumps({"resources": {"core": {"remaining": 50, "reset": int(time.time()) + 120}}})
            def _git_remote(self, subargs: Sequence[str], **_kw: Any) -> str:
                if subargs and subargs[0] == "ls-remote":
                    raise RuntimeError("network blip")
                return super()._git_remote(subargs, **_kw)

        low_mgr = promo_entry._StagingRefManager(
            _LowQuotaGH(), repo_dir=str(repo), staging_prefix="release-staging/split-low",
            required_checks=("Test reachability",), timeout_per_pr=60,
            wait_for_checks=_fake_wait, preverified_ci_shas=(),
            split_config=split_cfg.SplitExecutionConfig(min_core_rate_remaining=500),
        )
        with self.assertRaises(RuntimeError):
            low_mgr._allocate_fresh_remote_branch()
        self.assertEqual(low_mgr.in_flight_branches, set())
        with self.assertRaises(RateLimitExceededError):
            low_mgr._check_probe_budget_and_rate()


class TestDeployVerifierHardGates(unittest.TestCase):
    def test_p6_cgroup_dirs_and_telemetry_assertions(self) -> None:
        ok, surv = deploy_verify.verify_old_procs_zeroed(
            [(100, 1111), (200, 2222)],
            read_starttime_fn=lambda pid: None if pid == 100 else 9999,  # PID 200 reused -> OK!
        )
        self.assertTrue(ok)
        self.assertEqual(surv, [])

        ok_bad, surv_bad = deploy_verify.verify_old_procs_zeroed(
            [(100, 1111)],
            read_starttime_fn=lambda _pid: 1111,
        )
        self.assertFalse(ok_bad)
        self.assertEqual(surv_bad, ["100:1111"])

        d_ok, left = deploy_verify.verify_old_dirs_zeroed(
            ["/tmp/wt-oldinv-1"],
            ["/tmp/wt-newinv-1"],  # new invocation dir is allowed!
        )
        self.assertTrue(d_ok)
        self.assertEqual(left, [])

        good_logs = [
            "[turbo] event=supervisor_start repo=oahcom/aimba invocation_id=newinv scripts_sha=a5c5789012345678901234567890123456789012",
            "[turbo] event=cycle_start cst_date=2026-12-14 invocation_id=newinv scripts_sha=a5c5789012345678901234567890123456789012",
            '[release-train] split_plan={"mode":"auto","batch_size":64,"parallel_workers":4,"prescreen_ejected":1,"splits":3,"barrier_units":1}',
            '[release-train] parallel_split_result={"split_id":0,"units":2,"accepted":2,"ejected":0,"ci_ok":true,"worktree_cleaned":true}',
            '[release-train] combined_verify={"combined_ok":true,"accepted_count":4,"deferred_lanes":0,"worktree_cleaned":true,"elapsed_s":12.3}',
            "[turbo] event=cycle_end cst_date=2026-12-14 action=progress_immediate retry_class=progress blocker_kind=none sleep_seconds=0.0 exit_code=0 invocation_id=newinv scripts_sha=a5c5789012345678901234567890123456789012",
        ]
        res = deploy_verify.verify_cycle_telemetry_lines(
            good_logs,
            expected_scripts_sha="a5c5789012345678901234567890123456789012",
            expected_batch_size=64,
            expected_parallel_workers=4,
        )
        self.assertTrue(res.ok, res.reason)
        self.assertEqual(res.exit_code, 0)

        # Worktree not cleaned -> exit 22
        bad_wt = list(good_logs)
        bad_wt[3] = '[release-train] parallel_split_result={"split_id":0,"worktree_cleaned":false}'
        res_wt = deploy_verify.verify_cycle_telemetry_lines(bad_wt)
        self.assertFalse(res_wt.ok)
        self.assertEqual(res_wt.exit_code, 22)

        # Empty initial logs right after restart must return 24 (retryable), NOT 25 (immediate fail-fast)
        res_empty = deploy_verify.verify_cycle_telemetry_lines(
            [], expected_scripts_sha="a5c5789012345678901234567890123456789012",
        )
        self.assertFalse(res_empty.ok)
        self.assertEqual(res_empty.exit_code, 24)

        # Observed wrong scripts_sha must immediately return 25 (fail-fast)
        res_wrong_sha = deploy_verify.verify_cycle_telemetry_lines(
            good_logs, expected_scripts_sha="0000000000000000000000000000000000000000",
        )
        self.assertFalse(res_wrong_sha.ok)
        self.assertEqual(res_wrong_sha.exit_code, 25)

        # Uncaught traceback -> exit 23
        res_tb = deploy_verify.verify_cycle_telemetry_lines([*good_logs, "Traceback (most recent call last):"])
        self.assertFalse(res_tb.ok)
        self.assertEqual(res_tb.exit_code, 23)


if __name__ == "__main__":
    unittest.main()

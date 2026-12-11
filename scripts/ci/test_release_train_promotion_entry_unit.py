"""Unit tests for release_train_promotion_entry helpers and edge-case invariants."""
from __future__ import annotations

import io, sys, unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Sequence, Tuple
from unittest import mock

for _p in (Path(__file__).resolve().parents[2], Path(__file__).resolve().parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import release_train_promotion_entry as flat_entry  # noqa: E402
import scripts.ci.release_train_promotion_entry as pkg_entry  # noqa: E402
from scripts.ci.release_train_promotion_split import PromotionSplitResult  # noqa: E402

_OK = lambda *_a, **_k: (True, "OK")  # noqa: E731
_CI_OK = lambda *_a, **_k: (True, [])  # noqa: E731
_NOOP = lambda *_a, **_k: None  # noqa: E731
_NOW = datetime(2026, 12, 12, 0, 0, tzinfo=timezone.utc)
_COMMON = dict(
    repo="oahcom/aimba-release-train", repo_dir="/tmp/repo", lock_path=Path("/tmp/rt.lock"),
    today_branch="release/2026-12-12", tag_base="v2026.12.12", timeout_per_pr=30,
    batch_size=4, session_verifier=None, on_promotion_started=_NOOP,
)


def _pr(n: int, sha: str, title: str = "feat: pr") -> SimpleNamespace:
    return SimpleNamespace(number=n, head_sha=sha, comments=["APPROVE"], title=title)


class _FakeGH:
    def __init__(self, *, ls_outputs: Sequence[str] = (), fail_push_on: int = -1, push_exc: Any = None) -> None:
        self.git_calls: List[List[str]] = []
        self._ls, self._fail_push_on, self._pushes, self._push_exc = list(ls_outputs), fail_push_on, 0, push_exc

    def _git_remote(self, args: Sequence[str], *, cwd: str, timeout: int = 120) -> str:
        cmd = list(args)
        self.git_calls.append(cmd)
        if cmd and cmd[0] == "ls-remote":
            return self._ls.pop(0) if self._ls else ""
        if cmd and cmd[0] == "push":
            self._pushes += 1
            if self._pushes == self._fail_push_on:
                raise (self._push_exc or TimeoutError("simulated timeout after remote update"))
        return ""

    def get_check_runs(self, _sha: str) -> List[Dict[str, Any]]:
        return []


class ReleaseTrainPromotionEntryUnitTests(unittest.TestCase):
    def _mgr(self, gh: Any, branch: str, **kw: Any) -> Any:
        base = dict(repo_dir="/tmp/repo", staging_branch=branch, required_checks=("pytest",),
                    timeout_per_pr=30, wait_for_checks=_CI_OK, preverified_ci_shas=None)
        return pkg_entry._StagingRefManager(gh, **{**base, **kw})

    def _promote_kw(self, **kw: Any) -> Dict[str, Any]:
        base = dict(
            **_COMMON, expected_main_sha="a" * 40, accepted_prs=[101], candidate_prs=[_pr(101, "1" * 40)],
            required_checks=("pytest",), review_verifier=_OK, now=_NOW, wait_for_checks=_CI_OK,
            write_tx_checkpoint=_NOOP, clear_tx_checkpoint=_NOOP,
            run_phase2_promotion=lambda *_a, **_k: "v2026.12.12-1",
            owner_approval_callback=lambda s, p, *_r: (s, None, p),
        )
        return {**base, **kw}

    def _gate_kw(self, **kw: Any) -> Dict[str, Any]:
        base = dict(
            **_COMMON, staging_branch="release-staging/base", main_sha="a" * 40, last_good_sha="a" * 40,
            integrated_prs=[_pr(10, "1" * 40)], surviving_prs=[], active_required=("pytest",),
            target_now=_NOW, chatgpt_eval_cmd=None, approval_issue=None, session_db=None, ejected=[],
            push_staging_fn=_NOOP, wait_for_checks_fn=_CI_OK, verify_review_evidence_fn=_OK,
            verify_owner_session_fn=_OK, run_owner_approval_gate_fn=lambda *_a, **_k: ("b" * 40, [], None, [], [], "A"),
            write_tx_checkpoint_fn=_NOOP, clear_tx_checkpoint_fn=_NOOP,
            run_phase2_promotion_fn=lambda *_a, **_k: "v2026.12.12-1",
        )
        return {**base, **kw}

    def test_flat_and_package_exports_present(self) -> None:
        for mod in (flat_entry, pkg_entry):
            self.assertTrue(callable(mod.promote_approved_candidates))
            self.assertTrue(callable(mod.run_decoupled_promotion_with_owner_gate))

    def test_empty_candidates_and_unknown_sha_fail_closed(self) -> None:
        gh = _FakeGH()
        res = pkg_entry.promote_approved_candidates(gh, **self._promote_kw(accepted_prs=[999]))
        self.assertEqual((res.promoted, res.diagnostics, gh.git_calls), (False, ("no_candidates",), []))
        with self.assertRaisesRegex(RuntimeError, "Fail-Closed: no trusted PR ref"):
            pkg_entry._fetch_candidate_commit(gh, "/tmp/repo", {"1" * 40: 10}, "deadbeef" * 5)
        self.assertEqual(gh.git_calls, [])

    def test_build_candidates_maps_both_head_and_integrated_commit_sha(self) -> None:
        cands, pr_by_sha = pkg_entry._build_promotion_candidates(
            [10, 11], [_pr(10, "A" * 40, "int"), _pr(11, "B" * 40, "open")], [10], {10: "C" * 40},
        )
        self.assertEqual(([c.pr_number for c in cands], cands[0].sha), ([10, 11], "C" * 40))
        self.assertEqual((cands[0].is_open_pr, cands[1].is_open_pr), (False, True))
        self.assertEqual((pr_by_sha["a" * 40], pr_by_sha["c" * 40], pr_by_sha["b" * 40]), (10, 10, 11))

    def test_existing_remote_staging_ref_fails_closed_without_delete(self) -> None:
        gh = _FakeGH(ls_outputs=[f"{'9' * 40}\trefs/heads/release-staging/split-dup\n"])
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            pkg_entry.promote_approved_candidates(gh, **self._promote_kw())
        self.assertEqual([c[0] for c in gh.git_calls], ["ls-remote"])

    def test_staging_sync_idempotent_vs_verify_ci_and_preverified_short_circuit(self) -> None:
        gh, waits, sha1 = _FakeGH(), [], "1" * 40
        mgr = self._mgr(gh, "release-staging/split-u", wait_for_checks=lambda _f, s, **_k: (waits.append(s) or True, []), preverified_ci_shas=[sha1.upper()])
        mgr.sync_ref(sha1)
        mgr.sync_ref(sha1)
        self.assertEqual(len(gh.git_calls), 1)
        self.assertEqual(mgr.verify_candidate_ci(sha1, ()), (True, []))
        self.assertEqual((len(gh.git_calls), waits), (2, []))

    def test_staging_cleanup_refuses_drifted_sha_and_cleans_owned_timeout_sha(self) -> None:
        sha1, drifted = "1" * 40, "f" * 40
        gh_d = _FakeGH(ls_outputs=[f"{drifted}\trefs/heads/release-staging/split-d\n"])
        mgr_d = self._mgr(gh_d, "release-staging/split-d")
        mgr_d.sync_ref(sha1)
        err = io.StringIO()
        with redirect_stderr(err):
            mgr_d.cleanup()
        self.assertIn("refusing to delete an unowned SHA", err.getvalue())
        self.assertEqual([c for c in gh_d.git_calls if c[0] == "push" and c[-1].startswith(":refs/heads/")], [])

        gh_t = _FakeGH(ls_outputs=[f"{sha1}\trefs/heads/release-staging/split-to\n"], fail_push_on=1)
        mgr_t = self._mgr(gh_t, "release-staging/split-to")
        with self.assertRaises(TimeoutError):
            mgr_t.sync_ref(sha1)
        self.assertIn(sha1, mgr_t.attempted_shas)
        mgr_t.cleanup()
        self.assertEqual(len([c for c in gh_t.git_calls if c[0] == "push" and c[-1].startswith(":refs/heads/")]), 1)

        gh_r = _FakeGH(ls_outputs=[f"{sha1}\trefs/heads/release-staging/split-race\n"], fail_push_on=1,
                       push_exc=RuntimeError("failed to push some refs: [rejected] (stale info)"))
        mgr_r = self._mgr(gh_r, "release-staging/split-race")
        with self.assertRaisesRegex(RuntimeError, "stale info"):
            mgr_r.sync_ref(sha1)
        mgr_r.cleanup()
        self.assertEqual([c for c in gh_r.git_calls if c[0] == "push" and c[-1].startswith(":refs/heads/")], [])

        sha2 = "2" * 40
        gh_m = _FakeGH(ls_outputs=[f"{sha2}\trefs/heads/release-staging/split-multi\n"], fail_push_on=2,
                       push_exc=RuntimeError("failed to push some refs: [rejected] (stale info)"))
        mgr_m = self._mgr(gh_m, "release-staging/split-multi")
        mgr_m.sync_ref(sha1)
        with self.assertRaisesRegex(RuntimeError, "stale info"):
            mgr_m.sync_ref(sha2)
        self.assertNotIn(sha2, mgr_m.attempted_shas)
        err_m = io.StringIO()
        with redirect_stderr(err_m):
            mgr_m.cleanup()
        self.assertIn("refusing to delete an unowned SHA", err_m.getvalue())
        self.assertEqual([c for c in gh_m.git_calls if c[0] == "push" and c[-1].startswith(":refs/heads/")], [])

    def test_unknown_prepared_pr_fails_closed_without_calling_owner_gate(self) -> None:
        gate_called = False
        def gate_fn(*_a: Any, **_k: Any) -> Tuple[Any, ...]:
            nonlocal gate_called
            gate_called = True
            return ("a" * 40, [], None, [], [], "A")
        def trigger(_gh: Any, **kw: Any) -> PromotionSplitResult:
            kw["owner_approval_callback"]("b" * 40, [10, 999])
            raise AssertionError("unreachable")
        with self.assertRaisesRegex(RuntimeError, "cannot be mapped to trusted candidate metadata"):
            pkg_entry.run_decoupled_promotion_with_owner_gate(_FakeGH(), **self._gate_kw(run_owner_approval_gate_fn=gate_fn, promote_fn=trigger))
        self.assertFalse(gate_called)

    def test_ejected_conflict_deferral_owner_reject_and_legacy_fallback_error_tolerance(self) -> None:
        class _LegacyFailGH:
            def __init__(self) -> None:
                self.calls: List[Tuple[int, str]] = []
            def eject_pr(self, pr_number: int, reason: str) -> None:
                self.calls.append((pr_number, reason))
                if pr_number == 203:
                    raise RuntimeError("transient 502 on legacy 2-arg eject")

        gh, ejected_out, skipped_out = _LegacyFailGH(), [], []
        fake_res = PromotionSplitResult(
            promoted=True, main_before="a" * 40, promoted_main="b" * 40, today_branch="release/2026-12-12",
            release_tag="v2026.12.12-1", accepted_prs=(200,), accepted_shas=("b" * 40,), skipped_idempotent_prs=(205,),
            ejected=(
                SimpleNamespace(pr_number=201, stage="owner_reject", reason="owner C rejected"),
                SimpleNamespace(pr_number=202, stage="merge_back", reason="merge_back_conflict_with_release_branch"),
                SimpleNamespace(pr_number=203, stage="ci", reason="ci_failed"),
                SimpleNamespace(pr_number=204, stage="ci", reason="ci_failed_ok"),
            ),
            diagnostics=(),
            owner_rejection_metadata={201: {"owner_id": "C", "session_id": "s-c", "summary": "bad", "release_sha": "b" * 40}},
        )
        err = io.StringIO()
        meta_out: Dict[str, Any] = {}
        with redirect_stderr(err), mock.patch.object(pkg_entry, "notify_rejected_integrated_prs") as mock_notify:
            res = pkg_entry.run_decoupled_promotion_with_owner_gate(
                gh, **self._gate_kw(integrated_prs=[_pr(n, f"{n % 10}" * 40) for n in range(200, 206)],
                                    batch_size=6, ejected=ejected_out, skipped=skipped_out,
                                    phase2_meta_out=meta_out, promote_fn=lambda *_a, **_k: fake_res),
            )
        self.assertTrue(res[7])
        self.assertEqual(([pr for pr, _ in gh.calls], [e["number"] for e in ejected_out]), ([203, 204], [201, 202, 203, 204]))
        self.assertEqual(skipped_out, [(205, "already_promoted_patch_id")])
        self.assertEqual(meta_out, {"today_branch_converged": True, "issue_close_summary": {}})
        self.assertIn("failed to eject integrated PR #203", err.getvalue())
        mock_notify.assert_called_once()
        self.assertEqual(mock_notify.call_args.args[1], [201])


if __name__ == "__main__":
    unittest.main()

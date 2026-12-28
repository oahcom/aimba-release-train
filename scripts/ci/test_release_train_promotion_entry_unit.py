"""Unit tests for release_train_promotion_entry helpers and invariants."""
from __future__ import annotations

import io, sys, unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace as NS
from typing import Any, Dict, List, Sequence, Tuple
from unittest import mock

for _p in (Path(__file__).resolve().parents[2], Path(__file__).resolve().parent):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import release_train_promotion_entry as flat_entry  # noqa: E402
import scripts.ci.release_train_promotion_entry as pkg_entry  # noqa: E402
from scripts.ci.release_train_promotion_split import PromotionSplitResult  # noqa: E402

_OK, _CI, _NO = (lambda *_a, **_k: (True, "OK")), (lambda *_a, **_k: (True, [])), (lambda *_a, **_k: None)
_NOW, _TAG = datetime(2026, 12, 12, tzinfo=timezone.utc), (lambda *_a, **_k: "v1")
_B = dict(repo="o/r", repo_dir="/t", lock_path=Path("/t/l"), today_branch="release/2026-12-12", tag_base="v1", timeout_per_pr=30, batch_size=4, session_verifier=None, on_promotion_started=_NO)
_pr = lambda n, s: NS(number=n, head_sha=s, comments=["APPROVE"], title="f")  # noqa: E731
_dels = lambda g: [c for c in g.calls if c[0] == "push" and c[-1].startswith(":refs/heads/")]  # noqa: E731


class _GH:
    def __init__(self, ls: Sequence[str] = (), fail: int = -1, exc: Any = None) -> None:
        self.calls: List[List[str]] = []
        self._ls, self._fail, self._n, self._exc = list(ls), fail, 0, exc

    def _git_remote(self, args: Sequence[str], *, cwd: str, timeout: int = 120) -> str:
        c = list(args)
        self.calls.append(c)
        if c and c[0] == "ls-remote":
            return self._ls.pop(0) if self._ls else ""
        if c and c[0] == "push":
            self._n += 1
            if self._n == self._fail:
                raise (self._exc or TimeoutError("timeout"))
        return ""

    def get_check_runs(self, _s: str) -> List[Dict[str, Any]]:
        return []


class ReleaseTrainPromotionEntryUnitTests(unittest.TestCase):
    def _mgr(self, g: Any, br: str, **kw: Any) -> Any:
        return pkg_entry._StagingRefManager(g, **{**dict(repo_dir="/t", staging_prefix=br, required_checks=("p",), timeout_per_pr=30, wait_for_checks=_CI, preverified_ci_shas=None), **kw})

    def _pkw(self, **kw: Any) -> Dict[str, Any]:
        return {**dict(**_B, expected_main_sha="a" * 40, accepted_prs=[101], candidate_prs=[_pr(101, "1" * 40)], required_checks=("p",), review_verifier=_OK, now=_NOW, wait_for_checks=_CI, write_tx_checkpoint=_NO, clear_tx_checkpoint=_NO, run_phase2_promotion=_TAG, owner_approval_callback=lambda s, p, *_r: (s, None, p)), **kw}

    def _gkw(self, **kw: Any) -> Dict[str, Any]:
        return {**dict(**_B, staging_branch="rs/b", main_sha="a" * 40, last_good_sha="a" * 40, integrated_prs=[_pr(10, "1" * 40)], surviving_prs=[], active_required=("p",), target_now=_NOW, chatgpt_eval_cmd=None, approval_issue=None, session_db=None, ejected=[], push_staging_fn=_NO, wait_for_checks_fn=_CI, verify_review_evidence_fn=_OK, verify_owner_session_fn=_OK, run_owner_approval_gate_fn=lambda *_a, **_k: ("b" * 40, [], None, [], [], "A"), write_tx_checkpoint_fn=_NO, clear_tx_checkpoint_fn=_NO, run_phase2_promotion_fn=_TAG), **kw}

    def test_exports_candidates_and_fail_closed(self) -> None:
        for mod in (flat_entry, pkg_entry):
            self.assertTrue(callable(mod.promote_approved_candidates) and callable(mod.run_decoupled_promotion_with_owner_gate))
        g = _GH()
        r = pkg_entry.promote_approved_candidates(g, **self._pkw(accepted_prs=[999]))
        self.assertEqual((r.promoted, r.diagnostics, g.calls), (False, ("no_candidates",), []))
        with self.assertRaisesRegex(RuntimeError, "no trusted PR ref"):
            pkg_entry._fetch_candidate_commit(g, "/t", {"1" * 40: 10}, "0" * 40)
        cs, m = pkg_entry._build_promotion_candidates([10, 11], [_pr(10, "A" * 40), _pr(11, "B" * 40)], [10], {10: "C" * 40})
        self.assertEqual(([c.pr_number for c in cs], cs[0].sha, cs[0].is_open_pr, cs[1].is_open_pr, m["a" * 40], m["c" * 40], m["b" * 40]), ([10, 11], "C" * 40, False, True, 10, 10, 11))
        g2 = _GH([f"{'9' * 40}\trefs/heads/rs/dup\n"])
        with self.assertRaisesRegex(RuntimeError, "already exists"):
            self._mgr(g2, "rs/dup").sync_ref("1" * 40)
        self.assertEqual([c[0] for c in g2.calls], ["ls-remote"])

    def test_staging_sync_verify_and_lease_cleanup(self) -> None:
        s1, s2, dr, stale = "1" * 40, "2" * 40, "f" * 40, RuntimeError("[rejected] (stale info)")
        g, w = _GH(["", "", f"{s1}\trefs/heads/rs/u-prev\n"]), []
        mgr = self._mgr(g, "rs/u", wait_for_checks=lambda _f, s, **_k: (w.append(s) or True, []), preverified_ci_shas=[s1.upper()])
        mgr.sync_ref(s1)
        mgr.sync_ref(s1)  # idempotent when active_remote_branch & last_remote_sha match
        self.assertEqual((len(g.calls), mgr.verify_candidate_ci(s1, ()), w), (2, (True, []), []))
        # verify_candidate_ci allocates a fresh branch and deletes previous one
        self.assertGreaterEqual(len(_dels(g)), 1)

        # Unowned remote SHA refuses delete with warning
        gx1 = _GH(["", f"{dr}\trefs/heads/rs/d\n"])
        m1 = self._mgr(gx1, "rs/d")
        m1.sync_ref(s1)
        err1 = io.StringIO()
        with redirect_stderr(err1):
            m1.cleanup()
        self.assertEqual((len(_dels(gx1)), "unowned SHA" in err1.getvalue()), (0, True))

        # Lease rejection on initial push removes tracked branch so cleanup does not delete
        gx2 = _GH([""], fail=1, exc=stale)
        m2 = self._mgr(gx2, "rs/r")
        with self.assertRaises(Exception):
            m2.sync_ref(s1)
        m2.cleanup()
        self.assertEqual(len(_dels(gx2)), 0)

    def test_unknown_prepared_pr_and_ejected_dispatch(self) -> None:
        called = False
        def gate(*_a: Any, **_k: Any) -> Tuple[Any, ...]:
            nonlocal called
            called = True
            return ("a" * 40, [], None, [], [], "A")
        def trig(_g: Any, **kw: Any) -> PromotionSplitResult:
            kw["owner_approval_callback"]("b" * 40, [10, 999])
            raise AssertionError("unreachable")
        with self.assertRaisesRegex(RuntimeError, "trusted candidate metadata"):
            pkg_entry.run_decoupled_promotion_with_owner_gate(_GH(), **self._gkw(run_owner_approval_gate_fn=gate, promote_fn=trig))
        self.assertFalse(called)

        class _LGH:
            def __init__(self) -> None:
                self.calls: List[Tuple[int, str]] = []
            def eject_pr(self, n: int, r: str) -> None:
                self.calls.append((n, r))
                if n == 203:
                    raise RuntimeError("502")

        g, ej, sk, meta, err = _LGH(), [], [], {}, io.StringIO()
        fake = PromotionSplitResult(
            True, "a" * 40, "b" * 40, "release/2026-12-12", "v1", (200,), ("b" * 40,), (205,),
            (NS(pr_number=201, stage="owner_reject", reason="c"), NS(pr_number=202, stage="merge_back", reason="merge_back_conflict_with_release_branch"), NS(pr_number=203, stage="ci", reason="ci"), NS(pr_number=204, stage="ci", reason="ok")),
            (), owner_rejection_metadata={201: {"owner_id": "C", "session_id": "s", "summary": "bad", "release_sha": "b" * 40}},
        )
        with redirect_stderr(err), mock.patch.object(pkg_entry, "notify_rejected_integrated_prs") as mn:
            res = pkg_entry.run_decoupled_promotion_with_owner_gate(g, **self._gkw(integrated_prs=[_pr(n, f"{n % 10}" * 40) for n in range(200, 206)], batch_size=6, ejected=ej, skipped=sk, phase2_meta_out=meta, promote_fn=lambda *_a, **_k: fake))
        self.assertTrue(res[7])
        self.assertEqual(([p for p, _ in g.calls], [e["number"] for e in ej], sk, meta), ([203, 204], [201, 202, 203, 204], [(205, "already_promoted_patch_id")], {"today_branch_converged": True, "issue_close_summary": {}, "promotion_diagnostics": [], "promotion_idempotent_noop": False}))
        self.assertIn("PR #203", err.getvalue())
        self.assertEqual(mn.call_args.args[1], [201])

        meta2: Dict[str, Any] = {}
        noop = PromotionSplitResult(
            False, "a" * 40, "a" * 40, "release/2026-12-12", None, (), (), (205,), (),
            ("skipped_idempotent_prs=#205",),
        )
        res2 = pkg_entry.run_decoupled_promotion_with_owner_gate(
            _GH(), **self._gkw(integrated_prs=[_pr(205, "2" * 40)], phase2_meta_out=meta2, promote_fn=lambda *_a, **_k: noop),
        )
        self.assertEqual(
            (res2[7], meta2["promotion_idempotent_noop"], meta2["promotion_diagnostics"]),
            (False, True, ["skipped_idempotent_prs=#205"]),
        )
        meta3: Dict[str, Any] = {}
        res3 = pkg_entry.run_decoupled_promotion_with_owner_gate(
            _GH(), **self._gkw(integrated_prs=[_pr(205, "2" * 40), _pr(206, "3" * 40)], phase2_meta_out=meta3, promote_fn=lambda *_a, **_k: noop),
        )
        self.assertEqual((res3[7], meta3["promotion_idempotent_noop"]), (False, False))


if __name__ == "__main__":
    unittest.main()

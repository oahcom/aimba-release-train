"""Unit tests for Issue #10 Stage 1 linear orchestration stages."""
from __future__ import annotations

import dataclasses
import unittest
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci import release_train_stages as rts


def _pf(strict: bool = False) -> rts.PreflightContext:
    cfg = rts.TrainRunConfig("oahcom/test", False, Path("/tmp/t.lock"), 60, 4, strict, None, None, None, 0)
    return rts.PreflightContext(
        cfg, mock.Mock(), SimpleNamespace(selection_status="today", carryover_from=None),
        date(2026, 12, 10), datetime(2026, 12, 10, tzinfo=rt.CST),
        "release/2026-12-10", "release/2026-12-11", "v2026.12.10", False, None, None, (), (),
    )


class ReleaseTrainStagesTest(unittest.TestCase):
    def test_stage_contexts_are_frozen(self) -> None:
        pf = _pf()
        au = rts.IntegrationAuditContext("/tmp/f", "a" * 40, "a" * 40, "release-staging/2026-12-10", ("chk",), (), False, {})
        rh = rts.RehearsalContext("b" * 40, ())
        ap = rts.ApprovalStageResult("b" * 40, (1,), None, (), (), "A", False, None)
        pr = rts.PromotionStageResult(False, None)
        for obj, attr, val in ((pf.config, "batch_size", 9), (pf, "next_branch", "x"), (au, "partial_batch", True), (rh, "last_good_sha", "c"), (ap, "chief_owner", "B"), (pr, "promoted", True)):
            with self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(obj, attr, val)

    def test_stage_promotion_early_exits_never_touch_next_branch(self) -> None:
        au = rts.IntegrationAuditContext("/tmp/f", "a" * 40, "a" * 40, "release-staging/2026-12-10", ("chk",), (), False, {})
        for pf, dec, sha in ((_pf(False), None, "b" * 40), (_pf(False), SimpleNamespace(approved=False), "b" * 40), (_pf(False), SimpleNamespace(approved=True), "a" * 40), (_pf(True), SimpleNamespace(approved=True), "b" * 40)):
            fake_rt = mock.Mock()
            res = rts.stage_promotion_and_rotation(pf, au, rts.ApprovalStageResult(sha, (), dec, (), (), "A", False, None), on_promotion_started=mock.Mock(), ejected=[], rt=fake_rt)
            self.assertFalse(res.promoted)
            self.assertIsNone(res.release_tag)
            fake_rt.execute_phase2_promotion_with_toctou.assert_not_called()


if __name__ == "__main__":
    unittest.main()

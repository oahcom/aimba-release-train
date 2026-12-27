#!/usr/bin/env python3
"""Unit tests for R2 closure guards (P2-5 parse_bool_env, owner-gate-bg lock pass-through, rollover error guard, receipt tamper fail-closed)."""

from __future__ import annotations

import hashlib
import io
import sys
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _CI_DIR.parent.parent
for _p in (str(_CI_DIR), str(_REPO_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _release_train_auto_merge as auto_merge  # noqa: E402
import _release_train_auto_merge_helpers as auto_merge_helpers  # noqa: E402
import _release_train_integration_helpers as integration_helpers  # noqa: E402
import _release_train_turbo_lifecycle as turbo_lifecycle  # noqa: E402
import release_train_common as common  # noqa: E402
import release_train_evidence_cli as evidence_cli  # noqa: E402
import release_train_phase2 as phase2  # noqa: E402
import release_train_turbo as turbo  # noqa: E402
import repo_profile  # noqa: E402


class ParseBoolEnvUnifiedTests(unittest.TestCase):
    def test_security_sensitive_toggles_raise_on_invalid(self) -> None:
        self.assertTrue(common._is_verdict_relax_hyphen_tech_terms_enabled({"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "1"}))
        self.assertFalse(common._is_verdict_relax_hyphen_tech_terms_enabled({"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "0"}))
        with self.assertRaises(ValueError):
            common._is_verdict_relax_hyphen_tech_terms_enabled({"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "true"})

        self.assertTrue(repo_profile.is_sync_pr_compliance_enabled({"AIMBA_SYNC_PR_COMPLIANCE": "true"}))
        self.assertFalse(repo_profile.is_sync_pr_compliance_enabled({"AIMBA_SYNC_PR_COMPLIANCE": "0"}))
        with self.assertRaises(ValueError):
            repo_profile.is_sync_pr_compliance_enabled({"AIMBA_SYNC_PR_COMPLIANCE": "yes"})

    def test_operational_toggles_warn_and_return_false_on_invalid(self) -> None:
        cases = [
            (
                "AIMBA_OWNER_GATE_STALE_RERUN_ENABLED",
                lambda env: auto_merge_helpers.is_stale_rerun_enabled(env=env),
            ),
            (
                "AIMBA_OWNER_GATE_BG_LOOP_ENABLED",
                lambda env: turbo_lifecycle.resolve_owner_gate_bg_loop_enabled(None, env=env),
            ),
            (
                "AIMBA_ROLLOVER_RETARGET_ENABLED",
                lambda env: integration_helpers.parse_rollover_bool_env("AIMBA_ROLLOVER_RETARGET_ENABLED", default=True, env=env),
            ),
            (
                "AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED",
                lambda env: integration_helpers.parse_rollover_bool_env("AIMBA_ROLLOVER_RETARGET_COMMENT_ENABLED", default=True, env=env),
            ),
            (
                "AIMBA_OWNER_GATE_AUTO_SQUASH_MERGE",
                lambda env: auto_merge.is_auto_squash_merge_enabled(env=env, default=True),
            ),
        ]
        for env_name, fn in cases:
            with self.subTest(env_name=env_name):
                buf = io.StringIO()
                with redirect_stderr(buf):
                    res = fn({env_name: "bogus_invalid"})
                self.assertFalse(res)
                self.assertIn("WARNING", buf.getvalue())
                self.assertIn(env_name, buf.getvalue())


class RolloverErrorGuardTests(unittest.TestCase):
    def test_rollover_retarget_error_status_does_not_mark_completed(self) -> None:
        self.assertFalse(turbo._rollover_retarget_succeeded(None))
        self.assertFalse(turbo._rollover_retarget_succeeded({}))
        self.assertFalse(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "error", "detail": "boom"}}))
        self.assertFalse(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": " ERROR "}}))
        self.assertTrue(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "ok", "retargeted": 2}}))
        self.assertTrue(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "noop"}}))


class OwnerGateBgLockPassthroughTests(unittest.TestCase):
    def test_owner_gate_bg_passes_derived_ref_update_lock_path(self) -> None:
        custom_lock = Path("/tmp/custom-train-dir/custom-train.lock")
        expected_ref_lock = phase2.derive_ref_update_lock_path(custom_lock)
        captured_sup_kwargs: dict[str, object] = {}
        captured_hook_kwargs: dict[str, object] = {}

        class _FakeSup:
            def __init__(self, **kwargs):
                captured_sup_kwargs.update(kwargs)
                self.lock_file = Path(kwargs["lock_file"])
                self._stop_requested = False

            def _build_interruptible_gh_cli(self, dry_run: bool = False):
                return object()

            def _run_interruptible_gh(self, argv_gh, timeout_seconds: int = 30):
                return None

            def run_forever(self, max_cycles: int | None = None, close_on_exit: bool = True) -> int:
                return 0

            def close(self):
                return None

        def _fake_hooks(**kwargs):
            captured_hook_kwargs.update(kwargs)
            return {"owner_gate": {"actions": 0}}

        with (
            mock.patch.object(turbo_lifecycle._turbo_helpers, "run_pre_cycle_governance_hooks", side_effect=_fake_hooks),
            mock.patch.object(turbo_lifecycle, "start_embedded_http_trigger", return_value=(None, False)),
            mock.patch.object(turbo_lifecycle, "resolve_owner_gate_bg_loop_enabled", return_value=True),
            mock.patch.object(turbo_lifecycle.signal, "signal"),
        ):
            rc = turbo_lifecycle.run_turbo_cli(
                ["--lock-file", str(custom_lock), "--max-cycles", "1"],
                supervisor_cls=_FakeSup,
                convergence_hook_builder=lambda **kw: None,
                script_dir=_CI_DIR,
            )
            bg_fn = captured_sup_kwargs.get("owner_gate_bg_fn")
            self.assertIsNotNone(bg_fn)
            bg_fn("2026-12-26", active_branch="release/2026-12-26", auto_squash_merge=True)
        self.assertEqual(rc, 0)
        self.assertEqual(captured_hook_kwargs.get("ref_update_lock_path"), expected_ref_lock)


class HandleGeminiReceiptsBoundaryTests(unittest.TestCase):
    def _slots(self):
        return [("reviewer_a", "gemini-session-1", "gemini", "prompt-text", "reply-text")]

    def _sha256(self, text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def test_tamper_error_fails_closed_without_record(self) -> None:
        calls: list[str] = []

        def _fake_invoke(subcmd, payload, *, cfg):
            calls.append(subcmd)
            raise evidence_cli.EvidenceCliError("HMAC signature mismatch / receipt tampered")

        with mock.patch.object(evidence_cli, "invoke_gemini_receipt_cmd", side_effect=_fake_invoke):
            with self.assertRaises(evidence_cli.EvidenceCliError):
                evidence_cli.handle_gemini_receipts(
                    slots=self._slots(),
                    repo="oahcom/aimba-release-train",
                    pr_number=503,
                    head_sha="a" * 40,
                    apply=True,
                    skip_record=False,
                    cfg={"timeout_s": 5.0},
                    is_gemini_fn=lambda p: p == "gemini",
                    sha256_fn=self._sha256,
                )
        self.assertEqual(calls, ["verify"])

    def test_absent_receipt_falls_through_to_record_then_verifies(self) -> None:
        calls: list[str] = []

        def _fake_invoke(subcmd, payload, *, cfg):
            calls.append(subcmd)
            if len(calls) == 1:
                raise evidence_cli.EvidenceCliError("receipt not found in trusted gemini receipts db")
            return {"ok": True}

        with mock.patch.object(evidence_cli, "invoke_gemini_receipt_cmd", side_effect=_fake_invoke):
            res = evidence_cli.handle_gemini_receipts(
                slots=self._slots(),
                repo="oahcom/aimba-release-train",
                pr_number=503,
                head_sha="a" * 40,
                apply=True,
                skip_record=False,
                cfg={"timeout_s": 5.0},
                is_gemini_fn=lambda p: p == "gemini",
                sha256_fn=self._sha256,
            )
        self.assertEqual(calls, ["verify", "record-pr-review", "verify"])
        self.assertEqual(res, "verified")


if __name__ == "__main__":
    unittest.main()

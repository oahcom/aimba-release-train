#!/usr/bin/env python3
"""Unit tests for S0-1 release protection dedup and bounded TTL cache."""
from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci import _release_train_turbo_helpers as helpers
from scripts.ci.release_train_github import GitHubCLI

REPO = "oahcom/AiMemoryBrainArchitecture"


class TestS01ReleaseProtectionDedup(unittest.TestCase):
    def setUp(self) -> None:
        helpers._clear_release_protection_cache()
        self.addCleanup(helpers._clear_release_protection_cache)
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.tmp = Path(self._td.name)

    def test_a_owner_gate_bg_skips_duplicate_protection_and_rollover_while_explicit_hooks_still_run(self) -> None:
        # Production owner_gate_bg_fn pattern: run_main_sync=False, run_owner_gate=True
        with mock.patch.object(helpers, "_reconcile_active_release_protection") as mock_rec, \
             mock.patch.object(helpers, "_retarget_rollover_prs_if_needed") as mock_ret, \
             contextlib.redirect_stdout(io.StringIO()):
            summary = helpers.run_pre_cycle_governance_hooks(
                repo=REPO,
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                active_release_branch="release/2026-12-17",
                owner_gate_fn=lambda **_kw: [],
            )
        mock_rec.assert_not_called()
        mock_ret.assert_not_called()
        self.assertIsNone(summary["release_protection"])
        self.assertIsNone(summary["rollover_retarget"])

        # Explicit reconcile_protection_fn / retarget_rollover_fn stay 100% compatible even with run_main_sync=False
        calls: list[str] = []
        with contextlib.redirect_stdout(io.StringIO()):
            summary_explicit = helpers.run_pre_cycle_governance_hooks(
                repo=REPO,
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                active_release_branch="release/2026-12-17",
                reconcile_protection_fn=lambda _r, br, _d: (calls.append(f"prot:{br}"), {"branch": br, "status": "reconciled"})[1],
                retarget_rollover_fn=lambda _r, br: (calls.append(f"rollover:{br}"), {"status": "retargeted"})[1],
                owner_gate_fn=lambda **_kw: (calls.append("gate"), [])[1],
            )
        self.assertEqual(calls, ["prot:release/2026-12-17", "rollover:release/2026-12-17", "gate"])
        self.assertEqual(summary_explicit["release_protection"]["status"], "reconciled")
        self.assertEqual(summary_explicit["rollover_retarget"]["status"], "retargeted")

        # Explicit run_release_protection=True / False overrides default coupling to run_main_sync
        with mock.patch.object(helpers, "_reconcile_active_release_protection", return_value={"status": "reconciled"}) as mock_rec, \
             contextlib.redirect_stdout(io.StringIO()):
            helpers.run_pre_cycle_governance_hooks(
                repo=REPO,
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=False,
                run_owner_gate=True,
                run_release_protection=True,
                active_release_branch="release/2026-12-17",
                owner_gate_fn=lambda **_kw: [],
            )
            mock_rec.assert_called_once()
            mock_rec.reset_mock()
            helpers.run_pre_cycle_governance_hooks(
                repo=REPO,
                cst_date="2026-12-17",
                repo_dir=self.tmp,
                run_main_sync=True,
                run_owner_gate=False,
                run_release_protection=False,
                active_release_branch="release/2026-12-17",
                main_sync_fn=lambda **_kw: type("R", (), {"action": "in_sync", "pr_number": None})(),
            )
            mock_rec.assert_not_called()

    def test_b_ttl_cache_hit_skips_github_put_and_returns_isolated_copy(self) -> None:
        with mock.patch.object(GitHubCLI, "branch_exists", return_value=True) as mock_exists, \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate", "rust-gates"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put, \
             contextlib.redirect_stdout(io.StringIO()):
            first = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)
            first["status"] = "mutated_first"
            first["extra"] = "polluted"

            # Case-insensitive repo key hit
            second = helpers._reconcile_active_release_protection(REPO.upper(), "release/2026-12-17", self.tmp)
            second["status"] = "mutated_second"
            third = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)

        mock_exists.assert_called_once_with("release/2026-12-17")
        mock_put.assert_called_once_with("release/2026-12-17", ["pr-gate", "rust-gates"], locked=False)
        self.assertTrue(second.get("cached"))
        self.assertEqual(third, {"branch": "release/2026-12-17", "status": "reconciled", "strict": False, "locked": False, "cached": True})

    def test_c_req_checks_change_invalidates_cache_immediately(self) -> None:
        checks = [["pr-gate", "rust-gates"], ["pr-gate", "rust-gates", "ci-contract"]]
        with mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", side_effect=checks), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put, \
             contextlib.redirect_stdout(io.StringIO()):
            r1 = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)
            r2 = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)

        self.assertNotIn("cached", r1)
        self.assertNotIn("cached", r2)
        self.assertEqual(mock_put.call_count, 2)
        self.assertEqual(mock_put.call_args_list[1].args[1], ["pr-gate", "rust-gates", "ci-contract"])

    def test_d_error_skipped_missing_and_dry_run_are_never_cached(self) -> None:
        with mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            # dry_run
            r_dry = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp, dry_run=True)
            self.assertEqual(r_dry["status"], "dry_run")
            self.assertEqual(len(helpers._RELEASE_PROTECTION_CACHE), 0)

            # skipped_missing
            with mock.patch.object(GitHubCLI, "branch_exists", return_value=False):
                r_miss = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)
            self.assertEqual(r_miss["status"], "skipped_missing")
            self.assertEqual(len(helpers._RELEASE_PROTECTION_CACHE), 0)

            # error
            with mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
                 mock.patch.object(GitHubCLI, "reconcile_integration_release_protection", side_effect=RuntimeError("HTTP 502")):
                r_err = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)
            self.assertEqual(r_err["status"], "error")
            self.assertEqual(len(helpers._RELEASE_PROTECTION_CACHE), 0)

    def test_e_ttl_env_zero_disables_cache_plus_invalid_fallback_and_clamp(self) -> None:
        for bad in ("abc", "nan", "inf", "-inf", ""):
            with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": bad}, clear=False):
                self.assertEqual(helpers._resolve_release_protection_ttl_seconds(), 300.0)
        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "99999"}, clear=False):
            self.assertEqual(helpers._resolve_release_protection_ttl_seconds(), 3600.0)
        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "-10"}, clear=False):
            self.assertEqual(helpers._resolve_release_protection_ttl_seconds(), 0.0)

        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "0"}, clear=False), \
             mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection") as mock_put, \
             contextlib.redirect_stdout(io.StringIO()):
            r1 = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)
            r2 = helpers._reconcile_active_release_protection(REPO, "release/2026-12-17", self.tmp)
        self.assertEqual(mock_put.call_count, 2)
        self.assertNotIn("cached", r1)
        self.assertNotIn("cached", r2)
        self.assertEqual(len(helpers._RELEASE_PROTECTION_CACHE), 0)

    def test_f_bounded_cache_evicts_expired_first_then_oldest_at_64_cap(self) -> None:
        now_box = [1000.0]

        def _fake_monotonic() -> float:
            now_box[0] += 1.0
            return now_box[0]

        with mock.patch.dict(os.environ, {"AIMBA_RELEASE_PROTECTION_TTL_SECONDS": "300"}, clear=False), \
             mock.patch.object(helpers.time, "monotonic", side_effect=_fake_monotonic), \
             mock.patch.object(GitHubCLI, "branch_exists", return_value=True), \
             mock.patch("scripts.ci.release_train_selection.load_required_checks", return_value=["pr-gate"]), \
             mock.patch.object(GitHubCLI, "reconcile_integration_release_protection"), \
             contextlib.redirect_stdout(io.StringIO()):
            # Fill 64 live entries (oldest is b-00)
            for i in range(64):
                helpers._reconcile_active_release_protection(REPO, f"release/b-{i:02d}", self.tmp)
            self.assertEqual(len(helpers._RELEASE_PROTECTION_CACHE), 64)

            # 65th live entry evicts oldest (b-00)
            helpers._reconcile_active_release_protection(REPO, "release/b-64", self.tmp)
            self.assertEqual(len(helpers._RELEASE_PROTECTION_CACHE), 64)
            self.assertNotIn((REPO.lower(), "release/b-00"), helpers._RELEASE_PROTECTION_CACHE)
            self.assertIn((REPO.lower(), "release/b-64"), helpers._RELEASE_PROTECTION_CACHE)

            # Mark b-10 as expired while b-01 is still live; 66th entry should evict expired b-10, not live b-01
            b10_key = (REPO.lower(), "release/b-10")
            _, chk, payload = helpers._RELEASE_PROTECTION_CACHE[b10_key]
            helpers._RELEASE_PROTECTION_CACHE[b10_key] = (now_box[0] - 500.0, chk, payload)

            helpers._reconcile_active_release_protection(REPO, "release/b-65", self.tmp)
            self.assertEqual(len(helpers._RELEASE_PROTECTION_CACHE), 64)
            self.assertNotIn(b10_key, helpers._RELEASE_PROTECTION_CACHE)
            self.assertIn((REPO.lower(), "release/b-01"), helpers._RELEASE_PROTECTION_CACHE)
            self.assertIn((REPO.lower(), "release/b-65"), helpers._RELEASE_PROTECTION_CACHE)


if __name__ == "__main__":
    unittest.main()

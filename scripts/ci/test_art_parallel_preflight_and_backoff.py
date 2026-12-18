"""Targeted unit tests for decoupled ART parallelization and ejected_rescan_immediate backoff."""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from scripts.ci import owner_gate_state as ogs
from scripts.ci import pr_owner_gate as pog
from scripts.ci import pr_preflight_cli as preflight
from scripts.ci import release_train_turbo as turbo
from scripts.ci.owner_gate_state import PreDispatchBudgetExhaustedError


def _fake_identity(prs: tuple[int, ...] = (101, 102)) -> turbo.WorkIdentity:
    return turbo.WorkIdentity(
        cst_date="2026-12-19",
        main_sha="a" * 40,
        today_branch="release/2026-12-19",
        today_branch_sha="b" * 40,
        eligible_prs=prs,
    )


class TestPreflightParallelization(unittest.TestCase):
    def test_resolve_preflight_max_workers_default_env_and_clamping(self) -> None:
        self.assertEqual(preflight.resolve_preflight_max_workers(None, env={}), 4)
        self.assertEqual(preflight.resolve_preflight_max_workers(None, env={"AIMBA_PREFLIGHT_MAX_WORKERS": "8"}), 8)
        self.assertEqual(preflight.resolve_preflight_max_workers(None, env={"AIMBA_PREFLIGHT_MAX_WORKERS": "99"}), 16)
        self.assertEqual(preflight.resolve_preflight_max_workers(None, env={"AIMBA_PREFLIGHT_MAX_WORKERS": "0"}), 4)
        self.assertEqual(preflight.resolve_preflight_max_workers(None, env={"AIMBA_PREFLIGHT_MAX_WORKERS": "-3"}), 4)
        self.assertEqual(preflight.resolve_preflight_max_workers(None, env={"AIMBA_PREFLIGHT_MAX_WORKERS": "bad"}), 4)
        self.assertEqual(preflight.resolve_preflight_max_workers(2, env={"AIMBA_PREFLIGHT_MAX_WORKERS": "8"}), 2)
        self.assertEqual(preflight.resolve_preflight_max_workers(25, env={}), 16)
        self.assertEqual(preflight.resolve_preflight_max_workers(0, env={}), 4)
        self.assertEqual(preflight.resolve_preflight_max_workers(True, env={}), 4)  # type: ignore[arg-type]

    def test_dispatch_preflight_prompts_concurrent_and_deterministic_order(self) -> None:
        head_sha = "1" * 40
        plan = {
            "base_sha": "0" * 40,
            "head_sha": head_sha,
            "chief_owner": "A",
            "prompts": {
                "layer1": {"prompt": "p-layer1"},
                "layer2_owner_B": {"owner": "B", "is_chief_owner": False, "prompt": "p-B"},
                "layer2_owner_C": {"owner": "C", "is_chief_owner": False, "prompt": "p-C"},
                "layer2_owner_D": {"owner": "D", "is_chief_owner": False, "prompt": "p-D"},
            },
        }
        reusable = {
            "layer2_owner_B": {
                "reusable": True,
                "verdict": "APPROVE",
                "session_id": "11111111-1111-1111-1111-111111111111",
                "via": "receipts",
            }
        }
        barrier = threading.Barrier(3, timeout=3.0)
        seen_prompts: list[str] = []
        seen_lock = threading.Lock()

        def _fake_run(argv: Any, *, input: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            with seen_lock:
                seen_prompts.append(input)
            barrier.wait()
            if input == "p-layer1":
                time.sleep(0.06)
            elif input == "p-C":
                time.sleep(0.03)
            sid = "22222222-2222-2222-2222-222222222222"
            return subprocess.CompletedProcess(
                args=argv,
                returncode=0,
                stdout=f"ok:{input}",
                stderr=f"verified_conversation_id={sid}\n",
            )

        with mock.patch.object(preflight.subprocess, "run", side_effect=_fake_run), \
             mock.patch.object(preflight, "_validate_owner_dispatch", return_value={"validation_ok": True, "verdict": "APPROVE"}):
            out = preflight.dispatch_preflight_prompts(
                plan,
                eval_cmd="echo ok",
                reusable_receipts=reusable,
                max_workers=3,
            )

        self.assertEqual(list(out.keys()), ["layer1", "layer2_owner_B", "layer2_owner_C", "layer2_owner_D"])
        self.assertEqual(len(seen_prompts), 3)
        self.assertTrue(out["layer2_owner_B"]["reused"])
        self.assertEqual(out["layer1"]["stdout"], "ok:p-layer1")
        self.assertEqual(out["layer2_owner_C"]["stdout"], "ok:p-C")
        self.assertEqual(out["layer2_owner_D"]["stdout"], "ok:p-D")

    def test_dispatch_preflight_prompts_pre_dispatch_budget_without_live_raises_pre_dispatch_error(self) -> None:
        plan = {
            "base_sha": "0" * 40,
            "head_sha": "1" * 40,
            "chief_owner": "A",
            "prompts": {
                "p1": {"prompt": "one"},
                "p2": {"prompt": "two"},
            },
        }
        with mock.patch.object(preflight.subprocess, "run") as mock_run:
            with self.assertRaises(PreDispatchBudgetExhaustedError):
                preflight.dispatch_preflight_prompts(
                    plan,
                    eval_cmd="echo ok",
                    deadline_monotonic=100.0,
                    min_dispatch_budget_seconds=5.0,
                    clock_fn=lambda: 98.0,
                    max_workers=2,
                )
        mock_run.assert_not_called()

    def test_dispatch_preflight_prompts_budget_after_live_dispatch_raises_timeout_and_sets_local_abort(self) -> None:
        plan = {
            "base_sha": "0" * 40,
            "head_sha": "1" * 40,
            "chief_owner": "A",
            "prompts": {
                "p1": {"prompt": "one"},
                "p2": {"prompt": "two"},
                "p3": {"prompt": "three"},
            },
        }
        started_live = threading.Event()
        calls_lock = threading.Lock()
        clock_calls = [0]

        def _clock() -> float:
            with calls_lock:
                clock_calls[0] += 1
                idx = clock_calls[0]
            if idx == 1:
                return 10.0
            started_live.wait(timeout=2.0)
            return 100.0

        def _fake_run(argv: Any, *, input: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            started_live.set()
            time.sleep(0.05)
            return subprocess.CompletedProcess(args=argv, returncode=0, stdout="ok", stderr="")

        with mock.patch.object(preflight.subprocess, "run", side_effect=_fake_run):
            with self.assertRaises(TimeoutError):
                preflight.dispatch_preflight_prompts(
                    plan,
                    eval_cmd="echo ok",
                    deadline_monotonic=100.0,
                    min_dispatch_budget_seconds=1.0,
                    clock_fn=_clock,
                    max_workers=3,
                )

    def test_dispatch_preflight_prompts_local_abort_propagates_primary_error(self) -> None:
        plan = {
            "base_sha": "0" * 40,
            "head_sha": "1" * 40,
            "chief_owner": "A",
            "prompts": {
                "p1": {"prompt": "boom"},
                "p2": {"prompt": "waiter"},
            },
        }
        sem = threading.BoundedSemaphore(1)
        entered_boom = threading.Event()

        def _fake_run(argv: Any, *, input: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            if input == "boom":
                entered_boom.set()
                time.sleep(0.05)
                raise RuntimeError("primary dispatch failure")
            return subprocess.CompletedProcess(args=argv, returncode=0, stdout="ok", stderr="")

        with mock.patch.object(preflight.subprocess, "run", side_effect=_fake_run):
            with self.assertRaisesRegex(RuntimeError, "primary dispatch failure"):
                preflight.dispatch_preflight_prompts(
                    plan,
                    eval_cmd="echo ok",
                    dispatch_semaphore=sem,
                    max_workers=2,
                )
        self.assertTrue(entered_boom.is_set())


class TestOwnerMaxWorkersAndStagger(unittest.TestCase):
    def test_resolve_owner_max_workers_default_env_and_clamping(self) -> None:
        self.assertEqual(ogs.resolve_owner_max_workers(None, env={}), 4)
        self.assertEqual(ogs.resolve_owner_max_workers(None, env={"AIMBA_OWNER_MAX_WORKERS": "6"}), 6)
        self.assertEqual(ogs.resolve_owner_max_workers(None, env={"AIMBA_OWNER_MAX_WORKERS": "64"}), 16)
        self.assertEqual(ogs.resolve_owner_max_workers(None, env={"AIMBA_OWNER_MAX_WORKERS": "0"}), 4)
        self.assertEqual(ogs.resolve_owner_max_workers(None, env={"AIMBA_OWNER_MAX_WORKERS": "-2"}), 4)
        self.assertEqual(ogs.resolve_owner_max_workers(None, env={"AIMBA_OWNER_MAX_WORKERS": "abc"}), 4)
        self.assertEqual(ogs.resolve_owner_max_workers(1, env={"AIMBA_OWNER_MAX_WORKERS": "6"}), 1)
        self.assertEqual(ogs.resolve_owner_max_workers(32, env={}), 16)
        self.assertEqual(ogs.resolve_owner_max_workers(0, env={}), 4)
        self.assertEqual(ogs.resolve_owner_max_workers(False, env={}), 4)  # type: ignore[arg-type]

    def test_collect_cmd_owner_approvals_uses_resolve_owner_max_workers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            session_db = root / "sessions.db"
            session_db.write_text("", encoding="utf-8")
            ctx = pog.OwnerGateRoundContext(
                tmpdir=root,
                main_sha="a" * 40,
                staging_branch="staging",
                last_good_sha="b" * 40,
                round_num=1,
                owners_cfg={"owners": {}},
                accepted=[101],
                integrated_pr_nums=[101],
                changed_files=[],
                diff_summary="",
                impacted_module_owners=["B"],
                chief_owner="A",
                baseline_only=False,
                partial_batch=False,
                source_release_branch=None,
                repo="oahcom/AiMemoryBrainArchitecture",
                pr_head_shas={},
            )
            captured_workers: list[int] = []

            def _fake_stage1(**kwargs: Any) -> list[tuple[str, Any, Any]]:
                captured_workers.append(kwargs["owner_max_workers"])
                return [("B", None, None)]

            with mock.patch.dict(os.environ, {"AIMBA_OWNER_MAX_WORKERS": "99"}, clear=False), \
                 mock.patch.object(pog, "collect_git_raw_diff_entries", return_value={}), \
                 mock.patch.object(pog, "compute_owner_domain_scope_fingerprint", return_value="fp"), \
                 mock.patch.object(pog, "build_round_owner_prompt", return_value="prompt"):
                pog.collect_cmd_owner_approvals(
                    ctx,
                    chatgpt_eval_cmd="echo ok",
                    session_db=str(session_db),
                    pr_worker_sessions=[],
                    approval_diagnostics=[],
                    verify_owner_session_fn=lambda *a, **k: (True, "ok"),
                    find_verified_owner_session_fn=lambda *a, **k: None,
                    owner_max_workers=None,
                    owner_retry_attempts=1,
                    owner_retry_delay_seconds=0.0,
                    fallback_eval_cmd=None,
                    sleep_fn=lambda _s: None,
                    dispatch_stage1_fn=_fake_stage1,
                )
            self.assertEqual(captured_workers, [16])

    def test_scan_release_prs_wires_submit_stagger_fn_when_concurrent_prs_le_1(self) -> None:
        seen_stagger: list[Any] = []
        pr = {
            "number": 101,
            "headRefOid": "a" * 40,
            "baseRefName": "release/2026-12-19",
            "isDraft": False,
            "author": {"login": "trusted-bot"},
            "labels": [{"name": "ready-for-release"}],
        }

        def _fake_review(
            repo: str,
            pr_obj: Any,
            *,
            eval_cmd: str = "",
            repo_root: Path = Path("."),
            submit_stagger_fn: Any = None,
            **kwargs: Any,
        ) -> pog.OwnerReviewOutcome:
            seen_stagger.append(submit_stagger_fn)
            if submit_stagger_fn is not None:
                submit_stagger_fn()
            return pog.OwnerReviewOutcome(passed=True, status="passed", summary="ok")

        with tempfile.TemporaryDirectory() as td:
            actions = pog.scan_release_prs_for_owner_gate(
                "oahcom/AiMemoryBrainArchitecture",
                active_release_branch="release/2026-12-19",
                trusted_logins=("trusted-bot",),
                eval_cmd="echo ok",
                attempt_state_path=Path(td) / "attempts.json",
                list_prs_fn=lambda _r, _b: [pr],
                get_comments_fn=lambda _r, _n: [],
                run_owner_review_fn=_fake_review,
                post_comment_fn=lambda _r, _n, _b: None,
                rerun_pr_gate_fn=lambda _r, _s, **_k: 0,
                remove_retry_label_fn=lambda _r, _n: None,
                max_concurrent_prs=1,
                submit_stagger_seconds=1.5,
                clock_fn=lambda: 100.0,
                auto_squash_merge=False,
            )

        self.assertEqual(len(actions), 1)
        self.assertEqual(len(seen_stagger), 1)
        self.assertTrue(callable(seen_stagger[0]))


class TestTurboEjectedRescanBackoff(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)
        self.lock_file = self.tmp / "rt.lock"
        self.digest_path = self.tmp / "digest.json"
        self.digest_path.write_text(json.dumps({"head_sha": "a" * 40}), encoding="utf-8")

    def tearDown(self) -> None:
        self._td.cleanup()

    def _make_sup(self, run_cycle_fn: Any, fetch_id_fn: Any) -> turbo.TurboSupervisor:
        return turbo.TurboSupervisor(
            repo="oahcom/AiMemoryBrainArchitecture",
            release_train_cmd=("python3", "-c", "pass"),
            lock_file=self.lock_file,
            baseline_digest_path=self.digest_path,
            health_check_fn=lambda: turbo.HealthCheckResult(True, "ok"),
            fetch_work_identity_fn=fetch_id_fn,
            run_cycle_fn=run_cycle_fn,
            digest_wait_fn=lambda _sha: True,
        )

    def test_ejected_rescan_does_not_bypass_blocked_transient_rate_limit(self) -> None:
        identities = iter([_fake_identity(prs=(101, 102)), _fake_identity(prs=(102,))])
        payload = json.dumps({
            "status": "blocked",
            "promoted": False,
            "ejected_prs": [{"number": 101, "reason": "ci"}],
            "retry_class": "blocked_transient",
            "retry_after_seconds": 180,
            "blocker_kind": "rate_limit",
        })
        sup = self._make_sup(lambda _c, _d: (2, payload, ""), lambda _d: next(identities))
        self.assertEqual(sup.run_once(), ("backoff_transient:rate_limit", 180.0))

    def test_ejected_rescan_does_not_bypass_blocked_transient_exponential_backoff(self) -> None:
        identities = iter([_fake_identity(prs=(101, 102)), _fake_identity(prs=(102,))])
        payload = json.dumps({
            "status": "blocked",
            "promoted": False,
            "ejected_prs": [{"number": 101, "reason": "ci"}],
            "retry_class": "blocked_transient",
            "retry_after_seconds": 120,
            "blocker_kind": "ci_timeout",
        })
        sup = self._make_sup(lambda _c, _d: (2, payload, ""), lambda _d: next(identities))
        self.assertEqual(sup.run_once(), ("backoff_transient:ci_timeout", 60.0))

    def test_ejected_rescan_still_immediate_for_blocked_permanent(self) -> None:
        identities = iter([_fake_identity(prs=(101, 102)), _fake_identity(prs=(102,))])
        payload = json.dumps({
            "status": "blocked",
            "promoted": False,
            "ejected_prs": [{"number": 101, "reason": "ci"}],
            "retry_class": "blocked_permanent",
            "retry_after_seconds": 120,
            "blocker_kind": "ejected_prs",
        })
        sup = self._make_sup(lambda _c, _d: (2, payload, ""), lambda _d: next(identities))
        self.assertEqual(sup.run_once(), ("ejected_rescan_immediate", 0.0))


if __name__ == "__main__":
    unittest.main()

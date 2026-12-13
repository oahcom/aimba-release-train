"""Unit tests for AIMBA_OWNER_MAX_WORKERS resolution and single-PR parallel owner dispatch."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest import mock

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import pr_preflight_cli
import release_train_owner_dispatch as rtod


class TestOwnerMaxWorkersConcurrency(unittest.TestCase):
    def test_resolve_owner_max_workers_bounds_and_defaults(self) -> None:
        self.assertEqual(rtod.resolve_owner_max_workers({}), rtod.DEFAULT_OWNER_MAX_WORKERS)
        self.assertEqual(rtod.resolve_owner_max_workers({"AIMBA_OWNER_MAX_WORKERS": "11"}), 11)
        self.assertEqual(
            rtod.resolve_owner_max_workers({"AIMBA_OWNER_MAX_WORKERS": "999"}),
            rtod.MAX_ALLOWED_OWNER_WORKERS,
        )
        for bad in ("", "0", "-3", "abc"):
            self.assertEqual(
                rtod.resolve_owner_max_workers({"AIMBA_OWNER_MAX_WORKERS": bad}),
                rtod.DEFAULT_OWNER_MAX_WORKERS,
            )

    def test_dispatch_preflight_prompts_runs_owners_in_parallel_and_preserves_order(self) -> None:
        barrier = threading.Barrier(3, timeout=5.0)
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_run(argv, *, input, capture_output, text, timeout, check, env):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                barrier.wait()
            finally:
                with lock:
                    active -= 1
            return subprocess.CompletedProcess(argv, 0, stdout=f"ok:{input}", stderr="")

        plan = {
            "base_sha": "a" * 40,
            "head_sha": "b" * 40,
            "chief_owner": "A",
            "prompts": {
                "owner_B": {"prompt": "pB"},
                "owner_C": {"prompt": "pC"},
                "owner_D": {"prompt": "pD"},
            },
        }
        with mock.patch.dict(os.environ, {"AIMBA_OWNER_MAX_WORKERS": "11"}, clear=False):
            with mock.patch.object(pr_preflight_cli.subprocess, "run", side_effect=fake_run):
                results = pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd="echo ok")

        self.assertGreaterEqual(peak, 3)
        self.assertEqual(list(results.keys()), ["owner_B", "owner_C", "owner_D"])
        self.assertEqual(results["owner_C"]["stdout"], "ok:pC")

    def test_dispatch_preflight_prompts_respects_sequential_override(self) -> None:
        lock = threading.Lock()
        active = 0
        peak = 0

        def fake_run(argv, *, input, capture_output, text, timeout, check, env):
            nonlocal active, peak
            with lock:
                active += 1
                peak = max(peak, active)
            try:
                return subprocess.CompletedProcess(argv, 0, stdout=f"seq:{input}", stderr="")
            finally:
                with lock:
                    active -= 1

        plan = {
            "base_sha": "a" * 40,
            "head_sha": "b" * 40,
            "chief_owner": "A",
            "prompts": {"owner_B": {"prompt": "pB"}, "owner_C": {"prompt": "pC"}},
        }
        with mock.patch.object(pr_preflight_cli.subprocess, "run", side_effect=fake_run):
            results = pr_preflight_cli.dispatch_preflight_prompts(plan, eval_cmd="echo ok", max_workers=1)

        self.assertEqual(peak, 1)
        self.assertEqual(list(results.keys()), ["owner_B", "owner_C"])

    def test_dispatch_stage1_module_owners_reads_env_when_omitted(self) -> None:
        captured: dict[str, int] = {}

        def fake_parallel(pending, *, owner_max_workers, abort_event, dispatch_one):
            captured["workers"] = owner_max_workers
            return {oid: (f"ok-{oid}", None) for oid, _, _ in pending}

        with mock.patch.dict(os.environ, {"AIMBA_OWNER_MAX_WORKERS": "11"}, clear=False):
            with mock.patch.object(rtod, "_execute_pending_stage1_parallel", side_effect=fake_parallel):
                out = rtod.dispatch_stage1_module_owners(
                    owner_prompts=[("B", "pB"), ("C", "pC")],
                    eval_argv=["echo"],
                    round_num=1,
                    last_good_sha="a" * 40,
                    session_db="/tmp/none.sqlite3",
                    base_forbidden_sessions=[],
                    verify_owner_session_fn=lambda *a, **k: (False, ""),
                    find_verified_owner_session_fn=lambda *a, **k: None,
                )

        self.assertEqual(captured["workers"], 11)
        self.assertEqual([oid for oid, _, _ in out], ["B", "C"])


if __name__ == "__main__":
    unittest.main()

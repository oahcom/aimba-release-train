"""Focused regression tests for Issue #481: source-level Phase 0 fail-closed transient audit guard."""
from __future__ import annotations

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from _release_train_attested_replay import _eject_isolated_unverified_prs
from _release_train_batch_floor import eval_isolation_scan_start, should_stop_isolation_scan
from _release_train_integration_sync import _record_stream_unverified
from _release_train_turbo_helpers import (
    STALL_BREAKER_BOUNDED_THRESHOLDS,
    STALL_BREAKER_EXEMPT_BLOCKERS,
    SameStateStallBreaker,
    classify_retry_outcome_impl,
)
from gh_transient_retry import (
    RateLimitExceededError,
    enrich_pr_with_rest_fallback,
    fail_closed_on_transient_errors,
    is_rate_limit_error,
    is_transient_audit_record,
    is_transient_error,
    pause_transient_fail_closed,
    run_with_transient_retry,
)
from release_train_common import isolate_unverified_with_atomic_bundles
from release_train_integration import (
    IntegrationAuditBlockedError,
    TransientAuditError,
    audit_integrated_commits,
)
from release_train_selection_replay import (
    _audit_with_isolation_slot_budget,
    _resolve_unverified_isolation,
)


def _sha(n: int) -> str:
    return f"{n:040x}"


def _valid_meta(pr_num: int, sha: str, branch: str = "release/2026-12-26") -> dict:
    return {
        "number": pr_num,
        "state": "MERGED",
        "baseRefName": branch,
        "headRefOid": sha,
        "mergeCommit": {"oid": sha},
        "labels": [],
        "comments": [],
    }


class TestTransientAuditFailClosed(unittest.TestCase):
    """High-signal end-to-end and boundary tests for Phase 0 transient transport fail-closed."""

    def test_01_phase0_transport_guard_escapes_nested_except_and_preserves_permanent_errors(self) -> None:
        # 1) Exhausted transient errors escape arbitrary nested `except Exception:` O(1) and run finally cleanups.
        transient_cases = (
            RuntimeError('Post "https://api.github.com/graphql": EOF'),
            RuntimeError("HTTP 502 Bad Gateway"),
            ConnectionResetError(),
            ConnectionRefusedError(),
            ConnectionAbortedError(),
            BrokenPipeError(),
            ConnectionError("socket dropped"),
            TimeoutError(),
        )
        for exc in transient_cases:
            with self.subTest(transient=repr(exc)):
                cleaned = False
                with self.assertRaises(TransientAuditError) as ctx:
                    with fail_closed_on_transient_errors(TransientAuditError.from_cause):
                        try:
                            try:
                                run_with_transient_retry(
                                    lambda _e=exc: (_ for _ in ()).throw(_e),
                                    attempts=1,
                                    sleep_fn=lambda _s: None,
                                )
                            except Exception:
                                self.fail("nested except Exception must never swallow Phase 0 transient abort")
                        finally:
                            cleaned = True
                self.assertTrue(cleaned)
                self.assertIsInstance(ctx.exception, IntegrationAuditBlockedError)

        # 2) RateLimitExceededError (direct or via returned error: 403 primary RL) escapes nested `except Exception:` intact.
        for rl_exc in (
            RateLimitExceededError("exhausted", wait_seconds=90),
            RuntimeError("gh: API rate limit exceeded (HTTP 403); returned error: 403"),
        ):
            with self.subTest(rate_limit=repr(rl_exc)):
                with self.assertRaises(RateLimitExceededError):
                    with fail_closed_on_transient_errors(TransientAuditError.from_cause):
                        try:
                            run_with_transient_retry(
                                lambda _e=rl_exc: (_ for _ in ()).throw(_e),
                                attempts=1,
                                sleep_fn=lambda _s: None,
                            )
                        except Exception:
                            self.fail("nested except Exception must never swallow RateLimitExceededError")

        # 3) Permanent auth/validation/cert/404/bug errors NEVER trigger Phase 0 escape.
        for perm in (
            RuntimeError("gh: HTTP 401 Unauthorized"),
            RuntimeError("gh: HTTP 403 Forbidden"),
            RuntimeError("fatal: The requested URL returned error: 403"),
            RuntimeError("gh: HTTP 404 Not Found"),
            RuntimeError("HTTP 422 Unprocessable Entity"),
            RuntimeError("x509: certificate signed by unknown authority"),
            KeyError("missing_field"),
        ):
            with self.subTest(permanent=repr(perm)):
                caught: list[Exception] = []
                with fail_closed_on_transient_errors(TransientAuditError.from_cause):
                    try:
                        run_with_transient_retry(
                            lambda _e=perm: (_ for _ in ()).throw(_e),
                            attempts=1,
                            sleep_fn=lambda _s: None,
                        )
                    except Exception as e:
                        caught.append(e)
                self.assertEqual(len(caught), 1)
                self.assertIs(caught[0], perm)

        # 4) pause_transient_fail_closed() keeps best-effort blocks & GraphQL->REST fallback working;
        #    if BOTH GraphQL and REST fallback fail transiently, Phase 0 still aborts O(1).
        with fail_closed_on_transient_errors(TransientAuditError.from_cause):
            res = enrich_pr_with_rest_fallback(
                lambda: run_with_transient_retry(
                    lambda: (_ for _ in ()).throw(RuntimeError("HTTP 502 Bad Gateway")),
                    attempts=1,
                    sleep_fn=lambda _s: None,
                ),
                lambda: {"fallback": True},
            )
            self.assertEqual(res, {"fallback": True})

            with self.assertRaises(TransientAuditError):
                with fail_closed_on_transient_errors(TransientAuditError.from_cause):
                    enrich_pr_with_rest_fallback(
                        lambda: run_with_transient_retry(
                            lambda: (_ for _ in ()).throw(RuntimeError("HTTP 502 Bad Gateway")),
                            attempts=1,
                            sleep_fn=lambda _s: None,
                        ),
                        lambda: run_with_transient_retry(
                            lambda: (_ for _ in ()).throw(RuntimeError("HTTP 503 Service Unavailable")),
                            attempts=1,
                            sleep_fn=lambda _s: None,
                        ),
                    )

            # Permanent REST fallback error (e.g. 401/404) must surface directly, NOT be masked as TransientAuditError.
            with self.assertRaisesRegex(RuntimeError, "HTTP 401 Unauthorized"):
                with fail_closed_on_transient_errors(TransientAuditError.from_cause):
                    enrich_pr_with_rest_fallback(
                        lambda: run_with_transient_retry(
                            lambda: (_ for _ in ()).throw(RuntimeError("HTTP 502 Bad Gateway")),
                            attempts=1,
                            sleep_fn=lambda _s: None,
                        ),
                        lambda: (_ for _ in ()).throw(RuntimeError("gh: HTTP 401 Unauthorized")),
                    )

            swallowed: list[Exception] = []
            with pause_transient_fail_closed():
                try:
                    run_with_transient_retry(
                        lambda: (_ for _ in ()).throw(RuntimeError("HTTP 502 Bad Gateway")),
                        attempts=1,
                        sleep_fn=lambda _s: None,
                    )
                except Exception as e:
                    swallowed.append(e)
            self.assertEqual(len(swallowed), 1)

        # 5) returned error: 403 with rate-limit vs plain 403 classifier checks.
        self.assertTrue(is_rate_limit_error(RuntimeError("gh: API rate limit exceeded (HTTP 403); returned error: 403")))
        self.assertFalse(is_rate_limit_error(RuntimeError("The requested URL returned error: 403")))
        self.assertFalse(is_transient_error(RuntimeError("The requested URL returned error: 403")))

    def test_02_vm43_incident_direct_audit_short_circuits_and_never_ejects(self) -> None:
        branch = "release/2026-12-26"
        raw_shas = [_sha(i) for i in range(1, 6)]
        subjects = {sha: f"fix: commit {idx} (#{3917 + idx})" for idx, sha in enumerate(raw_shas, 1)}
        fetch_calls: list[int] = []

        def _fetch(pr_num: int) -> dict:
            fetch_calls.append(pr_num)
            raise RuntimeError('Post "https://api.github.com/graphql": EOF')

        audit_calls: list[list[str]] = []
        def _run_audit(shas):
            audit_calls.append(list(shas))
            return audit_integrated_commits(
                [{"sha": s, "subject": subjects[s]} for s in shas],
                _fetch,
                lambda _m: (True, "ok"),
                integration_branch=branch,
            )

        with mock.patch("release_train_selection_replay._slice_and_verify_batch_prefix", return_value=(raw_shas[:2], True, raw_shas[1])):
            selected, _partial, _cut, verified, unverified = _audit_with_isolation_slot_budget(
                mock.MagicMock(), "/tmp", _sha(0), raw_shas, set(),
                effective_max=2, bridge_expanded=False, isolate_unverified=True,
                get_subject=subjects.__getitem__, get_pr_meta=_fetch, resolve_pr_num=lambda _s: None,
                is_bridge=lambda _s: False, batch_state={}, run_audit_fn=_run_audit,
            )
        self.assertEqual(fetch_calls, [3918])
        self.assertEqual(len(audit_calls), 1)
        self.assertEqual(selected, raw_shas[:2])
        self.assertEqual(verified, [])
        self.assertEqual(len(unverified), 1)
        self.assertTrue(is_transient_audit_record(unverified[0]))
        self.assertFalse(eval_isolation_scan_start(verified, unverified, selected, partial_batch=True, effective_max=2, isolate_unverified=True)[2])
        self.assertTrue(should_stop_isolation_scan(unverified, isolate_unverified=True))

        ejected: list[dict] = []
        with self.assertRaises(TransientAuditError):
            _resolve_unverified_isolation(
                verified, unverified, isolate_unverified=True, get_pr_meta=_fetch,
                ejected=ejected, partial_batch=True, batch_state={}, has_candidate_prs=True,
            )
        self.assertEqual(ejected, [])

        # Dual-import module identity check
        import release_train_integration as bare_mod
        import scripts.ci.release_train_integration as pkg_mod
        self.assertIs(bare_mod.TransientAuditError, pkg_mod.TransientAuditError)

    def test_03_stream_wave_and_eject_defense_in_depth_and_negative_boundaries(self) -> None:
        # Stream wave transient record fails closed with TransientAuditError
        with self.assertRaises(TransientAuditError):
            _record_stream_unverified(
                [{"commit": {"sha": _sha(20)}, "pr_number": 4100, "reason": "audit error: HTTP 502 Bad Gateway", "transient": True}],
                isolate_unverified=True, replay_ejections=[], ejected=[], blocking_pool=[],
            )

        # Defense-in-depth: _eject_isolated_unverified_prs skips transient & mve rows, still ejects real missing evidence
        gh_mock = mock.MagicMock()
        _eject_isolated_unverified_prs(
            gh_mock,
            [
                {"pr_number": 4101, "reason": "audit error: EOF", "transient": True},
                {"pr_number": 4102, "reason": "malformed labels", "metadata_validation_error": "malformed labels"},
                {"pr_number": 4103, "reason": "missing AIMBA_REVIEW_EVIDENCE"},
            ],
            "release/2026-12-26",
        )
        self.assertEqual(gh_mock.eject_pr.call_count, 1)
        self.assertEqual(gh_mock.eject_pr.call_args.args[0], 4103)

        # isolate_unverified_with_atomic_bundles propagates transient/deferred/metadata_validation_error flags
        ejected: list[dict] = []
        isolate_unverified_with_atomic_bundles(
            [],
            [{"commit": {"sha": _sha(21)}, "pr_number": 4104, "reason": "malformed", "deferred": True, "metadata_validation_error": "bad"}],
            get_pr_meta=lambda _n: {},
            ejected=ejected,
            allow_empty_verified=True,
        )
        self.assertTrue(ejected[0].get("deferred"))
        self.assertEqual(ejected[0].get("metadata_validation_error"), "bad")

        # Negative boundaries on is_transient_audit_record
        self.assertFalse(is_transient_audit_record({"pr_number": 4105, "reason": "missing AIMBA_REVIEW_EVIDENCE for timeout/EOF fix"}))
        self.assertFalse(is_transient_audit_record({"pr_number": 4106, "reason": "deferred_orphan_attested_commit", "transient": True}))
        self.assertFalse(is_transient_audit_record({"pr_number": 4107, "reason": "audit error: HTTP 401 Unauthorized", "transient": True}))

    def test_04_cherry_pick_abort_on_transient_escape(self) -> None:
        import release_train_git_utils as git_utils

        git_cmds: list[list[str]] = []
        def _fake_git(args):
            git_cmds.append(list(args))
            return SimpleNamespace(returncode=0, stdout="", stderr="")

        with mock.patch.object(
            git_utils,
            "_select_conflict_reconciliation_strategy",
            side_effect=lambda *_a, **_k: run_with_transient_retry(
                lambda: (_ for _ in ()).throw(RuntimeError("proxyconnect tcp: EOF")),
                attempts=1,
                sleep_fn=lambda _s: None,
            ),
        ):
            with self.assertRaises(TransientAuditError):
                with fail_closed_on_transient_errors(TransientAuditError.from_cause):
                    git_utils._try_reconcile_cherry_pick_conflict(
                        _sha(30), {"a.py"}, (), "origin/main", _fake_git, missing_ancestor=False,
                    )
        self.assertIn(["cherry-pick", "--abort"], git_cmds)

    def test_05_release_train_main_and_turbo_bounded_recovery(self) -> None:
        import release_train as rt
        import release_train_turbo as rtt

        # 1) release_train.main distinguishes TransientAuditError vs permanent IntegrationAuditBlockedError
        for err, exp_type, exp_rc, exp_bk in (
            (TransientAuditError([{"commit": {"sha": _sha(40)}, "pr_number": 5001, "reason": "audit error: EOF", "transient": True}]), "TransientAuditError", "blocked_transient", "audit_transient_error"),
            (IntegrationAuditBlockedError([{"commit": {"sha": _sha(41)}, "pr_number": 5002, "reason": "missing evidence"}]), "IntegrationAuditBlockedError", "blocked_permanent", "audit_blocked"),
        ):
            buf = io.StringIO()
            with (
                mock.patch.object(rt, "check_github_rate_limit_budget", return_value=None),
                mock.patch.object(rt, "run_release_train", side_effect=err),
                redirect_stdout(buf),
            ):
                rc = rt.main(["--repo", "oahcom/AiMemoryBrainArchitecture"])
            self.assertEqual(rc, rt.BLOCKED_EXIT_CODE)
            payload = json.loads(buf.getvalue())
            self.assertEqual((payload["error_type"], payload["retry_class"], payload["blocker_kind"]), (exp_type, exp_rc, exp_bk))

        # 2) Bounded stall-breaker: threshold=10 (not unboundedly exempt), recovers on cycle 3 without pre-filled retry_class
        self.assertNotIn("audit_transient_error", STALL_BREAKER_EXEMPT_BLOCKERS)
        self.assertEqual(STALL_BREAKER_BOUNDED_THRESHOLDS.get("audit_transient_error"), 10)
        dummy = SimpleNamespace(_stall_breaker=SameStateStallBreaker(threshold=2), _last_blocked_identity=None, permanent_poll_seconds=60.0)
        post_id = SimpleNamespace(main_sha="a" * 40, today_branch_sha="b" * 40)
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            for i in range(10):
                reason = (
                    f"audit error: read tcp 127.0.0.1:{46342 + i}->127.0.0.1:7897: read: connection reset by peer"
                    if i % 2 == 0
                    else 'audit error: Post "https://api.github.com/graphql": EOF'
                )
                outcome = SimpleNamespace(blocker_kind="audit_transient_error", retry_after_seconds=60, summary={"promoted": False, "blocking_reason": reason})
                res = rtt.TurboSupervisor._check_same_state_stall(dummy, outcome, post_id)
                if i < 9:
                    self.assertIsNone(res)
                else:
                    self.assertEqual(res, ("wait_blocked:same_state_stall", 60.0))
        self.assertIn("STALL_CIRCUIT_OPEN", err_buf.getvalue())

        ident = rtt.WorkIdentity("2026-12-26", "a" * 40, "release/2026-12-26", "b" * 40, (3918,))
        recovered = rtt.WorkIdentity("2026-12-26", "c" * 40, "release/2026-12-26", "c" * 40, ())
        transient_json = json.dumps({"status": "blocked", "promoted": False, "error_type": "TransientAuditError", "blocking_reason": "audit error: EOF"})
        outcomes_iter = iter([
            (2, transient_json, ""),
            (2, transient_json, ""),
            (0, json.dumps({"status": "promoted", "promoted": True, "main_before": "a" * 40, "main_after": "c" * 40}), ""),
        ])
        fetches_iter = iter([ident, ident, ident, ident, ident, recovered])
        with tempfile.TemporaryDirectory(prefix="art-481-turbo-") as td:
            sup = rtt.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture", release_train_cmd=("python3", "release_train.py"),
                lock_file=str(Path(td) / "release-train.lock"),
                fetch_work_identity_fn=lambda _d: next(fetches_iter, recovered),
                run_cycle_fn=lambda _c, _w: next(outcomes_iter),
                health_check_fn=lambda: rtt.HealthCheckResult(healthy=True, reason="ok"),
                digest_wait_fn=lambda s: rtt.DigestCheckResult(ready=True, reason="ok", head_sha=s),
                sleep_fn=lambda _s: None, pre_cycle_hooks_fn=lambda *_a, **_k: None,
            )
            a1, _ = sup.run_once()
            a2, _ = sup.run_once()
            a3, _ = sup.run_once()
        self.assertEqual((a1, a2, a3), ("backoff_transient:audit_transient_error", "backoff_transient:audit_transient_error", "progress_immediate"))

    def test_06_audit_and_replay_integration_branch_wraps_phase0_in_transport_guard(self) -> None:
        from release_train_selection import audit_and_replay_integration_branch

        gh = mock.MagicMock()
        gh._git_remote.side_effect = lambda *_a, **_k: run_with_transient_retry(
            lambda: (_ for _ in ()).throw(ConnectionRefusedError("errno 111")),
            attempts=1,
            sleep_fn=lambda _s: None,
        )
        # Even if fetch_release_branch_fn has a broad `except Exception:`, the Phase 0 guard escapes it O(1).
        def _swallowing_fetch(git_fetch, _git_rev, branch):
            try:
                git_fetch(branch)
            except Exception:
                return "swallowed"
            return "ok"

        with self.assertRaises(TransientAuditError):
            audit_and_replay_integration_branch(
                gh, "oahcom/AiMemoryBrainArchitecture", "/tmp", _sha(0), "release/2026-12-26", "staging/x", (),
                timeout_per_pr=60, integration_sess_verifier=None, ejected=[], push_staging_fn=lambda: None,
                fetch_release_branch_fn=_swallowing_fetch, audit_integrated_commits_fn=lambda *_a, **_k: ([], []),
                invoke_audit_fn=lambda *_a, **_k: ([], []), emit_diagnostics_fn=lambda *_a, **_k: None,
                initialize_staging_branch_fn=lambda *_a, **_k: None, eject_replay_failures_fn=lambda *_a, **_k: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_k: None, wait_for_checks_fn=lambda *_a, **_k: (True, []),
            )

        # Best-effort emit_diagnostics_fn is paused so transient diagnostic errors never abort Phase 0.
        diag_swallowed: list[Exception] = []
        def _transient_diag(*_a, **_k):
            try:
                run_with_transient_retry(
                    lambda: (_ for _ in ()).throw(RuntimeError("HTTP 502 Bad Gateway")),
                    attempts=1,
                    sleep_fn=lambda _s: None,
                )
            except Exception as exc:
                diag_swallowed.append(exc)

        gh_ok = mock.MagicMock()
        gh_ok._run.return_value = ""
        base_sha, prs = audit_and_replay_integration_branch(
            gh_ok, "oahcom/AiMemoryBrainArchitecture", "/tmp", _sha(0), "release/2026-12-26", "staging/x", (),
            timeout_per_pr=60, integration_sess_verifier=None, ejected=[], push_staging_fn=lambda: None,
            fetch_release_branch_fn=lambda *_a, **_k: _sha(0), audit_integrated_commits_fn=lambda *_a, **_k: ([], []),
            invoke_audit_fn=lambda *_a, **_k: ([], []), emit_diagnostics_fn=_transient_diag,
            initialize_staging_branch_fn=lambda *_a, **_k: (_sha(0), [], []), eject_replay_failures_fn=lambda *_a, **_k: None,
            resolve_pr_number_by_commit_sha_fn=lambda *_a, **_k: None, wait_for_checks_fn=lambda *_a, **_k: (True, []),
        )
        self.assertEqual((base_sha, prs), (_sha(0), []))
        self.assertEqual(len(diag_swallowed), 1)


if __name__ == "__main__":
    unittest.main()

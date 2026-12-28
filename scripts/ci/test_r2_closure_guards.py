#!/usr/bin/env python3
"""Unit tests for R2 closure guards (P2-5 parse_bool_env, owner-gate-bg lock pass-through, rollover error guard, receipt tamper fail-closed)."""

from __future__ import annotations

import hashlib
import io
import datetime as dt
import http.server
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.parse as urlparse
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
import release_train_evidence as evidence_mod  # noqa: E402
import release_train_evidence_cli as evidence_cli  # noqa: E402
import release_train_phase2 as phase2  # noqa: E402
import release_train_turbo as turbo  # noqa: E402


class ParseBoolEnvUnifiedTests(unittest.TestCase):
    def test_security_sensitive_toggles_raise_on_invalid(self) -> None:
        self.assertTrue(common._is_verdict_relax_hyphen_tech_terms_enabled({"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "1"}))
        self.assertFalse(common._is_verdict_relax_hyphen_tech_terms_enabled({"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "0"}))
        with self.assertRaises(ValueError):
            common._is_verdict_relax_hyphen_tech_terms_enabled({"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "true"})

    def test_parse_strict_final_verdict_validates_relax_env_unconditionally_at_entry(self) -> None:
        with mock.patch.dict(os.environ, {"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "maybe"}, clear=False):
            with self.assertRaises(ValueError):
                common.parse_strict_final_verdict("All good.\n\nFINAL_VERDICT: APPROVE")
            with self.assertRaises(ValueError):
                common.parse_strict_final_verdict("")
        with mock.patch.dict(os.environ, {"AIMBA_VERDICT_RELAX_HYPHEN_TECH_TERMS": "0"}, clear=False):
            self.assertEqual(common.parse_strict_final_verdict("All good.\n\nFINAL_VERDICT: APPROVE"), (True, "ok"))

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
        self.assertFalse(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "skipped_today_missing"}}))
        self.assertFalse(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "partial_failure"}}))
        self.assertFalse(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "refused_not_ancestor"}}))
        self.assertFalse(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "retargeted", "retargeted": [1], "truncated_count": 1}}))
        self.assertTrue(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "retargeted", "retargeted": [1], "truncated_count": 0}}))
        self.assertTrue(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "no_open_prs"}}))
        self.assertTrue(turbo._rollover_retarget_succeeded({"rollover_retarget": {"status": "disabled_by_env"}}))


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


class EvidenceSubmitHeadShaGuardTests(unittest.TestCase):
    def test_submit_apply_rejects_head_sha_mismatch_against_remote(self) -> None:
        from unittest import mock
        from scripts.ci import release_train_evidence_cli as cli

        local_sha = "1" * 40
        remote_sha = "2" * 40
        pr_snap = {"headRefOid": remote_sha, "body": "PR body", "comments": [], "labels": []}
        with (
            mock.patch.object(cli, "fetch_pr_snapshot_via_gh", return_value=pr_snap),
            mock.patch.object(cli, "verify_pr_body_matches_remote", return_value="PR body"),
            mock.patch.object(cli, "resolve_cli_head_sha", return_value=local_sha),
        ):
            with self.assertRaises(cli.EvidenceCliError) as ctx:
                cli.run_evidence_submit(
                    repo="oahcom/AiMemoryBrainArchitecture",
                    pr_number=1,
                    head_sha=local_sha,
                    repo_dir=".",
                    worker_session="gemini-session-123456",
                    reviewer_1="gemini-r1-123456",
                    reviewer_2="gemini-r2-123456",
                    reviewer_1_account="a@example.com",
                    reviewer_2_account="b@example.com",
                    reviewer_1_prompt=None,
                    reviewer_1_reply=None,
                    reviewer_2_prompt=None,
                    reviewer_2_reply=None,
                    review_provider="gemini",
                    reviewer_1_provider=None,
                    reviewer_2_provider=None,
                    pr_body_text="PR body",
                    commit_message_file=None,
                    combine_with_commits=(),
                    integration_commit_sha=None,
                    db_path=Path("/tmp/unused.sqlite3"),
                    apply=True,
                )
        self.assertIn("head_sha mismatch", str(ctx.exception))


class Issue505ClosureGuardsTests(unittest.TestCase):
    def test_turbo_persists_rollover_retarget_per_cst_date_across_main_sync_pending(self) -> None:
        current_now = [dt.datetime(2026, 12, 27, 7, 0, tzinfo=dt.timezone.utc)]  # 2026-12-27 15:00 CST
        allow_flags: list[bool] = []
        seen_child_branches: list[str | None] = []
        cycle_idx = [0]

        def _hooks(d: str) -> dict[str, object]:
            allow = not sup.is_rollover_retarget_done_for_date(d)
            allow_flags.append(allow)
            cycle_idx[0] += 1
            res: dict[str, object] = {
                "active_release_branch": f"release/{d}",
                "main_sync_blocked": cycle_idx[0] in (1, 2),
                "main_sync_wait_mode": "waiting" if cycle_idx[0] in (1, 2) else "none",
            }
            if allow:
                res["rollover_retarget"] = {"status": "no_open_prs"}
            return res

        with tempfile.TemporaryDirectory() as td:
            sup = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=("python3", "-c", "pass"),
                lock_file=str(Path(td) / "rt.lock"),
                idle_poll_seconds=1.0,
                pre_cycle_hooks_fn=_hooks,
                now_utc_fn=lambda: current_now[0],
                health_check_fn=lambda: turbo.HealthCheckResult(healthy=True, reason="ok"),
                digest_wait_fn=lambda _sha: turbo.DigestCheckResult(ready=True, reason="ok"),
                fetch_work_identity_fn=lambda d: turbo.WorkIdentity(d, "a" * 40, f"release/{d}", "b" * 40, (1,)),
                run_cycle_fn=lambda _cmd, _d: (seen_child_branches.append(sup._pre_cycle_rollover_branch), (0, '{"status":"idle","retry_class":"idle"}', ""))[1],
            )
            try:
                # Cycle 1 (2026-12-27): wait_main_sync_pending, rollover runs once and persists.
                act1, _ = sup.run_once()
                self.assertEqual(act1, "wait_main_sync_pending")
                self.assertTrue(sup.is_rollover_retarget_done_for_date("2026-12-27"))
                # Cycle 2 (same CST date): still wait_main_sync_pending, rollover skipped!
                act2, _ = sup.run_once()
                self.assertEqual(act2, "wait_main_sync_pending")
                # Cycle 3 (same CST date): main_sync clears, child still inherits done branch.
                sup.run_once()
                self.assertEqual(seen_child_branches, ["release/2026-12-27"])
                # Cycle 4 (next CST date 2026-12-28): rollover runs fresh.
                current_now[0] = dt.datetime(2026, 12, 28, 7, 0, tzinfo=dt.timezone.utc)
                self.assertFalse(sup.is_rollover_retarget_done_for_date("2026-12-28"))
                sup.run_once()
                self.assertTrue(sup.is_rollover_retarget_done_for_date("2026-12-28"))
                self.assertEqual(allow_flags, [True, False, False, True])
            finally:
                sup.close()

    def test_publish_review_evidence_help_leads_with_subcommands(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(_CI_DIR / "publish_review_evidence.py"), "--help"],
            capture_output=True, text=True, check=False, timeout=20,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        first_screen = "\n".join(proc.stdout.splitlines()[:15])
        self.assertIn("prompt-check", first_screen)
        self.assertIn("submit", first_screen)

    def test_verify_review_evidence_rejection_includes_publish_cli_hint(self) -> None:
        ok, reason = evidence_mod.verify_review_evidence(
            [], "a" * 40, repo="oahcom/AiMemoryBrainArchitecture", pr_number=4900,
        )
        self.assertFalse(ok)
        self.assertIn("missing valid AIMBA_REVIEW_EVIDENCE", reason)
        self.assertIn("publish_review_evidence.py prompt-check --repo oahcom/AiMemoryBrainArchitecture --pr 4900", reason)
        self.assertIn("publish_review_evidence.py submit --repo oahcom/AiMemoryBrainArchitecture --pr 4900", reason)

    @staticmethod
    def _start_provenance_server(valid_uuid: str, *, mode_map: dict[str, str] | None = None):
        hits: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                parsed = urlparse.urlsplit(self.path)
                hits.append(self.path)
                if parsed.path == "/redirect":
                    self.send_response(302)
                    self.send_header("Location", "/internal/provenance/worker-exists")
                    self.end_headers()
                    return
                if parsed.path == "/error":
                    self.send_response(503)
                    self.end_headers()
                    self.wfile.write(b'{"ok":false}')
                    return
                if parsed.path == "/bad-json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"not-json")
                    return
                if parsed.path == "/oversized":
                    payload = b'{"ok":true,"exists":true,"pad":"' + (b"x" * 70000) + b'"}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                qs = urlparse.parse_qs(parsed.query)
                cid = (qs.get("conversation_id") or [""])[0]
                if mode_map and cid in mode_map:
                    body = mode_map[cid].encode("utf-8")
                else:
                    body = json.dumps({"ok": True, "exists": cid == valid_uuid}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, t, f"http://127.0.0.1:{srv.server_port}", hits

    def test_ensure_sqlite_db_readable_somcp_http_real_server(self) -> None:
        worker_uuid = "11111111-2222-3333-4444-555555555555"
        srv, t, base_url, hits = self._start_provenance_server(worker_uuid)
        try:
            with tempfile.TemporaryDirectory() as td:
                missing_db = Path(td) / "work-items.sqlite3"
                ok_url = f"{base_url}/internal/provenance/worker-exists"
                self.assertFalse(
                    evidence_cli.ensure_sqlite_db_readable(
                        missing_db, worker_session=worker_uuid,
                        cfg={"somcp_provenance_url": ok_url, "somcp_provenance_timeout_s": 5.0},
                    )
                )
                # exists=false fails closed
                with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_miss:
                    evidence_cli.ensure_sqlite_db_readable(
                        missing_db, worker_session="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                        cfg={"somcp_provenance_url": ok_url, "somcp_provenance_timeout_s": 5.0},
                    )
                self.assertIn("no succeeded execution record", str(ctx_miss.exception))
                # HTTP 503 fails closed
                with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_503:
                    evidence_cli._check_worker_via_somcp_http(
                        worker_uuid, cfg={"somcp_provenance_url": f"{base_url}/error", "somcp_provenance_timeout_s": 5.0},
                    )
                self.assertIn("503", str(ctx_503.exception))
                # 3xx redirect fails closed
                with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_redir:
                    evidence_cli._check_worker_via_somcp_http(
                        worker_uuid, cfg={"somcp_provenance_url": f"{base_url}/redirect", "somcp_provenance_timeout_s": 5.0},
                    )
                self.assertIn("redirect", str(ctx_redir.exception).lower())
                # non-JSON fails closed
                with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_json:
                    evidence_cli._check_worker_via_somcp_http(
                        worker_uuid, cfg={"somcp_provenance_url": f"{base_url}/bad-json", "somcp_provenance_timeout_s": 5.0},
                    )
                self.assertIn("non-JSON", str(ctx_json.exception))
                # non-loopback URL & non-http scheme fail closed
                for bad_url in ("http://example.com/internal/provenance/worker-exists", f"https://127.0.0.1:{srv.server_port}/internal/provenance/worker-exists"):
                    with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_url:
                        evidence_cli._check_worker_via_somcp_http(
                            worker_uuid, cfg={"somcp_provenance_url": bad_url, "somcp_provenance_timeout_s": 5.0},
                        )
                    self.assertIn("loopback", str(ctx_url.exception))
                self.assertTrue(any(f"conversation_id={worker_uuid}" in h for h in hits))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

        # Connection refused on closed ephemeral port fails closed
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            closed_port = sock.getsockname()[1]
        with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_conn:
            evidence_cli._check_worker_via_somcp_http(
                worker_uuid, cfg={"somcp_provenance_url": f"http://127.0.0.1:{closed_port}/internal/provenance/worker-exists", "somcp_provenance_timeout_s": 1.0},
            )
        self.assertIn("failed", str(ctx_conn.exception))

        # Bounded env config validation
        with self.assertRaises(evidence_cli.EvidenceCliError):
            evidence_cli.load_evidence_cli_config({evidence_cli.EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV: "http://example.com/x"})
        with self.assertRaises(evidence_cli.EvidenceCliError):
            evidence_cli.load_evidence_cli_config({evidence_cli.EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV: "0.1"})
        with self.assertRaises(evidence_cli.EvidenceCliError):
            evidence_cli.load_evidence_cli_config({evidence_cli.EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV: "99"})

    def test_run_evidence_submit_dual_gemini_uuid_worker_unreadable_db_e2e(self) -> None:
        worker_uuid = "11111111-2222-3333-4444-555555555555"
        rev1 = "gemini-r1-11111111"
        rev2 = "gemini-r2-22222222"
        repo = "oahcom/AiMemoryBrainArchitecture"
        pr_num = 509
        head_sha = "a" * 40
        pr_body = "Clean PR body for PR #509"
        p1 = f"Review PR #{pr_num} in {repo} head {head_sha} role reviewer_1 session {rev1}"
        p2 = f"Review PR #{pr_num} in {repo} head {head_sha} role reviewer_2 session {rev2}"
        r1 = "All checks passed cleanly for reviewer 1.\n\nFINAL_VERDICT: APPROVE"
        r2 = "Independent review verified cleanly for reviewer 2.\n\nFINAL_VERDICT: APPROVE"

        srv, t, base_url, hits = self._start_provenance_server(worker_uuid)
        try:
            with tempfile.TemporaryDirectory() as td:
                missing_db = Path(td) / "work-items.sqlite3"
                receipt_stub = Path(td) / "svc-gemini-receipts"
                receipt_log = Path(td) / "receipt_calls.jsonl"
                receipt_stub.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    "sub = sys.argv[1]\n"
                    "req = json.loads(sys.stdin.read())\n"
                    f"with open({str(receipt_log)!r}, 'a', encoding='utf-8') as f:\n"
                    "    f.write(json.dumps({'sub': sub, 'slot': req.get('reviewer_slot'), 'review_id': req.get('review_id')}) + '\\n')\n"
                    "print(json.dumps({'ok': True}))\n",
                    encoding="utf-8",
                )
                receipt_stub.chmod(receipt_stub.stat().st_mode | stat.S_IXUSR)

                env_patch = {
                    evidence_cli.EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV: f"{base_url}/internal/provenance/worker-exists",
                    evidence_cli.EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV: "5.0",
                    evidence_cli.EVIDENCE_CLI_RECEIPT_CMD_ENV: str(receipt_stub),
                    evidence_cli.EVIDENCE_CLI_USE_SUDO_ENV: "0",
                    evidence_cli.EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT_ENV: "0",
                }
                pr_snap = {"title": "Test PR", "body": pr_body, "headRefOid": head_sha, "comments": [], "labels": []}
                with (
                    mock.patch.dict(os.environ, env_patch, clear=False),
                    mock.patch.object(evidence_cli, "fetch_pr_snapshot_via_gh", return_value=pr_snap),
                    mock.patch.object(evidence_cli, "read_optional_commit_message", return_value=("test commit\n", "file")),
                    mock.patch.object(evidence_cli, "post_pr_comment_via_gh", return_value="https://github.com/oahcom/AiMemoryBrainArchitecture/pull/509#issuecomment-1"),
                ):
                    res = evidence_cli.run_evidence_submit(
                        repo=repo, pr_number=pr_num, head_sha=head_sha, repo_dir=td,
                        worker_session=worker_uuid, reviewer_1=rev1, reviewer_2=rev2,
                        reviewer_1_account="r1@example.com", reviewer_2_account="r2@example.com",
                        reviewer_1_prompt=p1, reviewer_1_reply=r1, reviewer_2_prompt=p2, reviewer_2_reply=r2,
                        review_provider="gemini", reviewer_1_provider=None, reviewer_2_provider=None,
                        pr_body_text=pr_body, commit_message_file=None, combine_with_commits=(),
                        integration_commit_sha=None, db_path=missing_db, apply=True,
                    )
                self.assertTrue(res["ok"])
                self.assertTrue(res["published"])
                self.assertEqual(res["receipt_state"], "verified")
                self.assertGreaterEqual(len(hits), 2)
                logged = [json.loads(line) for line in receipt_log.read_text(encoding="utf-8").splitlines() if line.strip()]
                # 2 calls from handle_gemini_receipts (verify idempotency fast-path) + 2 calls from http session verifier
                self.assertEqual(len(logged), 4)
                self.assertEqual({entry["sub"] for entry in logged}, {"verify"})
                self.assertEqual([entry["slot"] for entry in logged[-2:]], ["reviewer_1", "reviewer_2"])

                # Fail-closed when Gemini receipt verify fails inside the http session verifier
                bad_receipt_stub = Path(td) / "svc-gemini-receipts-bad"
                bad_receipt_stub.write_text(
                    "#!/usr/bin/env python3\n"
                    "import sys\n"
                    "sys.stderr.write('hmac tampered\\n')\n"
                    "sys.exit(2)\n",
                    encoding="utf-8",
                )
                bad_receipt_stub.chmod(bad_receipt_stub.stat().st_mode | stat.S_IXUSR)
                with (
                    mock.patch.dict(os.environ, {**env_patch, evidence_cli.EVIDENCE_CLI_RECEIPT_CMD_ENV: str(bad_receipt_stub)}, clear=False),
                    mock.patch.object(evidence_cli, "fetch_pr_snapshot_via_gh", return_value=pr_snap),
                    mock.patch.object(evidence_cli, "read_optional_commit_message", return_value=("test commit\n", "file")),
                ):
                    with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_bad:
                        evidence_cli.run_evidence_submit(
                            repo=repo, pr_number=pr_num, head_sha=head_sha, repo_dir=td,
                            worker_session=worker_uuid, reviewer_1=rev1, reviewer_2=rev2,
                            reviewer_1_account="r1@example.com", reviewer_2_account="r2@example.com",
                            reviewer_1_prompt=p1, reviewer_1_reply=r1, reviewer_2_prompt=p2, reviewer_2_reply=r2,
                            review_provider="gemini", reviewer_1_provider=None, reviewer_2_provider=None,
                            pr_body_text=pr_body, commit_message_file=None, combine_with_commits=(),
                            integration_commit_sha=None, db_path=missing_db, apply=True, skip_record_receipt=True,
                        )
                    self.assertIn("hmac tampered", str(ctx_bad.exception))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_run_evidence_submit_chatgpt_reviewer_unreadable_db_fails_closed(self) -> None:
        worker_uuid = "11111111-2222-3333-4444-555555555555"
        rev1 = "22222222-3333-4444-5555-666666666666"
        rev2 = "gemini-r2-33333333"
        repo = "oahcom/AiMemoryBrainArchitecture"
        pr_num = 509
        head_sha = "b" * 40
        pr_body = "Clean PR body"
        p1 = f"Review PR #{pr_num} in {repo} head {head_sha} role reviewer_1 session {rev1}"
        p2 = f"Review PR #{pr_num} in {repo} head {head_sha} role reviewer_2 session {rev2}"
        r1 = "Approved by ChatGPT slot.\n\nFINAL_VERDICT: APPROVE"
        r2 = "Approved by Gemini slot.\n\nFINAL_VERDICT: APPROVE"

        srv, t, base_url, hits = self._start_provenance_server(worker_uuid)
        try:
            with tempfile.TemporaryDirectory() as td:
                missing_db = Path(td) / "work-items.sqlite3"
                env_patch = {
                    evidence_cli.EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV: f"{base_url}/internal/provenance/worker-exists",
                    evidence_cli.EVIDENCE_CLI_USE_SUDO_ENV: "0",
                    evidence_cli.EVIDENCE_CLI_ENABLE_TARGET_PREFLIGHT_ENV: "0",
                }
                pr_snap = {"title": "Test PR", "body": pr_body, "headRefOid": head_sha, "comments": [], "labels": []}
                with (
                    mock.patch.dict(os.environ, env_patch, clear=False),
                    mock.patch.object(evidence_cli, "fetch_pr_snapshot_via_gh", return_value=pr_snap),
                    mock.patch.object(evidence_cli, "read_optional_commit_message", return_value=("test commit\n", "file")),
                ):
                    with self.assertRaises(evidence_cli.EvidenceCliError) as ctx:
                        evidence_cli.run_evidence_submit(
                            repo=repo, pr_number=pr_num, head_sha=head_sha, repo_dir=td,
                            worker_session=worker_uuid, reviewer_1=rev1, reviewer_2=rev2,
                            reviewer_1_account="r1@example.com", reviewer_2_account="r2@example.com",
                            reviewer_1_prompt=p1, reviewer_1_reply=r1, reviewer_2_prompt=p2, reviewer_2_reply=r2,
                            review_provider=None, reviewer_1_provider="chatgpt", reviewer_2_provider="gemini",
                            pr_body_text=pr_body, commit_message_file=None, combine_with_commits=(),
                            integration_commit_sha=None, db_path=missing_db, apply=True,
                        )
                self.assertEqual(hits, [])
                self.assertIn("so-mcp read-only HTTP endpoint", str(ctx.exception))
                self.assertIn("request_json/result_json", str(ctx.exception))
                self.assertIn("direct read access", str(ctx.exception))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_verify_review_evidence_unknown_failure_includes_publish_cli_hint(self) -> None:
        old_sha = "c" * 40
        new_sha = "d" * 40
        marker = evidence_mod.render_review_evidence_marker({"head_sha": old_sha, "verdict": "APPROVE_2X"})
        with mock.patch.object(
            evidence_mod, "check_pr_evidence_inheritance",
            return_value=("unknown", "git object unavailable"),
        ):
            ok, reason = evidence_mod.verify_review_evidence(
                [marker], new_sha, repo="oahcom/AiMemoryBrainArchitecture", pr_number=509,
                repo_root=".", base_sha="e" * 40,
            )
        self.assertFalse(ok)
        self.assertIn("git_fingerprint_unknown: git object unavailable", reason)
        self.assertIn("publish_review_evidence.py prompt-check --repo oahcom/AiMemoryBrainArchitecture --pr 509", reason)
        self.assertIn("publish_review_evidence.py submit --repo oahcom/AiMemoryBrainArchitecture --pr 509", reason)


    def test_somcp_http_bypasses_http_proxy_and_enforces_bounded_read(self) -> None:
        worker_uuid = "11111111-2222-3333-4444-555555555555"
        srv, t, base_url, hits = self._start_provenance_server(worker_uuid)
        try:
            proxy_env = {"HTTP_PROXY": "http://127.0.0.1:1", "http_proxy": "http://127.0.0.1:1"}
            with mock.patch.dict(os.environ, proxy_env, clear=False):
                self.assertTrue(
                    evidence_cli._check_worker_via_somcp_http(
                        worker_uuid,
                        cfg={"somcp_provenance_url": f"{base_url}/internal/provenance/worker-exists", "somcp_provenance_timeout_s": 5.0},
                    )
                )
            self.assertTrue(any(f"conversation_id={worker_uuid}" in h for h in hits))

            # Oversized response (> 65536 bytes) fails closed explicitly
            with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_big:
                evidence_cli._check_worker_via_somcp_http(
                    worker_uuid,
                    cfg={"somcp_provenance_url": f"{base_url}/oversized", "somcp_provenance_timeout_s": 5.0},
                )
            self.assertIn("exceeded 65536 bytes", str(ctx_big.exception))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

    def test_ensure_sqlite_db_readable_preserves_not_readable_and_http_reason(self) -> None:
        worker_uuid = "11111111-2222-3333-4444-555555555555"
        with tempfile.TemporaryDirectory() as td:
            missing_db = Path(td) / "work-items.sqlite3"
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                closed_port = sock.getsockname()[1]
            with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_conn:
                evidence_cli.ensure_sqlite_db_readable(
                    missing_db, worker_session=worker_uuid,
                    cfg={"somcp_provenance_url": f"http://127.0.0.1:{closed_port}/internal/provenance/worker-exists", "somcp_provenance_timeout_s": 1.0},
                )
            msg_conn = str(ctx_conn.exception)
            self.assertIn(f"session provenance DB is not readable at {missing_db}", msg_conn)
            self.assertIn("failed", msg_conn)

            srv, t, base_url, _ = self._start_provenance_server(worker_uuid)
            try:
                with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_miss:
                    evidence_cli.ensure_sqlite_db_readable(
                        missing_db, worker_session="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                        cfg={"somcp_provenance_url": f"{base_url}/internal/provenance/worker-exists", "somcp_provenance_timeout_s": 5.0},
                    )
                msg_miss = str(ctx_miss.exception)
                self.assertIn(f"session provenance DB is not readable at {missing_db}", msg_miss)
                self.assertIn("no succeeded execution record", msg_miss)
            finally:
                srv.shutdown()
                srv.server_close()
                t.join(timeout=2)

    def test_validate_loopback_http_url_rejects_userinfo_and_fragment(self) -> None:
        bad_urls = (
            "http://user:pass@127.0.0.1:8791/internal/provenance/worker-exists",
            "http://user@127.0.0.1:8791/internal/provenance/worker-exists",
            "http://@127.0.0.1:8791/internal/provenance/worker-exists",
            "http://127.0.0.1:8791/internal/provenance/worker-exists#frag",
            "http://127.0.0.1:8791/internal/provenance/worker-exists#",
        )
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(evidence_cli.EvidenceCliError) as ctx:
                    evidence_cli._validate_loopback_http_url(bad_url)
                self.assertIn("loopback http URL", str(ctx.exception))

    def test_http_session_verifier_rejects_invalid_pr_number(self) -> None:
        verifier = evidence_cli._make_http_session_verifier(
            evidence_mod,
            cfg={"somcp_provenance_url": "http://127.0.0.1:8791/internal/provenance/worker-exists", "somcp_provenance_timeout_s": 5.0},
            repo="oahcom/AiMemoryBrainArchitecture",
            worker_is_uuid=False,
        )
        with mock.patch.object(evidence_cli, "invoke_gemini_receipt_cmd") as mock_cmd:
            for bad_pr in ("", "0", "-5", "abc", "²", "12a"):
                with self.subTest(bad_pr=bad_pr):
                    ok, reason = verifier(
                        {"pr_number": bad_pr, "review_provider": "gemini", "reviewer_1": "g1", "reviewer_2": "g2"},
                        "a" * 40,
                    )
                    self.assertFalse(ok)
                    self.assertIn("invalid pr_number", reason)
            mock_cmd.assert_not_called()

    def test_somcp_http_lowercases_uppercase_uuid_and_checks_echoed_conversation_id(self) -> None:
        lower_uuid = "11111111-2222-3333-4444-abcdefabcdef"
        upper_uuid = lower_uuid.upper()
        other_uuid = "99999999-8888-7777-6666-fedcbafedcba"
        srv, t, base_url, hits = self._start_provenance_server(
            lower_uuid,
            mode_map={
                lower_uuid: json.dumps({"ok": True, "exists": True, "conversation_id": lower_uuid}),
                other_uuid: json.dumps({"ok": True, "exists": True, "conversation_id": lower_uuid}),
            },
        )
        try:
            url = f"{base_url}/internal/provenance/worker-exists"
            cfg = {"somcp_provenance_url": url, "somcp_provenance_timeout_s": 5.0}
            self.assertTrue(evidence_cli._check_worker_via_somcp_http(upper_uuid, cfg=cfg))
            self.assertTrue(any(f"conversation_id={lower_uuid}" in h for h in hits))
            self.assertFalse(any(upper_uuid in h for h in hits))

            # Mismatched echoed conversation_id fails closed even when ok=true, exists=true
            with self.assertRaises(evidence_cli.EvidenceCliError) as ctx_mismatch:
                evidence_cli._check_worker_via_somcp_http(other_uuid, cfg=cfg)
            self.assertIn("conversation_id mismatch", str(ctx_mismatch.exception))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)


if __name__ == "__main__":
    unittest.main()

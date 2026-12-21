"""Comprehensive tests for Owner approval HMAC anti-forgery & pr_preflight_cli release-gate stamping."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

from scripts.ci import _owner_approval_hmac as ohmac
from scripts.ci import _owner_approval_stage as stage
from scripts.ci import chatgpt_eval_dispatch as ced
from scripts.ci import owner_gate_state as ogs
from scripts.ci import owner_verdict as ov
from scripts.ci import pr_preflight_cli as preflight
from scripts.ci import release_train_receipt_ledger as ledger
from scripts.ci.pr_preflight_receipt_reuse_helpers import (
    PreflightReceiptReuseTestBase,
    _make_11q_reply,
    _write_fake_eval_script,
    create_test_hmac_key_file,
    scoped_owner_hmac_env,
)


def _seed_chatgpt_owner_job(
    db_path: Path,
    *,
    sid: str,
    prompt: str,
    reply: str,
    ts: str = "2026-12-22T01:00:00Z",
) -> tuple[str, str]:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    arch = db_path.parent / f"arch-{sid}.md"
    arch.write_text(reply, encoding="utf-8")
    p_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
    r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
    con = sqlite3.connect(str(db_path))
    try:
        con.execute(
            "CREATE TABLE IF NOT EXISTS chatgpt_jobs ("
            "conversation_id TEXT, operation TEXT, status TEXT, "
            "arguments_json TEXT, result_json TEXT, created_at TEXT, completed_at TEXT)"
        )
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
            (sid, "session.create", "succeeded", json.dumps({"prompt": "ping"}), json.dumps({"conversation_id": sid}), ts, ts),
        )
        con.execute(
            "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
            (
                sid, "session.send", "succeeded",
                json.dumps({"prompt": prompt}),
                json.dumps({
                    "conversation_id": sid, "reply_state": "captured", "receipt_durable": True,
                    "reply_sha256": r_sha, "archive_path": str(arch), "archive_sha256": r_sha,
                }),
                ts, ts,
            ),
        )
        con.commit()
    finally:
        con.close()
    os.chmod(db_path, 0o600)
    return p_sha, r_sha


def _owner_prompt(owner: str, sha: str, *, approval_tag: str) -> str:
    return (
        f"- Target Repository: `oahcom/AiMemoryBrainArchitecture`\n"
        f"- Role: Owner {owner} — Domain Architect\n"
        f"Candidate HEAD SHA: `{sha}`\n\n"
        f"## Mandatory Output Contract\n"
        f"{approval_tag}:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: NOT_AVAILABLE\n"
        f"verdict: APPROVE\n"
        f"rejected_prs: none\n"
        f"summary: <one-line summary>\n"
    )


def _owner_reply(owner: str, sha: str, sid: str, *, approval_tag: str) -> str:
    return (
        f"Verified domain diff and tests.\n\n"
        f"{approval_tag}:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {sid}\n"
        f"verdict: APPROVE\n"
        f"rejected_prs: none\n"
        f"summary: Verified diff, invariants, and rollback cleanly.\n"
    )


class TestOwnerApprovalAntiForgery(unittest.TestCase):
    def test_external_so_mcp_forgery_rejected_for_both_tags(self) -> None:
        sha = "a" * 40
        for tag, sid in (
            (stage.PR_CANDIDATE_APPROVAL_TAG, "11111111-1111-4111-8111-111111111111"),
            (stage.MAIN_PROMOTION_APPROVAL_TAG, "22222222-2222-4222-8222-222222222222"),
        ):
            with self.subTest(approval_tag=tag), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                db = root / "work-items.sqlite3"
                prompt = _owner_prompt("B", sha, approval_tag=tag)
                reply = _owner_reply("B", sha, sid, approval_tag=tag)
                p_sha, r_sha = _seed_chatgpt_owner_job(db, sid=sid, prompt=prompt, reply=reply)
                parsed, err = ov.parse_owner_approval(
                    reply, expected_owner="B", expected_sha=sha, expected_session_id=sid,
                    require_expected_session_id=True, expected_approval_tag=tag,
                )
                self.assertIsNotNone(parsed, err)
                with scoped_owner_hmac_env(root) as key_path:
                    ok_att, err_att = ohmac.verify_owner_approval_attestation(
                        db, session_id=sid, approval_tag=tag, owner="B", release_sha=sha,
                        prompt_sha256=p_sha, reply_sha256=r_sha, hmac_key_file=key_path,
                    )
                    self.assertFalse(ok_att)
                    self.assertIn("absent", err_att.lower())

                    ok_sq, _ = ledger.verify_owner_session_in_sqlite(
                        db, sid, sha, expected_owner="B", expected_approval=parsed,
                        comment_body=reply, expected_prompt_sha256=p_sha,
                    )
                    self.assertFalse(ok_sq)

                    found_sq = ledger.find_verified_owner_session_in_sqlite(
                        db, sha, expected_owner="B", expected_prompt_sha256=p_sha,
                    )
                    self.assertIsNone(found_sq)

                    reused = ogs.find_reusable_owner_approval_in_receipts(
                        db, release_sha=sha, expected_owner="B", expected_prompt=prompt,
                        owner_prompt_matcher=ledger.owner_prompt_matches,
                        expected_approval_tag=tag,
                    )
                    self.assertIsNone(reused)

    def test_tampered_hmac_wrong_key_cross_stage_replay_and_immutability(self) -> None:
        sha = "b" * 40
        sid_rel = "33333333-3333-4333-8333-333333333333"
        sid_main = "44444444-4444-4444-8444-444444444444"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            p_rel = _owner_prompt("C", sha, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            r_rel = _owner_reply("C", sha, sid_rel, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            p_rel_sha, r_rel_sha = _seed_chatgpt_owner_job(db, sid=sid_rel, prompt=p_rel, reply=r_rel)

            p_main = _owner_prompt("C", sha, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG)
            r_main = _owner_reply("C", sha, sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG)
            p_main_sha, r_main_sha = _seed_chatgpt_owner_job(db, sid=sid_main, prompt=p_main, reply=r_main)

            key_good = create_test_hmac_key_file(root, name="good.key", secret=b"good-release-train-secret-key-0001")
            key_wrong = create_test_hmac_key_file(root, name="wrong.key", secret=b"wrong-attacker-secret-key-00000002")

            att_rel = ohmac.record_owner_approval_attestation(
                db, session_id=sid_rel, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_rel_sha, reply_sha256=r_rel_sha,
                provider="chatgpt", hmac_key_file=key_good,
            )
            att_main = ohmac.record_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha,
                provider="chatgpt", hmac_key_file=key_good,
            )
            self.assertNotEqual(att_rel["receipt_hmac"], att_main["receipt_hmac"])

            # 1) Valid PR -> release attestation accepted for PR->release, rejected for release->main
            self.assertTrue(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_rel, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_rel_sha, reply_sha256=r_rel_sha, hmac_key_file=key_good,
            )[0])
            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_rel, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_rel_sha, reply_sha256=r_rel_sha, hmac_key_file=key_good,
            )[0])

            # 2) Valid release -> main attestation accepted for release->main, rejected for PR->release
            self.assertTrue(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])
            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])

            # 3) Wrong HMAC key -> rejected
            ok_wk, err_wk = ohmac.verify_owner_approval_attestation(
                db, session_id=sid_main, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_wrong,
            )
            self.assertFalse(ok_wk)
            self.assertIn("HMAC verification failed", err_wk)

            # 4) Immutability triggers block UPDATE and DELETE
            r_db = ledger.receipts_db_path_for(db)
            con = sqlite3.connect(str(r_db))
            try:
                with self.assertRaises(sqlite3.IntegrityError):
                    con.execute("UPDATE owner_approval_attestations SET approval_tag = ? WHERE session_id = ?",
                                (stage.MAIN_PROMOTION_APPROVAL_TAG, sid_rel))
                with self.assertRaises(sqlite3.IntegrityError):
                    con.execute("DELETE FROM owner_approval_attestations WHERE session_id = ?", (sid_rel,))

                # 5) Tampered receipt_hmac row (inserted directly with bad sig) -> rejected
                sid_bad = "55555555-5555-4555-8555-555555555555"
                bad_hmac = ("0" if att_main["receipt_hmac"][0] != "0" else "1") + att_main["receipt_hmac"][1:]
                con.execute(
                    "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?)",
                    (sid_bad, stage.MAIN_PROMOTION_APPROVAL_TAG, "C", sha, p_main_sha, r_main_sha, "chatgpt", att_main["created_at"], bad_hmac),
                )
                # 6) Cross-stage HMAC replay: release-domain HMAC inserted under MAIN_PROMOTION tag -> rejected
                sid_replay = "66666666-6666-4666-8666-666666666666"
                rel_hmac_for_replay = ohmac.compute_owner_approval_hmac(
                    key=b"good-release-train-secret-key-0001",
                    approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                    session_id=sid_replay, owner="C", release_sha=sha,
                    prompt_sha256=p_main_sha, reply_sha256=r_main_sha, created_at=att_main["created_at"],
                )
                con.execute(
                    "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?)",
                    (sid_replay, stage.MAIN_PROMOTION_APPROVAL_TAG, "C", sha, p_main_sha, r_main_sha, "chatgpt", att_main["created_at"], rel_hmac_for_replay),
                )
                con.commit()
            finally:
                con.close()

            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_bad, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])
            self.assertFalse(ohmac.verify_owner_approval_attestation(
                db, session_id=sid_replay, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                owner="C", release_sha=sha, prompt_sha256=p_main_sha, reply_sha256=r_main_sha, hmac_key_file=key_good,
            )[0])

    def test_dispatch_auto_issues_stage_bound_attestation_and_fails_closed_when_required(self) -> None:
        sha = "c" * 40
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            db.write_bytes(b"")
            os.chmod(db, 0o600)
            prompt = _owner_prompt("B", sha, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            reply = _owner_reply("B", sha, "NOT_AVAILABLE", approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)

            with scoped_owner_hmac_env(root) as key_path:
                sid, _, _ = ledger.dispatch_gemini_bridge_with_receipt(
                    prompt, session_db=db,
                    env={
                        "AIMBA_GEMINI_BRIDGE_URLS": "http://127.0.0.1:3391",
                        ledger.HMAC_KEY_FILE_ENV: str(key_path),
                    },
                    probe_fn=lambda u: {"url": u, "liveClients": 1, "idleClients": 1, "inFlight": 0},
                    send_fn=lambda u, **kw: {"ok": True, "reply": reply, "chatId": "c1", "model": "Neon", "mode": "task"},
                )
                p_sha = ledger.sha256_text(prompt)
                r_sha = ledger.sha256_text(reply)
                # Accepted for PR -> release, rejected for release -> main
                self.assertTrue(ohmac.verify_owner_approval_attestation(
                    db, session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                    owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha, hmac_key_file=key_path,
                )[0])
                self.assertFalse(ohmac.verify_owner_approval_attestation(
                    db, session_id=sid, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
                    owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha, hmac_key_file=key_path,
                )[0])

            # When AIMBA_REQUIRE_OWNER_HMAC=1 and key is missing -> Fail-Closed RuntimeError
            with self.assertRaises(RuntimeError):
                ohmac.maybe_record_owner_approval_attestation_from_dispatch(
                    db, session_id="77777777-7777-4777-8777-777777777777",
                    prompt=prompt, reply=reply, provider="chatgpt",
                    env={
                        ledger.HMAC_KEY_FILE_ENV: str(root / "nonexistent.key"),
                        ohmac.REQUIRE_OWNER_HMAC_ENV: "1",
                    },
                )


class TestPrPreflightCliReleaseGateStamp(PreflightReceiptReuseTestBase):
    def _write_comment_sink_cmd(self, out_file: Path) -> str:
        script = self.root / "comment_sink.py"
        script.write_text(
            "import json, os, sys\n"
            "from pathlib import Path\n"
            f"out = Path({str(out_file)!r})\n"
            "items = json.loads(out.read_text(encoding='utf-8')) if out.exists() else []\n"
            "items.append({'repo': os.environ.get('AIMBA_PR_REPO'), 'pr': os.environ.get('AIMBA_PR_NUMBER'), "
            "'head': os.environ.get('AIMBA_PR_HEAD_SHA'), 'status': os.environ.get('AIMBA_RELEASE_GATE_STATUS'), "
            "'body': sys.stdin.read()})\n"
            "out.write_text(json.dumps(items), encoding='utf-8')\n",
            encoding="utf-8",
        )
        return f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = preflight.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_stamp_requires_dispatch_and_layer_both(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"}, "feat: c")
        base_args = [
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "440", "--base", self.base_sha, "--head", pr_sha,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
        ]
        # Missing --dispatch -> rc=2
        rc1, _, err1 = self._run_cli(base_args)
        self.assertEqual(rc1, 2)
        self.assertIn("--dispatch", err1)
        # --layer 1 with --dispatch -> rc=2
        rc2, _, err2 = self._run_cli([*base_args, "--dispatch", "--eval-cmd", "true", "--layer", "1"])
        self.assertEqual(rc2, 2)
        self.assertIn("--layer both", err2)

    def test_run1_pass_stamps_passed_and_never_satisfies_main_promotion(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 10 }\n"}, "feat: c pass")
        sid_c = "88888888-8888-4888-8888-888888888888"
        reply_c = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid_c, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
        eval_cmd = _write_fake_eval_script(
            self.root, name="eval_pass",
            replies_by_owner={
                "layer1": ("Layer 1 review ok.\nFinal Verdict: APPROVE\n", "", 0),
                "C": (reply_c, f"chatgpt_eval_dispatch: verified_conversation_id={sid_c} account=gemini\n", 0),
            },
        )
        comments_file = self.root / "comments_pass.json"
        attempt_file = self.root / "attempts_pass.json"
        rc, out, err = self._run_cli([
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "441", "--base", self.base_sha, "--head", pr_sha,
            "--layer", "both", "--dispatch", "--eval-cmd", eval_cmd,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
            "--attempt-state-file", str(attempt_file),
            "--post-comment-cmd", self._write_comment_sink_cmd(comments_file),
        ])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        stamp = data["release_gate_stamp"]
        self.assertEqual(stamp["status"], "passed")
        self.assertEqual(stamp["run"], 1)
        self.assertEqual(stamp["approval_tag"], stage.PR_CANDIDATE_APPROVAL_TAG)
        self.assertTrue(stamp["pass_stamped"])
        self.assertTrue(stamp["comment_posted"])

        posted = json.loads(comments_file.read_text(encoding="utf-8"))
        self.assertEqual(len(posted), 1)
        self.assertIn(f"<!-- aimba-owner-gate: run=1/2 head={pr_sha} status=passed -->", posted[0]["body"])
        # Must NEVER satisfy release -> main promotion approval
        parsed_main, _ = ov.parse_owner_approval(
            posted[0]["body"], expected_owner="C", expected_sha=pr_sha,
            expected_approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        )
        self.assertIsNone(parsed_main)

    def test_run1_fail_then_run2_fail_hits_2_run_cap_auto_bypass_isolated_from_main(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 20 }\n"}, "feat: c fail")
        sid_c = "99999999-9999-4999-8999-999999999999"
        reply_rej = _make_11q_reply("C", pr_sha, verdict="REJECT", session_id=sid_c, rejected_prs="#442", approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
        eval_cmd = _write_fake_eval_script(
            self.root, name="eval_fail",
            replies_by_owner={
                "layer1": ("Layer 1 review ok.\nFinal Verdict: APPROVE\n", "", 0),
                "C": (reply_rej, f"chatgpt_eval_dispatch: verified_conversation_id={sid_c} account=gemini\n", 0),
            },
        )
        comments_file = self.root / "comments_cap.json"
        attempt_file = self.root / "attempts_cap.json"
        cli_args = [
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "442", "--base", self.base_sha, "--head", pr_sha,
            "--layer", "both", "--dispatch", "--eval-cmd", eval_cmd,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
            "--attempt-state-file", str(attempt_file),
            "--post-comment-cmd", self._write_comment_sink_cmd(comments_file),
        ]

        # Run 1 fail -> status="failed", rc=1, no pass comment posted
        rc1, out1, err1 = self._run_cli(cli_args)
        self.assertEqual(rc1, 1, err1)
        stamp1 = json.loads(out1)["release_gate_stamp"]
        self.assertEqual(stamp1["status"], "failed")
        self.assertEqual(stamp1["run"], 1)
        self.assertFalse(stamp1["pass_stamped"])
        self.assertFalse(stamp1["comment_posted"])
        self.assertFalse(comments_file.exists())

        # Run 2 fail -> hits 2-run hard cap -> status="auto_bypassed", rc=0, pass receipt stamped
        rc2, out2, err2 = self._run_cli(cli_args)
        self.assertEqual(rc2, 0, err2)
        stamp2 = json.loads(out2)["release_gate_stamp"]
        self.assertEqual(stamp2["status"], "auto_bypassed")
        self.assertEqual(stamp2["run"], 2)
        self.assertEqual(stamp2["approval_tag"], stage.PR_CANDIDATE_APPROVAL_TAG)
        self.assertTrue(stamp2["pass_stamped"])
        self.assertTrue(stamp2["comment_posted"])

        posted = json.loads(comments_file.read_text(encoding="utf-8"))
        self.assertEqual(len(posted), 1)
        body = posted[0]["body"]
        self.assertIn(f"<!-- aimba-owner-gate: run=2/2 head={pr_sha} status=auto_bypassed -->", body)
        self.assertIn("2-run Owner review hard cap reached; auto-bypassing release gate.", body)

        # Auto-bypass receipt for PR -> release MUST NEVER satisfy release -> main promotion
        parsed_main, _ = ov.parse_owner_approval(
            body, expected_owner="C", expected_sha=pr_sha,
            expected_approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        )
        self.assertIsNone(parsed_main)
        ok_main_att, _ = ohmac.verify_owner_approval_attestation(
            self.session_db, session_id=sid_c, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
            owner="C", release_sha=pr_sha,
            prompt_sha256=hashlib.sha256(b"p").hexdigest(),
            reply_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            hmac_key_file=self.hmac_key_file,
        )
        self.assertFalse(ok_main_att)


if __name__ == "__main__":
    unittest.main()

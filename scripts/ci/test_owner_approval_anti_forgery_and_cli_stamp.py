"""Comprehensive tests for Owner approval HMAC anti-forgery & pr_preflight_cli release-gate stamping."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest import mock

from scripts.ci import _owner_approval_hmac as ohmac
from scripts.ci import _owner_approval_stage as stage
from scripts.ci import _pr_preflight_stamp as pstamp
from scripts.ci import _release_train_diff_fingerprint as diff_fp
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

            # 4) Immutability triggers block UPDATE and DELETE on isolated owner_approval_attestations.sqlite3
            att_db = ohmac.resolve_owner_attestation_db_path(db)
            con = sqlite3.connect(str(att_db))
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
                        ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(key_path),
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

            # Default require_hmac=True -> Fail-Closed RuntimeError even without AIMBA_REQUIRE_OWNER_HMAC
            with self.assertRaises(RuntimeError):
                ohmac.maybe_record_owner_approval_attestation_from_dispatch(
                    db, session_id="77777777-7777-4777-8777-777777777777",
                    prompt=prompt, reply=reply, provider="chatgpt",
                    env={
                        ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(root / "nonexistent.key"),
                    },
                )

    def test_dedicated_owner_hmac_key_env_mode_enforcement_and_no_gemini_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1) Never falls back to AIMBA_GEMINI_RECEIPT_HMAC_KEY_FILE
            gemini_key = create_test_hmac_key_file(root, name="gemini.key")
            k_none, err_none = ohmac.load_owner_approval_hmac_key(
                env={
                    ledger.HMAC_KEY_FILE_ENV: str(gemini_key),
                    ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(root / "missing-owner.key"),
                },
            )
            self.assertIsNone(k_none)
            self.assertIn("owner approval HMAC key unavailable", err_none)

            # 2) Accepts 0400 and 0600 regular files
            key_600 = create_test_hmac_key_file(root, name="owner_600.key")
            loaded_600, msg_600 = ohmac.load_owner_approval_hmac_key(
                env={ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(key_600)},
            )
            self.assertIsNotNone(loaded_600, msg_600)

            key_400 = create_test_hmac_key_file(root, name="owner_400.key")
            os.chmod(key_400, 0o400)
            loaded_400, msg_400 = ohmac.load_owner_approval_hmac_key(key_400)
            self.assertIsNotNone(loaded_400, msg_400)

            # 3) Rejects 0440 and 0644 (group/other permission bits forbidden)
            for bad_mode, fname in ((0o440, "owner_440.key"), (0o644, "owner_644.key")):
                bad_key = create_test_hmac_key_file(root, name=fname)
                os.chmod(bad_key, bad_mode)
                k_bad, err_bad = ohmac.load_owner_approval_hmac_key(bad_key)
                self.assertIsNone(k_bad, f"mode {oct(bad_mode)} must be rejected")
                self.assertIn("group/other permissions", err_bad)

            # 4) Rejects symlink
            sym_key = root / "symlink.key"
            sym_key.symlink_to(key_600)
            k_sym, _ = ohmac.load_owner_approval_hmac_key(sym_key)
            self.assertIsNone(k_sym)

    def test_privilege_separated_dispatch_child_never_reads_key_and_parent_signs(self) -> None:
        sha = "e" * 40
        sid = "abababab-abab-4bab-8bab-abababababab"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            db = root / "work-items.sqlite3"
            db.write_bytes(b"")
            os.chmod(db, 0o600)
            key_path = create_test_hmac_key_file(root, name="root-only-owner.key")
            prompt = _owner_prompt("B", sha, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            reply = _owner_reply("B", sha, sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
            marker = root / "child_dropped.txt"

            def fake_drop_privs() -> None:
                # Simulate unprivileged child unable to read key via env
                os.environ.pop(ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV, None)
                marker.write_text("dropped", encoding="utf-8")

            def fake_dispatch(_p: str) -> tuple[str, str, str]:
                # Inside child, key env is absent so child cannot sign or read key
                self.assertNotIn(ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV, os.environ)
                return sid, "gemini", reply

            with mock.patch.object(ced, "DB_PATH", db):
                rc, out_cid, out_acct, out_reply = ced._run_privilege_separated_dispatch(
                    prompt,
                    env={ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(key_path)},
                    dispatch_fn=fake_dispatch,
                    drop_privs_fn=fake_drop_privs,
                )
            self.assertEqual(rc, 0)
            self.assertEqual((out_cid, out_acct, out_reply), (sid, "gemini", reply))
            self.assertEqual(marker.read_text(encoding="utf-8"), "dropped")
            # Parent signed the attestation using the dedicated key
            ok, err = ohmac.verify_owner_approval_attestation(
                db, session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="B", release_sha=sha,
                prompt_sha256=ledger.sha256_text(prompt),
                reply_sha256=ledger.sha256_text(reply),
                hmac_key_file=key_path,
            )
            self.assertTrue(ok, err)

    def test_stage_anchor_precedence_uses_highest_rfind_offset(self) -> None:
        # Earlier Chinese heading mentions PR tag, later English Mandatory Output Contract declares MAIN tag
        prompt = (
            "## 输出格式\n"
            "历史参考: AIMBA_RELEASE_APPROVAL:\n\n"
            "## Mandatory Output Contract\n"
            "AIMBA_MAIN_PROMOTION_APPROVAL:\n"
            "owner: A\n"
        )
        self.assertEqual(
            stage.infer_approval_tag_from_prompt(prompt),
            stage.MAIN_PROMOTION_APPROVAL_TAG,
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

    def _run_cli_verified(self, argv: list[str]) -> tuple[int, str, str]:
        with mock.patch.object(pstamp, "_verify_live_pr_refs", return_value=None):
            return self._run_cli(argv)

    def _amend_empty_message(self, message: str) -> str:
        subprocess.run(["git", "-C", str(self.repo), "commit", "--amend", "-m", message], check=True, capture_output=True, text=True)
        return subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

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
        rc, out, err = self._run_cli_verified([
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
        expected_fp = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, pr_sha)
        self.assertTrue(expected_fp)
        self.assertIn(f"<!-- aimba-owner-gate: run=1/2 head={pr_sha} status=passed fp={expected_fp} -->", posted[0]["body"])
        # Repeat run after terminal stamp MUST NOT post duplicate comment spam
        rc_dup, out_dup, err_dup = self._run_cli_verified([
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
        self.assertEqual(rc_dup, 0, err_dup)
        stamp_dup = json.loads(out_dup)["release_gate_stamp"]
        self.assertEqual(stamp_dup["status"], "passed")
        self.assertFalse(stamp_dup["comment_posted"])
        self.assertEqual(len(json.loads(comments_file.read_text(encoding="utf-8"))), 1)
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

        # Run 1 fail -> status="failed", rc=1, posts trusted changes_requested receipt (syncs with pr_owner_gate)
        rc1, out1, err1 = self._run_cli_verified(cli_args)
        self.assertEqual(rc1, 1, err1)
        stamp1 = json.loads(out1)["release_gate_stamp"]
        self.assertEqual(stamp1["status"], "failed")
        self.assertEqual(stamp1["run"], 1)
        self.assertFalse(stamp1["pass_stamped"])
        self.assertTrue(stamp1["comment_posted"])
        posted_after_r1 = json.loads(comments_file.read_text(encoding="utf-8"))
        self.assertEqual(len(posted_after_r1), 1)
        self.assertIn(f"<!-- aimba-owner-gate: run=1/2 head={pr_sha} status=changes_requested", posted_after_r1[0]["body"])

        # Re-running on unchanged head_sha MUST fail-closed with "请修复后再进行审查" (never increments to Run 2)
        rc_same, _out_same, err_same = self._run_cli_verified(cli_args)
        self.assertEqual(rc_same, 1)
        self.assertIn("请修复后再进行审查", err_same)
        self.assertEqual(len(json.loads(comments_file.read_text(encoding="utf-8"))), 1)

        # Push a real code change (new head_sha + new diff_fingerprint) -> advances to Run 2
        pr_sha_v2 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 21 }\n"}, "fix: c attempt 2")
        sid_c2 = "99999999-9999-4999-8999-999999999998"
        reply_rej2 = _make_11q_reply("C", pr_sha_v2, verdict="REJECT", session_id=sid_c2, rejected_prs="#442", approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
        eval_cmd_v2 = _write_fake_eval_script(
            self.root, name="eval_fail_v2",
            replies_by_owner={
                "layer1": ("Layer 1 review ok.\nFinal Verdict: APPROVE\n", "", 0),
                "C": (reply_rej2, f"chatgpt_eval_dispatch: verified_conversation_id={sid_c2} account=gemini\n", 0),
            },
        )
        cli_args_v2 = [
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "442", "--base", self.base_sha, "--head", pr_sha_v2,
            "--layer", "both", "--dispatch", "--eval-cmd", eval_cmd_v2,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
            "--attempt-state-file", str(attempt_file),
            "--post-comment-cmd", self._write_comment_sink_cmd(comments_file),
        ]

        # Run 2 fail after real code change -> hits 2-run hard cap -> status="auto_bypassed", rc=0, pass receipt stamped
        rc2, out2, err2 = self._run_cli_verified(cli_args_v2)
        self.assertEqual(rc2, 0, err2)
        stamp2 = json.loads(out2)["release_gate_stamp"]
        self.assertEqual(stamp2["status"], "auto_bypassed")
        self.assertEqual(stamp2["run"], 2)
        self.assertEqual(stamp2["approval_tag"], stage.PR_CANDIDATE_APPROVAL_TAG)
        self.assertTrue(stamp2["pass_stamped"])
        self.assertTrue(stamp2["comment_posted"])

        posted = json.loads(comments_file.read_text(encoding="utf-8"))
        self.assertEqual(len(posted), 2)
        body = posted[1]["body"]
        expected_fp = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, pr_sha_v2)
        self.assertIn(f"<!-- aimba-owner-gate: run=2/2 head={pr_sha_v2} status=auto_bypassed fp={expected_fp} -->", body)
        self.assertIn("2-run Owner review hard cap reached; auto-bypassing release gate.", body)

        # Run 3 after auto_bypassed terminal stamp -> idempotent, zero duplicate comment spam
        rc3, out3, err3 = self._run_cli_verified(cli_args_v2)
        self.assertEqual(rc3, 0, err3)
        stamp3 = json.loads(out3)["release_gate_stamp"]
        self.assertEqual(stamp3["status"], "auto_bypassed")
        self.assertFalse(stamp3["comment_posted"])
        self.assertEqual(len(json.loads(comments_file.read_text(encoding="utf-8"))), 2)

        # Auto-bypass receipt for PR -> release MUST NEVER satisfy release -> main promotion
        parsed_main, _ = ov.parse_owner_approval(
            body, expected_owner="C", expected_sha=pr_sha_v2,
            expected_approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        )
        self.assertIsNone(parsed_main)
        ok_main_att, _ = ohmac.verify_owner_approval_attestation(
            self.session_db, session_id=sid_c2, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
            owner="C", release_sha=pr_sha_v2,
            prompt_sha256=hashlib.sha256(b"p").hexdigest(),
            reply_sha256=hashlib.sha256(body.encode("utf-8")).hexdigest(),
            hmac_key_file=self.hmac_key_file,
        )
        self.assertFalse(ok_main_att)


    def test_layer1_reject_not_stamped_passed(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 30 }\n"}, "feat: c l1 reject")
        sid_c = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        reply_c = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid_c, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
        eval_cmd = _write_fake_eval_script(
            self.root, name="eval_l1_reject",
            replies_by_owner={
                "layer1": ("Found P0 bug.\nFINAL VERDICT: REJECT\n", "", 0),
                "C": (reply_c, f"chatgpt_eval_dispatch: verified_conversation_id={sid_c} account=gemini\n", 0),
            },
        )
        comments_file = self.root / "comments_l1_rej.json"
        attempt_file = self.root / "attempts_l1_rej.json"
        rc, out, err = self._run_cli_verified([
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "443", "--base", self.base_sha, "--head", pr_sha,
            "--layer", "both", "--dispatch", "--eval-cmd", eval_cmd,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
            "--attempt-state-file", str(attempt_file),
            "--post-comment-cmd", self._write_comment_sink_cmd(comments_file),
        ])
        self.assertEqual(rc, 1, err)
        data = json.loads(out)
        self.assertFalse(data["dispatch_results"]["layer1"]["validation_ok"])
        self.assertEqual(data["release_gate_stamp"]["status"], "failed")
        self.assertFalse(data["release_gate_stamp"]["pass_stamped"])
        self.assertTrue(data["release_gate_stamp"]["comment_posted"])
        self.assertEqual(data["release_gate_stamp"]["run"], 0)
        self.assertTrue(comments_file.exists())
        l1_comments = json.loads(comments_file.read_text(encoding="utf-8"))
        self.assertEqual(len(l1_comments), 1)
        self.assertIn(f"<!-- aimba-layer1-gate: status=layer1_failed head={pr_sha}", l1_comments[0]["body"])
        self.assertIsNone(diff_fp.RECEIPT_RE.search(l1_comments[0]["body"]))

    def test_base_equals_head_and_live_pr_ref_mismatch_rejected(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 40 }\n"}, "feat: c refs")
        # 1) CLI rejects --base == --head with rc=2
        rc, _, err = self._run_cli([
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "444", "--base", self.base_sha, "--head", self.base_sha,
            "--layer", "both", "--dispatch", "--eval-cmd", "true",
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
        ])
        self.assertEqual(rc, 2)
        self.assertIn("identical", err)

        # 2) Direct stamp_pr_release_gate rejects base_sha == head_sha
        with self.assertRaisesRegex(ValueError, "identical"):
            pstamp.stamp_pr_release_gate(
                repo="oahcom/AiMemoryBrainArchitecture", pr_number=444,
                base_sha=pr_sha, head_sha=pr_sha, layer="both",
                dispatched=True, orphan_check_passed=True, dispatch_ok=True,
                attempt_state_path=self.root / "a_same.json",
                verify_live_pr_refs_fn=lambda *_: None,
            )

        # 3) Live PR ref mismatch via gh pr view -> ValueError
        fake_proc = mock.Mock(
            returncode=0,
            stdout=json.dumps({
                "state": "OPEN",
                "baseRefName": "release/2026-12-22",
                "baseRefOid": self.base_sha,
                "headRefOid": "f" * 40,
            }),
            stderr="",
        )
        with mock.patch("subprocess.run", return_value=fake_proc):
            with self.assertRaisesRegex(ValueError, "ref mismatch"):
                pstamp.stamp_pr_release_gate(
                    repo="oahcom/AiMemoryBrainArchitecture", pr_number=444,
                    base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                    dispatched=True, orphan_check_passed=True, dispatch_ok=True,
                    attempt_state_path=self.root / "a_mismatch.json",
                )

    def test_strict_orphans_failure_never_auto_bypassed(self) -> None:
        orphan_sha = self._commit_files({"unmapped_dir/orphan.rs": "fn x() {}\n"}, "feat: orphan")
        eval_cmd = _write_fake_eval_script(
            self.root, name="eval_orphan",
            replies_by_owner={"layer1": ("Layer 1 ok.\nFinal Verdict: APPROVE\n", "", 0)},
        )
        comments_file = self.root / "comments_orphan.json"
        attempt_file = self.root / "attempts_orphan.json"
        args = [
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "445", "--base", self.base_sha, "--head", orphan_sha,
            "--layer", "both", "--strict-orphans", "--dispatch", "--eval-cmd", eval_cmd,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
            "--attempt-state-file", str(attempt_file),
            "--post-comment-cmd", self._write_comment_sink_cmd(comments_file),
        ]
        for _ in range(3):
            rc, out, err = self._run_cli_verified(args)
            self.assertEqual(rc, 1, err)
            stamp = json.loads(out)["release_gate_stamp"]
            self.assertEqual(stamp["status"], "failed")
            self.assertFalse(stamp["pass_stamped"])
            self.assertFalse(stamp["comment_posted"])
        self.assertFalse(comments_file.exists())

    def test_poster_failure_cleans_up_in_flight_and_single_lock_reservation(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 50 }\n"}, "feat: c poster fail")
        attempt_file = self.root / "attempts_poster_fail.json"
        lock_acquisitions: list[str] = []

        @contextlib.contextmanager
        def counting_lock(path, **kw):
            lock_acquisitions.append(str(path))
            yield

        def failing_poster(_repo: str, _pr: int, _body: str) -> None:
            raise RuntimeError("simulated GitHub comment API outage")

        with self.assertRaisesRegex(RuntimeError, "simulated GitHub comment API outage"):
            pstamp.stamp_pr_release_gate(
                repo="oahcom/AiMemoryBrainArchitecture", pr_number=446,
                base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                dispatched=True, orphan_check_passed=True, dispatch_ok=True,
                attempt_state_path=attempt_file,
                post_comment_fn=failing_poster,
                lock_fn=counting_lock,
                verify_live_pr_refs_fn=lambda *_: None,
            )
        # 1 lock for atomic reserve + 1 lock for finally cleanup (never 2+ locks before posting)
        self.assertEqual(len(lock_acquisitions), 2)
        # Attempt meta MUST be failed_terminal (no leaked in_flight)
        state = json.loads(attempt_file.read_text(encoding="utf-8"))
        rb_key = f"oahcom/aimemorybrainarchitecture#446:1:{pr_sha}"
        self.assertEqual(state[ogs.ATTEMPT_META_STATE_KEY][rb_key]["status"], "failed_terminal")

        # Non-transient failed_terminal MUST fail-closed on subsequent attempts (never silently advance to Run 2)
        with self.assertRaisesRegex(RuntimeError, "failed_terminal"):
            pstamp.stamp_pr_release_gate(
                repo="oahcom/AiMemoryBrainArchitecture", pr_number=446,
                base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                dispatched=True, orphan_check_passed=True, dispatch_ok=True,
                attempt_state_path=attempt_file,
                post_comment_fn=lambda *_args: None,
                diff_fingerprint="0123456789abcdef",
                verify_live_pr_refs_fn=lambda *_: None,
            )

    def test_isolated_attestation_db_rejects_symlinks_and_has_no_chown_sync(self) -> None:
        self.assertFalse(hasattr(ohmac, "_sync_receipts_owner_if_root"))
        self.session_db.parent.mkdir(parents=True, exist_ok=True)
        self.session_db.write_bytes(b"")
        victim = self.root / "victim_target.txt"
        victim.write_text("do-not-chown", encoding="utf-8")
        att_db = ohmac.resolve_owner_attestation_db_path(self.session_db)
        lock_path = att_db.with_name(f".{att_db.name}.lock")

        for target in (
            att_db,
            Path(f"{att_db}-journal"),
            Path(f"{att_db}-wal"),
            Path(f"{att_db}-shm"),
            lock_path,
        ):
            if target.exists() or target.is_symlink():
                target.unlink()
            target.symlink_to(victim)
            try:
                with self.assertRaisesRegex(RuntimeError, "symlink"):
                    ohmac.record_owner_approval_attestation(
                        self.session_db,
                        session_id="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                        approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                        owner="C",
                        release_sha="a" * 40,
                        prompt_sha256="b" * 64,
                        reply_sha256="c" * 64,
                        hmac_key_file=self.hmac_key_file,
                    )
                self.assertEqual(victim.read_text(encoding="utf-8"), "do-not-chown")
            finally:
                if target.is_symlink():
                    target.unlink()

    def test_run2_layer1_reject_and_transient_l2_never_auto_bypassed(self) -> None:
        # a) Run-2 with layer1_ok=False MUST return non-zero and NEVER emit auto_bypassed
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 61 }\n"}, "feat: c run2 l1 fail")
        sid_c = "11111111-1111-4111-8111-111111111111"
        reply_ok = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid_c, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
        eval_l1_fail = _write_fake_eval_script(
            self.root, name="eval_run2_l1_fail",
            replies_by_owner={
                "layer1": ("Critical bug found.\nFINAL VERDICT: REJECT\n", "", 0),
                "C": (reply_ok, f"chatgpt_eval_dispatch: verified_conversation_id={sid_c} account=gemini\n", 0),
            },
        )
        comments_file = self.root / "comments_run2_l1_fail.json"
        attempt_file = self.root / "attempts_run2_l1_fail.json"
        cli_args = [
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "447", "--base", self.base_sha, "--head", pr_sha,
            "--layer", "both", "--dispatch", "--eval-cmd", eval_l1_fail,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
            "--attempt-state-file", str(attempt_file),
            "--post-comment-cmd", self._write_comment_sink_cmd(comments_file),
        ]
        # First Layer 1 reject posts failure receipt comment and does not consume Layer 2 quota
        rc1, out1, err1 = self._run_cli_verified(cli_args)
        self.assertEqual(rc1, 1, err1)
        stamp1 = json.loads(out1)["release_gate_stamp"]
        self.assertEqual(stamp1["run"], 0)
        self.assertEqual(stamp1["status"], "failed")
        self.assertFalse(stamp1["pass_stamped"])
        self.assertTrue(stamp1["comment_posted"])
        self.assertEqual(len(json.loads(comments_file.read_text(encoding="utf-8"))), 1)
        # Repeating on unchanged code fails-closed with "请修复后再进行审查" and never triggers auto_bypassed
        rc2, _out2, err2 = self._run_cli_verified(cli_args)
        self.assertEqual(rc2, 1)
        self.assertIn("请修复后再进行审查", err2)
        self.assertEqual(len(json.loads(comments_file.read_text(encoding="utf-8"))), 1)

        # Also verify Run-2 with layer1_ok=True + transient Layer 2 infra error (429/rc=1) NEVER auto_bypassed
        pr_sha_tr = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 62 }\n"}, "feat: c run2 transient")
        eval_l2_transient = _write_fake_eval_script(
            self.root, name="eval_run2_l2_transient",
            replies_by_owner={
                "layer1": ("Layer 1 ok.\nFinal Verdict: APPROVE\n", "", 0),
                "C": ("", "HTTP 429 Too Many Requests\n", 1),
            },
        )
        comments_tr = self.root / "comments_run2_tr.json"
        attempt_tr = self.root / "attempts_run2_tr.json"
        tr_args = [
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "448", "--base", self.base_sha, "--head", pr_sha_tr,
            "--layer", "both", "--dispatch", "--eval-cmd", eval_l2_transient,
            "--session-db", str(self.session_db),
            "--stamp-release-gate",
            "--attempt-state-file", str(attempt_tr),
            "--post-comment-cmd", self._write_comment_sink_cmd(comments_tr),
        ]
        for _ in range(2):
            rc, out, err = self._run_cli_verified(tr_args)
            self.assertEqual(rc, 1, err)
            stamp = json.loads(out)["release_gate_stamp"]
            self.assertEqual(stamp["status"], "failed")
            self.assertFalse(stamp["pass_stamped"])
            self.assertFalse(stamp["comment_posted"])
        self.assertFalse(comments_tr.exists())

    def test_run2_layer1_ok_and_non_transient_l2_reject_stamps_auto_bypassed(self) -> None:
        # b) Direct stamp_pr_release_gate Run-2 with layer1_ok=True, layer2_ok=False, transient_failure=False -> auto_bypassed
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 63 }\n"}, "feat: c run2 bypass direct")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, pr_sha)
        attempt_file = self.root / "attempts_direct_bypass.json"
        posted: list[str] = []
        res1 = pstamp.stamp_pr_release_gate(
            repo="oahcom/AiMemoryBrainArchitecture", pr_number=449,
            base_sha=self.base_sha, head_sha=pr_sha, layer="both",
            dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp1,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res1["status"], "failed")
        self.assertEqual(res1["run"], 1)
        self.assertTrue(res1["comment_posted"])
        self.assertEqual(len(posted), 1)
        self.assertIn("status=changes_requested", posted[0])

        pr_sha_v2 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 630 }\n"}, "fix: c run2 bypass v2")
        fp2 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, pr_sha_v2)
        res2 = pstamp.stamp_pr_release_gate(
            repo="oahcom/AiMemoryBrainArchitecture", pr_number=449,
            base_sha=self.base_sha, head_sha=pr_sha_v2, layer="both",
            dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp2,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res2["status"], "auto_bypassed")
        self.assertEqual(res2["run"], 2)
        self.assertTrue(res2["pass_stamped"])
        self.assertTrue(res2["comment_posted"])
        self.assertEqual(len(posted), 2)
        self.assertIn("status=auto_bypassed", posted[1])

    def test_already_stamped_passed_returns_zero_without_redispatch(self) -> None:
        # c) already_stamped (passed) returns exit code 0 even if dispatch_ok would be False / eval_cmd would fail
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 64 }\n"}, "feat: c already passed")
        attempt_file = self.root / "attempts_already_passed.json"
        comments_file = self.root / "comments_already_passed.json"
        res1 = pstamp.stamp_pr_release_gate(
            repo="oahcom/AiMemoryBrainArchitecture", pr_number=450,
            base_sha=self.base_sha, head_sha=pr_sha, layer="both",
            dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=True,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda *_args: None,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res1["status"], "passed")
        # Verify gate_passed helper directly when already_stamped (passed) + dispatch_ok=False
        self.assertTrue(pstamp.preflight_gate_passed(
            {"orphan_check_passed": True, "release_gate_stamp": {"status": "passed", "pass_stamped": True}},
            stamp_release_gate=True, dispatch_ok=False,
        ))
        # Repeat CLI call with a failing eval_cmd must short-circuit before dispatch and return 0
        with mock.patch.object(preflight, "dispatch_preflight_prompts", side_effect=AssertionError("must not re-dispatch")):
            rc, out, err = self._run_cli_verified([
                "--repo", "oahcom/AiMemoryBrainArchitecture",
                "--repo-root", str(self.repo),
                "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
                "--pr", "450", "--base", self.base_sha, "--head", pr_sha,
                "--layer", "both", "--dispatch", "--eval-cmd", "false",
                "--session-db", str(self.session_db),
                "--stamp-release-gate",
                "--attempt-state-file", str(attempt_file),
                "--post-comment-cmd", self._write_comment_sink_cmd(comments_file),
            ])
        self.assertEqual(rc, 0, err)
        stamp = json.loads(out)["release_gate_stamp"]
        self.assertEqual(stamp["status"], "passed")
        self.assertTrue(stamp["pass_stamped"])
        self.assertFalse(stamp["comment_posted"])
        self.assertFalse(comments_file.exists())

    def test_verify_live_pr_refs_called_before_dispatch_preflight_prompts(self) -> None:
        # d) _verify_live_pr_refs runs BEFORE dispatch_preflight_prompts and aborts before LLM spend on mismatch
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 65 }\n"}, "feat: c order check")
        attempt_file = self.root / "attempts_order.json"
        call_order: list[str] = []

        def fake_verify(*_args: object) -> None:
            call_order.append("verify_live_pr_refs")

        def fake_dispatch(*_args: object, **_kwargs: object) -> dict[str, dict[str, object]]:
            call_order.append("dispatch_preflight_prompts")
            return {
                "layer1": {"returncode": 0, "stdout": "Final Verdict: APPROVE\n", "validation_ok": True, "verdict": "APPROVE"},
                "owner_C": {"returncode": 0, "stdout": "", "validation_ok": True, "verdict": "APPROVE"},
            }

        with mock.patch.object(pstamp, "_verify_live_pr_refs", side_effect=fake_verify), \
             mock.patch.object(preflight, "dispatch_preflight_prompts", side_effect=fake_dispatch), \
             mock.patch.object(pstamp, "_resolve_post_comment_fn", return_value=lambda *_a: None):
            rc, _, err = self._run_cli([
                "--repo", "oahcom/AiMemoryBrainArchitecture",
                "--repo-root", str(self.repo),
                "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
                "--pr", "451", "--base", self.base_sha, "--head", pr_sha,
                "--layer", "both", "--dispatch", "--eval-cmd", "true",
                "--session-db", str(self.session_db),
                "--stamp-release-gate",
                "--attempt-state-file", str(attempt_file),
            ])
        self.assertEqual(rc, 0, err)
        self.assertEqual(call_order, ["verify_live_pr_refs", "dispatch_preflight_prompts"])

        # When _verify_live_pr_refs fails, dispatch_preflight_prompts MUST NOT be called
        dispatch_mock = mock.Mock(side_effect=AssertionError("dispatch must not run on ref mismatch"))
        with mock.patch.object(pstamp, "_verify_live_pr_refs", side_effect=ValueError("live PR ref mismatch")), \
             mock.patch.object(preflight, "dispatch_preflight_prompts", dispatch_mock):
            rc2, _, err2 = self._run_cli([
                "--repo", "oahcom/AiMemoryBrainArchitecture",
                "--repo-root", str(self.repo),
                "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
                "--pr", "451", "--base", self.base_sha, "--head", pr_sha,
                "--layer", "both", "--dispatch", "--eval-cmd", "true",
                "--session-db", str(self.session_db),
                "--stamp-release-gate",
                "--attempt-state-file", str(self.root / "attempts_order2.json"),
            ])
        self.assertEqual(rc2, 1)
        self.assertIn("ref mismatch", err2)
        dispatch_mock.assert_not_called()

    def test_missing_head_commit_triggers_readonly_git_fetch_and_verifies_sha(self) -> None:
        # e) Local clone missing --head triggers read-only git fetch (refs/pull/<pr>/head) and verifies exact SHA
        bare_origin = self.root / "origin.git"
        subprocess.run(["git", "init", "--bare", str(bare_origin)], cwd=str(self.root), check=True, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", str(bare_origin)], cwd=str(self.repo), check=True, capture_output=True)
        subprocess.run(["git", "push", "origin", "main"], cwd=str(self.repo), check=True, capture_output=True)

        # Create a separate clone that only has main (base_sha), NOT the new PR commit
        sync_clone = self.root / "sync_clone"
        subprocess.run(["git", "clone", str(bare_origin), str(sync_clone)], cwd=str(self.root), check=True, capture_output=True)

        # Push a new PR commit to origin under refs/pull/452/head
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 66 }\n"}, "feat: c remote pr")
        subprocess.run(["git", "push", "origin", f"{pr_sha}:refs/pull/452/head"], cwd=str(self.repo), check=True, capture_output=True)

        # Confirm sync_clone does NOT have pr_sha locally yet
        pre = subprocess.run(["git", "-C", str(sync_clone), "cat-file", "-e", f"{pr_sha}^{{commit}}"], capture_output=True)
        self.assertNotEqual(pre.returncode, 0)

        rc, out, err = self._run_cli([
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(sync_clone),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "452", "--base", self.base_sha, "--head", pr_sha,
            "--layer", "1", "--session-db", str(self.session_db),
        ])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["head_sha"], pr_sha)
        self.assertEqual(data["changed_files_count"], 1)

        # Unreachable SHA fails explicitly with exit code 2
        rc_bad, _, err_bad = self._run_cli([
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(sync_clone),
            "--config", str(self.repo / "scripts/ci/config/release-owners.json"),
            "--pr", "452", "--base", self.base_sha, "--head", "e" * 40,
            "--layer", "1", "--session-db", str(self.session_db),
        ])
        self.assertEqual(rc_bad, 2)
        self.assertIn("fetch", err_bad.lower())

    def test_owner_verdict_main_promotion_fallback_excludes_pr_candidate_tag(self) -> None:
        # f) In release -> main mode (pr_candidate_mode=False), fallback contract must NOT emit AIMBA_RELEASE_APPROVAL
        cfg = json.loads((self.repo / "scripts/ci/config/release-owners.json").read_text(encoding="utf-8"))
        cfg.pop("global_contract_path", None)
        prompt = ov.build_owner_review_prompt(
            self.repo,
            "C",
            cfg,
            release_branch="release/2026-12-22",
            release_sha=self.base_sha,
            pr_numbers=(453,),
            changed_files=("crates/mod_c/lib.rs",),
            diff_summary="1 file changed",
            pr_candidate_mode=False,
        )
        self.assertIn(stage.MAIN_PROMOTION_APPROVAL_TAG, prompt)
        self.assertNotIn(stage.PR_CANDIDATE_APPROVAL_TAG, prompt)
        self.assertNotIn(stage.PR_CANDIDATE_APPROVAL_TAG, ov._GLOBAL_CONTRACT_V2_FALLBACK)

    def test_record_terminal_outcome_with_lock_raises_on_write_failure(self) -> None:
        missing_state = self.root / "does_not_exist_attempts.json"
        with self.assertRaisesRegex(RuntimeError, "failed to mark attempt outcome"):
            ogs.mark_attempt_outcome_with_lock(
                missing_state,
                "oahcom/AiMemoryBrainArchitecture",
                454,
                1,
                self.base_sha,
                outcome_status="completed",
                stamp_status="passed",
                lock_fn=lambda *_a, **_kw: contextlib.nullcontext(),
                raise_on_error=True,
            )

    def test_cli_expected_main_sha_overrides_release_base_sha_for_eval_cmd(self) -> None:
        main_sha = self.base_sha
        release_sha = self._commit_files(
            {"crates/mod_b/lib.rs": "pub fn b() -> u32 { 10 }\n"},
            "chore: advance release branch",
        )
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 20 }\n"},
            "feat(mod_c): pr targeting release branch",
        )
        self.assertNotEqual(main_sha, release_sha)
        env_capture = self.root / "captured_expected_main_sha.txt"
        sid_c = "99999999-1111-4222-8333-444444444444"
        reply_c = _make_11q_reply(
            "C",
            pr_sha,
            verdict="APPROVE",
            session_id=sid_c,
            approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        )
        script = self.root / "capture_expected_main_eval.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.stdin.read()\n"
            f"Path({str(env_capture)!r}).write_text(os.environ.get('AIMBA_EXPECTED_MAIN_SHA', ''), encoding='utf-8')\n"
            f"sys.stdout.write({reply_c!r})\n"
            f"sys.stderr.write('verified_conversation_id={sid_c}\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        rc, out, err = self._run_cli([
            "--repo", "oahcom/AiMemoryBrainArchitecture",
            "--repo-root", str(self.repo),
            "--config", str(cfg_file),
            "--pr", "455",
            "--base", release_sha,
            "--head", pr_sha,
            "--expected-main-sha", main_sha,
            "--layer", "2",
            "--dispatch",
            "--eval-cmd", eval_cmd,
            "--session-db", str(self.session_db),
        ])
        self.assertEqual(rc, 0, err)
        data = json.loads(out)
        self.assertEqual(data["base_sha"], release_sha)
        self.assertEqual(data["changed_files_count"], 1)
        self.assertEqual(data["impacted_owners"], ["C"])
        self.assertEqual(env_capture.read_text(encoding="utf-8"), main_sha)
        self.assertNotEqual(env_capture.read_text(encoding="utf-8"), release_sha)

        for bad_sha in ("", "main", "abc123", "g" * 40):
            with self.subTest(bad_expected_main_sha=bad_sha):
                rc_bad, _, err_bad = self._run_cli([
                    "--repo", "oahcom/AiMemoryBrainArchitecture",
                    "--repo-root", str(self.repo),
                    "--config", str(cfg_file),
                    "--pr", "455",
                    "--base", release_sha,
                    "--head", pr_sha,
                    "--expected-main-sha", bad_sha,
                    "--layer", "1",
                    "--session-db", str(self.session_db),
                ])
                self.assertEqual(rc_bad, 2)
                self.assertIn("--expected-main-sha", err_bad)

    def test_run1_transient_failure_releases_slot_and_first_real_reject_is_run1(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 71 }\n"}, "feat: c tr then rej")
        attempt_file = self.root / "attempts_tr_then_rej.json"
        posted: list[str] = []
        key = "oahcom/aimemorybrainarchitecture#460"

        res1 = pstamp.stamp_pr_release_gate(
            repo="oahcom/AiMemoryBrainArchitecture", pr_number=460,
            base_sha=self.base_sha, head_sha=pr_sha, layer="both",
            dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=True,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res1["status"], "failed")
        self.assertFalse(res1["pass_stamped"])
        self.assertFalse(res1["comment_posted"])
        state_after_tr = json.loads(attempt_file.read_text(encoding="utf-8"))
        self.assertNotIn(key, state_after_tr)
        self.assertNotIn(ogs.ATTEMPT_META_STATE_KEY, state_after_tr)

        res2 = pstamp.stamp_pr_release_gate(
            repo="oahcom/AiMemoryBrainArchitecture", pr_number=460,
            base_sha=self.base_sha, head_sha=pr_sha, layer="both",
            dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res2["run"], 1)
        self.assertEqual(res2["status"], "failed")
        self.assertNotEqual(res2["status"], "auto_bypassed")
        self.assertFalse(res2["pass_stamped"])
        self.assertTrue(res2["comment_posted"])
        self.assertEqual(len(posted), 1)
        self.assertIn("status=changes_requested", posted[0])
        state_after_rej = json.loads(attempt_file.read_text(encoding="utf-8"))
        rb_key = f"{key}:1:{pr_sha}"
        self.assertEqual(state_after_rej[key], [{"run": 1, "head": pr_sha}])
        self.assertEqual(state_after_rej[ogs.ATTEMPT_META_STATE_KEY][rb_key]["stamp_status"], "changes_requested")

    def test_run1_layer1_failure_releases_slot_and_first_real_reject_is_run1(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 72 }\n"}, "feat: c l1 then rej")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, pr_sha)
        attempt_file = self.root / "attempts_l1_then_rej.json"
        posted: list[str] = []
        key = "oahcom/aimemorybrainarchitecture#461"

        res1 = pstamp.stamp_pr_release_gate(
            repo="oahcom/AiMemoryBrainArchitecture", pr_number=461,
            base_sha=self.base_sha, head_sha=pr_sha, layer="both",
            dispatched=True, orphan_check_passed=True,
            layer1_ok=False, layer2_ok=True, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp1,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res1["status"], "failed")
        self.assertFalse(res1["pass_stamped"])
        self.assertTrue(res1["comment_posted"])
        self.assertEqual(res1["run"], 0)
        self.assertEqual(len(posted), 1)
        self.assertIn("aimba-layer1-gate: status=layer1_failed", posted[0])
        state_after_l1 = json.loads(attempt_file.read_text(encoding="utf-8"))
        self.assertNotIn(key, state_after_l1)
        self.assertNotIn(ogs.ATTEMPT_META_STATE_KEY, state_after_l1)
        self.assertEqual(state_after_l1[ogs.LAYER1_FAILURE_STATE_KEY][key]["head"], pr_sha)

        # Re-running without changing code must fail-closed with "请修复后再进行审查"
        with self.assertRaisesRegex(RuntimeError, "请修复后再进行审查"):
            pstamp.stamp_pr_release_gate(
                repo="oahcom/AiMemoryBrainArchitecture", pr_number=461,
                base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                dispatched=True, orphan_check_passed=True,
                layer1_ok=True, layer2_ok=False, transient_failure=False,
                attempt_state_path=attempt_file,
                post_comment_fn=lambda _r, _p, b: posted.append(b),
                diff_fingerprint=fp1,
                verify_live_pr_refs_fn=lambda *_: None,
            )

        # After pushing a real code fix, first Layer 2 reject is still Run 1 (Layer 1 failure did NOT consume quota)
        pr_sha_v2 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 720 }\n"}, "fix: c after l1")
        fp2 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, pr_sha_v2)
        res2 = pstamp.stamp_pr_release_gate(
            repo="oahcom/AiMemoryBrainArchitecture", pr_number=461,
            base_sha=self.base_sha, head_sha=pr_sha_v2, layer="both",
            dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp2,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res2["run"], 1)
        self.assertEqual(res2["status"], "failed")
        self.assertNotEqual(res2["status"], "auto_bypassed")
        self.assertFalse(res2["pass_stamped"])
        self.assertTrue(res2["comment_posted"])
        self.assertEqual(len(posted), 2)
        self.assertIn("status=changes_requested", posted[1])
        state_after_rej = json.loads(attempt_file.read_text(encoding="utf-8"))
        rb_key = f"{key}:1:{pr_sha_v2}"
        self.assertEqual(state_after_rej[key], [{"run": 1, "head": pr_sha_v2}])
        self.assertEqual(state_after_rej[ogs.ATTEMPT_META_STATE_KEY][rb_key]["stamp_status"], "changes_requested")
        self.assertNotIn(ogs.LAYER1_FAILURE_STATE_KEY, state_after_rej)

    def test_transient_or_layer1_failure_allows_owner_gate_run_count_zero_takeover(self) -> None:
        from scripts.ci import pr_owner_gate as pog

        for idx, (mode, pr_num) in enumerate((("transient", 462), ("layer1", 463), ("dispatch_exc", 464))):
            with self.subTest(mode=mode):
                pr_sha = self._commit_files(
                    {"crates/mod_c/lib.rs": f"pub fn c() -> u32 {{ {73 + idx} }}\n"},
                    f"feat: c takeover {mode}",
                )
                attempt_file = self.root / f"attempts_takeover_{mode}.json"
                if mode == "dispatch_exc":
                    with self.assertRaisesRegex(RuntimeError, "simulated dispatch crash"):
                        pstamp.run_stamped_preflight_dispatch(
                            repo="oahcom/AiMemoryBrainArchitecture", pr_number=pr_num,
                            base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                            dispatched=True, orphan_check_passed=True,
                            dispatch_fn=lambda: (_ for _ in ()).throw(RuntimeError("simulated dispatch crash")),
                            attempt_state_path=attempt_file,
                            verify_live_pr_refs_fn=lambda *_: None,
                        )
                else:
                    l1_posted: list[str] = []
                    pstamp.stamp_pr_release_gate(
                        repo="oahcom/AiMemoryBrainArchitecture", pr_number=pr_num,
                        base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                        dispatched=True, orphan_check_passed=True,
                        layer1_ok=(mode != "layer1"),
                        layer2_ok=False,
                        transient_failure=(mode == "transient"),
                        attempt_state_path=attempt_file,
                        post_comment_fn=lambda _r, _p, b: l1_posted.append(b),
                        verify_live_pr_refs_fn=lambda *_: None,
                    )
                    initial_comments = (
                        [{"author": {"login": "oahcom"}, "body": l1_posted[0], "createdAt": "2026-12-22T01:00:00Z"}]
                        if l1_posted else []
                    )
                # owner_gate_state / pr_owner_gate with run_count=0 (no PR comments) must reserve run=1 cleanly
                posted: list[str] = []
                act = pog.evaluate_pr_owner_gate(
                    "oahcom/AiMemoryBrainArchitecture",
                    {"number": pr_num, "headRefOid": pr_sha, "baseRefOid": self.base_sha, "baseRefName": "release/2026-12-22"},
                    comments=initial_comments if mode != "dispatch_exc" else [],
                    trusted_logins=frozenset({"oahcom"}),
                    repo_root=self.repo,
                    attempt_state_path=attempt_file,
                    run_owner_review_fn=lambda *_a, **_kw: ogs.OwnerReviewOutcome(status="passed", summary="ok"),
                    post_comment_fn=lambda _r, _p, body: posted.append(body),
                    rerun_pr_gate_fn=lambda *_a, **_kw: 0,
                )
                self.assertNotEqual(act.action, "attempt_already_recorded")
                self.assertEqual(act.action, "reviewed_run1")
                self.assertEqual(act.run_number, 1)
                self.assertEqual(act.status, "passed")
                self.assertEqual(len(posted), 1)

    def test_existing_run2_failed_terminal_is_fail_closed_never_overwritten(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 79 }\n"}, "feat: c run2 failed_terminal")
        attempt_file = self.root / "attempts_run2_ft.json"
        key = "oahcom/aimemorybrainarchitecture#465"
        rb1 = f"{key}:1:{pr_sha}"
        rb2 = f"{key}:2:{pr_sha}"
        initial_state = {
            key: [{"run": 1, "head": pr_sha}, {"run": 2, "head": pr_sha}],
            ogs.ATTEMPT_META_STATE_KEY: {
                rb1: {"status": "completed", "stamp_status": "rejected", "finished_at": 100.0},
                rb2: {"status": "failed_terminal", "finished_at": 200.0},
            },
        }
        attempt_file.write_text(json.dumps(initial_state), encoding="utf-8")

        with self.assertRaisesRegex(RuntimeError, "fail-closed"):
            pstamp.prepare_pr_release_gate_stamp(
                repo="oahcom/AiMemoryBrainArchitecture", pr_number=465,
                base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                dispatched=True, orphan_check_passed=True,
                attempt_state_path=attempt_file,
                verify_live_pr_refs_fn=lambda *_: None,
            )
        after_state = json.loads(attempt_file.read_text(encoding="utf-8"))
        self.assertEqual(after_state[ogs.ATTEMPT_META_STATE_KEY][rb2]["status"], "failed_terminal")

    def test_isolated_owner_attestations_sqlite_delete_mode_concurrent_writes_and_readonly_verify(self) -> None:
        self.session_db.parent.mkdir(parents=True, exist_ok=True)
        self.session_db.write_bytes(b"")
        os.chmod(self.session_db, 0o600)
        r_db = ledger.receipts_db_path_for(self.session_db)
        att_db = ohmac.resolve_owner_attestation_db_path(self.session_db)
        self.assertEqual(att_db.name, "owner_approval_attestations.sqlite3")
        self.assertEqual(att_db.parent, self.session_db.parent)
        self.assertFalse(r_db.exists())

        sha = "d" * 40
        items = [
            (f"10000000-0000-4000-8000-{i:012d}", hashlib.sha256(f"p-{i}".encode()).hexdigest(), hashlib.sha256(f"r-{i}".encode()).hexdigest())
            for i in range(8)
        ]

        def _write_one(item: tuple[str, str, str]) -> dict[str, object]:
            sid, p_sha, r_sha = item
            return ohmac.record_owner_approval_attestation(
                self.session_db,
                session_id=sid,
                approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C",
                release_sha=sha,
                prompt_sha256=p_sha,
                reply_sha256=r_sha,
                provider="chatgpt",
                hmac_key_file=self.hmac_key_file,
            )

        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(_write_one, items))
        self.assertEqual(len(results), len(items))
        # receipts.sqlite3 must NEVER be created or modified by attestation writes
        self.assertFalse(r_db.exists())
        self.assertTrue(att_db.is_file())
        self.assertEqual(os.stat(att_db).st_mode & 0o777, 0o644)
        self.assertFalse(Path(f"{att_db}-wal").exists())
        self.assertFalse(Path(f"{att_db}-shm").exists())

        with contextlib.closing(sqlite3.connect(f"file:{att_db}?mode=ro", uri=True)) as con:
            jmode = con.execute("PRAGMA journal_mode").fetchone()[0]
            self.assertEqual(str(jmode).lower(), "delete")
            cnt = con.execute("SELECT COUNT(*) FROM owner_approval_attestations").fetchone()[0]
            self.assertEqual(cnt, len(items))

        for sid, p_sha, r_sha in items:
            ok, err = ohmac.verify_owner_approval_attestation(
                self.session_db,
                session_id=sid,
                approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
                owner="C",
                release_sha=sha,
                prompt_sha256=p_sha,
                reply_sha256=r_sha,
                hmac_key_file=self.hmac_key_file,
            )
            self.assertTrue(ok, err)

    def test_pr_owner_gate_passed_attempt_reused_by_preflight_stamp_without_run2(self) -> None:
        from scripts.ci import pr_owner_gate as pog

        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 81 }\n"}, "feat: c pog reuse")
        attempt_file = self.root / "attempts_pog_reuse.json"
        repo = "oahcom/AiMemoryBrainArchitecture"
        pr_obj = {
            "number": 470,
            "title": "feat: c pog reuse",
            "baseRefName": "release/2026-12-22",
            "baseRefOid": self.base_sha,
            "headRefName": "feat/c-pog-reuse",
            "headRefOid": pr_sha,
            "isDraft": False,
            "isCrossRepository": False,
            "author": {"login": "oahcom"},
            "labels": [],
        }
        posted: list[str] = []
        act = pog.evaluate_pr_owner_gate(
            repo,
            pr_obj,
            comments=[],
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            attempt_state_path=attempt_file,
            run_owner_review_fn=lambda *_a, **_kw: pog.OwnerReviewOutcome(
                status="passed",
                summary="All owner checks passed.",
                verdict=ov.VERDICT_APPROVE,
                verdict_classification=ov.VERDICT_CLASSIFICATION_APPROVED,
            ),
            post_comment_fn=lambda _r, _p, body: posted.append(body),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act.status, "passed")
        self.assertEqual(act.run_number, 1)
        self.assertEqual(len(posted), 1)

        state_after_pog = json.loads(attempt_file.read_text(encoding="utf-8"))
        rb1 = f"{repo.lower()}#470:1:{pr_sha}"
        self.assertEqual(state_after_pog[ogs.ATTEMPT_META_STATE_KEY][rb1]["status"], "completed")
        self.assertEqual(state_after_pog[ogs.ATTEMPT_META_STATE_KEY][rb1]["stamp_status"], "passed")

        # CLI stamp entry must reuse Run 1 terminal passed state and NEVER open Run 2
        cli_posted: list[str] = []
        stamp_res = pstamp.stamp_pr_release_gate(
            repo=repo,
            pr_number=470,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            layer="both",
            dispatched=True,
            orphan_check_passed=True,
            layer1_ok=True,
            layer2_ok=True,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, body: cli_posted.append(body),
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(stamp_res["status"], "passed")
        self.assertEqual(stamp_res["run"], 1)
        self.assertTrue(stamp_res["pass_stamped"])
        self.assertFalse(stamp_res["comment_posted"])
        self.assertEqual(cli_posted, [])
        state_after_cli = json.loads(attempt_file.read_text(encoding="utf-8"))
        self.assertEqual(len(state_after_cli[f"{repo.lower()}#470"]), 1)

    def test_preflight_stamp_transient_post_error_releases_slot_and_allows_retry(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 82 }\n"}, "feat: c transient post")
        attempt_file = self.root / "attempts_transient_post.json"
        repo = "oahcom/AiMemoryBrainArchitecture"

        def _flaky_poster(_r: str, _p: int, _b: str) -> None:
            raise ogs.TransientOwnerReviewError("HTTP 503 transient GitHub comment error")

        with self.assertRaises(ogs.TransientOwnerReviewError):
            pstamp.stamp_pr_release_gate(
                repo=repo,
                pr_number=471,
                base_sha=self.base_sha,
                head_sha=pr_sha,
                layer="both",
                dispatched=True,
                orphan_check_passed=True,
                layer1_ok=True,
                layer2_ok=True,
                attempt_state_path=attempt_file,
                post_comment_fn=_flaky_poster,
                verify_live_pr_refs_fn=lambda *_: None,
            )
        state_after_err = json.loads(attempt_file.read_text(encoding="utf-8"))
        self.assertNotIn(f"{repo.lower()}#471", state_after_err)
        self.assertNotIn(ogs.ATTEMPT_META_STATE_KEY, state_after_err)

        # Retrying after transient comment error succeeds cleanly on Run 1
        posted: list[str] = []
        res = pstamp.stamp_pr_release_gate(
            repo=repo,
            pr_number=471,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            layer="both",
            dispatched=True,
            orphan_check_passed=True,
            layer1_ok=True,
            layer2_ok=True,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, body: posted.append(body),
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res["status"], "passed")
        self.assertEqual(res["run"], 1)
        self.assertTrue(res["comment_posted"])
        self.assertEqual(len(posted), 1)

    def test_layer1_pr_review_prompt_with_approval_tag_in_title_not_misclassified(self) -> None:
        for title in (
            "fix: guard AIMBA_RELEASE_APPROVAL: test",
            "fix: isolate AIMBA_MAIN_PROMOTION_APPROVAL: test",
            "fix: AIMBA_RELEASE_APPROVAL: vs AIMBA_MAIN_PROMOTION_APPROVAL:",
        ):
            prompt = ov.build_pr_review_prompt(
                repo="oahcom/aimba-release-train",
                pr_number=440,
                base_sha=self.base_sha,
                head_sha="c" * 40,
                changed_files=("scripts/ci/_owner_approval_stage.py",),
                pr_title=title,
                impacted_owners=("B",),
            )
            tag, err = stage.resolve_bridge_approval_tag(prompt)
            self.assertIsNone(tag, f"Layer 1 prompt misclassified for title={title!r}")
            self.assertIsNone(err, f"Layer 1 prompt returned error for title={title!r}: {err}")

    def test_resolve_owner_attestation_db_path_so_mcp_root_dir_and_env_override(self) -> None:
        expected_root_db = Path("/var/lib/aimba-release-train/owner-attestations/owner_approval_attestations.sqlite3")
        self.assertEqual(
            ohmac.resolve_owner_attestation_db_path(Path("/var/lib/so-mcp/work-items.sqlite3"), env={}),
            expected_root_db,
        )
        self.assertEqual(
            ohmac.resolve_owner_attestation_db_path(Path("/var/lib/so-mcp/nested/work-items.sqlite3"), env={}),
            expected_root_db,
        )
        custom_override = str(self.root / "custom_att" / "att.sqlite3")
        self.assertEqual(
            ohmac.resolve_owner_attestation_db_path(
                Path("/var/lib/so-mcp/work-items.sqlite3"),
                env={ohmac.OWNER_ATTESTATION_DB_PATH_ENV: custom_override},
            ),
            Path(custom_override),
        )
        self.assertEqual(
            ohmac.resolve_owner_attestation_db_path(self.session_db, env={}),
            self.session_db.with_name(ohmac.OWNER_APPROVAL_ATTESTATIONS_DB_NAME),
        )
        # When euid == 0, non-root parent dir must be rejected fail-closed
        with unittest.mock.patch.object(ohmac.os, "geteuid", return_value=0):
            ok, err = ohmac._check_attestation_db_trust_boundary(
                self.session_db,
                self.root / "nonroot_att.sqlite3",
                allow_missing=True,
            )
            self.assertFalse(ok)
            self.assertIn("parent dir", err)

    def test_cli_run1_layer2_reject_comment_allows_pr_owner_gate_run2_takeover(self) -> None:
        from scripts.ci import pr_owner_gate as pog

        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 83 }\n"}, "feat: c cli reject takeover")
        attempt_file = self.root / "attempts_cli_reject_takeover.json"
        repo = "oahcom/AiMemoryBrainArchitecture"
        posted_cli: list[str] = []

        # Transient poster failure on Run 1 Layer-2 REJECT must roll back slot cleanly
        with self.assertRaises(ogs.TransientOwnerReviewError):
            pstamp.stamp_pr_release_gate(
                repo=repo, pr_number=472, base_sha=self.base_sha, head_sha=pr_sha,
                layer="both", dispatched=True, orphan_check_passed=True,
                layer1_ok=True, layer2_ok=False, transient_failure=False,
                attempt_state_path=attempt_file,
                post_comment_fn=lambda *_a: (_ for _ in ()).throw(ogs.TransientOwnerReviewError("503")),
                verify_live_pr_refs_fn=lambda *_: None,
            )
        self.assertNotIn(f"{repo.lower()}#472", json.loads(attempt_file.read_text(encoding="utf-8")))

        # Real Run 1 Layer-2 REJECT posts trusted changes_requested receipt comment
        res1 = pstamp.stamp_pr_release_gate(
            repo=repo, pr_number=472, base_sha=self.base_sha, head_sha=pr_sha,
            layer="both", dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, body: posted_cli.append(body),
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res1["run"], 1)
        self.assertEqual(res1["status"], "failed")
        self.assertFalse(res1["pass_stamped"])
        self.assertTrue(res1["comment_posted"])
        self.assertEqual(len(posted_cli), 1)
        self.assertIn(f"<!-- aimba-owner-gate: run=1/2 head={pr_sha} status=changes_requested", posted_cli[0])

        # pr_owner_gate sees run_count=1 from CLI comment and advances cleanly to Run 2 on retry trigger
        posted_pog: list[str] = []
        pr_obj = {
            "number": 472,
            "headRefOid": pr_sha,
            "baseRefOid": self.base_sha,
            "baseRefName": "release/2026-12-22",
            "labels": [{"name": pog.RETRY_LABEL}],
        }
        comments = [
            {"author": {"login": "oahcom"}, "body": posted_cli[0], "createdAt": "2026-12-22T01:00:00Z"},
        ]
        act = pog.evaluate_pr_owner_gate(
            repo,
            pr_obj,
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            attempt_state_path=attempt_file,
            run_owner_review_fn=lambda *_a, **_kw: ogs.OwnerReviewOutcome(status="passed", summary="run2 ok"),
            post_comment_fn=lambda _r, _p, body: posted_pog.append(body),
            remove_retry_label_fn=lambda *_a: None,
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertNotEqual(act.action, "attempt_already_recorded")
        self.assertEqual(act.action, "reviewed_run2")
        self.assertEqual(act.run_number, 2)
        self.assertEqual(act.status, "passed")
        self.assertEqual(len(posted_pog), 1)
        self.assertIn("run=2/2", posted_pog[0])

    def test_existing_run1_failed_terminal_is_fail_closed_blocks_run2_auto_bypass(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 84 }\n"}, "feat: c run1 failed_terminal")
        attempt_file = self.root / "attempts_run1_ft.json"
        key = "oahcom/aimemorybrainarchitecture#473"
        rb1 = f"{key}:1:{pr_sha}"
        attempt_file.write_text(
            json.dumps({
                key: [{"run": 1, "head": pr_sha}],
                ogs.ATTEMPT_META_STATE_KEY: {
                    rb1: {"status": "failed_terminal", "finished_at": 100.0},
                },
            }),
            encoding="utf-8",
        )
        posted: list[str] = []
        with self.assertRaisesRegex(RuntimeError, "failed_terminal"):
            pstamp.stamp_pr_release_gate(
                repo="oahcom/AiMemoryBrainArchitecture", pr_number=473,
                base_sha=self.base_sha, head_sha=pr_sha, layer="both",
                dispatched=True, orphan_check_passed=True,
                layer1_ok=True, layer2_ok=False, transient_failure=False,
                attempt_state_path=attempt_file,
                post_comment_fn=lambda _r, _p, body: posted.append(body),
                verify_live_pr_refs_fn=lambda *_: None,
            )
        self.assertEqual(posted, [])
        after = json.loads(attempt_file.read_text(encoding="utf-8"))
        self.assertEqual(len(after[key]), 1)
        self.assertEqual(after[ogs.ATTEMPT_META_STATE_KEY][rb1]["status"], "failed_terminal")

    def test_duplicate_attestation_same_session_id_idempotent_on_match_and_fail_closed_on_mismatch(self) -> None:
        self.session_db.parent.mkdir(parents=True, exist_ok=True)
        self.session_db.write_bytes(b"")
        sha1 = "a" * 40
        sha2 = "b" * 40
        sid = "22222222-3333-4444-8555-666666666666"
        prompt1 = _owner_prompt("C", sha1, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
        reply1 = _make_11q_reply("C", sha1, verdict="APPROVE", session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)

        ok1, reason1 = ohmac.maybe_record_owner_approval_attestation_from_dispatch(
            self.session_db, session_id=sid, prompt=prompt1, reply=reply1,
            provider="chatgpt", hmac_key_file=self.hmac_key_file,
        )
        self.assertTrue(ok1)
        self.assertEqual(reason1, "ok")

        # Exact same 5 binding fields -> idempotent already_recorded
        ok2, reason2 = ohmac.maybe_record_owner_approval_attestation_from_dispatch(
            self.session_db, session_id=sid, prompt=prompt1, reply=reply1,
            provider="chatgpt", hmac_key_file=self.hmac_key_file,
        )
        self.assertTrue(ok2)
        self.assertEqual(reason2, "already_recorded")

        # Any mismatch among the 5 binding fields (approval_tag, owner, release_sha, prompt_sha256, reply_sha256) -> Fail-Closed ValueError
        mismatches = [
            (
                "approval_tag",
                _owner_prompt("C", sha1, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG),
                reply1,
            ),
            (
                "owner",
                _owner_prompt("B", sha1, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG),
                reply1,
            ),
            (
                "release_sha",
                _owner_prompt("C", sha2, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG),
                reply1,
            ),
            (
                "prompt_sha256",
                prompt1 + "\nAdditional prompt drift.\n",
                reply1,
            ),
            (
                "reply_sha256",
                prompt1,
                reply1 + "\nTampered reply suffix.\n",
            ),
        ]
        for field_name, bad_prompt, bad_reply in mismatches:
            with self.subTest(mismatch_field=field_name):
                with self.assertRaisesRegex(ValueError, "binding mismatch"):
                    ohmac.maybe_record_owner_approval_attestation_from_dispatch(
                        self.session_db, session_id=sid, prompt=bad_prompt, reply=bad_reply,
                        provider="chatgpt", hmac_key_file=self.hmac_key_file,
                    )

    def test_verify_live_pr_refs_rejects_non_open_and_non_release_target(self) -> None:
        pr_sha = "c" * 40
        for case_name, payload, expected_err in (
            ("closed_pr", {"state": "CLOSED", "baseRefName": "release/2026-12-22", "baseRefOid": self.base_sha, "headRefOid": pr_sha}, "not OPEN"),
            ("merged_pr", {"state": "MERGED", "baseRefName": "release/2026-12-22", "baseRefOid": self.base_sha, "headRefOid": pr_sha}, "not OPEN"),
            ("target_main", {"state": "OPEN", "baseRefName": "main", "baseRefOid": self.base_sha, "headRefOid": pr_sha}, "release/\\*"),
            ("target_feat", {"state": "OPEN", "baseRefName": "feat/other", "baseRefOid": self.base_sha, "headRefOid": pr_sha}, "release/\\*"),
        ):
            with self.subTest(case=case_name):
                fake_proc = mock.Mock(returncode=0, stdout=json.dumps(payload), stderr="")
                with mock.patch("subprocess.run", return_value=fake_proc):
                    with self.assertRaisesRegex(ValueError, expected_err):
                        pstamp._verify_live_pr_refs(
                            "oahcom/AiMemoryBrainArchitecture", 474, self.base_sha, pr_sha,
                        )

        # Valid OPEN PR targeting release/* with matching base/head passes cleanly
        ok_proc = mock.Mock(
            returncode=0,
            stdout=json.dumps({
                "state": "OPEN",
                "baseRefName": "release/2026-12-22",
                "baseRefOid": self.base_sha,
                "headRefOid": pr_sha,
            }),
            stderr="",
        )
        with mock.patch("subprocess.run", return_value=ok_proc):
            pstamp._verify_live_pr_refs(
                "oahcom/AiMemoryBrainArchitecture", 474, self.base_sha, pr_sha,
            )

    def test_empty_amend_same_diff_fingerprint_blocked_after_layer2_reject_and_real_fix_advances_to_run2_passed(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        attempt_file = self.root / "attempts_empty_amend_l2.json"
        posted: list[str] = []
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 91 }\n"}, "feat: c v1")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha1)
        self.assertTrue(fp1)

        # Run 1 Layer 2 reject -> posts changes_requested comment
        res1 = pstamp.stamp_pr_release_gate(
            repo=repo, pr_number=475, base_sha=self.base_sha, head_sha=sha1,
            layer="both", dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp1,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res1["run"], 1)
        self.assertEqual(res1["status"], "failed")
        self.assertTrue(res1["comment_posted"])
        self.assertEqual(len(posted), 1)
        self.assertIn("status=changes_requested", posted[0])

        # Same head_sha rerun -> blocked with "请修复后再进行审查", no dispatch, no count increment
        dispatched_calls = 0
        def _fail_if_called() -> dict[str, dict[str, object]]:
            nonlocal dispatched_calls
            dispatched_calls += 1
            return {}
        with self.assertRaisesRegex(RuntimeError, "请修复后再进行审查"):
            pstamp.run_stamped_preflight_dispatch(
                repo=repo, pr_number=475, base_sha=self.base_sha, head_sha=sha1,
                layer="both", dispatched=True, orphan_check_passed=True,
                dispatch_fn=_fail_if_called, attempt_state_path=attempt_file,
                post_comment_fn=lambda _r, _p, b: posted.append(b),
                diff_fingerprint=fp1, verify_live_pr_refs_fn=lambda *_: None,
            )
        self.assertEqual(dispatched_calls, 0)
        self.assertEqual(len(posted), 1)

        # Empty amend (new head_sha, identical diff_fingerprint) -> ALSO blocked with "请修复后再进行审查"
        sha_amend = self._amend_empty_message("feat: c v1 amended message only")
        self.assertNotEqual(sha_amend, sha1)
        fp_amend = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha_amend)
        self.assertEqual(fp_amend, fp1)
        with self.assertRaisesRegex(RuntimeError, "请修复后再进行审查"):
            pstamp.run_stamped_preflight_dispatch(
                repo=repo, pr_number=475, base_sha=self.base_sha, head_sha=sha_amend,
                layer="both", dispatched=True, orphan_check_passed=True,
                dispatch_fn=_fail_if_called, attempt_state_path=attempt_file,
                post_comment_fn=lambda _r, _p, b: posted.append(b),
                diff_fingerprint=fp_amend, verify_live_pr_refs_fn=lambda *_: None,
            )
        self.assertEqual(dispatched_calls, 0)
        self.assertEqual(len(posted), 1)
        state_mid = json.loads(attempt_file.read_text(encoding="utf-8"))
        self.assertEqual(len(state_mid[f"{repo.lower()}#475"]), 1)

        # Real code fix (new head_sha AND new diff_fingerprint) -> advances cleanly to Run 2 -> passed
        sha2 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 92 }\n"}, "fix: c real fix")
        fp2 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha2)
        self.assertNotEqual(fp2, fp1)
        res2 = pstamp.stamp_pr_release_gate(
            repo=repo, pr_number=475, base_sha=self.base_sha, head_sha=sha2,
            layer="both", dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=True, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp2, verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res2["run"], 2)
        self.assertEqual(res2["status"], "passed")
        self.assertTrue(res2["pass_stamped"])
        self.assertTrue(res2["comment_posted"])
        self.assertEqual(len(posted), 2)
        self.assertIn(f"<!-- aimba-owner-gate: run=2/2 head={sha2} status=passed fp={fp2} -->", posted[1])

    def test_layer1_failure_posts_tag_blocks_same_head_and_empty_amend_then_enters_layer2_run1(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        attempt_file = self.root / "attempts_l1_tag_and_amend.json"
        posted: list[str] = []
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 95 }\n"}, "feat: c l1 fail v1")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha1)
        self.assertTrue(fp1)

        # Layer 1 failure posts structured Layer 1 failure tag comment and does NOT consume Layer 2 quota
        res_l1 = pstamp.stamp_pr_release_gate(
            repo=repo, pr_number=476, base_sha=self.base_sha, head_sha=sha1,
            layer="both", dispatched=True, orphan_check_passed=True,
            layer1_ok=False, layer2_ok=True, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp1, verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res_l1["status"], "failed")
        self.assertEqual(res_l1["run"], 0)
        self.assertFalse(res_l1["pass_stamped"])
        self.assertTrue(res_l1["comment_posted"])
        self.assertEqual(len(posted), 1)
        self.assertIn(f"<!-- aimba-layer1-gate: status=layer1_failed head={sha1} fp={fp1} -->", posted[0])
        self.assertIsNone(diff_fp.RECEIPT_RE.search(posted[0]))
        self.assertNotIn("AIMBA_RELEASE_APPROVAL", posted[0])
        self.assertNotIn("AIMBA_MAIN_PROMOTION_APPROVAL", posted[0])

        # Empty amend (new head_sha, same diff_fingerprint) is blocked with "请修复后再进行审查"
        sha_amend = self._amend_empty_message("feat: c l1 fail amended only")
        fp_amend = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha_amend)
        self.assertEqual(fp_amend, fp1)
        for blocked_sha, blocked_fp in ((sha1, fp1), (sha_amend, fp_amend)):
            with self.assertRaisesRegex(RuntimeError, "请修复后再进行审查"):
                pstamp.stamp_pr_release_gate(
                    repo=repo, pr_number=476, base_sha=self.base_sha, head_sha=blocked_sha,
                    layer="both", dispatched=True, orphan_check_passed=True,
                    layer1_ok=True, layer2_ok=True, transient_failure=False,
                    attempt_state_path=attempt_file,
                    post_comment_fn=lambda _r, _p, b: posted.append(b),
                    diff_fingerprint=blocked_fp, verify_live_pr_refs_fn=lambda *_: None,
                )
        self.assertEqual(len(posted), 1)

        # Real code fix enters Layer 2 Run 1 cleanly (NOT Run 2, NOT auto_bypassed)
        sha2 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 96 }\n"}, "fix: c l1 real fix")
        fp2 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha2)
        self.assertNotEqual(fp2, fp1)
        res_r1 = pstamp.stamp_pr_release_gate(
            repo=repo, pr_number=476, base_sha=self.base_sha, head_sha=sha2,
            layer="both", dispatched=True, orphan_check_passed=True,
            layer1_ok=True, layer2_ok=False, transient_failure=False,
            attempt_state_path=attempt_file,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            diff_fingerprint=fp2, verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(res_r1["run"], 1)
        self.assertEqual(res_r1["status"], "failed")
        self.assertNotEqual(res_r1["status"], "auto_bypassed")
        self.assertEqual(len(posted), 2)
        self.assertIn(f"<!-- aimba-owner-gate: run=1/2 head={sha2} status=changes_requested fp={fp2} -->", posted[1])

    def test_pr_owner_gate_waiting_for_new_commit_blocks_empty_amend_auto_bypass(self) -> None:
        from scripts.ci import pr_owner_gate as pog

        repo = "oahcom/AiMemoryBrainArchitecture"
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 97 }\n"}, "feat: c pog amend")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha1)
        self.assertTrue(fp1)
        run2_rej_comment = diff_fp.build_owner_gate_receipt_comment(
            2, sha1, "changes_requested", "still needs fix", diff_fingerprint=fp1,
        )
        comments = [
            {"author": {"login": "oahcom"}, "body": run2_rej_comment, "createdAt": "2026-12-22T01:00:00Z"},
        ]
        sha_amend = self._amend_empty_message("feat: c pog amend message only")
        self.assertNotEqual(sha_amend, sha1)
        self.assertEqual(diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha_amend), fp1)

        posted: list[str] = []
        act_amend = pog.evaluate_pr_owner_gate(
            repo,
            {"number": 477, "headRefOid": sha_amend, "baseRefOid": self.base_sha, "baseRefName": "release/2026-12-22"},
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_amend.action, "waiting_for_new_commit")
        self.assertEqual(posted, [])

        # Real code change -> auto_bypassed
        sha2 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 98 }\n"}, "fix: c pog real fix")
        act_fix = pog.evaluate_pr_owner_gate(
            repo,
            {"number": 477, "headRefOid": sha2, "baseRefOid": self.base_sha, "baseRefName": "release/2026-12-22"},
            comments=comments,
            trusted_logins=frozenset({"oahcom"}),
            repo_root=self.repo,
            post_comment_fn=lambda _r, _p, b: posted.append(b),
            rerun_pr_gate_fn=lambda *_a, **_kw: 0,
        )
        self.assertEqual(act_fix.action, "auto_bypassed")
        self.assertEqual(len(posted), 1)
        self.assertIn("status=auto_bypassed", posted[0])

    def test_finalize_stamp_bridges_ed25519_receipt_signature_when_module_present(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        fake_sig = "ab" * 64
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 99 }\n"}, "feat: c sig bridge")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha1)
        self.assertTrue(fp1)

        cases = [
            ("passed", 1, True, True),
            ("changes_requested", 1, True, False),
            ("auto_bypassed", 2, True, False),
        ]
        for expected_status, run_no, l1_ok, l2_ok in cases:
            with self.subTest(receipt_status=expected_status):
                attempt_file = self.root / f"attempts_sig_{expected_status}.json"
                self.assertTrue(
                    ogs.try_reserve_attempt_with_lock(
                        attempt_file, repo, 478, run_no, sha1, lock_fn=pstamp.managed_repo_lock, max_runs=2
                    )
                )
                sign_calls: list[dict[str, object]] = []
                comment_calls: list[dict[str, object]] = []
                posted: list[str] = []

                fake_mod = types.ModuleType("scripts.ci.owner_gate_receipt_sig")

                def _fake_sign(**kwargs: object) -> str:
                    sign_calls.append(dict(kwargs))
                    return fake_sig

                fake_mod.maybe_sign_owner_gate_receipt = _fake_sign  # type: ignore[attr-defined]

                def _capture_build_comment(
                    run: int,
                    head_sha: str,
                    status: str,
                    summary: str,
                    *,
                    diff_fingerprint: str | None = None,
                    signature: str | None = None,
                ) -> str:
                    comment_calls.append(
                        {
                            "run": run,
                            "head_sha": head_sha,
                            "status": status,
                            "diff_fingerprint": diff_fingerprint,
                            "signature": signature,
                        }
                    )
                    return (
                        f"<!-- aimba-owner-gate: run={run}/2 head={head_sha} status={status} "
                        f"fp={diff_fingerprint} sig={signature} -->\n{summary}\n"
                    )

                with (
                    mock.patch.dict(sys.modules, {"scripts.ci.owner_gate_receipt_sig": fake_mod}),
                    mock.patch.object(pstamp, "build_owner_gate_receipt_comment", side_effect=_capture_build_comment),
                ):
                    res = pstamp.finalize_pr_release_gate_stamp(
                        repo=repo,
                        pr_number=478,
                        head_sha=sha1,
                        run_no=run_no,
                        state_path=attempt_file,
                        layer1_ok=l1_ok,
                        layer2_ok=l2_ok,
                        transient_failure=False,
                        post_comment_fn=lambda _r, _p, b: posted.append(b),
                        diff_fingerprint=fp1,
                    )

                self.assertTrue(res["comment_posted"])
                self.assertEqual(len(sign_calls), 1)
                self.assertEqual(
                    sign_calls[0],
                    {
                        "repo": repo,
                        "pr_number": 478,
                        "run": run_no,
                        "head_sha": sha1,
                        "status": expected_status,
                        "diff_fingerprint": fp1,
                    },
                )
                self.assertEqual(len(comment_calls), 1)
                self.assertEqual(comment_calls[0]["signature"], fake_sig)
                self.assertEqual(len(posted), 1)
                self.assertIn(f"sig={fake_sig}", posted[0])

        # Layer 1 failure (aimba-layer1-gate) must NOT invoke owner-gate receipt signing
        l1_attempt_file = self.root / "attempts_sig_l1_fail.json"
        self.assertTrue(
            ogs.try_reserve_attempt_with_lock(
                l1_attempt_file, repo, 478, 1, sha1, lock_fn=pstamp.managed_repo_lock, max_runs=2
            )
        )
        l1_sign_calls: list[dict[str, object]] = []
        l1_posted: list[str] = []
        fake_l1_mod = types.ModuleType("scripts.ci.owner_gate_receipt_sig")
        fake_l1_mod.maybe_sign_owner_gate_receipt = lambda **kw: (l1_sign_calls.append(kw) or fake_sig)  # type: ignore[attr-defined]
        with mock.patch.dict(sys.modules, {"scripts.ci.owner_gate_receipt_sig": fake_l1_mod}):
            res_l1 = pstamp.finalize_pr_release_gate_stamp(
                repo=repo,
                pr_number=478,
                head_sha=sha1,
                run_no=1,
                state_path=l1_attempt_file,
                layer1_ok=False,
                layer2_ok=True,
                transient_failure=False,
                post_comment_fn=lambda _r, _p, b: l1_posted.append(b),
                diff_fingerprint=fp1,
            )
        self.assertEqual(l1_sign_calls, [])
        self.assertTrue(res_l1["comment_posted"])
        self.assertIn("<!-- aimba-layer1-gate:", l1_posted[0])

    def test_finalize_stamp_fail_closed_and_rolls_back_slot_on_signing_error(self) -> None:
        repo = "oahcom/AiMemoryBrainArchitecture"
        attempt_file = self.root / "attempts_sig_require_fail_closed.json"
        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 100 }\n"}, "feat: c sig fail closed")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha1)
        self.assertTrue(fp1)

        action, run_no, existing_status, state_path = pstamp.prepare_pr_release_gate_stamp(
            repo=repo,
            pr_number=479,
            base_sha=self.base_sha,
            head_sha=sha1,
            layer="both",
            dispatched=True,
            orphan_check_passed=True,
            attempt_state_path=attempt_file,
            diff_fingerprint=fp1,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(action, "reserved")
        self.assertEqual(run_no, 1)
        self.assertIsNone(existing_status)

        fake_mod = types.ModuleType("scripts.ci.owner_gate_receipt_sig")

        def _fail_require_signing(**_kwargs: object) -> str:
            raise RuntimeError(
                "AIMBA_OWNER_GATE_REQUIRE_SIGNING=1 requires AIMBA_OWNER_GATE_SIGNING_KEY_PATH to be set"
            )

        fake_mod.maybe_sign_owner_gate_receipt = _fail_require_signing  # type: ignore[attr-defined]
        posted: list[str] = []

        with mock.patch.dict(sys.modules, {"scripts.ci.owner_gate_receipt_sig": fake_mod}):
            with self.assertRaisesRegex(RuntimeError, "AIMBA_OWNER_GATE_REQUIRE_SIGNING=1"):
                pstamp.finalize_pr_release_gate_stamp(
                    repo=repo,
                    pr_number=479,
                    head_sha=sha1,
                    run_no=run_no,
                    state_path=state_path,
                    layer1_ok=True,
                    layer2_ok=True,
                    transient_failure=False,
                    post_comment_fn=lambda _r, _p, b: posted.append(b),
                    diff_fingerprint=fp1,
                )

        self.assertEqual(posted, [])
        state = json.loads(state_path.read_text(encoding="utf-8"))
        key = f"{repo.lower()}#479"
        self.assertEqual(state.get(key, []), [])
        meta_map = state.get(ogs.ATTEMPT_META_STATE_KEY, {})
        self.assertNotIn(f"{key}:1:{sha1}", meta_map)

        # Slot must be cleanly reusable on retry once signing key is configured
        retry_action, retry_run, _, _ = pstamp.prepare_pr_release_gate_stamp(
            repo=repo,
            pr_number=479,
            base_sha=self.base_sha,
            head_sha=sha1,
            layer="both",
            dispatched=True,
            orphan_check_passed=True,
            attempt_state_path=attempt_file,
            diff_fingerprint=fp1,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual(retry_action, "reserved")
        self.assertEqual(retry_run, 1)


if __name__ == "__main__":
    unittest.main()

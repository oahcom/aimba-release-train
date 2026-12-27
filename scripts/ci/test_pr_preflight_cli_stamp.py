"""Tests for pr_preflight_cli release-gate stamping (core flows & slot reservations)."""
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
from scripts.ci._test_pr_preflight_receipt_reuse_helpers import (
    PreflightReceiptReuseTestBase,
    _make_11q_reply,
    _write_fake_eval_script,
    create_test_hmac_key_file,
    scoped_owner_hmac_env,
)

from scripts.ci._test_owner_approval_helpers import (
    PrPreflightCliStampTestBase,
    _owner_prompt,
    _owner_reply,
    _seed_chatgpt_owner_job,
)


class TestPrPreflightCliReleaseGateStamp(PrPreflightCliStampTestBase):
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



if __name__ == "__main__":
    unittest.main()

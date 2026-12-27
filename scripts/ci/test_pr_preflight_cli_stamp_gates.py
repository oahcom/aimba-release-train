"""Tests for pr_preflight_cli release-gate stamping (gate handoffs, diff-fp & Ed25519 bridge)."""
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


class TestPrPreflightCliReleaseGateStampGates(PrPreflightCliStampTestBase):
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

    def test_finalize_stamp_real_ed25519_signing_and_verification_roundtrip(self) -> None:
        from scripts.ci import owner_gate_receipt_sig as sig_mod

        repo = "oahcom/AiMemoryBrainArchitecture"
        attempt_file = self.root / "attempts_real_ed25519.json"
        priv = self.root / "ed25519_test.key"
        pub = self.root / "ed25519_test.pub"
        subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
        subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
        pub_pem = pub.read_text(encoding="utf-8")

        sha1 = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 101 }\n"}, "feat: c real ed25519 sig")
        fp1 = diff_fp.compute_pr_diff_fingerprint(self.repo, self.base_sha, sha1)
        self.assertTrue(fp1)

        action, run_no, existing_status, state_path = pstamp.prepare_pr_release_gate_stamp(
            repo=repo, pr_number=480, base_sha=self.base_sha, head_sha=sha1,
            layer="both", dispatched=True, orphan_check_passed=True,
            attempt_state_path=attempt_file, diff_fingerprint=fp1,
            verify_live_pr_refs_fn=lambda *_: None,
        )
        self.assertEqual((action, run_no, existing_status), ("reserved", 1, None))

        posted: list[str] = []
        with mock.patch.dict(
            os.environ,
            {sig_mod.SIGNING_KEY_PATH_ENV: str(priv), sig_mod.REQUIRE_SIGNING_ENV: "1"},
            clear=False,
        ):
            res = pstamp.finalize_pr_release_gate_stamp(
                repo=repo, pr_number=480, head_sha=sha1, run_no=run_no, state_path=state_path,
                layer1_ok=True, layer2_ok=True, transient_failure=False,
                post_comment_fn=lambda _r, _p, b: posted.append(b), diff_fingerprint=fp1,
            )
        self.assertTrue(res["comment_posted"])
        self.assertEqual(len(posted), 1)
        receipts = diff_fp.parse_trusted_receipts(
            [{"user": {"login": "oahcom"}, "body": posted[0]}],
            trusted_logins=frozenset({"oahcom"}),
        )
        self.assertEqual(len(receipts), 1)
        sig_hex = receipts[0].sig
        self.assertIsNotNone(sig_hex)
        assert sig_hex is not None
        self.assertRegex(sig_hex, r"^[0-9a-f]{128}$")
        self.assertIn(f"sig={sig_hex}", posted[0])
        self.assertTrue(
            sig_mod.verify_owner_gate_receipt_signature(
                repo=repo, pr_number=480, run=1, head_sha=sha1, status="passed",
                signature_hex=sig_hex, diff_fingerprint=fp1, public_key_pem=pub_pem,
            )
        )
        self.assertFalse(
            sig_mod.verify_owner_gate_receipt_signature(
                repo=repo, pr_number=481, run=1, head_sha=sha1, status="passed",
                signature_hex=sig_hex, diff_fingerprint=fp1, public_key_pem=pub_pem,
            )
        )



if __name__ == "__main__":
    unittest.main()

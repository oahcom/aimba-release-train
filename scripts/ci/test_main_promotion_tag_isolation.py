#!/usr/bin/env python3
"""Fail-Closed isolation tests between release->main (AIMBA_MAIN_PROMOTION_APPROVAL) and PR->release (AIMBA_RELEASE_APPROVAL)."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts.ci import _owner_approval_stage as stage
from scripts.ci import owner_gate_state as ogs
from scripts.ci import owner_scope_roster as osr
from scripts.ci import owner_verdict as ov
from scripts.ci import pr_preflight_cli as preflight
from scripts.ci import release_train_drift_gate as rtdg
from scripts.ci import release_train_eleven_questions as eq
from scripts.ci import release_train_evidence as rte
from scripts.ci import release_train_receipt_ledger as gr
from scripts.ci._test_pr_preflight_receipt_reuse_helpers import (
    PreflightReceiptReuseTestBase,
    _make_11q_reply,
)

SHA = "a" * 40
BASE_SHA = "b" * 40
SID1 = "11111111-2222-4333-8444-555555555555"
SID2 = "22222222-3333-4444-8555-666666666666"


def _make_reply(tag: str, *, owner: str = "B", sha: str = SHA, sid: str = SID1, verdict: str = "APPROVE") -> str:
    return (
        "Verified domain invariants, tests, and rollback path cleanly.\n\n"
        f"{tag}:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {sid}\n"
        f"verdict: {verdict}\n"
        "rejected_prs: none\n"
        "summary: Verified module diff, invariants, tests, and rollback path cleanly.\n"
    )


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout.strip()


def _init_chatgpt_jobs_db(db_path: Path, rows: list[tuple[str, str, str, str, str]]) -> None:
    con = sqlite3.connect(str(db_path))
    try:
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "operation TEXT, conversation_id TEXT, status TEXT, "
            "arguments_json TEXT, result_json TEXT, completed_at TEXT)"
        )
        for idx, (sid, status, prompt, reply, ts) in enumerate(rows):
            arch = db_path.parent / f"reply_{idx}.txt"
            arch.write_text(reply, encoding="utf-8")
            rsha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
            res_obj = {
                "archive_path": str(arch),
                "reply_sha256": rsha,
                "reply_state": "captured",
                "receipt_durable": True,
                "conversation_id": sid,
            }
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?, ?, ?, ?, ?, ?)",
                ("session.send", sid, status, json.dumps({"prompt": prompt}), json.dumps(res_obj), ts),
            )
        con.commit()
    finally:
        con.close()


class TestMainPromotionTagIsolationUnit(unittest.TestCase):
    def test_stage_helper_resolution_and_ambiguity_fail_closed(self) -> None:
        self.assertEqual(stage.approval_tag_for_mode(pr_candidate_mode=False), stage.MAIN_PROMOTION_APPROVAL_TAG)
        self.assertEqual(stage.approval_tag_for_mode(pr_candidate_mode=True), stage.PR_CANDIDATE_APPROVAL_TAG)
        ambiguous = "AIMBA_RELEASE_APPROVAL:\nowner: B\nAIMBA_MAIN_PROMOTION_APPROVAL:\nowner: B\n"
        self.assertIsNone(stage.infer_approval_tag_from_prompt(ambiguous, default=stage.MAIN_PROMOTION_APPROVAL_TAG))
        with self.assertRaises(ValueError):
            stage.resolve_expected_approval_tag(prompt=ambiguous)
        with self.assertRaises(ValueError):
            stage.normalize_approval_tag("AIMBA_BOGUS_TAG")

    def test_parser_and_fenced_scanner_reject_cross_stage_tags_fail_closed(self) -> None:
        pr_reply = _make_reply(stage.PR_CANDIDATE_APPROVAL_TAG)
        main_reply = _make_reply(stage.MAIN_PROMOTION_APPROVAL_TAG)

        # (1) release -> main expects AIMBA_MAIN_PROMOTION_APPROVAL; PR->release tag MUST fail closed.
        parsed_cross_main, reason_cross_main = ov.parse_owner_approval(
            pr_reply, expected_owner="B", expected_sha=SHA,
            expected_session_id=SID1, require_expected_session_id=True,
        )
        self.assertIsNone(parsed_cross_main)
        self.assertIn("missing authoritative AIMBA_MAIN_PROMOTION_APPROVAL block", reason_cross_main)

        tri_cross_main, _ = ov.parse_owner_approval_tristate(
            pr_reply, expected_owner="B", expected_sha=SHA,
            expected_session_id=SID1, require_expected_session_id=True,
        )
        self.assertEqual(tri_cross_main.verdict, ov.VERDICT_UNKNOWN)
        self.assertEqual(tri_cross_main.bug_code, ov.BUG_CODE_MISSING_APPROVAL_BLOCK)

        # (2) PR -> release expects AIMBA_RELEASE_APPROVAL; main-promotion tag MUST fail closed.
        parsed_cross_pr, reason_cross_pr = ov.parse_owner_approval(
            main_reply, expected_owner="B", expected_sha=SHA,
            expected_session_id=SID1, require_expected_session_id=True,
            expected_approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        )
        self.assertIsNone(parsed_cross_pr)
        self.assertIn("missing authoritative AIMBA_RELEASE_APPROVAL block", reason_cross_pr)

        # (3) Fenced scanner enforces expected_approval_tag strictly.
        pr_block = pr_reply[pr_reply.index(f"{stage.PR_CANDIDATE_APPROVAL_TAG}:"):]
        fenced_pr = f"Review complete.\n\n```text\n{pr_block}```"
        self.assertIsNone(ov.scan_authoritative_fenced_approvals(fenced_pr, expected_approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG).trailing)
        self.assertIsNotNone(ov.scan_authoritative_fenced_approvals(fenced_pr, expected_approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG).trailing)

        # (4) verify_all_owner_approvals rejects PR-stage OwnerApproval objects during main promotion.
        pr_approval, _ = ov.parse_owner_approval(
            pr_reply, expected_owner="B", expected_sha=SHA,
            expected_session_id=SID1, require_expected_session_id=True,
            expected_approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        )
        self.assertIsNotNone(pr_approval)
        self.assertEqual(pr_approval.approval_tag, stage.PR_CANDIDATE_APPROVAL_TAG)
        chief_approval = ov.OwnerApproval(
            owner="A", release_sha=SHA, session_id=SID2, verdict=ov.VERDICT_APPROVE,
            summary="Verified full release train.", approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        )
        dec = ov.verify_all_owner_approvals(["B"], "A", [pr_approval, chief_approval], expected_sha=SHA)
        self.assertFalse(dec.approved)
        self.assertEqual(dec.verdict, ov.VERDICT_UNKNOWN)
        self.assertIn("approval tag mismatch", dec.reason)

    def test_eleven_questions_and_gemini_bridge_enforce_stage_bound_tag(self) -> None:
        q_block = "\n".join(f"- Q{i}: Verified file invariants and rollback path for question {i}." for i in range(1, 12))
        pr_reply = q_block + "\n\n" + _make_reply(stage.PR_CANDIDATE_APPROVAL_TAG)
        main_reply = q_block + "\n\n" + _make_reply(stage.MAIN_PROMOTION_APPROVAL_TAG)

        # Eleven-questions parser slices before the matching stage tag and rejects cross-stage blocks in parse_owner_approval
        parsed_ok, _ = ov.parse_owner_approval(
            main_reply, expected_owner="B", expected_sha=SHA,
            expected_session_id=SID1, require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(parsed_ok)
        parsed_bad, bad_reason = ov.parse_owner_approval(
            pr_reply, expected_owner="B", expected_sha=SHA,
            expected_session_id=SID1, require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNone(parsed_bad)
        self.assertIn("missing authoritative AIMBA_MAIN_PROMOTION_APPROVAL block", bad_reason)

        # validate_eleven_questions_reply cites expected_approval_tag on missing questions
        ok_q, q_reason = eq.validate_eleven_questions_reply(
            _make_reply(stage.MAIN_PROMOTION_APPROVAL_TAG),
            expected_owner="B",
            expected_approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        )
        self.assertFalse(ok_q)
        self.assertIn("before AIMBA_MAIN_PROMOTION_APPROVAL", q_reason)

        # Gemini bridge guard rejects cross-stage replies in both directions
        main_prompt = f"Owner B review\n## 输出格式\nAIMBA_MAIN_PROMOTION_APPROVAL:\nowner: B\nrelease_sha: {SHA}\n"
        pr_prompt = f"Owner B review\n## 输出格式\nAIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {SHA}\n"
        self.assertIsNone(gr.detect_transient_gemini_bridge_reply(main_reply, prompt=main_prompt, expected_session_id=SID1))
        self.assertIsNotNone(gr.detect_transient_gemini_bridge_reply(pr_reply, prompt=main_prompt, expected_session_id=SID1))
        self.assertIsNone(gr.detect_transient_gemini_bridge_reply(pr_reply, prompt=pr_prompt, expected_session_id=SID1))
        self.assertIsNotNone(gr.detect_transient_gemini_bridge_reply(main_reply, prompt=pr_prompt, expected_session_id=SID1))


class TestMainPromotionTagIsolationE2E(PreflightReceiptReuseTestBase):
    def test_prompt_generation_emits_exclusive_stage_tags(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 2 }\n"}, "feat: mod_c")
        main_prompt = ov.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg,
            release_branch="release/2026-12-22", release_sha=pr_sha,
            pr_numbers=(101,), changed_files=["crates/mod_c/lib.rs"], diff_summary="",
            trusted_ref=self.base_sha, domain_scoped=True, base_sha=self.base_sha,
            slim_prompt=True, repo="oahcom/AiMemoryBrainArchitecture",
            pr_candidate_mode=False,
        )
        self.assertIn("AIMBA_MAIN_PROMOTION_APPROVAL:", main_prompt)
        self.assertNotIn("AIMBA_RELEASE_APPROVAL:", main_prompt)

        pr_prompt = ov.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg,
            release_branch="release/2026-12-22", release_sha=pr_sha,
            pr_numbers=(101,), changed_files=["crates/mod_c/lib.rs"], diff_summary="",
            trusted_ref=self.base_sha, domain_scoped=True, base_sha=self.base_sha,
            slim_prompt=True, repo="oahcom/AiMemoryBrainArchitecture",
            pr_candidate_mode=True,
        )
        self.assertIn("AIMBA_RELEASE_APPROVAL:", pr_prompt)
        self.assertNotIn("AIMBA_MAIN_PROMOTION_APPROVAL:", pr_prompt)

    def test_receipt_reuse_blocks_cross_stage_and_allows_same_stage_main_promotion(self) -> None:
        pr_sha = self._commit_files({"crates/mod_c/lib.rs": "pub fn c() -> u32 { 3 }\n"}, "feat: mod_c")
        repo_id = "oahcom/AiMemoryBrainArchitecture"
        plan = preflight.build_preflight_plan(
            repo=repo_id, repo_root=self.repo, pr_number=201,
            base_sha=self.base_sha, head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"], layer="2", config=self.owners_cfg,
        )
        pr_prompt = plan["prompts"]["owner_C"]["prompt"]
        pr_fp = plan["prompts"]["owner_C"]["domain_scope_fingerprint"]
        self._persist_trusted_receipt(
            session_id=SID1,
            prompt=pr_prompt,
            reply=_make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=SID1, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG),
        )

        # (1) release -> main lookup MUST reject PR -> release receipt (both exact-SHA and domain-scope)
        main_prompt = ov.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg,
            release_branch="release-staging/split-2026-12-22-11112222", release_sha=pr_sha,
            pr_numbers=(201,), changed_files=["crates/mod_c/lib.rs"], diff_summary="",
            trusted_ref=self.base_sha, domain_scoped=True, base_sha=self.base_sha,
            slim_prompt=True, domain_scope_fingerprint=pr_fp, repo=repo_id,
            pr_candidate_mode=False,
        )
        self.assertIsNone(
            ogs.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=pr_sha, expected_owner="C",
                expected_prompt=main_prompt, owner_prompt_matcher=rte._owner_prompt_matches,
                base_sha=self.base_sha, domain_scope_fingerprint=pr_fp, repo=repo_id,
            )
        )

        # (2) Same-stage main-promotion receipt reuse (exact-SHA & domain-scope) succeeds
        self._persist_trusted_receipt(
            session_id=SID2,
            prompt=main_prompt,
            reply=_make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=SID2, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG),
        )
        exact_hit = ogs.find_reusable_owner_approval_in_receipts(
            self.session_db, release_sha=pr_sha, expected_owner="C",
            expected_prompt=main_prompt, owner_prompt_matcher=rte._owner_prompt_matches,
            base_sha=self.base_sha, domain_scope_fingerprint=pr_fp, repo=repo_id,
        )
        self.assertIsNotNone(exact_hit)
        self.assertEqual(exact_hit[0].session_id, SID2)
        self.assertEqual(exact_hit[0].approval_tag, stage.MAIN_PROMOTION_APPROVAL_TAG)
        self.assertEqual(exact_hit[1], "canonical_exact_sha")

        # Unrelated mod_b commit -> same Owner C domain_scope_fingerprint -> main-promotion domain-scope reuse succeeds
        batch_sha = self._commit_files({"crates/mod_b/lib.rs": "pub fn b() -> u32 { 7 }\n"}, "feat: mod_b")
        batch_fp = rtdg.compute_owner_domain_scope_fingerprint(
            self.repo, "C", self.owners_cfg, base_sha=self.base_sha, release_sha=batch_sha, repo=repo_id,
        )
        self.assertEqual(batch_fp, pr_fp)
        batch_main_prompt = ov.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg,
            release_branch="release-staging/split-2026-12-22-33334444", release_sha=batch_sha,
            pr_numbers=(201, 202), changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"], diff_summary="",
            trusted_ref=self.base_sha, domain_scoped=True, base_sha=self.base_sha,
            slim_prompt=True, domain_scope_fingerprint=batch_fp, repo=repo_id,
            pr_candidate_mode=False,
        )
        domain_hit = ogs.find_reusable_owner_approval_in_receipts(
            self.session_db, release_sha=batch_sha, expected_owner="C",
            expected_prompt=batch_main_prompt, owner_prompt_matcher=rte._owner_prompt_matches,
            base_sha=self.base_sha, domain_scope_fingerprint=batch_fp, repo=repo_id,
        )
        self.assertIsNotNone(domain_hit)
        self.assertEqual(domain_hit[0].session_id, SID2)
        self.assertEqual(domain_hit[0].approval_tag, stage.MAIN_PROMOTION_APPROVAL_TAG)
        self.assertIn("domain_scope_fingerprint:", domain_hit[1])

        # (3) Conversely, pr_candidate_mode=True MUST reject a main-promotion-only receipt
        batch_pr_prompt = ov.build_owner_review_prompt(
            self.repo, "C", self.owners_cfg,
            release_branch="release-staging/split-2026-12-22-55556666", release_sha=batch_sha,
            pr_numbers=(201, 202), changed_files=["crates/mod_b/lib.rs", "crates/mod_c/lib.rs"], diff_summary="",
            trusted_ref=self.base_sha, domain_scoped=True, base_sha=self.base_sha,
            slim_prompt=True, domain_scope_fingerprint=batch_fp, repo=repo_id,
            pr_candidate_mode=True,
        )
        # Forbid SID1 (the PR receipt), leaving only SID2 (main-promotion receipt) -> MUST MISS for PR stage!
        self.assertIsNone(
            ogs.find_reusable_owner_approval_in_receipts(
                self.session_db, release_sha=batch_sha, expected_owner="C",
                expected_prompt=batch_pr_prompt, owner_prompt_matcher=rte._owner_prompt_matches,
                forbidden_sessions=(SID1,),
                base_sha=self.base_sha, domain_scope_fingerprint=batch_fp, repo=repo_id,
                expected_approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
            )
        )

    def test_per_pr_owner_scope_reuse_blocks_pr_stage_receipts_for_main_promotion(self) -> None:
        repo_id = "oahcom/AiMemoryBrainArchitecture"
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            repo.mkdir()
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.email", "t@example.com")
            _git(repo, "config", "user.name", "Test")
            (repo / "crates" / "core").mkdir(parents=True)
            (repo / "crates" / "core" / "a.rs").write_text("pub fn a() -> u32 { 1 }\n", encoding="utf-8")
            (repo / "crates" / "core" / "b.rs").write_text("pub fn b() -> u32 { 1 }\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "base")
            base_sha = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "pr101", base_sha)
            (repo / "crates" / "core" / "a.rs").write_text("pub fn a() -> u32 { 2 }\n", encoding="utf-8")
            _git(repo, "commit", "-am", "pr101")
            sha101 = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "pr102", base_sha)
            (repo / "crates" / "core" / "b.rs").write_text("pub fn b() -> u32 { 2 }\n", encoding="utf-8")
            _git(repo, "commit", "-am", "pr102")
            sha102 = _git(repo, "rev-parse", "HEAD")

            _git(repo, "checkout", "-b", "rel", sha101)
            _git(repo, "merge", "--no-ff", "-m", "merge 102", sha102)
            rel_sha = _git(repo, "rev-parse", "HEAD")

            owners_cfg = {"chief_owner": "A", "owners": {"A": {"is_chief_owner": True}, "B": {"path_prefixes": ["crates/core/"]}}}
            scopes = osr.collect_disjoint_pr_owner_scopes(
                repo, owner_id="B", owners_cfg=owners_cfg, base_sha=base_sha, release_sha=rel_sha,
                pr_head_shas={101: sha101, 102: sha102}, expected_pr_numbers=[101, 102], repo=repo_id,
            )
            self.assertIsNotNone(scopes)
            batch_fp = osr.compute_owner_domain_scope_fingerprint(
                repo, "B", owners_cfg, base_sha=base_sha, release_sha=rel_sha,
                changed_files=["crates/core/a.rs", "crates/core/b.rs"], repo=repo_id,
            )

            def _dom_prompt(head_sha: str, fp: str, tag: str) -> str:
                return (
                    "Mission for owner B\n"
                    f"- Target Repository: `{repo_id}`\n"
                    "# MODULE OWNER RELEASE GATE\n"
                    f"- Exact Diff Range (`base..head`): `{base_sha}..{head_sha}`\n"
                    f"- Candidate HEAD SHA (must match verbatim): `{head_sha}`\n"
                    f"- Domain Scope Fingerprint (`base..head`): `{fp}`\n"
                    "## Anti-Bias & Independent Verification\n"
                    f"## 输出格式\n{tag}:\nowner: B\nrelease_sha: {head_sha}\n"
                )

            db = Path(td) / "sessions.sqlite3"
            # Store ONLY PR->release (AIMBA_RELEASE_APPROVAL) per-PR receipts
            _init_chatgpt_jobs_db(db, [
                (SID1, "succeeded", _dom_prompt(sha101, scopes[0][2], stage.PR_CANDIDATE_APPROVAL_TAG),
                 _make_reply(stage.PR_CANDIDATE_APPROVAL_TAG, owner="B", sha=sha101, sid=SID1), "2026-12-22T01:00:00Z"),
                (SID2, "succeeded", _dom_prompt(sha102, scopes[1][2], stage.PR_CANDIDATE_APPROVAL_TAG),
                 _make_reply(stage.PR_CANDIDATE_APPROVAL_TAG, owner="B", sha=sha102, sid=SID2), "2026-12-22T01:01:00Z"),
            ])
            batch_main_prompt = _dom_prompt(rel_sha, batch_fp, stage.MAIN_PROMOTION_APPROVAL_TAG)
            self.assertIsNone(
                ogs.find_per_pr_owner_scope_approval_in_receipts(
                    db, release_sha=rel_sha, expected_owner="B", expected_prompt=batch_main_prompt,
                    owner_prompt_matcher=lambda p, o: f"owner {o}" in p,
                    verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
                    base_sha=base_sha, domain_scope_fingerprint=batch_fp,
                    now_ts=1797901500.0, repo=repo_id,
                    repo_root=repo, owners_cfg=owners_cfg,
                    pr_head_shas={101: sha101, 102: sha102}, expected_pr_numbers=[101, 102],
                )
            )
            reused, via = ogs._lookup_reusable_owner_approval(
                session_db=str(db), last_good_sha=rel_sha, owner_id="B",
                prompt=batch_main_prompt, prompt_sha=hashlib.sha256(batch_main_prompt.encode("utf-8")).hexdigest(),
                forbidden_sessions=(), verify_owner_session_fn=lambda *a, **kw: (True, "ok"),
                find_verified_owner_session_fn=lambda *a, **kw: None,
                use_canonical_receipt_reuse=True, base_sha=base_sha, domain_scope_fingerprint=batch_fp,
                repo=repo_id, repo_root=repo, owners_cfg=owners_cfg,
                pr_head_shas={101: sha101, 102: sha102}, expected_pr_numbers=[101, 102],
            )
            self.assertIsNone(reused)
            self.assertEqual(via, "")

    def test_real_repo_prompts_release_to_main_have_no_contradictory_legacy_tag_directive(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        real_cfg = osr.load_release_owners(repo_root / "scripts" / "ci" / "config" / "release-owners.json")
        forbidden_legacy_phrases = (
            "并在回复末尾输出机器可校验的 `AIMBA_RELEASE_APPROVAL`",
            "end your response with the machine-verifiable `AIMBA_RELEASE_APPROVAL`",
            "独立会话 `AIMBA_RELEASE_APPROVAL: APPROVE`",
            "必须按协议输出 `AIMBA_RELEASE_APPROVAL:`",
            "MUST emit the `AIMBA_RELEASE_APPROVAL:`",
            "发布审批末尾必须输出绑定精确",
        )
        for owner_id in sorted(real_cfg["owners"].keys()):
            with self.subTest(owner=owner_id):
                prompt = ov.build_owner_review_prompt(
                    repo_root,
                    owner_id,
                    real_cfg,
                    release_branch="release/2026-12-22",
                    release_sha=SHA,
                    pr_numbers=(440,),
                    changed_files=["crates/memory-domain/src/lib.rs"],
                    diff_summary="1 file changed",
                    trusted_ref=None,
                    domain_scoped=False,
                    base_sha=BASE_SHA,
                    slim_prompt=True,
                    repo="oahcom/AiMemoryBrainArchitecture",
                    pr_candidate_mode=False,
                )
                self.assertEqual(stage.infer_approval_tag_from_prompt(prompt), stage.MAIN_PROMOTION_APPROVAL_TAG)
                self.assertEqual(stage.resolve_expected_approval_tag(prompt=prompt), stage.MAIN_PROMOTION_APPROVAL_TAG)
                self.assertIn(f"{stage.MAIN_PROMOTION_APPROVAL_TAG}:", prompt)
                self.assertNotIn(f"{stage.PR_CANDIDATE_APPROVAL_TAG}:", prompt)
                for legacy in forbidden_legacy_phrases:
                    self.assertNotIn(legacy, prompt)

        for owner_id in ("B", "K"):
            with self.subTest(pr_candidate_owner=owner_id):
                pr_prompt = ov.build_owner_review_prompt(
                    repo_root,
                    owner_id,
                    real_cfg,
                    release_branch="release/2026-12-22",
                    release_sha=SHA,
                    pr_numbers=(440,),
                    changed_files=["crates/memory-domain/src/lib.rs"],
                    diff_summary="1 file changed",
                    trusted_ref=None,
                    domain_scoped=False,
                    base_sha=BASE_SHA,
                    slim_prompt=True,
                    repo="oahcom/AiMemoryBrainArchitecture",
                    pr_candidate_mode=True,
                )
                self.assertEqual(stage.infer_approval_tag_from_prompt(pr_prompt), stage.PR_CANDIDATE_APPROVAL_TAG)
                self.assertEqual(stage.resolve_expected_approval_tag(prompt=pr_prompt), stage.PR_CANDIDATE_APPROVAL_TAG)
                self.assertIn(f"{stage.PR_CANDIDATE_APPROVAL_TAG}:", pr_prompt)
                self.assertNotIn(f"{stage.MAIN_PROMOTION_APPROVAL_TAG}:", pr_prompt)

        for doc_rel in (
            "docs/T8_release_train_owner_audit.en.md",
            "docs/T8_release_train_owner_audit.zh-CN.md",
            "14-ai-development/prompts/global/chatgpt-session-contract-v2.en.md",
            "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md",
        ):
            doc_text = (repo_root / doc_rel).read_text(encoding="utf-8")
            self.assertIn(stage.PR_CANDIDATE_APPROVAL_TAG, doc_text, doc_rel)
            self.assertIn(stage.MAIN_PROMOTION_APPROVAL_TAG, doc_text, doc_rel)


if __name__ == "__main__":
    unittest.main()

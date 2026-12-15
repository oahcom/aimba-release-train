"""Shared prompt, dual-DB, and real-git fixtures for release-train owner state tests."""
from __future__ import annotations

import hashlib
import inspect
import io
import json
import os
import sqlite3
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

import scripts.ci.release_approval as ra
import scripts.ci.release_train_drift_gate as rtdg
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_evidence_schema as rtes
import scripts.ci.release_train_gemini_receipts as rtgr
import scripts.ci.release_train_owner_dispatch as rtod
import scripts.ci.release_train_owner_gate as rtog
import scripts.ci.release_train_owner_gate_collectors as rtogc
import scripts.ci.release_train_owner_state as rtos
from scripts.ci.release_train_selection import CandidatePR


def _make_prompt(owner: str, sha: str, branch: str, extra: str = "") -> str:
    return (
        f"- Role: Owner {owner}\n- owner: {owner}\n"
        f"- Candidate Branch: `{branch}`\n"
        f"- Target Release SHA: `{sha}`\n"
        f"## Changed Files (`main..{branch}`)\n"
        f"- docs/{owner.lower()}.md\n"
        f"{extra}\n"
        f"AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
    )


def _make_reply(
    owner: str,
    sha: str,
    verdict: str = "APPROVE",
    session_id: str = "NOT_AVAILABLE",
    summary: str = "Verified mod_b/a.txt boundary invariants and rollback safety without regressions.",
) -> str:
    return (
        "Reviewed independently.\n\n"
        "AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {'none' if verdict == 'APPROVE' else '101'}\n"
        f"summary: {summary}\n"
    )




def _git_run(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_eq_reply(owner: str, sha: str, verdict: str = "APPROVE", session_id: str = "NOT_AVAILABLE") -> str:
    q_lines = "\n".join(
        f"- Q{i}: Verified `crates/mod_{owner.lower()}/lib.rs` diff, invariants, and rollback path for question {i}."
        for i in range(1, 12)
    )
    return f"{q_lines}\n\n{_make_reply(owner, sha, verdict=verdict, session_id=session_id)}"



class RealGitDomainScopeReuseTestBase(unittest.TestCase):
    """Base TestCase with real-git repo and isolated dual-DB fixtures."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.session_db = self.root / "work-items.sqlite3"
        self.archive_dir = self.root / "chatgpt-archives"
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        con = sqlite3.connect(str(self.session_db))
        con.execute(
            "CREATE TABLE chatgpt_jobs ("
            "conversation_id TEXT, operation TEXT, status TEXT, "
            "arguments_json TEXT, result_json TEXT, created_at TEXT, completed_at TEXT)"
        )
        con.commit()
        con.close()
        os.chmod(self.session_db, 0o600)
        self.owners_cfg, self.base_sha = self._init_real_git_repo()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _init_real_git_repo(self) -> tuple[dict, str]:
        _git_run(self.repo, "init", "-b", "main")
        _git_run(self.repo, "config", "user.email", "test@example.com")
        _git_run(self.repo, "config", "user.name", "Test User")
        _git_run(self.repo, "remote", "add", "origin", "https://github.com/oahcom/AiMemoryBrainArchitecture.git")
        for rel, body in (
            ("prompts/global.md", "# Global Contract v2\nFollow strict independent review.\n"),
            ("prompts/owner_a.md", "# Owner A Chief Release Owner\nReview full repo release.\n"),
            ("prompts/owner_b.md", "# Owner B Domain Model\nReview mod_b domain invariants.\n"),
            ("prompts/owner_c.md", "# Owner C Agent Integration\nReview mod_c and agent_bridge invariants.\n"),
            ("crates/mod_b/lib.rs", "pub fn b() -> u32 { 1 }\n"),
            ("crates/mod_c/lib.rs", "pub fn c() -> u32 { 1 }\n"),
        ):
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, encoding="utf-8")
        cfg = {
            "schema_version": 1,
            "global_contract_path": "prompts/global.md",
            "chief_owner": "A",
            "owners": {
                "A": {
                    "role": "Chief Release Owner",
                    "prompt_path": "prompts/owner_a.md",
                    "is_chief_owner": True,
                    "path_prefixes": ["prompts/"],
                },
                "B": {
                    "role": "Domain Model Architect",
                    "prompt_path": "prompts/owner_b.md",
                    "is_chief_owner": False,
                    "path_prefixes": ["crates/mod_b/"],
                },
                "C": {
                    "role": "Agent Integration Architect",
                    "prompt_path": "prompts/owner_c.md",
                    "is_chief_owner": False,
                    "path_prefixes": ["crates/mod_c/"],
                    "bilateral_path_keywords": ["agent_bridge"],
                },
            },
        }
        cfg_path = self.repo / "scripts/ci/config/release-owners.json"
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", "chore: baseline")
        return cfg, _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _commit_files(self, updates: dict[str, str], msg: str) -> str:
        for rel, content in updates.items():
            p = self.repo / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
        _git_run(self.repo, "add", ".")
        _git_run(self.repo, "commit", "-m", msg)
        return _git_run(self.repo, "rev-parse", "HEAD").lower()

    def _persist_gemini_receipt(self, *, sid: str, prompt: str, reply: str, created_at: str | None = None) -> None:
        ts = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        r_db = rtgr.receipts_db_path_for(self.session_db)
        archives_dir = r_db.parent / rtgr.ARCHIVES_DIR_NAME
        arch_path, reply_sha, arch_size = rtgr._write_immutable_archive(archives_dir, sid, reply)
        con = rtgr._init_receipts_db(r_db)
        try:
            con.execute(
                """INSERT INTO gemini_owner_receipts
                   (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                    provider,model,mode,bridge_url,bridge_chat_id,created_at)
                   VALUES(?,?,?,?,?,?,?,'gemini','Neon','task','http://127.0.0.1:3391','c1',?)""",
                (sid, prompt, hashlib.sha256(prompt.encode("utf-8")).hexdigest(), reply_sha, arch_path, reply_sha, arch_size, ts),
            )
            con.commit()
        finally:
            con.close()

    def _persist_chatgpt_job(self, *, sid: str, prompt: str, reply: str, created_at: str | None = None) -> None:
        ts = created_at or datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
        arch = self.archive_dir / f"{sid}.txt"
        arch.write_text(reply, encoding="utf-8")
        r_sha = hashlib.sha256(reply.encode("utf-8")).hexdigest()
        con = sqlite3.connect(str(self.session_db))
        try:
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (sid, "session.create", "succeeded", json.dumps({"prompt": "ping"}), json.dumps({"conversation_id": sid}), ts, ts),
            )
            con.execute(
                "INSERT INTO chatgpt_jobs VALUES (?,?,?,?,?,?,?)",
                (
                    sid,
                    "session.send",
                    "succeeded",
                    json.dumps({"prompt": prompt}),
                    json.dumps({
                        "conversation_id": sid,
                        "reply_state": "captured",
                        "receipt_durable": True,
                        "reply_sha256": r_sha,
                        "archive_path": str(arch),
                        "archive_sha256": r_sha,
                    }),
                    ts,
                    ts,
                ),
            )
            con.commit()
        finally:
            con.close()

    def _reset_dual_dbs(self) -> None:
        con = sqlite3.connect(str(self.session_db))
        try:
            con.execute("DELETE FROM chatgpt_jobs")
            con.commit()
        finally:
            con.close()
        r_db = rtgr.receipts_db_path_for(self.session_db)
        if r_db.exists():
            r_db.unlink()
        rtgr._INITIALIZED_RECEIPTS_DBS.clear()

    def _run_round(self, release_sha: str, *, staging_branch: str, pr_nums: list[int], round_num: int) -> tuple[list[str], ra.ApprovalGateDecision, str, list[str]]:
        raw_changed = _git_run(self.repo, "-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", "-z", f"{self.base_sha}..{release_sha}")
        changed_files = [p for p in raw_changed.split("\x00") if p]
        diff_summary = _git_run(self.repo, "-c", "core.quotePath=false", "diff", "--stat", f"{self.base_sha}..{release_sha}")
        impacted, chief = ra.resolve_impacted_owners(changed_files, self.owners_cfg)
        ctx = rtogc.OwnerGateRoundContext(
            tmpdir=self.repo,
            main_sha=self.base_sha,
            staging_branch=staging_branch,
            last_good_sha=release_sha,
            round_num=round_num,
            owners_cfg=self.owners_cfg,
            accepted=pr_nums,
            integrated_pr_nums=[],
            changed_files=changed_files,
            diff_summary=diff_summary,
            impacted_module_owners=impacted,
            chief_owner=chief,
            baseline_only=False,
            partial_batch=False,
            source_release_branch=None,
        )
        dispatched_owners: list[str] = []
        dispatched_prompts: list[str] = []
        counter = {"n": round_num * 100}

        def fake_dispatch(_argv, prompt: str, **_kw):
            counter["n"] += 1
            oid = next(o for o in ("A", "B", "C") if rte._owner_prompt_matches(prompt, o))
            sid = f"{counter['n']:08d}-1111-4111-8111-111111111111"
            reply = _make_eq_reply(oid, release_sha, "APPROVE", session_id=sid)
            self._persist_gemini_receipt(sid=sid, prompt=prompt, reply=reply)
            dispatched_owners.append(oid)
            dispatched_prompts.append(prompt)
            return reply, sid

        stderr_buf = io.StringIO()
        with mock.patch.object(ra, "dispatch_owner_eval_with_retry", side_effect=fake_dispatch), redirect_stderr(stderr_buf):
            collected = rtogc.collect_cmd_owner_approvals(
                ctx,
                chatgpt_eval_cmd="fake-eval",
                session_db=str(self.session_db),
                pr_worker_sessions=[],
                approval_diagnostics=[],
                verify_owner_session_fn=rte.verify_owner_session_in_sqlite,
                find_verified_owner_session_fn=rte.find_verified_owner_session_in_sqlite,
                owner_max_workers=1,
                owner_retry_attempts=1,
                owner_retry_delay_seconds=0.0,
                fallback_eval_cmd=None,
                sleep_fn=lambda _: None,
                ra_mod=ra,
                dispatch_stage1_fn=rtod.dispatch_stage1_module_owners,
                eval_owner_fn=rtod.eval_owner_via_cmd,
                append_diag_fn=lambda diags, d: diags.append(d) if d is not None else None,
                use_canonical_receipt_reuse=True,
            )
        decision = ra.verify_all_owner_approvals(impacted, chief, collected, expected_sha=release_sha)
        return dispatched_owners, decision, stderr_buf.getvalue(), dispatched_prompts


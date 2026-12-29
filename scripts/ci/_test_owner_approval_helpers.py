"""Shared test helpers and base class for Owner approval anti-forgery & CLI stamp tests."""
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




class PrPreflightCliStampTestBase(PreflightReceiptReuseTestBase):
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


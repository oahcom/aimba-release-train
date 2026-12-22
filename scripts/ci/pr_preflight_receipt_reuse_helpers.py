"""Shared fixtures and real-git/SQLite helpers for pr_preflight_cli receipt reuse tests."""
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
import unittest
from pathlib import Path

import scripts.ci.pr_preflight_cli as preflight
import scripts.ci.owner_verdict as ra
import scripts.ci.release_train_drift_gate as rtdg
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_receipt_ledger as rtgr
import scripts.ci._owner_approval_hmac as rtoh
import scripts.ci.pr_owner_gate as rtogc
import scripts.ci.owner_gate_state as rtos

DEFAULT_TEST_OWNER_HMAC_SECRET = b"aimba-test-owner-approval-hmac-key-0123456789abcdef"


def create_test_hmac_key_file(
    root: Path,
    *,
    name: str = "test-owner-hmac.key",
    secret: bytes = DEFAULT_TEST_OWNER_HMAC_SECRET,
) -> Path:
    """Write a private (0600) test HMAC key file inside root."""
    key_path = root / name
    key_path.write_bytes(secret)
    os.chmod(key_path, 0o600)
    return key_path


@contextlib.contextmanager
def scoped_owner_hmac_env(root: Path, *, secret: bytes = DEFAULT_TEST_OWNER_HMAC_SECRET):
    """Context manager setting AIMBA_OWNER_APPROVAL_HMAC_KEY_FILE to a temp 0600 key."""
    key_path = create_test_hmac_key_file(root, secret=secret)
    prev = os.environ.get(rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV)
    os.environ[rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV] = str(key_path)
    try:
        yield key_path
    finally:
        if prev is None:
            os.environ.pop(rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV, None)
        else:
            os.environ[rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV] = prev


def attest_test_owner_session(
    session_db: Path,
    *,
    session_id: str,
    prompt: str,
    reply: str,
    provider: str = "gemini",
    hmac_key_file: Path | None = None,
) -> tuple[bool, str]:
    """Sign and persist an owner_approval_attestations row for a test session."""
    return rtoh.maybe_record_owner_approval_attestation_from_dispatch(
        session_db,
        session_id=session_id,
        prompt=prompt,
        reply=reply,
        provider=provider,
        hmac_key_file=hmac_key_file,
        require_hmac=True,
        allow_missing_session_db=True,
    )


def attest_test_owner_session_explicit(
    session_db: Path,
    *,
    session_id: str,
    owner: str,
    release_sha: str,
    prompt: str,
    reply: str,
    approval_tag: str = "AIMBA_MAIN_PROMOTION_APPROVAL",
    provider: str = "chatgpt",
    hmac_key_file: Path | None = None,
) -> dict:
    """Explicitly sign and persist an owner_approval_attestations row for synthetic test prompts."""
    return rtoh.record_owner_approval_attestation(
        session_db,
        session_id=session_id,
        approval_tag=approval_tag,
        owner=owner,
        release_sha=release_sha,
        prompt_sha256=hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
        reply_sha256=hashlib.sha256(reply.encode("utf-8")).hexdigest(),
        provider=provider,
        hmac_key_file=hmac_key_file,
        allow_missing_session_db=True,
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


def _make_11q_reply(
    owner: str,
    sha: str,
    *,
    verdict: str = "APPROVE",
    session_id: str = "NOT_AVAILABLE",
    rejected_prs: str = "none",
    summary: str = "Verified domain diff, invariants, tests, and rollback path cleanly.",
    q_count: int = 11,
    approval_tag: str = "AIMBA_RELEASE_APPROVAL",
) -> str:
    q_lines = "\n".join(
        f"- Q{i}: Verified `crates/mod_{owner.lower()}/lib.rs` diff, invariants, and rollback path for question {i}."
        for i in range(1, q_count + 1)
    )
    return (
        f"{q_lines}\n\n"
        f"{approval_tag}:\n"
        f"owner: {owner}\n"
        f"release_sha: {sha}\n"
        f"session_id: {session_id}\n"
        f"verdict: {verdict}\n"
        f"rejected_prs: {rejected_prs}\n"
        f"summary: {summary}\n"
    )


def _write_fake_eval_script(
    root: Path,
    *,
    name: str,
    replies_by_owner: dict[str, tuple[str, str, int]],
) -> str:
    """Create a real executable Python eval_cmd reading prompt on stdin and writing stdout/stderr."""
    script_path = root / f"{name}.py"
    payload_path = root / f"{name}.json"
    payload_path.write_text(json.dumps(replies_by_owner), encoding="utf-8")
    script_path.write_text(
        "import json, re, sys\n"
        "from pathlib import Path\n"
        f"table = json.loads(Path({str(payload_path)!r}).read_text(encoding='utf-8'))\n"
        "prompt = sys.stdin.read()\n"
        "m = re.search(r'^(?:\\s*-\\s*(?:Role|审阅角色)[：:]\\s*Owner|你是\\s*Owner|owner:)\\s*([A-Z])\\b', prompt, re.MULTILINE)\n"
        "key = m.group(1) if m else 'layer1'\n"
        "stdout_txt, stderr_txt, rc = table.get(key, ('ok', '', 0))\n"
        "sys.stdout.write(stdout_txt)\n"
        "sys.stderr.write(stderr_txt)\n"
        "raise SystemExit(int(rc))\n",
        encoding="utf-8",
    )
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(script_path))}"



class PreflightReceiptReuseTestBase(unittest.TestCase):
    """Base TestCase with isolated temp repo, SQLite ledger, and receipt helpers."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.session_db = self.root / "isolated" / "work-items.sqlite3"
        self._prev_hmac_key_env = os.environ.get(rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV)
        self.hmac_key_file = create_test_hmac_key_file(self.root)
        os.environ[rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV] = str(self.hmac_key_file)
        self.owners_cfg, self.base_sha = self._init_real_git_repo()

    def tearDown(self) -> None:
        if self._prev_hmac_key_env is None:
            os.environ.pop(rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV, None)
        else:
            os.environ[rtoh.OWNER_APPROVAL_HMAC_KEY_FILE_ENV] = self._prev_hmac_key_env
        self._tmp.cleanup()

    def _init_real_git_repo(self) -> tuple[dict, str]:
        _git_run(self.repo, "init", "-b", "main")
        _git_run(self.repo, "config", "user.email", "test@example.com")
        _git_run(self.repo, "config", "user.name", "Test User")
        for rel, body in (
            ("prompts/global.md", "# Global Contract v2\nFollow strict independent review.\n"),
            ("prompts/owner_a.md", "# Owner A Chief Release Owner\nReview full repo release.\n"),
            ("prompts/owner_b.md", "# Owner B Domain Model\nReview mod_b domain invariants.\n"),
            ("prompts/owner_c.md", "# Owner C Agent Integration\nReview mod_c and agent_bridge invariants.\n"),
            ("prompts/owner_k.md", "# Owner K Simplicity Gate\nReview cross-cutting complexity.\n"),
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
                "K": {
                    "role": "Simplicity & Anti-Over-Engineering Owner",
                    "prompt_path": "prompts/owner_k.md",
                    "is_chief_owner": False,
                    "cross_cutting": True,
                    "trigger_extensions": [".py"],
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

    def _receipt_rows(self) -> list[tuple]:
        r_db = rtgr.receipts_db_path_for(self.session_db)
        if not r_db.exists():
            return []
        con = sqlite3.connect(str(r_db))
        try:
            return con.execute(
                "SELECT session_id, prompt_sha256, reply_sha256, archive_path, archive_sha256 "
                "FROM gemini_owner_receipts"
            ).fetchall()
        finally:
            con.close()

    def _persist_trusted_receipt(
        self,
        *,
        session_id: str,
        prompt: str,
        reply: str,
    ) -> Path:
        """Simulate authoritative receipt persistence by a trusted dispatcher (chatgpt_eval_dispatch / Gemini bridge)."""
        self.session_db.parent.mkdir(parents=True, exist_ok=True)
        if not self.session_db.exists():
            self.session_db.write_bytes(b"")
        r_db = rtgr.receipts_db_path_for(self.session_db)
        archives_dir = r_db.parent / rtgr.ARCHIVES_DIR_NAME
        prompt_sha = hashlib.sha256(prompt.encode("utf-8")).hexdigest()
        archive_path, arch_sha, arch_size = rtgr._write_immutable_archive(archives_dir, session_id, reply)
        con = rtgr._init_receipts_db(r_db)
        try:
            con.execute(
                """INSERT INTO gemini_owner_receipts
                   (session_id,prompt_text,prompt_sha256,reply_sha256,archive_path,archive_sha256,archive_size,
                    provider,model,mode,bridge_url,bridge_chat_id,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    session_id,
                    prompt,
                    prompt_sha,
                    arch_sha,
                    archive_path,
                    arch_sha,
                    arch_size,
                    "gemini",
                    "trusted-bridge",
                    "trusted",
                    "http://127.0.0.1:3391",
                    "trusted-chat",
                    rtgr._now_iso(),
                ),
            )
            con.commit()
        finally:
            con.close()
        attest_test_owner_session(
            self.session_db,
            session_id=session_id,
            prompt=prompt,
            reply=reply,
            provider="gemini",
            hmac_key_file=self.hmac_key_file,
        )
        return Path(archive_path)


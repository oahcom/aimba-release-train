"""Tests for PR 1B: HMAC v2 repo binding, atomic v1->v2 migration, cutoff, dynamic v3 owner IDs, multi-repo prompts."""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
from pathlib import Path
from unittest import mock

import pytest

from scripts.ci import _owner_approval_hmac as ohmac
from scripts.ci import _owner_approval_stage as stage
from scripts.ci import _owner_gate_receipt_reuse as reuse
from scripts.ci import owner_verdict as ov
from scripts.ci import release_train_eleven_questions as eq
from scripts.ci import release_train_receipt_ledger as ledger
from scripts.ci._test_pr_preflight_receipt_reuse_helpers import create_test_hmac_key_file


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _make_v1_prompt(owner: str, sha: str, *, tag: str = stage.PR_CANDIDATE_APPROVAL_TAG, repo: str | None = None) -> str:
    repo_line = f"- 目标仓库：`{repo}`\n" if repo is not None else ""
    return (
        f"Role: Owner {owner}\n"
        f"{repo_line}"
        f"- Candidate HEAD SHA (must match verbatim): `{sha}`\n"
        f"## 输出格式\n{tag}:\nowner: {owner}\nrelease_sha: {sha}\n"
    )


def _make_reply(owner: str, sha: str, sid: str, *, tag: str = stage.PR_CANDIDATE_APPROVAL_TAG, verdict: str = "APPROVE") -> str:
    return (
        f"{tag}:\nowner: {owner}\nrelease_sha: {sha}\nsession_id: {sid}\n"
        f"verdict: {verdict}\nrejected_prs: none\nsummary: Checked diff and tests at file.py:12.\n"
    )


def test_hmac_v2_domain_separation_and_cross_repo_replay_rejection(tmp_path: Path) -> None:
    db = tmp_path / "work-items.sqlite3"
    db.write_bytes(b"")
    key = create_test_hmac_key_file(tmp_path, name="owner.key", secret=b"pr1b-hmac-v2-strong-test-secret-01")
    sha = "1" * 40
    sid_a = "11111111-1111-4111-8111-1111111111aa"
    p_sha, r_sha = _sha256("prompt-a"), _sha256("reply-a")

    rec = ohmac.record_owner_approval_attestation(
        db, session_id=sid_a, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        owner="ARCH_1", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        provider="gemini", hmac_key_file=key, repo="Oahcom/Repo-A",
        created_at="2026-12-27T08:00:00Z",
    )
    assert rec["repo"] == "oahcom/repo-a"
    assert rec["hmac_version"] == 2
    assert rec["receipt_hmac"] != ohmac.compute_owner_approval_hmac(
        key=b"pr1b-hmac-v2-strong-test-secret-01",
        approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, session_id=sid_a, owner="ARCH_1",
        release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        created_at="2026-12-27T08:00:00Z", repo="oahcom/repo-b",
    )
    assert rec["receipt_hmac"] != ohmac.compute_owner_approval_hmac(
        key=b"pr1b-hmac-v2-strong-test-secret-01",
        approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG, session_id=sid_a, owner="ARCH_1",
        release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        created_at="2026-12-27T08:00:00Z", repo="oahcom/repo-a",
    )
    assert ohmac.verify_owner_approval_attestation(
        db, session_id=sid_a, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        owner="ARCH_1", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, repo="oahcom/repo-a",
    ) == (True, "ok")
    ok_cross, err_cross = ohmac.verify_owner_approval_attestation(
        db, session_id=sid_a, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        owner="ARCH_1", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, repo="oahcom/repo-b",
    )
    assert not ok_cross and "repo mismatch" in err_cross
    ok_no_repo, err_no_repo = ohmac.verify_owner_approval_attestation(
        db, session_id=sid_a, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        owner="ARCH_1", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key,
    )
    assert not ok_no_repo and "requires explicit repo binding" in err_no_repo

    with pytest.raises(ValueError, match="incompatible"):
        ohmac.compute_owner_approval_hmac(
            key=b"k" * 24, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, session_id=sid_a,
            owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
            created_at="2026-12-27T08:00:00Z", repo="", hmac_version=2,
        )
    with pytest.raises(ValueError, match="incompatible"):
        ohmac.compute_owner_approval_hmac(
            key=b"k" * 24, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, session_id=sid_a,
            owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
            created_at="2026-12-27T08:00:00Z", repo="oahcom/repo-a", hmac_version=1,
        )


def test_atomic_v1_to_v2_migration_readonly_v1_compat_and_cutoff(tmp_path: Path) -> None:
    db = tmp_path / "work-items.sqlite3"
    db.write_bytes(b"")
    att_db = ohmac.resolve_owner_attestation_db_path(db)
    key_bytes = b"pr1b-migration-secret-key-0000001"
    key = create_test_hmac_key_file(tmp_path, name="mig.key", secret=key_bytes)
    sha = "2" * 40
    sid_v1 = "22222222-2222-4222-8222-2222222222bb"
    p_sha, r_sha = _sha256("legacy-p"), _sha256("legacy-r")
    ts_old = "2026-12-20T00:00:00Z"
    v1_sig = ohmac.compute_owner_approval_hmac(
        key=key_bytes, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        session_id=sid_v1, owner="B", release_sha=sha, prompt_sha256=p_sha,
        reply_sha256=r_sha, created_at=ts_old,
    )
    con = sqlite3.connect(str(att_db))
    try:
        con.execute(
            "CREATE TABLE owner_approval_attestations ("
            "session_id TEXT PRIMARY KEY NOT NULL, approval_tag TEXT NOT NULL, owner TEXT NOT NULL, "
            "release_sha TEXT NOT NULL, prompt_sha256 TEXT NOT NULL, reply_sha256 TEXT NOT NULL, "
            "provider TEXT NOT NULL DEFAULT 'unknown', created_at TEXT NOT NULL, receipt_hmac TEXT NOT NULL)"
        )
        con.execute(
            "CREATE TRIGGER trg_owner_approval_attestations_immutable "
            "BEFORE UPDATE ON owner_approval_attestations "
            "BEGIN SELECT RAISE(ABORT, 'immutable'); END"
        )
        con.execute(
            "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?)",
            (sid_v1, stage.MAIN_PROMOTION_APPROVAL_TAG, "B", sha, p_sha, r_sha, "chatgpt", ts_old, v1_sig),
        )
        con.commit()
    finally:
        con.close()

    # 1) Read-only verify against unmigrated v1 DB works without PRAGMA
    assert ohmac.verify_owner_approval_attestation(
        db, session_id=sid_v1, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, repo="oahcom/AiMemoryBrainArchitecture",
    ) == (True, "ok")
    # Non-AMBA repo ALWAYS rejects v1
    ok_non_amba, err_non_amba = ohmac.verify_owner_approval_attestation(
        db, session_id=sid_v1, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, repo="oahcom/other-repo",
    )
    assert not ok_non_amba and "non-AMBA" in err_non_amba
    # Cutoff enforcement: old row passes earlier cutoff? Wait: created_at > cutoff fails; created_at <= cutoff passes
    assert ohmac.verify_owner_approval_attestation(
        db, session_id=sid_v1, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, repo="oahcom/AiMemoryBrainArchitecture",
        env={ohmac.OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV: "2026-12-25T00:00:00Z"},
    ) == (True, "ok")
    ok_past, err_past = ohmac.verify_owner_approval_attestation(
        db, session_id=sid_v1, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, repo="oahcom/AiMemoryBrainArchitecture",
        env={ohmac.OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV: "2026-12-19T00:00:00Z"},
    )
    assert not ok_past and "exceeds" in err_past
    # Naive/malformed cutoff fails closed
    ok_naive, _ = ohmac.verify_owner_approval_attestation(
        db, session_id=sid_v1, approval_tag=stage.MAIN_PROMOTION_APPROVAL_TAG,
        owner="B", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, env={ohmac.OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV: "2026-12-25T00:00:00"},
    )
    assert not ok_naive
    # New v1 write blocked when now >= cutoff
    with pytest.raises(ValueError, match="disabled past"):
        ohmac.record_owner_approval_attestation(
            db, session_id="33333333-3333-4333-8333-3333333333cc",
            approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, owner="B", release_sha=sha,
            prompt_sha256=p_sha, reply_sha256=r_sha, hmac_key_file=key,
            env={ohmac.OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV: "2020-01-01T00:00:00Z"},
        )

    # 2) Writing a v2 row triggers atomic BEGIN IMMEDIATE rebuild preserving v1 row + CHECK constraints + triggers
    sid_v2 = "44444444-4444-4444-8444-4444444444dd"
    ohmac.record_owner_approval_attestation(
        db, session_id=sid_v2, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        owner="SEC_OPS", release_sha=sha, prompt_sha256=p_sha, reply_sha256=r_sha,
        hmac_key_file=key, repo="oahcom/repo-sec", created_at="2026-12-27T09:00:00Z",
    )
    con = sqlite3.connect(str(att_db))
    try:
        rows = con.execute("SELECT session_id, repo, hmac_version FROM owner_approval_attestations ORDER BY session_id").fetchall()
        assert rows == [(sid_v1, "", 1), (sid_v2, "oahcom/repo-sec", 2)]
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(
                "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                ("bad1", stage.PR_CANDIDATE_APPROVAL_TAG, "B", sha, p_sha, r_sha, "x", ts_old, "0" * 64, "", 2),
            )
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(
                "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                ("bad2", stage.PR_CANDIDATE_APPROVAL_TAG, "B", sha, p_sha, r_sha, "x", ts_old, "0" * 64, "oahcom/x", 1),
            )
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(
                "INSERT INTO owner_approval_attestations VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                ("bad3", stage.PR_CANDIDATE_APPROVAL_TAG, "B", sha, p_sha, r_sha, "x", ts_old, "0" * 64, "oahcom/x", 3),
            )
        with pytest.raises(sqlite3.IntegrityError):
            con.execute("UPDATE owner_approval_attestations SET repo='oahcom/evil' WHERE session_id=?", (sid_v2,))
        with pytest.raises(sqlite3.IntegrityError):
            con.execute("DELETE FROM owner_approval_attestations WHERE session_id=?", (sid_v2,))
    finally:
        con.close()


def test_dispatch_extracts_prompt_repo_rejects_mismatch_and_ambiguous_headers(tmp_path: Path) -> None:
    db = tmp_path / "work-items.sqlite3"
    db.write_bytes(b"")
    key = create_test_hmac_key_file(tmp_path, name="d.key", secret=b"pr1b-dispatch-secret-key-0000002")
    sha = "3" * 40
    sid = "55555555-5555-4555-8555-5555555555ee"
    prompt = _make_v1_prompt("SEC_OPS", sha, repo="oahcom/repo-alpha")
    reply = _make_reply("SEC_OPS", sha, sid)

    ok, msg = ohmac.maybe_record_owner_approval_attestation_from_dispatch(
        db, session_id=sid, prompt=prompt, reply=reply, hmac_key_file=key,
    )
    assert ok and msg == "ok"
    assert ohmac.verify_owner_approval_attestation(
        db, session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
        owner="SEC_OPS", release_sha=sha, prompt_sha256=_sha256(prompt),
        reply_sha256=_sha256(reply), hmac_key_file=key, repo="oahcom/repo-alpha",
    ) == (True, "ok")

    # Idempotent replay on same repo succeeds; different repo raises conflict ValueError
    ok2, msg2 = ohmac.maybe_record_owner_approval_attestation_from_dispatch(
        db, session_id=sid, prompt=prompt, reply=reply, hmac_key_file=key, repo="oahcom/repo-alpha",
    )
    assert ok2 and msg2 == "already_recorded"
    with pytest.raises(ValueError, match="repo mismatch"):
        ohmac.maybe_record_owner_approval_attestation_from_dispatch(
            db, session_id=sid, prompt=prompt, reply=reply, hmac_key_file=key, repo="oahcom/repo-beta",
        )
    bad_prompt = prompt + "\n- Target Repository: `oahcom/repo-evil`\n"
    with pytest.raises(ValueError, match="malformed or ambiguous"):
        ohmac.maybe_record_owner_approval_attestation_from_dispatch(
            db, session_id=sid, prompt=bad_prompt, reply=reply, hmac_key_file=key,
        )
    # Conflict on existing session_id bound to repo-alpha when trying repo-beta directly
    with pytest.raises(ValueError, match="binding mismatch"):
        ohmac.record_owner_approval_attestation(
            db, session_id=sid, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG,
            owner="SEC_OPS", release_sha=sha, prompt_sha256=_sha256(prompt),
            reply_sha256=_sha256(reply), hmac_key_file=key, repo="oahcom/repo-beta",
            allow_idempotent_same=True,
        )


def test_dynamic_v3_owner_ids_reject_reserved_and_lowercase_prose(tmp_path: Path) -> None:
    for good_id in ("A", "K", "Z", "ARCH_1", "SEC_OPS", "QA2"):
        assert stage.is_valid_owner_id(good_id) is True
        p = _make_v1_prompt(good_id, "4" * 40, repo="oahcom/demo")
        assert ledger.owner_prompt_matches(p, good_id) is True
        assert ledger._corrupt_row_bound_to_owner(p, good_id, "4" * 40) is True
        assert reuse._validate_reuse_lookup_inputs(
            tmp_path, expected_owner=good_id, release_sha="4" * 40, expected_prompt=p, repo="oahcom/demo",
        ) is not None
        assert ov._OWNER_SUBJECT_REJECT_RE.search(f"Owner {good_id} cannot approve this release") is not None

    for bad_id in ("APPROVE", "REJECT", "UNKNOWN", "ALL", "NONE", "bad-dash", "1ABC", "TOO_LONG_OWNER_ID_123"):
        assert stage.is_valid_owner_id(bad_id) is False
        assert ov._OWNER_SUBJECT_REJECT_RE.search(f"Owner {bad_id} cannot approve") is None

    # Lowercase English prose must never masquerade as a dynamic owner ID
    assert ov._OWNER_SUBJECT_REJECT_RE.search("Owner approval cannot approve") is None
    assert ov._OWNER_SUBJECT_REJECT_RE.search("Owner gate cannot approve") is None
    assert ledger._PROMPT_EXPLICIT_OWNER_RE.search("Role: Owner gate\n") is None
    assert eq.DEFAULT_TARGET_REPO == os.environ.get("AIMBA_DEFAULT_TARGET_REPO", "")


def test_v3_build_owner_review_prompt_uses_multi_repo_contract_and_no_amba_noise(tmp_path: Path) -> None:
    prompt_file = tmp_path / "owners" / "sec.md"
    prompt_file.parent.mkdir(parents=True)
    prompt_file.write_text("## 中文\n你是安全主理人。\n", encoding="utf-8")
    contract_file = tmp_path / "contract.md"
    contract_file.write_text("# 多仓库契约\n- 严格核验目标仓库与 SHA。\n", encoding="utf-8")
    cfg = {
        "schema_version": 3,
        "repo": "oahcom/demo-svc",
        "chief_owner": "CHIEF",
        "global_contract_path": "contract.md",
        "owners": {
            "CHIEF": {"role": "总主理人", "is_chief_owner": True, "prompt_path": "owners/sec.md"},
            "SEC_OPS": {"role": "安全主理人", "path_prefixes": ["src/"], "prompt_path": "owners/sec.md"},
            "QA_1": {"role": "质量主理人", "path_prefixes": ["tests/"], "prompt_path": "owners/sec.md"},
        },
    }
    prompt_text = ov.build_owner_review_prompt(
        tmp_path, "SEC_OPS", cfg, release_branch="release/2026-12-27", release_sha="5" * 40,
        pr_numbers=[12], changed_files=["src/auth.py"], diff_summary="diff",
        repo="oahcom/demo-svc", pr_candidate_mode=True,
    )
    assert "SEC_OPS / QA_1" in prompt_text
    assert "Owner B–K" not in prompt_text
    assert "AID-2027-018" not in prompt_text
    assert "Work Item manifest schema" not in prompt_text
    assert "oahcom/demo-svc" in prompt_text
    assert "oahcom/AiMemoryBrainArchitecture" not in prompt_text
    assert re.search(r"目标仓库：`oahcom/demo-svc`", prompt_text)

    # Fallback contract when global_contract_path is omitted on v3 uses multi-repo contract, never AMBA v2
    cfg_no_gc = {k: v for k, v in cfg.items() if k != "global_contract_path"}
    fb_prompt = ov.build_owner_review_prompt(
        tmp_path, "SEC_OPS", cfg_no_gc, release_branch="release/2026-12-27", release_sha="5" * 40,
        pr_numbers=[12], changed_files=["src/auth.py"], diff_summary="diff",
        repo="oahcom/demo-svc", pr_candidate_mode=True,
    )
    assert "session-contract-multi-repo-v1.zh-CN.md" in fb_prompt
    assert "Owner A–K" not in fb_prompt


def test_parent_dir_root_check_rejects_untrusted_uid_and_world_writable_on_posix(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX ownership/mode semantics require POSIX")
    att_db = tmp_path / "owner_approval_attestations.sqlite3"
    os.chmod(tmp_path, 0o777)
    with mock.patch.object(os, "geteuid", return_value=0):
        with pytest.raises(RuntimeError, match="untrusted|group/world writable"):
            ohmac._open_attestation_db_rw(att_db)

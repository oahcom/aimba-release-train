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

    for bad_id in ("APPROVE", "APPROVAL", "REJECT", "UNKNOWN", "ALL", "NONE", "NOTE", "MUST", "REVIEW", "SUMMARY", "STATUS", "GATE", "bad-dash", "1ABC", "TOO_LONG_OWNER_ID_123"):
        assert stage.is_valid_owner_id(bad_id) is False
        assert ov._OWNER_SUBJECT_REJECT_RE.search(f"Owner {bad_id} cannot approve") is None

    # Lowercase English prose must never masquerade as a dynamic owner ID
    assert ov._OWNER_SUBJECT_REJECT_RE.search("Owner approval cannot approve") is None
    assert ov._OWNER_SUBJECT_REJECT_RE.search("Owner gate cannot approve") is None
    assert ledger._PROMPT_EXPLICIT_OWNER_RE.search("Role: Owner gate\n") is None
    # Known custom v3 owner ID matches case-insensitively in corrupt-row binding
    assert ledger._corrupt_row_bound_to_owner(f"owner sec release_sha: {'4' * 40}", "SEC", "4" * 40) is True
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
            "SEC_OPS": {"role": "安全主理人", "is_chief_owner": False, "path_prefixes": ["src/"], "prompt_path": "owners/sec.md"},
            "QA_1": {"role": "质量主理人", "is_chief_owner": False, "path_prefixes": ["tests/"], "prompt_path": "owners/sec.md"},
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

    # Fallback contract when global_contract_path is omitted on v3 loads the REAL control-plane contract, never the 4-line stub
    cfg_no_gc = {k: v for k, v in cfg.items() if k != "global_contract_path"}
    fb_prompt = ov.build_owner_review_prompt(
        tmp_path, "SEC_OPS", cfg_no_gc, release_branch="release/2026-12-27", release_sha="5" * 40,
        pr_numbers=[12], changed_files=["src/auth.py"], diff_summary="diff",
        repo="oahcom/demo-svc", pr_candidate_mode=True,
    )
    assert "AIMBA-MULTI-REPO-GLOBAL-001" in fb_prompt
    assert "Owner A–K" not in fb_prompt
    assert "目标仓配置真相源" in fb_prompt


def test_r1_f02_f03_gemini_fallback_and_find_enforce_repo_binding(tmp_path: Path) -> None:
    db = tmp_path / "work-items.sqlite3"
    con = sqlite3.connect(str(db))
    con.execute(
        "CREATE TABLE chatgpt_jobs ("
        "conversation_id TEXT, operation TEXT, status TEXT, "
        "arguments_json TEXT, result_json TEXT, created_at TEXT, updated_at TEXT)"
    )
    con.commit()
    con.close()
    key = create_test_hmac_key_file(tmp_path, name="gem.key", secret=b"pr1b-gemini-fallback-secret-0001")
    sha = "6" * 40
    sid_b = "66666666-6666-4666-8666-6666666666bb"
    sid_v1 = "77777777-7777-4777-8777-7777777777cc"
    prompt_b = _make_v1_prompt("SEC_OPS", sha, repo="oahcom/repo-b")
    reply_b = _make_reply("SEC_OPS", sha, sid_b)
    prompt_v1 = _make_v1_prompt("B", sha, repo=None)
    reply_v1 = _make_reply("B", sha, sid_v1)
    env = {ohmac.OWNER_APPROVAL_HMAC_KEY_FILE_ENV: str(key)}

    # Seed Gemini owner receipt DB rows directly + valid HMAC attestations
    r_db = ledger.receipts_db_path_for(db)
    r_db.parent.mkdir(parents=True, exist_ok=True)
    arch_dir = r_db.parent / "archives"
    arch_dir.mkdir(parents=True, exist_ok=True)
    rcon = sqlite3.connect(str(r_db))
    rcon.execute(
        "CREATE TABLE gemini_owner_receipts (session_id TEXT PRIMARY KEY NOT NULL, prompt_text TEXT NOT NULL, "
        "prompt_sha256 TEXT NOT NULL, reply_sha256 TEXT NOT NULL, archive_path TEXT NOT NULL, archive_sha256 TEXT NOT NULL, "
        "archive_size INTEGER NOT NULL, provider TEXT NOT NULL DEFAULT 'gemini', model TEXT NOT NULL, "
        "mode TEXT NOT NULL, bridge_url TEXT NOT NULL, bridge_chat_id TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL)"
    )
    for sid, prm, rep in ((sid_b, prompt_b, reply_b), (sid_v1, prompt_v1, reply_v1)):
        af = arch_dir / f"reply-{sid}.md"
        af.write_text(rep, encoding="utf-8")
        raw = rep.encode("utf-8")
        rcon.execute(
            "INSERT INTO gemini_owner_receipts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, prm, _sha256(prm), _sha256(rep), str(af), _sha256(rep), len(raw), "gemini", "Neon", "task", "http://127.0.0.1:3399", "c1", "2026-12-27T08:00:00Z"),
        )
    rcon.commit()
    rcon.close()
    ohmac.record_owner_approval_attestation(
        db, session_id=sid_b, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, owner="SEC_OPS",
        release_sha=sha, prompt_sha256=_sha256(prompt_b), reply_sha256=_sha256(reply_b),
        hmac_key_file=key, env=env, repo="oahcom/repo-b", created_at="2026-12-27T08:00:00Z",
    )
    ohmac.record_owner_approval_attestation(
        db, session_id=sid_v1, approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, owner="B",
        release_sha=sha, prompt_sha256=_sha256(prompt_v1), reply_sha256=_sha256(reply_v1),
        hmac_key_file=key, env=env, repo="", created_at="2026-12-20T08:00:00Z",
    )
    ap_b = ov.OwnerApproval(owner="SEC_OPS", release_sha=sha, session_id=sid_b, verdict="APPROVE", summary="ok", approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)
    ap_v1 = ov.OwnerApproval(owner="B", release_sha=sha, session_id=sid_v1, verdict="APPROVE", summary="ok", approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG)

    with mock.patch.dict(os.environ, env, clear=False), mock.patch.object(ledger, "_check_receipts_trust_boundary", return_value=(True, "ok")), mock.patch.object(ledger, "_read_verified_archive", side_effect=lambda _r, ap, _rs, _u: (Path(ap).read_text(encoding="utf-8"), "ok")):
        # F-02A: cross-repo Gemini v2 replay blocked when caller specifies repo-a
        ok_cross, err_cross = ledger.verify_owner_session_in_sqlite(
            db, sid_b, sha, expected_owner="SEC_OPS", expected_approval=ap_b,
            comment_body=reply_b, expected_prompt_sha256=_sha256(prompt_b), repo="oahcom/repo-a",
        )
        assert not ok_cross and "mismatch" in err_cross
        # Same repo succeeds
        ok_same, err_same = ledger.verify_owner_session_in_sqlite(
            db, sid_b, sha, expected_owner="SEC_OPS", expected_approval=ap_b,
            comment_body=reply_b, expected_prompt_sha256=_sha256(prompt_b), repo="oahcom/repo-b",
        )
        assert ok_same, err_same
        # F-02B: headless v1 Gemini receipt rejected for non-AMBA repo
        ok_v1_non_amba, err_v1_non_amba = ledger.verify_owner_session_in_sqlite(
            db, sid_v1, sha, expected_owner="B", expected_approval=ap_v1,
            comment_body=reply_v1, expected_prompt_sha256=_sha256(prompt_v1), repo="oahcom/other-repo",
        )
        assert not ok_v1_non_amba and "non-AMBA" in err_v1_non_amba
        # F-03: find_verified_owner_session_in_sqlite filters strictly by repo
        assert ledger.find_verified_owner_session_in_sqlite(
            db, sha, expected_owner="SEC_OPS", expected_prompt_sha256=_sha256(prompt_b), repo="oahcom/repo-a",
        ) is None
        found_b = ledger.find_verified_owner_session_in_sqlite(
            db, sha, expected_owner="SEC_OPS", expected_prompt_sha256=_sha256(prompt_b), repo="oahcom/repo-b",
        )
        assert found_b is not None and found_b.session_id == sid_b


def test_r1_f07_cutoff_symmetric_boundary_and_write_created_at(tmp_path: Path) -> None:
    db = tmp_path / "work-items.sqlite3"
    db.write_bytes(b"")
    key = create_test_hmac_key_file(tmp_path, name="cut.key", secret=b"pr1b-cutoff-sym-secret-key-00001")
    sha = "7" * 40
    cutoff = "2099-01-01T00:00:00Z"
    env = {ohmac.OWNER_HMAC_V1_AMBA_CUTOFF_ISO_ENV: cutoff}
    # Write with created_at == cutoff rejected symmetrically
    with pytest.raises(ValueError, match="reaches/exceeds"):
        ohmac.record_owner_approval_attestation(
            db, session_id="88888888-8888-4888-8888-8888888888dd",
            approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, owner="B", release_sha=sha,
            prompt_sha256=_sha256("p"), reply_sha256=_sha256("r"),
            hmac_key_file=key, env=env, created_at=cutoff,
        )
    # Write with naive created_at rejected
    with pytest.raises(ValueError, match="UTC/timezone offset"):
        ohmac.record_owner_approval_attestation(
            db, session_id="99999999-9999-4999-8999-9999999999ee",
            approval_tag=stage.PR_CANDIDATE_APPROVAL_TAG, owner="B", release_sha=sha,
            prompt_sha256=_sha256("p"), reply_sha256=_sha256("r"),
            hmac_key_file=key, env=env, created_at="2026-12-27T00:00:00",
        )
    # Read with created_at == cutoff rejected symmetrically
    ok_eq, err_eq = ohmac._check_v1_allowed(
        expected_repo=ohmac.DEFAULT_AMBA_REPO, created_at_iso=cutoff, env=env, for_write=False,
    )
    assert not ok_eq and "reaches/exceeds" in err_eq


def test_parent_dir_root_check_rejects_untrusted_uid(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX ownership/mode semantics require POSIX")
    import types
    att_db = tmp_path / "owner_approval_attestations.sqlite3"
    fake_dir_st = types.SimpleNamespace(st_mode=0o040755, st_uid=1000)
    with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(os, "fstat", return_value=fake_dir_st):
        with pytest.raises(RuntimeError, match="owner uid 1000 untrusted"):
            ohmac._validate_dir_fd_and_entries(att_db, euid=0)


def test_parent_dir_root_check_rejects_group_world_writable_when_uid_zero(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX ownership/mode semantics require POSIX")
    import types
    att_db = tmp_path / "owner_approval_attestations.sqlite3"
    fake_dir_st = types.SimpleNamespace(st_mode=0o040777, st_uid=0)
    with mock.patch.object(os, "geteuid", return_value=0), mock.patch.object(os, "fstat", return_value=fake_dir_st):
        with pytest.raises(RuntimeError, match="group/world writable"):
            ohmac._validate_dir_fd_and_entries(att_db, euid=0)


def test_parent_dir_root_check_rejects_untrusted_db_uid_and_symlinks(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX ownership/mode semantics require POSIX")
    import types
    att_db = tmp_path / "owner_approval_attestations.sqlite3"
    real_lstat = os.lstat
    fake_dir_st = types.SimpleNamespace(st_mode=0o040755, st_uid=0)
    fake_file_st = types.SimpleNamespace(st_mode=0o100644, st_uid=1000)

    def _lstat_db(path, *args, **kwargs):
        if str(path) == att_db.name and kwargs.get("dir_fd") is not None:
            return fake_file_st
        return real_lstat(path, *args, **kwargs)

    with mock.patch.object(os, "fstat", return_value=fake_dir_st), mock.patch.object(os, "lstat", side_effect=_lstat_db):
        with pytest.raises(RuntimeError, match="owner uid 1000 untrusted"):
            ohmac._validate_dir_fd_and_entries(att_db, euid=0)

    target = tmp_path / "real.sqlite3"
    target.write_bytes(b"")
    att_db.symlink_to(target)
    with mock.patch.object(os, "fstat", return_value=fake_dir_st):
        with pytest.raises(RuntimeError, match="refusing symlink"):
            ohmac._validate_dir_fd_and_entries(att_db, euid=0)
    att_db.unlink()
    journal = Path(f"{att_db}-journal")
    journal.symlink_to(target)
    with mock.patch.object(os, "fstat", return_value=fake_dir_st):
        with pytest.raises(RuntimeError, match="refusing symlink"):
            ohmac._validate_dir_fd_and_entries(att_db, euid=0)

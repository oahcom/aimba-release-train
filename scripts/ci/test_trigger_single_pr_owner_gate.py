#!/usr/bin/env python3
"""Unit tests for single-PR immediate trigger and legacy polling disable (Issue #429)."""
from __future__ import annotations

import fcntl
import os
import subprocess
from pathlib import Path

import pytest

from scripts.ci import owner_gate_receipt_sig as sig_mod
from scripts.ci import pr_owner_gate as gate_mod
from scripts.ci import release_train_locking as lock_mod
from scripts.ci import trigger_single_pr_owner_gate as trig_mod
from scripts.ci.owner_gate_state import OwnerReviewOutcome, POLLING_ENABLED_ENV

REPO = "oahcom/AiMemoryBrainArchitecture"
SHA_1 = "1" * 40
SHA_2 = "2" * 40


def _make_pr(number: int = 4445, head_sha: str = SHA_1, *, state: str = "OPEN", is_draft: bool = False) -> dict:
    return {
        "number": number,
        "title": "feat: test single-pr trigger",
        "state": state,
        "isDraft": is_draft,
        "baseRefName": "release/2026-12-21",
        "baseRefOid": "0" * 40,
        "headRefName": "feat/test-trigger",
        "headRefOid": head_sha,
        "author": {"login": "contributor"},
        "labels": [],
    }


def test_single_pr_trigger_evaluates_and_signs_receipt(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    priv = tmp_path / "signing.key"
    pub = tmp_path / "signing.pub"
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)], check=True, capture_output=True)
    subprocess.run(["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    monkeypatch.setenv(sig_mod.SIGNING_KEY_PATH_ENV, str(priv))

    posted: list[tuple[str, int, str]] = []
    reruns: list[tuple[str, str]] = []

    res = trig_mod.trigger_single_pr_owner_gate(
        repo=REPO,
        pr_number=4445,
        head_sha=SHA_1,
        repo_root=tmp_path,
        attempt_state_path=tmp_path / "attempts.json",
        lock_dir=tmp_path / "locks",
        fetch_pr_fn=lambda r, n: _make_pr(n, SHA_1),
        get_comments_fn=lambda r, n: [],
        run_owner_review_fn=lambda repo, pr, **kw: OwnerReviewOutcome(
            status="passed", summary="Approved cleanly", verdict="APPROVE"
        ),
        post_comment_fn=lambda r, n, body: posted.append((r, n, body)),
        rerun_pr_gate_fn=lambda r, sha, **kw: (reruns.append((r, sha)) or 1),
        remove_retry_label_fn=lambda r, n: None,
    )

    assert res["status"] == "evaluated"
    assert res["deduped"] is False
    assert res["action"]["action"] == "reviewed_run1"
    assert res["action"]["status"] == "passed"
    assert len(posted) == 1
    assert len(reruns) == 1

    body = posted[0][2]
    m = gate_mod._RECEIPT_RE.search(body)
    assert m is not None
    assert m.group("sig")
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO,
        pr_number=4445,
        run=1,
        head_sha=SHA_1,
        status="passed",
        signature_hex=m.group("sig"),
        diff_fingerprint=m.group("fp"),
        public_key_pem=pub.read_text(encoding="utf-8"),
    )


def test_single_pr_trigger_dedups_when_flock_held(tmp_path: Path) -> None:
    lock_dir = tmp_path / "locks"
    lock_dir.mkdir()
    lock_path = trig_mod._lock_path_for(lock_dir, REPO, 4445, SHA_1)
    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        res = trig_mod.trigger_single_pr_owner_gate(
            repo=REPO,
            pr_number=4445,
            head_sha=SHA_1,
            lock_dir=lock_dir,
            fetch_pr_fn=lambda r, n: (_ for _ in ()).throw(AssertionError("must not fetch while locked")),
            run_owner_review_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run while locked")),
        )
        assert res["status"] == "in_progress"
        assert res["deduped"] is True
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def test_single_pr_trigger_skips_stale_head(tmp_path: Path) -> None:
    res = trig_mod.trigger_single_pr_owner_gate(
        repo=REPO,
        pr_number=4445,
        head_sha=SHA_1,
        lock_dir=tmp_path / "locks",
        fetch_pr_fn=lambda r, n: _make_pr(n, SHA_2),
        run_owner_review_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run on stale head")),
    )
    assert res["status"] == "stale_head"
    assert res["live_head_sha"] == SHA_2


def test_legacy_polling_disabled_via_env_short_circuits_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(POLLING_ENABLED_ENV, "0")
    actions = gate_mod.scan_release_prs_for_owner_gate(
        REPO,
        list_prs_fn=lambda r, b: (_ for _ in ()).throw(AssertionError("list_prs_fn must not run when polling disabled")),
    )
    assert actions == []


@pytest.mark.parametrize("pr_state", ["CLOSED", "MERGED", "", None])
def test_single_pr_trigger_fails_closed_on_non_open_or_missing_state(tmp_path: Path, pr_state: str | None) -> None:
    pr_payload = _make_pr(4445, SHA_1)
    if pr_state is None:
        pr_payload.pop("state")
    else:
        pr_payload["state"] = pr_state
    res = trig_mod.trigger_single_pr_owner_gate(
        repo=REPO,
        pr_number=4445,
        head_sha=SHA_1,
        lock_dir=tmp_path / "locks",
        fetch_pr_fn=lambda r, n: pr_payload,
        get_comments_fn=lambda r, n: (_ for _ in ()).throw(AssertionError("must not fetch comments for non-open PR")),
        run_owner_review_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run on non-open PR")),
    )
    assert res["status"] == "skipped_not_open"
    assert res["deduped"] is False


@pytest.mark.parametrize("base_ref,is_draft", [("main", False), ("release/not-a-date", False), ("release/2026-12-21", True)])
def test_single_pr_trigger_skips_ineligible_base_or_draft(tmp_path: Path, base_ref: str, is_draft: bool) -> None:
    pr_payload = _make_pr(4445, SHA_1, is_draft=is_draft)
    pr_payload["baseRefName"] = base_ref
    res = trig_mod.trigger_single_pr_owner_gate(
        repo=REPO,
        pr_number=4445,
        head_sha=SHA_1,
        lock_dir=tmp_path / "locks",
        fetch_pr_fn=lambda r, n: pr_payload,
        get_comments_fn=lambda r, n: (_ for _ in ()).throw(AssertionError("must not fetch comments for ineligible PR")),
        run_owner_review_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run on ineligible PR")),
    )
    assert res["status"] == "ineligible_pr"
    assert res["deduped"] is False


@pytest.mark.parametrize(
    "repo,pr_number,head_sha",
    [
        ("bad repo", 1, SHA_1),
        (REPO, 0, SHA_1),
        (REPO, True, SHA_1),
        (REPO, 1, "not-a-sha"),
    ],
)
def test_single_pr_trigger_rejects_invalid_inputs(tmp_path: Path, repo: str, pr_number: int, head_sha: str) -> None:
    with pytest.raises(ValueError):
        trig_mod.trigger_single_pr_owner_gate(
            repo=repo,
            pr_number=pr_number,
            head_sha=head_sha,
            lock_dir=tmp_path / "locks",
        )


def test_default_review_contract_validates_repo_root_and_eval_cmd(tmp_path: Path) -> None:
    """Do NOT mock run_owner_review_fn: ensure real default-runner args fail closed."""
    # 1. Empty eval_cmd rejected
    with pytest.raises(ValueError, match="eval_cmd"):
        trig_mod.trigger_single_pr_owner_gate(
            repo=REPO,
            pr_number=4445,
            head_sha=SHA_1,
            repo_root=tmp_path,
            eval_cmd="",
            lock_dir=tmp_path / "locks",
        )

    # 2. Non-git directory rejected
    with pytest.raises(ValueError, match="not a valid git repository"):
        trig_mod.trigger_single_pr_owner_gate(
            repo=REPO,
            pr_number=4445,
            head_sha=SHA_1,
            repo_root=tmp_path,
            eval_cmd="/usr/bin/python3 /tmp/eval.py",
            lock_dir=tmp_path / "locks",
        )

    # 3. Misdirected self-repo (_REPO_ROOT) rejected for external target repo
    with pytest.raises(ValueError, match="aimba-release-train scripts repo"):
        trig_mod.trigger_single_pr_owner_gate(
            repo=REPO,
            pr_number=4445,
            head_sha=SHA_1,
            repo_root=Path(trig_mod._REPO_ROOT),
            eval_cmd="/usr/bin/python3 /tmp/eval.py",
            lock_dir=tmp_path / "locks",
        )

    # 4. Valid target git repo + non-empty eval_cmd passes validation and reaches fetch_pr_fn
    target_repo = tmp_path / "target-amba"
    target_repo.mkdir()
    subprocess.run(["git", "init", "-q", str(target_repo)], check=True)
    res = trig_mod.trigger_single_pr_owner_gate(
        repo=REPO,
        pr_number=4445,
        head_sha=SHA_1,
        repo_root=target_repo,
        eval_cmd="/usr/bin/python3 /tmp/eval.py",
        lock_dir=tmp_path / "locks",
        fetch_pr_fn=lambda r, n: _make_pr(n, SHA_2),
    )
    assert res["status"] == "stale_head"


def test_shared_persistent_lock_coordinates_trigger_and_evaluate_pr_owner_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIMBA_STATE_DIR", str(tmp_path))
    monkeypatch.delenv(lock_mod.OWNER_GATE_LOCK_DIR_ENV, raising=False)
    monkeypatch.delenv(lock_mod.OWNER_GATE_TRIGGER_LOCK_DIR_ENV, raising=False)

    expected_dir = tmp_path / "owner-gate-locks"
    assert lock_mod.default_owner_gate_lock_dir() == expected_dir

    with lock_mod.try_acquire_owner_gate_pr_lock(REPO, 4445, SHA_1) as acquired:
        assert acquired is True
        # evaluate_pr_owner_gate (used by scan_release_prs_for_owner_gate) sees the SAME lock
        act = gate_mod.evaluate_pr_owner_gate(
            REPO,
            _make_pr(4445, SHA_1),
            comments=[],
            trusted_logins=frozenset({"oahcom"}),
            repo_root=tmp_path,
            attempt_state_path=tmp_path / "attempts.json",
            run_owner_review_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run while locked")),
        )
        assert act.action == "in_progress"

        # trigger_single_pr_owner_gate also sees the SAME lock
        res = trig_mod.trigger_single_pr_owner_gate(
            repo=REPO,
            pr_number=4445,
            head_sha=SHA_1,
            repo_root=tmp_path,
            attempt_state_path=tmp_path / "attempts.json",
            fetch_pr_fn=lambda r, n: (_ for _ in ()).throw(AssertionError("must not fetch while locked")),
            run_owner_review_fn=lambda *a, **kw: (_ for _ in ()).throw(AssertionError("must not run while locked")),
        )
        assert res["status"] == "in_progress"
        assert res["deduped"] is True

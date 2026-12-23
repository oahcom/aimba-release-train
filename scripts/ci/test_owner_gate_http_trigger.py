#!/usr/bin/env python3
"""Real OIDC, TCP wire-level HTTP hardening, concurrency dedup, and Ed25519 tests for Issue #441."""
from __future__ import annotations

import http.client
import json
import os
import sys
import socket
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from jwt.algorithms import RSAAlgorithm

from scripts.ci import owner_gate_http_trigger as trig
from scripts.ci import owner_gate_receipt_sig as sig_mod
from scripts.ci import pr_owner_gate as gate_mod
from scripts.ci.owner_gate_state import OwnerReviewOutcome


def _make_rsa_keypair() -> tuple[Any, dict[str, Any]]:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = json.loads(RSAAlgorithm.to_jwk(priv.public_key()))
    jwk["kid"] = "test-kid-1"
    jwk["use"] = "sig"
    jwk["alg"] = "RS256"
    return priv, jwk


def _mint_oidc(
    priv: Any,
    *,
    kid: str = "test-kid-1",
    aud: str = "https://so-mcp.oachom0831.xyz/v1/owner-gate/trigger",
    iss: str = trig.ISSUER,
    repo: str = "oahcom/AiMemoryBrainArchitecture",
    owner: str = "oahcom",
    job_workflow_ref: str = "oahcom/AiMemoryBrainArchitecture/.github/workflows/owner-gate-oidc-trigger.yml@refs/pull/4527/merge",
    exp_offset: int = 300,
) -> str:
    now = int(time.time())
    payload = {
        "iss": iss,
        "aud": aud,
        "iat": now,
        "nbf": now - 5,
        "exp": now + exp_offset,
        "repository": repo,
        "repository_owner": owner,
        "job_workflow_ref": job_workflow_ref,
    }
    return jwt.encode(payload, priv, algorithm="RS256", headers={"kid": kid, "typ": "JWT"})


class _LocalJWKSServer:
    def __init__(self, jwks_payload: dict[str, Any], *, redirect_to: str | None = None) -> None:
        self.jwks_payload = jwks_payload
        self.redirect_to = redirect_to
        self.fetch_count = 0
        parent = self

        class _H(BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return

            def do_GET(self) -> None:
                parent.fetch_count += 1
                if parent.redirect_to:
                    self.send_response(302)
                    self.send_header("Location", parent.redirect_to)
                    self.end_headers()
                    return
                body = json.dumps(parent.jwks_payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._httpd = HTTPServer(("127.0.0.1", 0), _H)
        self.url = f"http://127.0.0.1:{self._httpd.server_address[1]}/jwks"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_LocalJWKSServer":
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=3)


def test_oidc_dynamic_pull_request_ref_and_negative_cases() -> None:
    priv, jwk = _make_rsa_keypair()
    with _LocalJWKSServer({"keys": [jwk]}) as jwks_srv:
        cfg = trig.OwnerGateHttpTriggerConfig(jwks_url=jwks_srv.url)
        jwks = trig.JWKSCache(jwks_srv.url)

        # Valid dynamic PR ref
        tok = _mint_oidc(priv)
        claims, token_pr = trig.verify_oidc_token(tok, cfg, jwks)
        assert token_pr == 4527
        assert claims["repository"] == "oahcom/AiMemoryBrainArchitecture"

        # Static branch ref must be rejected
        bad_branch = _mint_oidc(
            priv,
            job_workflow_ref="oahcom/AiMemoryBrainArchitecture/.github/workflows/owner-gate-oidc-trigger.yml@refs/heads/main",
        )
        with pytest.raises(trig.OIDCError) as exc:
            trig.verify_oidc_token(bad_branch, cfg, jwks)
        assert exc.value.code == "OIDC_CLAIM_MISMATCH"

        # Trailing newline or dot-wildcard spoofing must be rejected
        bad_nl = _mint_oidc(
            priv,
            job_workflow_ref="oahcom/AiMemoryBrainArchitecture/.github/workflows/owner-gate-oidc-trigger.yml@refs/pull/4527/merge\n",
        )
        with pytest.raises(trig.OIDCError):
            trig.verify_oidc_token(bad_nl, cfg, jwks)

        bad_dot = _mint_oidc(
            priv,
            job_workflow_ref="oahcom/AiMemoryBrainArchitecture/.github/workflows/owner-gate-oidc-triggerXyml@refs/pull/4527/merge",
        )
        with pytest.raises(trig.OIDCError):
            trig.verify_oidc_token(bad_dot, cfg, jwks)

        # Wrong audience / expired
        with pytest.raises(trig.OIDCError):
            trig.verify_oidc_token(_mint_oidc(priv, aud="https://evil.example"), cfg, jwks)
        with pytest.raises(trig.OIDCError) as exp_exc:
            trig.verify_oidc_token(_mint_oidc(priv, exp_offset=-120), cfg, jwks)
        assert exp_exc.value.code == "OIDC_TOKEN_EXPIRED"

    # JWKS 302 redirect must be refused
    with _LocalJWKSServer({"keys": [jwk]}, redirect_to="http://127.0.0.1:1/other") as redir_srv:
        cfg = trig.OwnerGateHttpTriggerConfig(jwks_url=redir_srv.url)
        jwks = trig.JWKSCache(redir_srv.url)
        with pytest.raises(trig.OIDCError) as exc:
            trig.verify_oidc_token(_mint_oidc(priv), cfg, jwks)
        assert exc.value.code == "OIDC_JWKS_UNAVAILABLE"


def _raw_http_request(host: str, port: int, raw: bytes) -> tuple[int, bytes]:
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(raw)
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    resp = b"".join(chunks)
    header, _, body = resp.partition(b"\r\n\r\n")
    status_line = header.splitlines()[0].decode("ascii", errors="replace")
    code = int(status_line.split()[1])
    return code, body


def test_http_hardening_and_cross_pr_payload_binding() -> None:
    priv, jwk = _make_rsa_keypair()
    dispatched: list[tuple[str, int, str]] = []
    done = threading.Event()

    def _fake_dispatch(repo: str, pr_num: int, sha: str) -> dict[str, Any]:
        dispatched.append((repo, pr_num, sha))
        done.set()
        return {"status": "evaluated"}

    with _LocalJWKSServer({"keys": [jwk]}) as jwks_srv:
        cfg = trig.OwnerGateHttpTriggerConfig(host="127.0.0.1", port=0, jwks_url=jwks_srv.url)
        srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=_fake_dispatch)
        srv.start()
        try:
            host, port = srv.server_address

            # /healthz returns minimal 200 JSON
            code, body = _raw_http_request(host, port, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
            assert code == 200
            assert json.loads(body) == {"status": "ok"}

            # TRACE & CONNECT rejected with 405 JSON
            for method in (b"TRACE", b"CONNECT"):
                c, b = _raw_http_request(host, port, method + b" /v1/owner-gate/trigger HTTP/1.1\r\nHost: localhost\r\n\r\n")
                assert c == 405
                assert json.loads(b)["error"] == "METHOD_NOT_ALLOWED"

            # Transfer-Encoding rejected
            c, b = _raw_http_request(
                host,
                port,
                b"POST /v1/owner-gate/trigger HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            )
            assert c == 400
            assert json.loads(b)["error"] == "TRANSFER_ENCODING_NOT_ALLOWED"

            # Duplicate Content-Length rejected
            c, b = _raw_http_request(
                host,
                port,
                b"POST /v1/owner-gate/trigger HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            )
            assert c == 400
            assert json.loads(b)["error"] == "INVALID_CONTENT_LENGTH"

            # Overly long Content-Length header rejected
            c, b = _raw_http_request(
                host,
                port,
                b"POST /v1/owner-gate/trigger HTTP/1.1\r\nHost: localhost\r\nContent-Length: 12345678901\r\n\r\n",
            )
            assert c == 400

            # Cross-PR spoofing: JWT for PR #4527 attempting to trigger PR #9999 -> 403
            tok = _mint_oidc(priv)
            spoof_body = json.dumps({
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "pr_number": 9999,
                "head_sha": "a" * 40,
            }).encode("utf-8")
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request(
                "POST",
                "/v1/owner-gate/trigger",
                body=spoof_body,
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(spoof_body)),
                },
            )
            resp = conn.getresponse()
            assert resp.status == 403
            assert json.loads(resp.read())["error"] == "OIDC_PAYLOAD_MISMATCH"
            conn.close()

            # Valid matching payload -> 202 and background dispatch runs
            ok_body = json.dumps({
                "repo": "oahcom/AiMemoryBrainArchitecture",
                "pr_number": 4527,
                "head_sha": "a" * 40,
            }).encode("utf-8")
            conn = http.client.HTTPConnection(host, port, timeout=5)
            conn.request(
                "POST",
                "/v1/owner-gate/trigger",
                body=ok_body,
                headers={
                    "Authorization": f"Bearer {tok}",
                    "Content-Type": "application/json",
                    "Content-Length": str(len(ok_body)),
                },
            )
            resp = conn.getresponse()
            assert resp.status == 202
            assert json.loads(resp.read())["status"] == "accepted"
            conn.close()
            assert done.wait(timeout=3.0)
            assert dispatched == [("oahcom/AiMemoryBrainArchitecture", 4527, "a" * 40)]
        finally:
            srv.stop()


def test_real_concurrency_dedup_between_polling_and_http_push_with_ed25519_receipt(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    # Real Ed25519 signing key + real bare git mirror + real concurrent barrier
    ed_priv = ed25519.Ed25519PrivateKey.generate()
    priv_pem = ed_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = ed_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    key_file = tmp_path / "signing.key"
    key_file.write_bytes(priv_pem)
    monkeypatch.setenv(sig_mod.SIGNING_KEY_PATH_ENV, str(key_file))
    monkeypatch.setenv(sig_mod.REQUIRE_SIGNING_ENV, "1")

    bare_repo = tmp_path / "mirror.git"
    subprocess.run(["git", "init", "--bare", str(bare_repo)], check=True, capture_output=True)

    head_sha = "c" * 40
    pr_obj = {
        "number": 4527,
        "title": "test pr",
        "url": "https://github.com/oahcom/AiMemoryBrainArchitecture/pull/4527",
        "state": "OPEN",
        "isDraft": False,
        "baseRefName": "release/2026-12-22",
        "baseRefOid": "d" * 40,
        "headRefName": "fix/test",
        "headRefOid": head_sha,
        "isCrossRepository": False,
        "author": {"login": "oahcom"},
        "labels": [],
        "mergeable": "MERGEABLE",
        "mergeStateStatus": "CLEAN",
    }

    review_calls = 0
    review_entered = threading.Event()
    release_review = threading.Event()
    posted_comments: list[str] = []

    def _slow_review(repo: str, pr: Any, *, eval_cmd: str = "", repo_root: Path = bare_repo, **kwargs: Any) -> OwnerReviewOutcome:
        nonlocal review_calls
        assert eval_cmd == "/bin/true"
        assert repo_root == bare_repo
        review_calls += 1
        review_entered.set()
        release_review.wait(timeout=5.0)
        return OwnerReviewOutcome(status="passed", summary="ok")

    def _post_comment(repo: str, pr_num: int, body: str) -> None:
        posted_comments.append(body)

    attempt_state = tmp_path / "attempts.json"
    poll_results: list[Any] = []

    def _run_poll() -> None:
        acts = gate_mod.scan_release_prs_for_owner_gate(
            "oahcom/AiMemoryBrainArchitecture",
            active_release_branch="release/2026-12-22",
            eval_cmd="/bin/true",
            repo_root=bare_repo,
            attempt_state_path=attempt_state,
            trusted_logins=["oahcom"],
            list_prs_fn=lambda r, b: [pr_obj],
            get_comments_fn=lambda r, n: [],
            run_owner_review_fn=_slow_review,
            post_comment_fn=_post_comment,
            rerun_pr_gate_fn=lambda *a, **kw: 0,
            remove_retry_label_fn=lambda *a, **kw: None,
            auto_squash_merge=False,
        )
        poll_results.extend(acts)

    t = threading.Thread(target=_run_poll)
    t.start()
    assert review_entered.wait(timeout=3.0)

    # While polling is actively evaluating PR #4527, HTTP push arrives -> must deduplicate cleanly
    push_res = trig.dispatch_single_pr_owner_gate(
        repo="oahcom/AiMemoryBrainArchitecture",
        pr_number=4527,
        head_sha=head_sha,
        repo_root=bare_repo,
        eval_cmd="/bin/true",
        attempt_state_path=attempt_state,
        trusted_logins=["oahcom"],
        fetch_pr_fn=lambda r, n: pr_obj,
        get_comments_fn=lambda r, n: [],
        run_owner_review_fn=_slow_review,
        post_comment_fn=_post_comment,
        rerun_pr_gate_fn=lambda *a, **kw: 0,
        remove_retry_label_fn=lambda *a, **kw: None,
    )
    assert push_res["status"] == "in_progress"
    assert push_res["deduped"] is True

    release_review.set()
    t.join(timeout=5.0)

    assert review_calls == 1
    assert len(posted_comments) == 1
    assert "sig=" in posted_comments[0]
    import re
    m = re.search(r"sig=([0-9a-f]{128})", posted_comments[0])
    assert m is not None
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo="oahcom/AiMemoryBrainArchitecture",
        pr_number=4527,
        run=1,
        head_sha=head_sha,
        status="passed",
        diff_fingerprint=None,
        signature_hex=m.group(1),
        public_key_pem=pub_pem,
    )
    # Lock must be released cleanly after completion
    assert not gate_mod.is_owner_gate_inflight("oahcom/AiMemoryBrainArchitecture", 4527, head_sha)


def test_cross_process_inflight_flock_dedupes_parent_and_child(tmp_path: Path) -> None:
    import subprocess, sys
    from scripts.ci import pr_owner_gate as pog

    state_path = tmp_path / "owner_gate_attempts.json"
    repo = "oahcom/AiMemoryBrainArchitecture"
    sha = "d" * 40
    key = pog._owner_gate_inflight_key(repo, 999, sha)
    lock_path = pog._owner_gate_inflight_lock_path(key, state_path)
    lock_path.parent.mkdir(parents=True, exist_ok=True)

    holder = subprocess.Popen(
        [
            sys.executable,
            "-c",
            (
                "import fcntl, sys, time; "
                "f = open(sys.argv[1], 'a+'); "
                "fcntl.flock(f.fileno(), fcntl.LOCK_EX); "
                "print('LOCKED', flush=True); "
                "time.sleep(10)"
            ),
            str(lock_path),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None
        assert holder.stdout.readline().strip() == "LOCKED"
        assert pog.is_owner_gate_inflight(repo, 999, sha, attempt_state_path=state_path) is True
        action = pog.evaluate_pr_owner_gate(
            repo,
            {"number": 999, "headRefOid": sha, "baseRefName": "release/2026-12-22"},
            comments=[],
            trusted_logins=frozenset({"oahcom"}),
            attempt_state_path=state_path,
        )
        assert action.action == "in_progress_deduped"
    finally:
        holder.terminate()
        holder.wait(timeout=5)
    assert pog.is_owner_gate_inflight(repo, 999, sha, attempt_state_path=state_path) is False


def test_inflight_flock_fails_closed_on_oserror(tmp_path: Path) -> None:
    from scripts.ci import pr_owner_gate as pog

    # Create a regular file where 'inflight' directory would be created -> OSError must fail closed (False)
    blocker = tmp_path / "inflight"
    blocker.write_text("not-a-dir", encoding="utf-8")
    state_path = tmp_path / "owner_gate_attempts.json"
    assert pog._try_acquire_owner_gate_inflight("oahcom/AiMemoryBrainArchitecture", 4527, "e" * 40, state_path) is False


def test_from_env_rejects_unpinned_jwks_url_and_receipt_re_accepts_rejected() -> None:
    from scripts.ci._release_train_diff_fingerprint import RECEIPT_RE

    with pytest.raises(ValueError, match="pinned"):
        trig.OwnerGateHttpTriggerConfig.from_env({"AIMBA_OWNER_GATE_OIDC_JWKS_URL": "https://evil.example/jwks"})
    for st in ("rejected", "owner_reject", "owner_rejected"):
        line = f"<!-- aimba-owner-gate: run=1/2 head={'a'*40} status={st} sig={'b'*128} -->"
        m = RECEIPT_RE.search(line)
        assert m is not None and m.group("status") == st and m.group("sig") == "b" * 128


def test_inflight_flock_gc_reaps_stale_unlocked_and_preserves_live_locked(tmp_path: Path) -> None:
    """P2-1 #1: cleanup_stale_inflight_locks unlinks only stale unlocked locks and never touches held or fresh locks."""
    attempt_state = tmp_path / "attempts.json"
    inflight_dir = tmp_path / "inflight"
    inflight_dir.mkdir(parents=True, exist_ok=True)

    stale_lock = inflight_dir / "stale.lock"
    fresh_lock = inflight_dir / "fresh.lock"
    stale_lock.write_text("", encoding="utf-8")
    fresh_lock.write_text("", encoding="utf-8")
    old_ts = time.time() - 100000.0
    os.utime(stale_lock, (old_ts, old_ts))

    # Hold a real cross-process flock on a stale-mtime lock file
    live_lock = inflight_dir / "live.lock"
    live_lock.write_text("", encoding="utf-8")
    os.utime(live_lock, (old_ts, old_ts))
    holder = subprocess.Popen(
        [
            sys.executable, "-c",
            "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_RDWR); "
            "fcntl.flock(fd, fcntl.LOCK_EX); print('LOCKED', flush=True); time.sleep(30)",
            str(live_lock),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == "LOCKED"
        removed = gate_mod.cleanup_stale_inflight_locks(
            attempt_state, max_age_seconds=86400.0, min_interval_seconds=0.0,
        )
        assert removed == 1
        assert not stale_lock.exists()
        assert fresh_lock.exists()
        assert live_lock.exists()

        # Verify throttling skips immediate second run when min_interval_seconds > 0
        stale2 = inflight_dir / "stale2.lock"
        stale2.write_text("", encoding="utf-8")
        os.utime(stale2, (old_ts, old_ts))
        assert gate_mod.cleanup_stale_inflight_locks(
            attempt_state, max_age_seconds=86400.0, min_interval_seconds=600.0,
        ) == 0
        assert stale2.exists()
    finally:
        holder.terminate()
        holder.wait(timeout=5)


def test_http_trigger_stop_drains_full_queue_with_shared_deadline(tmp_path: Path) -> None:
    """P2-1 #2: stop() drains unstarted queued items and enforces a single shared monotonic deadline across workers."""
    entered = threading.Event()
    release = threading.Event()

    def _slow_dispatch(repo: str, pr_num: int, sha: str) -> dict[str, Any]:
        entered.set()
        release.wait(timeout=5.0)
        return {"status": "evaluated"}

    cfg = trig.OwnerGateHttpTriggerConfig(
        host="127.0.0.1", port=0, max_workers=2, max_queue_size=2,
        attempt_state_path=tmp_path / "attempts.json",
    )
    srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=_slow_dispatch)
    srv.start()
    try:
        for i in range(4):
            srv.enqueue("oahcom/AiMemoryBrainArchitecture", 100 + i, f"{i:040x}")
        assert entered.wait(timeout=2.0)
        t0 = time.monotonic()
        srv.stop(timeout_seconds=0.35, deadline_monotonic=t0 + 0.35)
        elapsed = time.monotonic() - t0
        # Shared deadline must NOT multiply by worker count (2 * 0.35 = 0.70s+)
        assert elapsed < 0.65, f"stop() took {elapsed:.2f}s (expected shared deadline ~0.35s)"
    finally:
        release.set()


def test_http_trigger_server_uses_injected_attempt_state_path_for_dedup(tmp_path: Path) -> None:
    """P2-1 #3: enqueue() dedup checks the server's injected attempt_state_path rather than global default."""
    custom_state = tmp_path / "isolated" / "attempts.json"
    repo = "oahcom/AiMemoryBrainArchitecture"
    sha = "a" * 40
    assert gate_mod._try_acquire_owner_gate_inflight(repo, 999, sha, attempt_state_path=custom_state)
    try:
        # Hold flock in a child process to test cross-process path matching too (release in-process fd first)
        pass
    finally:
        gate_mod._release_owner_gate_inflight(repo, 999, sha)

    lock_path = gate_mod._owner_gate_inflight_lock_path((repo.lower(), 999, sha), custom_state)
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    holder = subprocess.Popen(
        [
            sys.executable, "-c",
            "import fcntl, os, sys, time; fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o600); "
            "fcntl.flock(fd, fcntl.LOCK_EX); print('LOCKED', flush=True); time.sleep(30)",
            str(lock_path),
        ],
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == "LOCKED"
        cfg = trig.OwnerGateHttpTriggerConfig(host="127.0.0.1", port=0, attempt_state_path=custom_state)
        srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=lambda *a: {"status": "evaluated"})
        code, body = srv.enqueue(repo, 999, sha)
        assert code == 202
        assert body["status"] == "in_progress"
        assert body["deduped"] is True
    finally:
        holder.terminate()
        holder.wait(timeout=5)


def test_dispatch_single_pr_rejects_future_and_non_active_release_branches_and_forwards_deadline(tmp_path: Path) -> None:
    """P2-1 #4: dispatch_single_pr_owner_gate enforces active_release_branch, blocks future release/*, and forwards shutdown_deadline_fn."""
    head_sha = "b" * 40
    base_pr = {
        "number": 5001, "title": "test", "state": "OPEN", "isDraft": False,
        "baseRefName": "release/2026-12-23", "baseRefOid": "1" * 40,
        "headRefName": "feat/x", "headRefOid": head_sha,
        "isCrossRepository": False, "author": {"login": "oahcom"}, "labels": [],
    }
    # 1) active_release_branch=None must still reject future release/2026-12-23 when today is 2026-12-22
    res_future = trig.dispatch_single_pr_owner_gate(
        repo="oahcom/AiMemoryBrainArchitecture", pr_number=5001, head_sha=head_sha,
        repo_root=tmp_path, eval_cmd="/bin/true", attempt_state_path=tmp_path / "a.json",
        trusted_logins=["oahcom"], active_release_branch=None,
        current_cst_date_fn=lambda: "2026-12-22",
        fetch_pr_fn=lambda r, n: base_pr,
    )
    assert res_future["status"] == "ineligible_pr"

    # 2) active_release_branch="release/2026-12-22" rejects PR targeting release/2026-12-21
    pr_old = dict(base_pr, baseRefName="release/2026-12-21")
    res_old = trig.dispatch_single_pr_owner_gate(
        repo="oahcom/AiMemoryBrainArchitecture", pr_number=5001, head_sha=head_sha,
        repo_root=tmp_path, eval_cmd="/bin/true", attempt_state_path=tmp_path / "a.json",
        trusted_logins=["oahcom"], active_release_branch="release/2026-12-22",
        fetch_pr_fn=lambda r, n: pr_old,
    )
    assert res_old["status"] == "ineligible_pr"

    # 3) Matching active_release_branch forwards shutdown_deadline_fn & abort_grace_seconds to evaluate_pr_owner_gate
    seen_kw: dict[str, Any] = {}
    pr_ok = dict(base_pr, baseRefName="release/2026-12-22")

    def _capture_review(repo: str, pr: Any, **kw: Any) -> OwnerReviewOutcome:
        seen_kw.update(kw)
        return OwnerReviewOutcome(status="passed", summary="ok")

    dl_fn = lambda: 12345.0
    res_ok = trig.dispatch_single_pr_owner_gate(
        repo="oahcom/AiMemoryBrainArchitecture", pr_number=5001, head_sha=head_sha,
        repo_root=tmp_path, eval_cmd="/bin/true", attempt_state_path=tmp_path / "a.json",
        trusted_logins=["oahcom"], active_release_branch="release/2026-12-22",
        shutdown_deadline_fn=dl_fn, abort_grace_seconds=12.5,
        fetch_pr_fn=lambda r, n: pr_ok,
        get_comments_fn=lambda r, n: [],
        run_owner_review_fn=_capture_review,
        post_comment_fn=lambda *a: None,
        rerun_pr_gate_fn=lambda *a, **kw: 0,
        remove_retry_label_fn=lambda *a: None,
    )
    assert res_ok["status"] == "evaluated"
    assert seen_kw.get("shutdown_deadline_fn") is dl_fn
    assert seen_kw.get("abort_grace_seconds") == 12.5


def test_healthz_reports_degraded_after_background_dispatch_failure(tmp_path: Path) -> None:
    """/healthz starts as {"status": "ok"} and surfaces background worker exceptions & unexpected_error actions."""
    done = threading.Event()
    calls = {"n": 0}

    from dataclasses import asdict
    from scripts.ci.owner_gate_state import _make_transient_rollback_action, _make_unexpected_error_action

    def _failing_dispatch(repo: str, pr_number: int, head_sha: str) -> dict[str, Any]:
        calls["n"] += 1
        try:
            if calls["n"] == 1:
                raise NameError("name 'strip_markdown_non_prose' is not defined")
            if calls["n"] == 2:
                act = _make_unexpected_error_action(pr_number, head_sha, RuntimeError("boom"))
                return {"status": "evaluated", "action": asdict(act)}
            if calls["n"] == 3:
                act = _make_transient_rollback_action(pr_number, head_sha, TimeoutError("transient"))
                return {"status": "evaluated", "action": asdict(act)}
            return {"status": "evaluated", "action": {"action": "approve"}}
        finally:
            if calls["n"] >= 2:
                done.set()

    cfg = trig.OwnerGateHttpTriggerConfig(
        host="127.0.0.1",
        port=0,
        audience="aimba-owner-gate-trigger",
        allowed_repository="oahcom/AiMemoryBrainArchitecture",
        attempt_state_path=tmp_path / "attempts.json",
    )
    srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=_failing_dispatch)
    srv.start()
    try:
        host, port = srv.server_address
        import urllib.request
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=3.0) as resp0:
            assert resp0.status == 200
            assert json.loads(resp0.read().decode("utf-8")) == {"status": "ok"}

        code1, _ = srv.enqueue("oahcom/AiMemoryBrainArchitecture", 4536, "a" * 40)
        assert code1 == 202
        srv._queue.join()
        code2, _ = srv.enqueue("oahcom/AiMemoryBrainArchitecture", 4537, "b" * 40)
        assert code2 == 202
        assert done.wait(timeout=5.0), "worker did not finish dispatches"
        srv._queue.join()

        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=3.0) as resp1:
            assert resp1.status == 200
            snap = json.loads(resp1.read().decode("utf-8"))
        assert snap["status"] == "degraded"
        assert snap["dispatch_failures"] == 2
        assert snap["consecutive_dispatch_failures"] == 2
        assert snap["last_dispatch_error"]["pr_number"] == 4537
        assert snap["last_dispatch_error"]["error_type"] != ""

        # Transient rollback must NOT prematurely clear degraded status
        code3, _ = srv.enqueue("oahcom/AiMemoryBrainArchitecture", 4538, "c" * 40)
        assert code3 == 202
        srv._queue.join()
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=3.0) as resp_t:
            assert resp_t.status == 200
            assert json.loads(resp_t.read().decode("utf-8"))["status"] == "degraded"

        # A subsequent healthy dispatch recovers /healthz back to ok
        code4, _ = srv.enqueue("oahcom/AiMemoryBrainArchitecture", 4539, "d" * 40)
        assert code4 == 202
        srv._queue.join()
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=3.0) as resp2:
            assert resp2.status == 200
            assert json.loads(resp2.read().decode("utf-8")) == {"status": "ok"}
    finally:
        srv.stop(timeout_seconds=3.0)


def test_healthz_degrades_end_to_end_on_real_evaluate_pr_owner_gate_name_error(tmp_path: Path) -> None:
    """Real evaluate_pr_owner_gate raising NameError rolls back attempt AND immediately degrades /healthz."""
    from dataclasses import asdict
    from scripts.ci.pr_owner_gate import evaluate_pr_owner_gate

    attempt_path = tmp_path / "attempts.json"
    done = threading.Event()

    def _real_dispatch(repo: str, pr_number: int, head_sha: str) -> dict[str, Any]:
        try:
            pr = {"number": pr_number, "headRefOid": head_sha, "baseRefName": "main", "state": "OPEN"}
            act = evaluate_pr_owner_gate(
                repo,
                pr,
                comments=[],
                eval_cmd="true",
                repo_root=tmp_path,
                attempt_state_path=attempt_path,
                trusted_logins=frozenset({"oahcom0831"}),
                run_owner_review_fn=lambda *a, **kw: (_ for _ in ()).throw(NameError("name 'missing_sym' is not defined")),
                post_comment_fn=lambda *a, **kw: None,
                rerun_pr_gate_fn=lambda *a, **kw: 0,
            )
            return {"status": "evaluated", "action": asdict(act)}
        finally:
            done.set()

    cfg = trig.OwnerGateHttpTriggerConfig(
        host="127.0.0.1",
        port=0,
        audience="aimba-owner-gate-trigger",
        allowed_repository="oahcom/AiMemoryBrainArchitecture",
        attempt_state_path=attempt_path,
    )
    srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=_real_dispatch)
    srv.start()
    try:
        host, port = srv.server_address
        import urllib.request
        code, _ = srv.enqueue("oahcom/AiMemoryBrainArchitecture", 4540, "e" * 40)
        assert code == 202
        assert done.wait(timeout=5.0)
        srv._queue.join()
        with urllib.request.urlopen(f"http://{host}:{port}/healthz", timeout=3.0) as resp:
            snap = json.loads(resp.read().decode("utf-8"))
        assert snap["status"] == "degraded"
        assert snap["dispatch_failures"] == 1
        assert snap["last_dispatch_error"]["pr_number"] == 4540
        state = json.loads(attempt_path.read_text(encoding="utf-8"))
        assert state.get("attempts", {}) == {}
    finally:
        srv.stop(timeout_seconds=3.0)


def test_http_trigger_head_has_no_body_and_405_has_allow_and_malformed_returns_http11(tmp_path):
    import socket

    cfg = trig.OwnerGateHttpTriggerConfig(
        host="127.0.0.1",
        port=0,
        audience="aimba-owner-gate-trigger",
        allowed_repository="oahcom/AiMemoryBrainArchitecture",
        attempt_state_path=tmp_path / "attempts.json",
    )
    srv = trig.OwnerGateHttpTriggerServer(cfg, dispatch_fn=lambda r, p, s: {"status": "evaluated"})
    srv.start()
    try:
        host, port = srv.server_address

        def raw_exchange(raw: bytes) -> bytes:
            with socket.create_connection((host, port), timeout=3.0) as s:
                s.sendall(raw)
                s.shutdown(socket.SHUT_WR)
                chunks = []
                while True:
                    c = s.recv(4096)
                    if not c:
                        break
                    chunks.append(c)
                return b"".join(chunks)

        # 1. HEAD /healthz -> 405 with Allow: GET and ZERO body bytes (RFC 9110 §9.3.2 & §15.5.6)
        resp_head = raw_exchange(f"HEAD /healthz HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
        head_hdrs, _, head_body = resp_head.partition(b"\r\n\r\n")
        assert head_hdrs.startswith(b"HTTP/1.1 405 "), resp_head
        assert b"\r\nAllow: GET" in head_hdrs, resp_head
        assert head_body == b"", f"HEAD must not send body: {head_body!r}"

        # 2. PUT /v1/owner-gate/trigger -> 405 with Allow: POST
        resp_put = raw_exchange(f"PUT /v1/owner-gate/trigger HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n".encode())
        put_hdrs, _, _ = resp_put.partition(b"\r\n\r\n")
        assert put_hdrs.startswith(b"HTTP/1.1 405 "), resp_put
        assert b"\r\nAllow: POST" in put_hdrs, resp_put

        # 3. Malformed request line -> valid HTTP/1.1 400 status line + headers + JSON body
        resp_bad = raw_exchange(b"NOT_HTTP_AT_ALL\r\n\r\n")
        bad_hdrs, sep, bad_body = resp_bad.partition(b"\r\n\r\n")
        assert sep == b"\r\n\r\n" and bad_hdrs.startswith(b"HTTP/1.1 400 "), resp_bad
        assert b"Content-Type: application/json" in bad_hdrs, resp_bad
        assert b'"error"' in bad_body, resp_bad

        # 4. Invalid HTTP version -> valid HTTP/1.1 status line + headers + JSON body
        resp_ver = raw_exchange(f"GET /healthz HTTP/9.9\r\nHost: {host}:{port}\r\n\r\n".encode())
        ver_hdrs, sep2, ver_body = resp_ver.partition(b"\r\n\r\n")
        assert sep2 == b"\r\n\r\n" and ver_hdrs.startswith(b"HTTP/1.1 "), resp_ver
        assert b'"error"' in ver_body, resp_ver
    finally:
        srv.stop(timeout_seconds=3.0)

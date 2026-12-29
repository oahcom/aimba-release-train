#!/usr/bin/env python3
"""Ed25519 cryptographic signing and verification for AIMBA Owner Gate receipts.

Private keys live exclusively on vm-43-ubuntu under root/service-isolated paths
(configured via AIMBA_OWNER_GATE_SIGNING_KEY_PATH). Public keys are non-secret
and verified in GitHub Actions CI without shared secrets.
"""
from __future__ import annotations

import base64
import hmac
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Mapping

SIGNING_KEY_PATH_ENV = "AIMBA_OWNER_GATE_SIGNING_KEY_PATH"
SIGNING_PUBKEY_ENV = "AIMBA_OWNER_GATE_SIGNING_PUBKEY"
SIGNING_PUBKEY_PATH_ENV = "AIMBA_OWNER_GATE_SIGNING_PUBKEY_PATH"
REQUIRE_SIGNING_ENV = "AIMBA_OWNER_GATE_REQUIRE_SIGNING"
_MAX_PUBKEY_FILE_BYTES = 8192

_REPO_RE = re.compile(r"^[a-z0-9_.-]+/[a-z0-9_.-]+$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_FP_RE = re.compile(r"^[0-9a-f]{16,64}$")
_RECEIPT_DOMAIN = "aimba-owner-gate-receipt-v1"
_TRUTHY = frozenset({"1", "true", "yes", "on"})

__all__ = [
    "REQUIRE_SIGNING_ENV",
    "SIGNING_KEY_PATH_ENV",
    "SIGNING_PUBKEY_ENV",
    "SIGNING_PUBKEY_PATH_ENV",
    "canonical_owner_gate_receipt_payload",
    "maybe_sign_owner_gate_receipt",
    "normalize_public_key_pem",
    "sign_owner_gate_receipt",
    "verify_owner_gate_receipt_signature",
]


def _is_truthy(val: str | None) -> bool:
    return (val or "").strip().lower() in _TRUTHY


def canonical_owner_gate_receipt_payload(
    *,
    repo: str,
    pr_number: int,
    run: int,
    head_sha: str,
    status: str,
    diff_fingerprint: str | None = None,
) -> bytes:
    """Build deterministic canonical UTF-8 payload bound to repo, PR, run, head, status, and fp."""
    norm_repo = str(repo or "").strip().lower()
    if not _REPO_RE.fullmatch(norm_repo):
        raise ValueError(f"Invalid repo for receipt signing: {repo!r}")
    if isinstance(pr_number, bool) or not isinstance(pr_number, int) or pr_number <= 0:
        raise ValueError(f"Invalid pr_number for receipt signing: {pr_number!r}")
    if isinstance(run, bool) or not isinstance(run, int) or run not in (1, 2):
        raise ValueError(f"Invalid run for receipt signing: {run!r}")
    norm_head = str(head_sha or "").strip().lower()
    if not _HEX40_RE.fullmatch(norm_head):
        raise ValueError(f"Invalid head_sha for receipt signing: {head_sha!r}")
    norm_status = str(status or "").strip().lower()
    if not norm_status or any(c.isspace() for c in norm_status):
        raise ValueError(f"Invalid status for receipt signing: {status!r}")
    norm_fp = ""
    if diff_fingerprint is not None and str(diff_fingerprint).strip():
        cand = str(diff_fingerprint).strip().lower()
        if not _FP_RE.fullmatch(cand):
            raise ValueError(f"Invalid diff_fingerprint for receipt signing: {diff_fingerprint!r}")
        norm_fp = cand
    lines = (
        _RECEIPT_DOMAIN,
        f"repo={norm_repo}",
        f"pr={pr_number}",
        f"run={run}/2",
        f"head={norm_head}",
        f"status={norm_status}",
        f"fp={norm_fp}",
    )
    return "\n".join(lines).encode("utf-8")


def _sign_ed25519_bytes(payload: bytes, private_key_pem: bytes) -> bytes:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        key = load_pem_private_key(private_key_pem, password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("Signing key is not an Ed25519 private key")
        return key.sign(payload)
    except ImportError:
        pass

    with tempfile.TemporaryDirectory(prefix="aimba_sign_") as tmp:
        key_file = Path(tmp) / "key.pem"
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        key_file.write_bytes(private_key_pem)
        os.chmod(key_file, 0o600)
        msg_file.write_bytes(payload)
        try:
            proc = subprocess.run(
                [
                    "openssl", "pkeyutl", "-sign",
                    "-inkey", str(key_file),
                    "-rawin", "-in", str(msg_file),
                    "-out", str(sig_file),
                ],
                capture_output=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"openssl Ed25519 signing failed: {exc}") from exc
        if proc.returncode != 0 or not sig_file.is_file():
            err = (proc.stderr or b"").decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"openssl Ed25519 signing failed: {err}")
        sig = sig_file.read_bytes()
        if len(sig) != 64:
            raise RuntimeError(f"Unexpected Ed25519 signature length: {len(sig)}")
        return sig


def normalize_public_key_pem(raw_pubkey: str) -> bytes:
    """Accept PEM text or base64-encoded PEM text and return PEM bytes."""
    cleaned = (raw_pubkey or "").strip()
    if not cleaned:
        raise ValueError("Empty Ed25519 public key")
    if "BEGIN PUBLIC KEY" in cleaned:
        return (cleaned + "\n").encode("utf-8")
    try:
        decoded = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("Invalid Ed25519 public key format") from exc
    if b"BEGIN PUBLIC KEY" in decoded:
        return decoded
    raise ValueError("Unsupported Ed25519 public key encoding (expected PEM or base64 PEM)")


def _verify_ed25519_bytes(payload: bytes, sig_bytes: bytes, public_key_pem: bytes) -> bool:
    if len(sig_bytes) != 64:
        return False
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        key = load_pem_public_key(public_key_pem)
        if not isinstance(key, Ed25519PublicKey):
            return False
        try:
            key.verify(sig_bytes, payload)
            return True
        except InvalidSignature:
            return False
    except ImportError:
        pass
    except Exception:
        return False

    with tempfile.TemporaryDirectory(prefix="aimba_verify_") as tmp:
        pub_file = Path(tmp) / "pub.pem"
        msg_file = Path(tmp) / "msg.bin"
        sig_file = Path(tmp) / "sig.bin"
        pub_file.write_bytes(public_key_pem)
        msg_file.write_bytes(payload)
        sig_file.write_bytes(sig_bytes)
        try:
            proc = subprocess.run(
                [
                    "openssl", "pkeyutl", "-verify",
                    "-pubin", "-inkey", str(pub_file),
                    "-rawin", "-in", str(msg_file),
                    "-sigfile", str(sig_file),
                ],
                capture_output=True,
                timeout=10,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            return False
        return proc.returncode == 0


def sign_owner_gate_receipt(
    *,
    repo: str,
    pr_number: int,
    run: int,
    head_sha: str,
    status: str,
    diff_fingerprint: str | None = None,
    private_key_path: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Sign an owner-gate receipt with Ed25519 when a signing key is configured.

    Returns 128-char lowercase hex signature, or None when signing is not configured
    and AIMBA_OWNER_GATE_REQUIRE_SIGNING is not enabled.
    Fails closed (raises RuntimeError) when signing is required or key path is set but unreadable/invalid.
    """
    eff_env = os.environ if env is None else env
    require_sig = _is_truthy(eff_env.get(REQUIRE_SIGNING_ENV))
    raw_path = str(private_key_path if private_key_path is not None else eff_env.get(SIGNING_KEY_PATH_ENV, "")).strip()
    if not raw_path:
        if require_sig:
            raise RuntimeError(
                f"{REQUIRE_SIGNING_ENV}=1 requires {SIGNING_KEY_PATH_ENV} to be set"
            )
        return None
    key_path = Path(raw_path)
    try:
        pem_bytes = key_path.read_bytes()
    except OSError as exc:
        raise RuntimeError(f"Cannot read Owner Gate signing key {key_path}: {exc}") from exc
    payload = canonical_owner_gate_receipt_payload(
        repo=repo,
        pr_number=pr_number,
        run=run,
        head_sha=head_sha,
        status=status,
        diff_fingerprint=diff_fingerprint,
    )
    sig_bytes = _sign_ed25519_bytes(payload, pem_bytes)
    return sig_bytes.hex()


def maybe_sign_owner_gate_receipt(
    *,
    repo: str,
    pr_number: int,
    run: int,
    head_sha: str,
    status: str,
    diff_fingerprint: str | None = None,
    private_key_path: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Public shared signing helper for pr_owner_gate and _pr_preflight_stamp.

    Returns a 128-char lowercase hex Ed25519 signature when a key is configured,
    returns None when signing is unconfigured and optional, and raises RuntimeError
    fail-closed when AIMBA_OWNER_GATE_REQUIRE_SIGNING=1 is set without a readable key.
    """
    return sign_owner_gate_receipt(
        repo=repo,
        pr_number=pr_number,
        run=run,
        head_sha=head_sha,
        status=status,
        diff_fingerprint=diff_fingerprint,
        private_key_path=private_key_path,
        env=env,
    )


def _read_pubkey_pem_file(raw_path: str) -> bytes:
    cleaned = (raw_path or "").strip()
    if not cleaned or "\x00" in cleaned or not os.path.isabs(cleaned):
        raise ValueError("Invalid signing public key path")
    p = Path(cleaned)
    if ".." in p.parts:
        raise ValueError("Path traversal rejected in signing public key path")
    cur = p.parent
    while True:
        if stat.S_ISLNK(os.lstat(cur).st_mode):
            raise ValueError("Symlink ancestor rejected in signing public key path")
        if cur.parent == cur:
            break
        cur = cur.parent
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(p), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _MAX_PUBKEY_FILE_BYTES:
            raise ValueError("Signing public key file must be a bounded regular file")
        raw = os.read(fd, _MAX_PUBKEY_FILE_BYTES + 1)
    finally:
        os.close(fd)
    if not raw or len(raw) > _MAX_PUBKEY_FILE_BYTES:
        raise ValueError("Signing public key file size out of bounds")
    return normalize_public_key_pem(raw.decode("utf-8", errors="strict"))


def _resolve_pubkey_pem_from_env(eff_env: Mapping[str, str]) -> bytes | None:
    raw_pub = (eff_env.get(SIGNING_PUBKEY_ENV) or "").strip()
    raw_path = (eff_env.get(SIGNING_PUBKEY_PATH_ENV) or "").strip()
    if not raw_pub and not raw_path:
        return None
    from_env = normalize_public_key_pem(raw_pub) if raw_pub else None
    from_path = _read_pubkey_pem_file(raw_path) if raw_path else None
    if from_env is not None and from_path is not None and not hmac.compare_digest(from_env, from_path):
        raise ValueError("Conflicting signing public key between env value and file path")
    return from_env if from_env is not None else from_path


def verify_owner_gate_receipt_signature(
    *,
    repo: str,
    pr_number: int,
    run: int,
    head_sha: str,
    status: str,
    signature_hex: str | None,
    diff_fingerprint: str | None = None,
    public_key_pem: str | bytes | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Verify a 128-hex Ed25519 signature over the canonical owner-gate receipt payload."""
    sig_clean = str(signature_hex or "").strip().lower()
    if not _HEX128_RE.fullmatch(sig_clean):
        return False
    if public_key_pem is None:
        eff_env = os.environ if env is None else env
        try:
            pub_bytes = _resolve_pubkey_pem_from_env(eff_env)
        except (OSError, UnicodeError, ValueError):
            return False
        if pub_bytes is None:
            return False
    elif isinstance(public_key_pem, bytes):
        pub_bytes = public_key_pem
    else:
        try:
            pub_bytes = normalize_public_key_pem(public_key_pem)
        except ValueError:
            return False
    try:
        payload = canonical_owner_gate_receipt_payload(
            repo=repo,
            pr_number=pr_number,
            run=run,
            head_sha=head_sha,
            status=status,
            diff_fingerprint=diff_fingerprint,
        )
    except ValueError:
        return False
    return _verify_ed25519_bytes(payload, bytes.fromhex(sig_clean), pub_bytes)


if __name__ == "__main__":
    sys.exit(0)

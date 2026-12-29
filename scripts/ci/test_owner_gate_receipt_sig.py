#!/usr/bin/env python3
"""Unit tests for Ed25519 Owner Gate receipt signing and verification (Issue #429)."""
from __future__ import annotations

import base64
import subprocess
import tempfile
from pathlib import Path

import pytest

from scripts.ci import _release_train_diff_fingerprint as fp_mod
from scripts.ci import owner_gate_receipt_sig as sig_mod

REPO = "oahcom/AiMemoryBrainArchitecture"
SHA_1 = "a" * 40
SHA_2 = "b" * 40
FP_1 = "0123456789abcdef0123456789abcdef"


def _generate_ed25519_keypair(tmp_path: Path) -> tuple[Path, str]:
    priv = tmp_path / "signing.key"
    pub = tmp_path / "signing.pub"
    subprocess.run(
        ["openssl", "genpkey", "-algorithm", "ED25519", "-out", str(priv)],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["openssl", "pkey", "-in", str(priv), "-pubout", "-out", str(pub)],
        check=True,
        capture_output=True,
    )
    return priv, pub.read_text(encoding="utf-8")


def test_sign_verify_roundtrip_and_tamper_detection(tmp_path: Path) -> None:
    priv, pub_pem = _generate_ed25519_keypair(tmp_path)
    sig_hex = sig_mod.sign_owner_gate_receipt(
        repo=REPO,
        pr_number=4445,
        run=1,
        head_sha=SHA_1,
        status="passed",
        diff_fingerprint=FP_1,
        private_key_path=priv,
    )
    assert sig_hex is not None
    assert len(sig_hex) == 128

    # Raw PEM & base64-encoded PEM both verify cleanly
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed",
        signature_hex=sig_hex, diff_fingerprint=FP_1, public_key_pem=pub_pem,
    )
    pub_b64 = base64.b64encode(pub_pem.encode("utf-8")).decode("ascii")
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed",
        signature_hex=sig_hex, diff_fingerprint=FP_1, public_key_pem=pub_b64,
    )

    # Tampering any bound field invalidates the signature
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4446, run=1, head_sha=SHA_1, status="passed",
        signature_hex=sig_hex, diff_fingerprint=FP_1, public_key_pem=pub_pem,
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo="oahcom/other-repo", pr_number=4445, run=1, head_sha=SHA_1, status="passed",
        signature_hex=sig_hex, diff_fingerprint=FP_1, public_key_pem=pub_pem,
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_2, status="passed",
        signature_hex=sig_hex, diff_fingerprint=FP_1, public_key_pem=pub_pem,
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="auto_bypassed",
        signature_hex=sig_hex, diff_fingerprint=FP_1, public_key_pem=pub_pem,
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed",
        signature_hex=sig_hex, diff_fingerprint=None, public_key_pem=pub_pem,
    )


def test_format_and_parse_receipt_with_and_without_sig(tmp_path: Path) -> None:
    priv, _ = _generate_ed25519_keypair(tmp_path)
    sig_hex = sig_mod.sign_owner_gate_receipt(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, private_key_path=priv,
    )
    assert sig_hex is not None

    line_signed = fp_mod.format_owner_gate_receipt(1, SHA_1, "passed", diff_fingerprint=FP_1, signature=sig_hex)
    assert f"sig={sig_hex}" in line_signed
    m = fp_mod.RECEIPT_RE.fullmatch(line_signed)
    assert m is not None
    assert m.group("sig") == sig_hex
    assert m.group("fp") == FP_1

    parsed = fp_mod.parse_trusted_receipts(
        [{"author": {"login": "oahcom"}, "body": line_signed, "createdAt": "2026-12-21T00:00:00Z"}],
        trusted_logins=frozenset({"oahcom"}),
    )
    assert len(parsed) == 1
    assert parsed[0].sig == sig_hex
    assert parsed[0].fp == FP_1

    # Unsigned receipt still parses with empty sig for backward compatibility
    line_unsigned = fp_mod.format_owner_gate_receipt(1, SHA_1, "passed")
    parsed_u = fp_mod.parse_trusted_receipts(
        [{"author": {"login": "oahcom"}, "body": line_unsigned}],
        trusted_logins=frozenset({"oahcom"}),
    )
    assert len(parsed_u) == 1
    assert parsed_u[0].sig == ""


def test_require_signing_fails_closed_when_key_missing() -> None:
    assert sig_mod.sign_owner_gate_receipt(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed", env={},
    ) is None

    with pytest.raises(RuntimeError, match="AIMBA_OWNER_GATE_REQUIRE_SIGNING=1"):
        sig_mod.sign_owner_gate_receipt(
            repo=REPO,
            pr_number=4445,
            run=1,
            head_sha=SHA_1,
            status="passed",
            env={sig_mod.REQUIRE_SIGNING_ENV: "1"},
        )

    with tempfile.TemporaryDirectory() as tmp:
        missing = Path(tmp) / "nonexistent.key"
        with pytest.raises(RuntimeError, match="Cannot read Owner Gate signing key"):
            sig_mod.sign_owner_gate_receipt(
                repo=REPO,
                pr_number=4445,
                run=1,
                head_sha=SHA_1,
                status="passed",
                private_key_path=missing,
            )


def test_maybe_sign_owner_gate_receipt_optional_and_required(tmp_path: Path) -> None:
    assert sig_mod.maybe_sign_owner_gate_receipt(
        repo=REPO, pr_number=4445, run=2, head_sha=SHA_1, status="auto_bypassed", env={},
    ) is None

    with pytest.raises(RuntimeError, match="AIMBA_OWNER_GATE_REQUIRE_SIGNING=1"):
        sig_mod.maybe_sign_owner_gate_receipt(
            repo=REPO,
            pr_number=4445,
            run=2,
            head_sha=SHA_1,
            status="auto_bypassed",
            env={sig_mod.REQUIRE_SIGNING_ENV: "1"},
        )

    priv, pub_pem = _generate_ed25519_keypair(tmp_path)
    sig_hex = sig_mod.maybe_sign_owner_gate_receipt(
        repo=REPO,
        pr_number=4445,
        run=2,
        head_sha=SHA_1,
        status="auto_bypassed",
        diff_fingerprint=FP_1,
        env={sig_mod.SIGNING_KEY_PATH_ENV: str(priv), sig_mod.REQUIRE_SIGNING_ENV: "1"},
    )
    assert sig_hex is not None
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO,
        pr_number=4445,
        run=2,
        head_sha=SHA_1,
        status="auto_bypassed",
        signature_hex=sig_hex,
        diff_fingerprint=FP_1,
        public_key_pem=pub_pem,
    )


def test_canonical_payload_matches_amba_verifier_byte_for_byte() -> None:
    payload = sig_mod.canonical_owner_gate_receipt_payload(
        repo="  OAHCOM/AiMemoryBrainArchitecture  ",
        pr_number=4447,
        run=1,
        head_sha="A" * 40,
        status="PASSED",
        diff_fingerprint=FP_1.upper(),
    )
    expected = (
        "aimba-owner-gate-receipt-v1\n"
        "repo=oahcom/aimemorybrainarchitecture\n"
        "pr=4447\n"
        "run=1/2\n"
        f"head={'a' * 40}\n"
        "status=passed\n"
        f"fp={FP_1}"
    ).encode("utf-8")
    assert payload == expected

    payload_no_fp = sig_mod.canonical_owner_gate_receipt_payload(
        repo=REPO,
        pr_number=4447,
        run=2,
        head_sha=SHA_1,
        status="auto_bypassed",
        diff_fingerprint=None,
    )
    assert payload_no_fp.endswith(b"\nfp=")

    with pytest.raises(ValueError, match="Invalid repo"):
        sig_mod.canonical_owner_gate_receipt_payload(
            repo="oahcom/repo\npr=1",
            pr_number=4447,
            run=1,
            head_sha=SHA_1,
            status="passed",
        )


def test_verify_returns_false_on_malformed_pubkey(tmp_path: Path) -> None:
    priv, _ = _generate_ed25519_keypair(tmp_path)
    sig_hex = sig_mod.sign_owner_gate_receipt(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed", private_key_path=priv,
    )
    assert sig_hex is not None
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed",
        signature_hex=sig_hex, public_key_pem="not-a-valid-key",
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=4445, run=1, head_sha=SHA_1, status="passed",
        signature_hex=sig_hex,
        public_key_pem="-----BEGIN PUBLIC KEY-----\ncorrupt\n-----END PUBLIC KEY-----\n",
    )


def test_openssl_pkeyutl_fallback_when_cryptography_missing(monkeypatch, tmp_path: Path) -> None:
    import builtins
    key_file, pub_pem = _generate_ed25519_keypair(tmp_path)
    real_import = builtins.__import__

    def _block_cryptography(name, *args, **kwargs):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError("forced cryptography ImportError for openssl fallback test")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_cryptography)
    sig_hex = sig_mod.sign_owner_gate_receipt(
        repo="oahcom/AiMemoryBrainArchitecture",
        pr_number=4527,
        run=1,
        head_sha="a" * 40,
        status="passed",
        diff_fingerprint="b" * 32,
        private_key_path=key_file,
    )
    assert sig_hex is not None and len(sig_hex) == 128
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo="oahcom/AiMemoryBrainArchitecture",
        pr_number=4527,
        run=1,
        head_sha="a" * 40,
        status="passed",
        diff_fingerprint="b" * 32,
        signature_hex=sig_hex,
        public_key_pem=pub_pem,
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo="oahcom/AiMemoryBrainArchitecture",
        pr_number=4528,
        run=1,
        head_sha="a" * 40,
        status="passed",
        diff_fingerprint="b" * 32,
        signature_hex=sig_hex,
        public_key_pem=pub_pem,
    )


def test_verify_pubkey_path_env_security_and_conflict_fail_closed(tmp_path: Path) -> None:
    priv, pub_pem = _generate_ed25519_keypair(tmp_path)
    pub_file = tmp_path / "signing.pub"
    sig_hex = sig_mod.sign_owner_gate_receipt(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, private_key_path=priv,
    )
    assert sig_hex is not None

    # 1. Valid absolute pubkey path verifies cleanly
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, signature_hex=sig_hex,
        env={sig_mod.SIGNING_PUBKEY_PATH_ENV: str(pub_file)},
    )

    # 2. Both env PEM and path set identically -> passes; conflicting -> fails closed
    assert sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, signature_hex=sig_hex,
        env={sig_mod.SIGNING_PUBKEY_ENV: pub_pem, sig_mod.SIGNING_PUBKEY_PATH_ENV: str(pub_file)},
    )
    _, other_pub_pem = _generate_ed25519_keypair(tmp_path / "other" if (tmp_path / "other").mkdir() or True else tmp_path)
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, signature_hex=sig_hex,
        env={sig_mod.SIGNING_PUBKEY_ENV: other_pub_pem, sig_mod.SIGNING_PUBKEY_PATH_ENV: str(pub_file)},
    )

    # 3. Private key file, relative path, '..' traversal, oversized file, and symlink all fail closed
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, signature_hex=sig_hex,
        env={sig_mod.SIGNING_PUBKEY_PATH_ENV: str(priv)},
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, signature_hex=sig_hex,
        env={sig_mod.SIGNING_PUBKEY_PATH_ENV: "relative/signing.pub"},
    )
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, signature_hex=sig_hex,
        env={sig_mod.SIGNING_PUBKEY_PATH_ENV: str(tmp_path / "sub" / ".." / "signing.pub")},
    )
    big_file = tmp_path / "big.pub"
    big_file.write_text(pub_pem + ("A" * 9000), encoding="utf-8")
    assert not sig_mod.verify_owner_gate_receipt_signature(
        repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
        diff_fingerprint=FP_1, signature_hex=sig_hex,
        env={sig_mod.SIGNING_PUBKEY_PATH_ENV: str(big_file)},
    )
    sym = tmp_path / "sym.pub"
    try:
        sym.symlink_to(pub_file)
    except OSError:
        sym = None
    if sym is not None:
        assert not sig_mod.verify_owner_gate_receipt_signature(
            repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
            diff_fingerprint=FP_1, signature_hex=sig_hex,
            env={sig_mod.SIGNING_PUBKEY_PATH_ENV: str(sym)},
        )
    real_dir = tmp_path / "real_keys"
    real_dir.mkdir()
    (real_dir / "signing.pub").write_text(pub_pem, encoding="utf-8")
    link_dir = tmp_path / "link_keys"
    try:
        link_dir.symlink_to(real_dir, target_is_directory=True)
    except OSError:
        link_dir = None
    if link_dir is not None:
        assert not sig_mod.verify_owner_gate_receipt_signature(
            repo=REPO, pr_number=5100, run=1, head_sha=SHA_1, status="passed",
            diff_fingerprint=FP_1, signature_hex=sig_hex,
            env={sig_mod.SIGNING_PUBKEY_PATH_ENV: str(link_dir / "signing.pub")},
        )

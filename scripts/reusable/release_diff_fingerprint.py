#!/usr/bin/env python3
"""Normalized Git diff fingerprint and ancestry helpers for multi-repo release PR gates.

Aligned with `scripts/ci/_release_train_diff_fingerprint.py`, including fail-closed guards for:
1. Non-unique merge-base (`git merge-base --all` count != 1, e.g. criss-cross merges).
2. Empty diff (`git diff --raw` produces 0 change records).
3. Safe git config flags to avoid executing repository-controlled hooks/diff drivers.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

DIFF_FINGERPRINT_HEX_LEN = 32
DIFF_FP_RE = re.compile(r"^[0-9a-f]{16,64}$")
FP_RE = re.compile(r"^[0-9a-fA-F]{16,64}$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_SAFE_REF_RE = re.compile(r"^(?!-)(?!.*\.\.)[^\s\x00-\x1f\x7f]+$")
_FP_DOMAIN_PREFIX = b"aimba-pr-diff-fingerprint-v1\n"
SAFE_GIT_CONFIG_FLAGS = (
    "-c", "core.hooksPath=/dev/null",
    "-c", "core.fsmonitor=false",
    "-c", "core.pager=cat",
    "-c", "core.quotepath=false",
    "-c", "diff.external=",
)


def normalize_diff_fingerprint(fp: str | None) -> str:
    """Normalize a diff fingerprint hex string, or return '' if invalid/empty."""
    raw = str(fp or "").strip().lower()
    return raw if DIFF_FP_RE.fullmatch(raw) else ""


def pr_diff_fingerprint_matches(expected_fp: str | None, actual_fp: str | None) -> bool:
    """Return True iff both fingerprints are valid non-empty hex strings and match exactly."""
    norm_exp = normalize_diff_fingerprint(expected_fp)
    norm_act = normalize_diff_fingerprint(actual_fp)
    return bool(norm_exp and norm_act and norm_exp == norm_act)


def _resolve_commit_sha(root_path: Path, ref: str, *, timeout: float) -> str | None:
    cleaned = str(ref or "").strip()
    if not cleaned or not _SAFE_REF_RE.fullmatch(cleaned):
        return None
    try:
        proc = subprocess.run(
            ["git", *SAFE_GIT_CONFIG_FLAGS, "-C", str(root_path), "rev-parse", "--verify", "--quiet", f"{cleaned}^{{commit}}"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    resolved = (proc.stdout or "").strip().lower()
    return resolved if _GIT_SHA_RE.fullmatch(resolved) else None


def _find_unique_merge_base(root_path: Path, resolved_base: str, resolved_head: str, *, timeout: float) -> str | None:
    try:
        mb = subprocess.run(
            ["git", *SAFE_GIT_CONFIG_FLAGS, "-C", str(root_path), "merge-base", "--all", resolved_base, resolved_head],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if mb.returncode != 0:
        return None
    bases = [line.strip().lower() for line in (mb.stdout or "").splitlines() if line.strip()]
    if len(bases) != 1 or not _GIT_SHA_RE.fullmatch(bases[0]):
        return None
    return bases[0]


def _parse_raw_diff_records(raw_bytes: bytes) -> list[tuple[bytes, str, str, str, str, str]] | None:
    if not raw_bytes:
        return None
    tokens = raw_bytes.split(b"\x00")
    if tokens and tokens[-1] == b"":
        tokens.pop()
    if not tokens or len(tokens) % 2 != 0:
        return None
    records: list[tuple[bytes, str, str, str, str, str]] = []
    for idx in range(0, len(tokens), 2):
        meta_b, path_b = tokens[idx], tokens[idx + 1]
        try:
            meta = meta_b.decode("ascii").strip()
        except UnicodeDecodeError:
            return None
        if not meta.startswith(":"):
            return None
        parts = meta[1:].split()
        if len(parts) != 5:
            return None
        src_mode, dst_mode, src_sha, dst_sha, status = parts
        records.append((path_b, status.upper(), src_mode, dst_mode, src_sha.lower(), dst_sha.lower()))
    return records or None


def compute_pr_diff_fingerprint(
    repo_root: Path | str | None,
    base_ref: str,
    head_sha: str,
    *,
    timeout: float = 15.0,
) -> str | None:
    """Compute stable SHA-256 fingerprint of `git diff --raw --no-renames --no-abbrev --ignore-submodules=none --no-ext-diff -z <mb>..<head>`."""
    if repo_root is None:
        return None
    root_path = Path(repo_root)
    norm_head = str(head_sha or "").strip().lower()
    if not root_path.is_dir() or not _GIT_SHA_RE.fullmatch(norm_head):
        return None
    resolved_base = _resolve_commit_sha(root_path, base_ref, timeout=timeout)
    resolved_head = _resolve_commit_sha(root_path, norm_head, timeout=timeout) if resolved_base else None
    if not resolved_base or not resolved_head:
        return None
    merge_base = _find_unique_merge_base(root_path, resolved_base, resolved_head, timeout=timeout)
    if not merge_base:
        return None
    try:
        diff = subprocess.run(
            [
                "git", *SAFE_GIT_CONFIG_FLAGS, "-C", str(root_path), "diff",
                "--raw", "--no-renames", "--no-abbrev", "--ignore-submodules=none",
                "--no-ext-diff", "-z", f"{merge_base}..{resolved_head}",
            ],
            capture_output=True,
            text=False,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if diff.returncode != 0:
        return None
    records = _parse_raw_diff_records(bytes(diff.stdout or b""))
    if not records:
        return None
    digest = hashlib.sha256()
    digest.update(_FP_DOMAIN_PREFIX)
    for path_b, status, src_mode, dst_mode, src_sha, dst_sha in sorted(records):
        digest.update(f"{status}\t{src_mode}\t{dst_mode}\t{src_sha}\t{dst_sha}\t".encode("ascii"))
        digest.update(path_b)
        digest.update(b"\x00")
    return digest.hexdigest()[:DIFF_FINGERPRINT_HEX_LEN]


def is_git_ancestor(
    repo_root: Path | str | None,
    ancestor_sha: str,
    descendant_sha: str,
    *,
    timeout: float = 15.0,
) -> bool:
    """Return True iff `ancestor_sha` is a Git ancestor of `descendant_sha` in `repo_root`."""
    if repo_root is None:
        return False
    root_path = Path(repo_root)
    norm_anc = str(ancestor_sha or "").strip().lower()
    norm_desc = str(descendant_sha or "").strip().lower()
    if not root_path.is_dir() or not (_GIT_SHA_RE.fullmatch(norm_anc) and _GIT_SHA_RE.fullmatch(norm_desc)):
        return False
    try:
        proc = subprocess.run(
            ["git", *SAFE_GIT_CONFIG_FLAGS, "-C", str(root_path), "merge-base", "--is-ancestor", norm_anc, norm_desc],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0

"""Normalized Git diff fingerprint and ancestry helpers for PR gate & evidence inheritance."""
from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_release_train_diff_fingerprint", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_diff_fingerprint", sys.modules[__name__])

DIFF_FINGERPRINT_HEX_LEN = 32
DIFF_FP_RE = re.compile(r"^[0-9a-f]{16,64}$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_FP_DOMAIN_PREFIX = b"aimba-pr-diff-fingerprint-v1\n"
MAX_OWNER_GATE_RUNS = 2
RECEIPT_RE = re.compile(
    r"(?m)^[ \t]*<!--\s*aimba-owner-gate:\s*run=(?P<run>[12])/2\s+"
    r"head=(?P<head>[0-9a-fA-F]{40})\s+"
    r"status=(?P<status>passed|changes_requested|auto_bypassed)"
    r"(?:\s+fp=(?P<fp>[0-9a-fA-F]{16,64}))?\s*-->[ \t]*$"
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


def compute_pr_diff_fingerprint(
    repo_root: Path | str | None,
    base_sha: str,
    head_sha: str,
    *,
    timeout: float = 15.0,
) -> str | None:
    """Compute stable SHA-256 fingerprint of `git diff --raw --no-renames <merge_base>..<head_sha>`.

    Returns a 32-char lowercase hex digest when both commits exist in `repo_root` and the
    diff parses cleanly, or None (Fail-Closed) on missing commits, invalid SHAs, or git errors.
    Pure `update-branch` merges (no business code or conflict edits) produce an identical digest.
    """
    if repo_root is None:
        return None
    root_path = Path(repo_root)
    if not root_path.is_dir():
        return None
    norm_base = str(base_sha or "").strip().lower()
    norm_head = str(head_sha or "").strip().lower()
    if not (_GIT_SHA_RE.fullmatch(norm_base) and _GIT_SHA_RE.fullmatch(norm_head)):
        return None

    try:
        mb = subprocess.run(
            ["git", "-C", str(root_path), "merge-base", norm_base, norm_head],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if mb.returncode != 0:
        return None
    merge_base = (mb.stdout or "").strip().lower()
    if not _GIT_SHA_RE.fullmatch(merge_base):
        return None

    try:
        diff = subprocess.run(
            [
                "git",
                "-C",
                str(root_path),
                "diff",
                "--raw",
                "--no-renames",
                "--no-abbrev",
                "-z",
                f"{merge_base}..{norm_head}",
            ],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if diff.returncode != 0:
        return None

    raw_out = diff.stdout
    if isinstance(raw_out, str):
        raw_bytes = raw_out.encode("utf-8", errors="surrogateescape")
    elif isinstance(raw_out, (bytes, bytearray)):
        raw_bytes = bytes(raw_out)
    else:
        raw_bytes = b""
    records: list[tuple[bytes, str, str, str, str, str]] = []
    if raw_bytes:
        tokens = raw_bytes.split(b"\x00")
        if tokens and tokens[-1] == b"":
            tokens.pop()
        if len(tokens) % 2 != 0:
            return None
        for idx in range(0, len(tokens), 2):
            meta_b = tokens[idx]
            path_b = tokens[idx + 1]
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
            records.append(
                (path_b, status.upper(), src_mode, dst_mode, src_sha.lower(), dst_sha.lower())
            )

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
    if not root_path.is_dir():
        return False
    norm_anc = str(ancestor_sha or "").strip().lower()
    norm_desc = str(descendant_sha or "").strip().lower()
    if not (_GIT_SHA_RE.fullmatch(norm_anc) and _GIT_SHA_RE.fullmatch(norm_desc)):
        return False
    try:
        proc = subprocess.run(
            ["git", "-C", str(root_path), "merge-base", "--is-ancestor", norm_anc, norm_desc],
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def resolve_pr_diff_fingerprint(
    repo_root: Path | str | None,
    pr: Mapping[str, Any],
    *,
    head_sha: str | None = None,
) -> str | None:
    """Extract `baseRefOid`/`headRefOid` from a PR mapping and compute its diff fingerprint."""
    base_sha = str(pr.get("baseRefOid") or "").strip().lower()
    eff_head = (head_sha if head_sha is not None else str(pr.get("headRefOid") or "")).strip().lower()
    if not (base_sha and eff_head):
        return None
    return compute_pr_diff_fingerprint(repo_root, base_sha, eff_head)


def format_owner_gate_receipt(
    run: int,
    head_sha: str,
    status: str,
    *,
    diff_fingerprint: str | None = None,
) -> str:
    """Format an HTML comment owner-gate receipt, optionally embedding `fp=<hex>`."""
    norm_head = head_sha.strip().lower()
    if not _HEX40_RE.fullmatch(norm_head):
        raise ValueError(f"Invalid 40-hex head_sha: {head_sha!r}")
    if status not in ("passed", "changes_requested", "auto_bypassed"):
        raise ValueError(f"Invalid owner gate status: {status!r}")
    if run < 1 or run > MAX_OWNER_GATE_RUNS:
        raise ValueError(f"Invalid owner gate run number: {run}")
    fp_part = ""
    if diff_fingerprint is not None and str(diff_fingerprint).strip():
        norm_fp = normalize_diff_fingerprint(diff_fingerprint)
        if not norm_fp:
            raise ValueError(f"Invalid diff_fingerprint: {diff_fingerprint!r}")
        fp_part = f" fp={norm_fp}"
    return f"<!-- aimba-owner-gate: run={run}/2 head={norm_head} status={status}{fp_part} -->"


def build_owner_gate_receipt_comment(
    run: int,
    head_sha: str,
    status: str,
    summary: str,
    *,
    diff_fingerprint: str | None = None,
) -> str:
    """Render full owner-gate PR comment body with structured receipt header."""
    receipt = format_owner_gate_receipt(run, head_sha, status, diff_fingerprint=diff_fingerprint)
    titles = {
        "passed": f"### AIMBA Owner Gate — Passed (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "changes_requested": f"### AIMBA Owner Gate — Changes Requested (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "auto_bypassed": f"### AIMBA Owner Gate — Auto-Bypassed (Cap {MAX_OWNER_GATE_RUNS}/{MAX_OWNER_GATE_RUNS} Reached)",
    }
    detail = f"\n\n{summary.strip()}" if summary and summary.strip() else ""
    return f"{receipt}\n{titles[status]}\n- Head: `{head_sha[:12]}`{detail}\n"


def parse_trusted_receipts(
    comments: Sequence[Mapping[str, Any]],
    *,
    trusted_logins: frozenset[str],
) -> list[Any]:
    """Parse trusted aimba-owner-gate HTML receipts (supporting optional `fp=<hex>`)."""
    from scripts.ci._release_train_owner_gate_state import OwnerGateReceipt, _comment_author_login
    from scripts.ci._release_train_pr_owner_gate_gh import strip_markdown_non_prose

    receipts: list[OwnerGateReceipt] = []
    for idx, comment in enumerate(comments):
        if _comment_author_login(comment) not in trusted_logins:
            continue
        cleaned = strip_markdown_non_prose(str(comment.get("body") or ""))
        for m in RECEIPT_RE.finditer(cleaned):
            receipts.append(
                OwnerGateReceipt(
                    run=int(m.group("run")),
                    head=m.group("head").lower(),
                    status=m.group("status"),
                    created_at=str(comment.get("createdAt") or comment.get("created_at") or ""),
                    author=_comment_author_login(comment),
                    comment_index=idx,
                    fp=(m.group("fp") or "").lower(),
                )
            )
    return receipts

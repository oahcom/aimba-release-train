"""Normalized Git diff fingerprint and ancestry helpers for PR gate & evidence inheritance."""
from __future__ import annotations

import hashlib
import contextlib
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_release_train_diff_fingerprint", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_diff_fingerprint", sys.modules[__name__])

try:
    from scripts.ci.release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS
except ImportError:  # pragma: no cover
    from release_train_git_utils import _SAFE_GIT_CONFIG_FLAGS  # type: ignore[no-redef]

try:
    from scripts.ci.release_train_signal_guard import (
        RunCancelledError,
        get_active_signal_guard,
        run_cancellable_subprocess,
        terminate_process_group,
    )
except ImportError:  # pragma: no cover
    from release_train_signal_guard import (  # type: ignore[no-redef]
        RunCancelledError,
        get_active_signal_guard,
        run_cancellable_subprocess,
        terminate_process_group,
    )

_ORIG_SUBPROCESS_RUN = subprocess.run
DIFF_FINGERPRINT_HEX_LEN = 32
DIFF_FP_RE = re.compile(r"^[0-9a-f]{16,64}$")
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_FP_DOMAIN_PREFIX = b"aimba-pr-diff-fingerprint-v1\n"
MAX_OWNER_GATE_RUNS = 2
_SIG_HEX_RE = re.compile(r"^[0-9a-f]{128}$")
RECEIPT_RE = re.compile(
    r"(?m)^[ \t]*<!--\s*aimba-owner-gate:\s*run=(?P<run>[12])/2\s+"
    r"head=(?P<head>[0-9a-fA-F]{40})\s+"
    r"status=(?P<status>passed|changes_requested|auto_bypassed|rejected|owner_reject|owner_rejected)"
    r"(?:\s+fp=(?P<fp>[0-9a-fA-F]{16,64}))?"
    r"(?:\s+sig=(?P<sig>[0-9a-fA-F]{128}))?\s*-->[ \t]*$"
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


def _remaining_budget(deadline: float, *, cap: float | None = None) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0.0:
        return 0.0
    return min(rem, cap) if cap is not None else rem


def _run_binary_cancellable_git(
    argv: Sequence[str],
    *,
    timeout: float,
    env: Mapping[str, str] | None,
    guard: Any,
) -> subprocess.CompletedProcess[bytes]:
    if guard.is_cancelled():
        raise RunCancelledError(f"cancelled before launching subprocess: {argv[0]}")
    popen_kwargs: dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": None if env is None else dict(env),
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(list(argv), **popen_kwargs)
    pgid = proc.pid
    guard.registry.register(proc, pgid=pgid)
    deadline = time.monotonic() + float(timeout)
    try:
        while True:
            if guard.is_cancelled():
                raise RunCancelledError(f"cancelled during subprocess: {argv[0]}")
            remaining = deadline - time.monotonic()
            if remaining <= 0.0:
                raise subprocess.TimeoutExpired(list(argv), float(timeout))
            try:
                out, err = proc.communicate(timeout=min(0.1, remaining))
                return subprocess.CompletedProcess(list(argv), proc.returncode, out or b"", err or b"")
            except subprocess.TimeoutExpired:
                pass
    except BaseException:
        eff_grace = min(2.0, guard.remaining_cleanup_budget(floor_seconds=0.1))
        terminate_process_group(proc, pgid=pgid, grace_seconds=eff_grace)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        raise
    finally:
        guard.registry.unregister(proc)


def _run_git_cmd(
    root_path: Path | str,
    args: Sequence[str],
    *,
    timeout: float,
    text: bool = True,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[Any]:
    argv = ["git", *_SAFE_GIT_CONFIG_FLAGS, "-C", str(root_path), *args]
    guard = get_active_signal_guard()
    if guard is not None and subprocess.run is _ORIG_SUBPROCESS_RUN:
        if text:
            return run_cancellable_subprocess(argv, env=env, timeout=timeout, guard=guard)
        return _run_binary_cancellable_git(argv, timeout=timeout, env=env, guard=guard)
    return subprocess.run(
        argv,
        capture_output=True,
        text=text,
        timeout=timeout,
        check=False,
        env=None if env is None else dict(env),
    )


def _has_local_commit(root_path: Path, sha: str, *, timeout: float = 10.0) -> bool | None:
    """Return True if `sha` exists as a commit in `root_path`, False if missing, None on git/OS error."""
    if timeout <= 0.0:
        return None
    try:
        proc = _run_git_cmd(root_path, ["cat-file", "-e", f"{sha}^{{commit}}"], timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 0:
        return True
    err = proc.stderr or ""
    stderr_l = (err.decode("utf-8", errors="replace") if isinstance(err, (bytes, bytearray)) else str(err)).lower()
    if "not a git repository" in stderr_l or "dubious ownership" in stderr_l or "unable to read" in stderr_l:
        return None
    return False


def _is_shallow_repository(root_path: Path, *, timeout: float = 10.0) -> bool | None:
    """Return True if shallow, False if non-shallow, or None on git/OS runtime error."""
    if timeout <= 0.0:
        return None
    try:
        proc = _run_git_cmd(root_path, ["rev-parse", "--is-shallow-repository"], timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    out = (proc.stdout or "").strip().lower()
    if out == "false":
        return False
    if out == "true":
        return True
    return None


def _is_old_head_unreachable_non_shallow(
    root_path: Path,
    *,
    base_sha: str,
    head_sha: str,
    old_head_sha: str,
    deadline: float,
) -> bool:
    """Return True iff base & head are local, old_head is missing, and repo is non-shallow."""
    if not (
        _GIT_SHA_RE.fullmatch(base_sha)
        and _GIT_SHA_RE.fullmatch(head_sha)
        and _GIT_SHA_RE.fullmatch(old_head_sha)
    ):
        return False
    for sha, expected in ((base_sha, True), (head_sha, True), (old_head_sha, False)):
        rem = _remaining_budget(deadline, cap=10.0)
        if rem <= 0.0:
            return False
        if _has_local_commit(root_path, sha, timeout=rem) is not expected:
            return False
    rem = _remaining_budget(deadline, cap=10.0)
    if rem <= 0.0:
        return False
    return _is_shallow_repository(root_path, timeout=rem) is False


def _collect_missing_commits(
    root_path: Path,
    shas: Sequence[str],
    *,
    timeout: float = 10.0,
    deadline: float | None = None,
) -> tuple[list[str] | None, str]:
    eff_deadline = deadline if deadline is not None else (time.monotonic() + float(timeout))
    missing: list[str] = []
    for sha in shas:
        rem = _remaining_budget(eff_deadline, cap=min(float(timeout), 10.0))
        if rem <= 0.0:
            return None, f"timeout budget exhausted checking {sha[:12]} in {root_path}"
        present = _has_local_commit(root_path, sha, timeout=rem)
        if present is None:
            return None, f"git cat-file runtime error checking {sha[:12]} in {root_path}"
        if not present:
            missing.append(sha)
    return missing, ""


def ensure_commits_fetched(
    repo_root: Path | str | None,
    shas: Sequence[str],
    *,
    pr_number: int | None = None,
    remote: str = "origin",
    timeout: float = 30.0,
    deadline: float | None = None,
) -> tuple[bool, str]:
    """Ensure all commit SHAs exist locally in `repo_root`, fetching read-only on demand.

    Returns `(True, "ok")` when every SHA is locally reachable, or `(False, reason)` on
    lock/fetch/git runtime failures or unreachable commits (UNKNOWN state, never mismatch).
    Safe to call while the current thread already holds `managed_repo_lock(repo_root)`.
    """
    if repo_root is None:
        return False, "repo_root is None"
    root_path = Path(repo_root)
    if not root_path.is_dir():
        return False, f"repo_root does not exist: {root_path}"

    eff_deadline = deadline if deadline is not None else (time.monotonic() + float(timeout))
    if _remaining_budget(eff_deadline) <= 0.0:
        return False, "timeout budget exhausted before commit check"

    unique_shas: list[str] = []
    for raw in shas:
        norm = str(raw or "").strip().lower()
        if not norm:
            continue
        if not _GIT_SHA_RE.fullmatch(norm):
            return False, f"invalid git SHA: {raw!r}"
        if norm not in unique_shas:
            unique_shas.append(norm)
    if not unique_shas:
        return True, "ok"

    missing, check_err = _collect_missing_commits(root_path, unique_shas, deadline=eff_deadline)
    if missing is None:
        return False, check_err
    if not missing:
        return True, "ok"

    from scripts.ci.release_train_git_utils import is_managed_repo_lock_held, managed_repo_lock
    from scripts.ci.release_train_github import build_github_git_env

    lock_rem = _remaining_budget(eff_deadline, cap=30.0)
    if lock_rem <= 0.0:
        return False, "timeout budget exhausted before managed_repo_lock"

    lock_ctx = (
        contextlib.nullcontext()
        if is_managed_repo_lock_held(root_path)
        else managed_repo_lock(root_path, timeout_seconds=lock_rem)
    )
    try:
        with lock_ctx:
            missing, check_err = _collect_missing_commits(root_path, unique_shas, deadline=eff_deadline)
            if missing is None:
                return False, check_err
            if not missing:
                return True, "ok"

            git_env = build_github_git_env()
            last_err = ""

            def _run_readonly_fetch(refspecs: Sequence[str]) -> bool:
                nonlocal last_err
                rem = _remaining_budget(eff_deadline)
                if rem <= 0.0:
                    last_err = "timeout budget exhausted before git fetch"
                    return False
                try:
                    proc = _run_git_cmd(
                        root_path,
                        ["fetch", "--no-tags", "--no-write-fetch-head", remote, *refspecs],
                        timeout=rem,
                        env=git_env,
                    )
                except (OSError, subprocess.SubprocessError) as exc:
                    last_err = str(exc)[:240]
                    return False
                if proc.returncode != 0:
                    last_err = (proc.stderr or proc.stdout or f"rc={proc.returncode}").strip()[:240]
                    return False
                return True

            if isinstance(pr_number, int) and pr_number > 0:
                _run_readonly_fetch([f"refs/pull/{pr_number}/head"])
                missing, check_err = _collect_missing_commits(root_path, missing, deadline=eff_deadline)
                if missing is None:
                    return False, check_err
                if not missing:
                    return True, "ok"

            if not _run_readonly_fetch(missing) and len(missing) > 1:
                for sha in list(missing):
                    if _remaining_budget(eff_deadline) <= 0.0:
                        last_err = "timeout budget exhausted during per-sha git fetch"
                        break
                    _run_readonly_fetch([sha])

            missing, check_err = _collect_missing_commits(root_path, missing, deadline=eff_deadline)
            if missing is None:
                return False, check_err
            if not missing:
                return True, "ok"
            short_missing = ", ".join(s[:12] for s in missing)
            detail = f": {last_err}" if last_err else ""
            return False, f"commits unavailable after git fetch ({short_missing}){detail}"
    except (OSError, TimeoutError, subprocess.SubprocessError) as exc:
        return False, f"managed_repo_lock/fetch failed: {exc}"


def compute_pr_diff_fingerprint_result(
    repo_root: Path | str | None,
    base_sha: str,
    head_sha: str,
    *,
    timeout: float = 15.0,
    deadline: float | None = None,
) -> tuple[str | None, str | None]:
    """Compute PR diff fingerprint and separate deterministic None from Git runtime errors.

    Returns `(fingerprint, runtime_error)`:
    - `(hex32, None)` on a valid, non-empty diff with a unique merge-base.
    - `(None, None)` on deterministic Fail-Closed boundaries (empty diff, !=1 merge-bases,
      disjoint histories, invalid SHA, or missing repo_root).
    - `(None, error_message)` on Git/OS runtime failures (timeout, corrupt/missing commit).
    """
    if repo_root is None:
        return None, None
    root_path = Path(repo_root)
    if not root_path.is_dir():
        return None, None
    norm_base = str(base_sha or "").strip().lower()
    norm_head = str(head_sha or "").strip().lower()
    if not (_GIT_SHA_RE.fullmatch(norm_base) and _GIT_SHA_RE.fullmatch(norm_head)):
        return None, None

    eff_deadline = deadline if deadline is not None else (time.monotonic() + float(timeout))
    rem = _remaining_budget(eff_deadline)
    if rem <= 0.0:
        return None, "timeout budget exhausted before git merge-base"

    try:
        mb = _run_git_cmd(root_path, ["merge-base", "--all", norm_base, norm_head], timeout=rem)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"git merge-base runtime error: {exc}"
    if mb.returncode == 1:
        return None, None
    if mb.returncode != 0:
        err = (mb.stderr or mb.stdout or f"rc={mb.returncode}").strip()[:200]
        return None, f"git merge-base failed (rc={mb.returncode}): {err}"
    bases = [ln.strip().lower() for ln in (mb.stdout or "").splitlines() if ln.strip()]
    if len(bases) != 1:
        return None, None
    merge_base = bases[0]
    if not _GIT_SHA_RE.fullmatch(merge_base):
        return None, f"invalid merge-base output: {merge_base!r}"

    rem = _remaining_budget(eff_deadline)
    if rem <= 0.0:
        return None, "timeout budget exhausted before git diff"

    try:
        diff = _run_git_cmd(
            root_path,
            [
                "diff",
                "--raw",
                "--no-renames",
                "--no-abbrev",
                "--ignore-submodules=none",
                "--no-ext-diff",
                "-z",
                f"{merge_base}..{norm_head}",
            ],
            timeout=rem,
            text=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"git diff runtime error: {exc}"
    if diff.returncode != 0:
        err_b = diff.stderr or b""
        err = (err_b.decode("utf-8", errors="replace") if isinstance(err_b, (bytes, bytearray)) else str(err_b)).strip()[:200]
        return None, f"git diff failed (rc={diff.returncode}): {err}"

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
            return None, "malformed git diff --raw -z output"
        for idx in range(0, len(tokens), 2):
            meta_b = tokens[idx]
            path_b = tokens[idx + 1]
            try:
                meta = meta_b.decode("ascii").strip()
            except UnicodeDecodeError:
                return None, "non-ascii metadata in git diff --raw -z output"
            if not meta.startswith(":"):
                return None, "unexpected git diff --raw metadata prefix"
            parts = meta[1:].split()
            if len(parts) != 5:
                return None, "unexpected git diff --raw field count"
            src_mode, dst_mode, src_sha, dst_sha, status = parts
            records.append(
                (path_b, status.upper(), src_mode, dst_mode, src_sha.lower(), dst_sha.lower())
            )
    if not records:
        return None, None

    digest = hashlib.sha256()
    digest.update(_FP_DOMAIN_PREFIX)
    for path_b, status, src_mode, dst_mode, src_sha, dst_sha in sorted(records):
        digest.update(f"{status}\t{src_mode}\t{dst_mode}\t{src_sha}\t{dst_sha}\t".encode("ascii"))
        digest.update(path_b)
        digest.update(b"\x00")
    return digest.hexdigest()[:DIFF_FINGERPRINT_HEX_LEN], None


def compute_pr_diff_fingerprint(
    repo_root: Path | str | None,
    base_sha: str,
    head_sha: str,
    *,
    timeout: float = 15.0,
) -> str | None:
    """Compute stable SHA-256 fingerprint of `git diff --raw --no-renames <merge_base>..<head_sha>`."""
    fp, _ = compute_pr_diff_fingerprint_result(repo_root, base_sha, head_sha, timeout=timeout)
    return fp


def is_git_ancestor_tri(
    repo_root: Path | str | None,
    ancestor_sha: str,
    descendant_sha: str,
    *,
    timeout: float = 15.0,
) -> bool | None:
    """Return True if ancestor, False if not ancestor, or None on Git/OS runtime error."""
    if repo_root is None:
        return None
    root_path = Path(repo_root)
    if not root_path.is_dir():
        return None
    norm_anc = str(ancestor_sha or "").strip().lower()
    norm_desc = str(descendant_sha or "").strip().lower()
    if not (_GIT_SHA_RE.fullmatch(norm_anc) and _GIT_SHA_RE.fullmatch(norm_desc)):
        return False
    if timeout <= 0.0:
        return None
    try:
        proc = _run_git_cmd(root_path, ["merge-base", "--is-ancestor", norm_anc, norm_desc], timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 0:
        return True
    if proc.returncode == 1:
        return False
    return None


def _compute_budgeted_diff_fingerprint(
    repo_root: Path | str,
    base_sha: str,
    target_sha: str,
    *,
    deadline: float,
    label: str = "",
) -> tuple[str | None, str | None]:
    rem = _remaining_budget(deadline, cap=15.0)
    if rem <= 0.0:
        prefix = f"{label} " if label else ""
        return None, f"timeout budget exhausted before {prefix}diff fingerprint check"
    return compute_pr_diff_fingerprint_result(repo_root, base_sha, target_sha, timeout=rem, deadline=deadline)


def _prepare_inheritance_and_head_fp(
    repo_root: Path | str | None,
    *,
    base_sha: str,
    head_sha: str,
    old_head_sha: str,
    pr_number: int | None,
    remote: str,
    timeout: float,
    kind_label: str,
    head_fp_label: str = "",
) -> tuple[str, str, str | None, float | None, str, str]:
    """Shared SHA normalization, fetch, ancestry check, and head diff fingerprint computation."""
    norm_base = str(base_sha or "").strip().lower()
    norm_head = str(head_sha or "").strip().lower()
    norm_old = str(old_head_sha or "").strip().lower()
    if repo_root is None or not norm_base or not norm_head or not norm_old:
        return "mismatch", f"missing repo_root or SHA context for {kind_label} inheritance", None, None, "", ""

    deadline = time.monotonic() + float(timeout)
    if _remaining_budget(deadline) <= 0.0:
        return "unknown", f"timeout budget exhausted before {kind_label} inheritance check", None, None, norm_base, norm_old

    fetched_ok, fetch_reason = ensure_commits_fetched(
        repo_root,
        [norm_base, norm_head, norm_old],
        pr_number=pr_number,
        remote=remote,
        timeout=timeout,
        deadline=deadline,
    )
    if not fetched_ok:
        if _is_old_head_unreachable_non_shallow(
            Path(repo_root),
            base_sha=norm_base,
            head_sha=norm_head,
            old_head_sha=norm_old,
            deadline=deadline,
        ):
            return "mismatch", "old_head_unreachable_non_shallow", None, None, norm_base, norm_old
        return "unknown", f"ensure_commits_fetched failed: {fetch_reason}", None, None, norm_base, norm_old

    anc_rem = _remaining_budget(deadline, cap=15.0)
    if anc_rem <= 0.0:
        return "unknown", "timeout budget exhausted before git ancestry check", None, None, norm_base, norm_old
    anc = is_git_ancestor_tri(repo_root, norm_old, norm_head, timeout=anc_rem)
    if anc is None:
        return "unknown", f"git ancestry check failed for {norm_old[:12]}..{norm_head[:12]}", None, None, norm_base, norm_old
    if not anc:
        return "mismatch", f"{kind_label} head {norm_old[:12]} is not a git ancestor of {norm_head[:12]}", None, None, norm_base, norm_old

    head_fp, fp_err = _compute_budgeted_diff_fingerprint(
        repo_root, norm_base, norm_head, deadline=deadline, label=head_fp_label
    )
    if fp_err is not None:
        return "unknown", fp_err, None, None, norm_base, norm_old
    return "ok", "ok", head_fp, deadline, norm_base, norm_old


def check_pr_receipt_inheritance(
    repo_root: Path | str | None,
    *,
    base_sha: str,
    head_sha: str,
    receipt_head: str,
    receipt_fp: str | None,
    pr_number: int | None = None,
    remote: str = "origin",
    timeout: float = 30.0,
) -> tuple[str, str]:
    """Verify owner-gate receipt inheritance with on-demand fetch + ancestry + diff fingerprint.

    Returns `("matched", "ok")`, `("mismatch", reason)`, or `("unknown", reason)`.
    """
    norm_fp = normalize_diff_fingerprint(receipt_fp)
    if not norm_fp:
        return "mismatch", "missing or invalid receipt fingerprint"
    status, reason, current_fp, _deadline, _norm_base, _norm_old = _prepare_inheritance_and_head_fp(
        repo_root,
        base_sha=base_sha,
        head_sha=head_sha,
        old_head_sha=receipt_head,
        pr_number=pr_number,
        remote=remote,
        timeout=timeout,
        kind_label="receipt",
    )
    if status != "ok":
        return status, reason
    if not pr_diff_fingerprint_matches(norm_fp, current_fp):
        return "mismatch", f"diff fingerprint mismatch (receipt={norm_fp[:12]} vs current={(current_fp or 'none')[:12]})"
    return "matched", "ok"


def check_pr_evidence_inheritance(
    repo_root: Path | str | None,
    *,
    base_sha: str,
    head_sha: str,
    evidence_head: str,
    pr_number: int | None = None,
    remote: str = "origin",
    timeout: float = 30.0,
) -> tuple[str, str]:
    """Verify V2 review evidence inheritance with on-demand fetch + ancestry + diff fingerprint.

    Returns `("matched", "ok")`, `("mismatch", reason)`, or `("unknown", reason)`.
    """
    status, reason, head_fp, deadline, norm_base, norm_ev_head = _prepare_inheritance_and_head_fp(
        repo_root,
        base_sha=base_sha,
        head_sha=head_sha,
        old_head_sha=evidence_head,
        pr_number=pr_number,
        remote=remote,
        timeout=timeout,
        kind_label="evidence",
        head_fp_label="head",
    )
    if status != "ok" or deadline is None:
        return status, reason
    if not head_fp:
        return "mismatch", "current head diff fingerprint unavailable (fail-closed)"

    assert repo_root is not None
    ev_fp, ev_err = _compute_budgeted_diff_fingerprint(
        repo_root, norm_base, norm_ev_head, deadline=deadline, label="evidence"
    )
    if ev_err is not None:
        return "unknown", ev_err
    if not pr_diff_fingerprint_matches(ev_fp, head_fp):
        return "mismatch", "evidence diff fingerprint mismatch"
    return "matched", "ok"


def evaluate_passed_receipt_inheritance(
    repo_root: Path | str | None,
    pr: Mapping[str, Any],
    *,
    head_sha: str,
    latest: Any,
    run_count: int,
) -> tuple[bool, Any | None]:
    """Evaluate whether a prior `passed` receipt can be inherited for `head_sha`."""
    if latest.head == head_sha:
        return True, None
    if not getattr(latest, "fp", ""):
        return False, None
    inh_state, inh_reason = check_pr_receipt_inheritance(
        repo_root,
        base_sha=str(pr.get("baseRefOid") or ""),
        head_sha=head_sha,
        receipt_head=latest.head,
        receipt_fp=latest.fp,
        pr_number=int(pr["number"]),
    )
    if inh_state == "unknown":
        from scripts.ci.owner_gate_state import PRGateAction
        print(f"[owner-gate] WARNING: PR #{int(pr['number'])} diff fingerprint verification unknown: {inh_reason}", file=sys.stderr)
        return False, PRGateAction(
            pr_number=int(pr["number"]), head_sha=head_sha, action="git_fingerprint_unknown",
            run_number=run_count, status="transient_error", detail=inh_reason,
        )
    return inh_state == "matched", None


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
    signature: str | None = None,
) -> str:
    """Format an HTML comment owner-gate receipt, optionally embedding `fp=<hex>` and `sig=<128-hex>`."""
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
    sig_part = ""
    if signature is not None and str(signature).strip():
        norm_sig = str(signature).strip().lower()
        if not _SIG_HEX_RE.fullmatch(norm_sig):
            raise ValueError(f"Invalid 128-hex receipt signature: {signature!r}")
        sig_part = f" sig={norm_sig}"
    return f"<!-- aimba-owner-gate: run={run}/2 head={norm_head} status={status}{fp_part}{sig_part} -->"


def build_owner_gate_receipt_comment(
    run: int,
    head_sha: str,
    status: str,
    summary: str,
    *,
    diff_fingerprint: str | None = None,
    signature: str | None = None,
    max_comment_chars: int = 65000,
) -> str:
    """Render full owner-gate PR comment body with structured receipt header."""
    receipt = format_owner_gate_receipt(
        run, head_sha, status, diff_fingerprint=diff_fingerprint, signature=signature
    )
    titles = {
        "passed": f"### AIMBA Owner Gate — Passed (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "changes_requested": f"### AIMBA Owner Gate — Changes Requested (Run {run}/{MAX_OWNER_GATE_RUNS})",
        "auto_bypassed": f"### AIMBA Owner Gate — Auto-Bypassed (Cap {MAX_OWNER_GATE_RUNS}/{MAX_OWNER_GATE_RUNS} Reached)",
    }
    safe_summary = summary.strip().replace("<!--", "&lt;!--") if summary and summary.strip() else ""
    detail = f"\n\n{safe_summary}" if safe_summary else ""
    full = f"{receipt}\n{titles[status]}\n- Head: `{head_sha[:12]}`{detail}\n"
    if max_comment_chars > 0 and len(full) > max_comment_chars:
        suffix = "\n... [truncated]\n"
        budget = max(len(receipt), max_comment_chars - len(suffix))
        return f"{full[:budget].rstrip()}{suffix}"
    return full


def parse_trusted_receipts(
    comments: Sequence[Mapping[str, Any]],
    *,
    trusted_logins: frozenset[str],
) -> list[Any]:
    """Parse trusted aimba-owner-gate HTML receipts (supporting optional `fp=<hex>`)."""
    from scripts.ci.owner_gate_state import OwnerGateReceipt, _comment_author_login, strip_markdown_non_prose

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
                    sig=(m.group("sig") or "").lower(),
                )
            )
    return receipts


def handle_stale_passed_or_bypassed_receipt(
    *, repo: str, pr: Mapping[str, Any], pr_number: int, head_sha: str,
    comments: Sequence[Mapping[str, Any]], latest: Any, run_count: int,
    trusted_logins: frozenset[str], max_runs: int, retry_label: str,
    attempt_state_path: Path | None = None, cycle_deadline: float | None, clock_fn: Callable[[], float] | None,
    has_explicit_retry_trigger_fn: Callable[..., bool], remove_retry_label_fn: Callable[[str, int], None],
    safe_remove_retry_label_fn: Callable[[Callable[[str, int], None], str, int], None],
    try_reserve_attempt_fn: Callable[..., bool], execute_reserved_run_fn: Callable[[int], tuple[bool, Any]],
    make_transient_rollback_action_fn: Callable[..., Any], pre_dispatch_budget_error_cls: type[Exception],
    action_cls: type[Any], reissue_auto_bypass_fn: Callable[[], Any] | None = None,
) -> Any:
    """Evaluate a PR whose latest trusted receipt is passed/auto_bypassed on a stale head."""
    has_retry_label = any(
        str(lbl.get("name") if isinstance(lbl, Mapping) else lbl).strip().lower() == retry_label.strip().lower()
        for lbl in (pr.get("labels") or ())
    )
    has_explicit_retry = has_explicit_retry_trigger_fn(
        pr, comments, after_receipt=latest, trusted_logins=trusted_logins,
    )
    if latest.status != "auto_bypassed" and run_count >= max_runs and not has_explicit_retry:
        print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run_count={run_count} head={head_sha[:12]} (cap reached on stale passed head; fail-closed)", file=sys.stderr)
        return action_cls(
            pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=run_count,
            detail=f"{max_runs}-run Owner review hard cap reached; fail-closed on stale head {head_sha[:12]}",
        )
    if not has_explicit_retry:
        print(f"[owner-gate] INFO [STALE_HEAD_AWAITING_RETRY]: pr=#{pr_number} head={head_sha[:12]} receipt_head={latest.head[:12]} receipt_status={latest.status} (skipping without explicit retry trigger)", file=sys.stderr)
        return action_cls(
            pr_number=pr_number, head_sha=head_sha, action="awaiting_explicit_retry",
            run_number=run_count, status=latest.status,
            detail=f"latest {latest.status} receipt is for stale head {latest.head[:12]}; awaiting explicit retry",
        )
    if run_count >= max_runs:
        if reissue_auto_bypass_fn is None:
            if latest.status != "auto_bypassed" and has_retry_label:
                safe_remove_retry_label_fn(remove_retry_label_fn, repo, pr_number)
            print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run_count={run_count} head={head_sha[:12]} (cap reached on stale {latest.status} head; fail-closed)", file=sys.stderr)
            return action_cls(
                pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=run_count,
                detail=f"{max_runs}-run Owner review hard cap reached; fail-closed on stale head {head_sha[:12]}",
            )
        act = reissue_auto_bypass_fn()
        if has_retry_label:
            safe_remove_retry_label_fn(remove_retry_label_fn, repo, pr_number)
        return act
    next_run = run_count + 1
    if cycle_deadline is not None and (clock_fn or time.monotonic)() >= cycle_deadline:
        return make_transient_rollback_action_fn(
            pr_number, head_sha,
            pre_dispatch_budget_error_cls(f"PR #{pr_number}: cycle deadline reached before run {next_run} reservation"),
            run_number=run_count,
        )
    if not try_reserve_attempt_fn(attempt_state_path, repo, pr_number, next_run, head_sha):
        print(f"[owner-gate] INFO [ATTEMPT_ALREADY_RECORDED]: pr=#{pr_number} run={next_run} head={head_sha[:12]} (stale head retry)", file=sys.stderr)
        return action_cls(pr_number=pr_number, head_sha=head_sha, action="attempt_already_recorded", run_number=next_run)
    preserve_retry_label = True
    try:
        preserve_retry_label, act = execute_reserved_run_fn(next_run)
        return act
    finally:
        if not preserve_retry_label and has_retry_label:
            safe_remove_retry_label_fn(remove_retry_label_fn, repo, pr_number)


def resolve_post_cap_diff_fingerprint(
    repo_root: Path, pr: Mapping[str, Any], *, head_sha: str, latest: Any,
) -> tuple[bool, str | None]:
    if head_sha == latest.head:
        return True, None
    current_fp = resolve_pr_diff_fingerprint(repo_root, pr, head_sha=head_sha)
    if pr_diff_fingerprint_matches(getattr(latest, "fp", None), current_fp):
        return True, current_fp
    return False, current_fp

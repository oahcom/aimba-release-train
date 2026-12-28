"""Fail-closed tree-equivalent squash prefix skip for release-train integration replay."""
from __future__ import annotations

import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

sys.modules.setdefault("_release_train_tree_prefix_skip", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_tree_prefix_skip", sys.modules[__name__])

try:
    from scripts.ci._release_train_turbo_runtime import parse_bounded_float_env, parse_clamped_env
    from scripts.ci.release_train_common import is_hex40, parse_bool_env
    from scripts.ci.release_train_signal_guard import run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from _release_train_turbo_runtime import parse_bounded_float_env, parse_clamped_env  # type: ignore[no-redef]
    from release_train_common import is_hex40, parse_bool_env  # type: ignore[no-redef]
    from release_train_signal_guard import run_cancellable_subprocess  # type: ignore[no-redef]

_GIT_BATCH_SIZE = 200
PATCH_ID_LOOKBACK_ENV = "AIMBA_PATCH_ID_LOOKBACK"
DEFAULT_PATCH_ID_LOOKBACK = 200
MIN_PATCH_ID_LOOKBACK = 1
MAX_PATCH_ID_LOOKBACK = 2000
SKIP_PATCH_ID_PROMOTED_REPLAY_ENV = "AIMBA_SKIP_PATCH_ID_PROMOTED_REPLAY"
_REVERT_REF_RE = re.compile(r"(?i)^This reverts commit ([0-9a-fA-F]{40})\.?[ \t]*$")
_REVERT_SUBJECT_RE = re.compile(r"(?i)^Revert\b")
_TRAILER_CONT_RE = re.compile(
    r"^(?:[A-Za-z0-9][A-Za-z0-9-]*:[ \t]+\S|\(cherry picked from commit [0-9a-fA-F]{40}\)[ \t]*$)"
)


def _log_fallback(reason: str, main_ref: str, queue_len: int) -> None:
    print(
        "[release-train] event=replay_tree_equivalent_prefix_fallback "
        f"reason={reason} main_sha={main_ref[:12]} queue_len={queue_len}",
        file=sys.stderr,
        flush=True,
    )


def _run_git_cmd(
    args: Sequence[str],
    *,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> subprocess.CompletedProcess[str]:
    if run_git is not None:
        return run_git(args)
    return subprocess.run(
        ["git", *args],
        cwd=tmpdir,
        capture_output=True,
        text=True,
        timeout=60,
    )


def _resolve_tree_sha(
    ref: str,
    *,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> Optional[str]:
    proc = _run_git_cmd(["rev-parse", "--verify", "--quiet", f"{ref}^{{tree}}"], tmpdir=tmpdir, run_git=run_git)
    if getattr(proc, "returncode", 1) != 0:
        return None
    tree_sha = str(getattr(proc, "stdout", "") or "").strip().lower()
    return tree_sha if is_hex40(tree_sha) else None


def _collect_main_ancestor_trees(
    merge_base: str,
    main_commit: str,
    *,
    merge_base_tree: str,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> tuple[Optional[Dict[str, str]], Optional[str]]:
    """Map tree SHA -> newest commit SHA on first-parent history merge_base..main_commit.

    Verifies ``merge_base`` lies strictly on ``main_commit``'s ``--first-parent`` chain
    and excludes commits whose tree equals ``merge_base_tree`` (degenerate empty/revert).
    """
    proc = _run_git_cmd(
        ["log", "--first-parent", "--format=%H %T %P", f"{merge_base}..{main_commit}"],
        tmpdir=tmpdir,
        run_git=run_git,
    )
    if getattr(proc, "returncode", 1) != 0:
        return None, "main_tree_scan_failed"
    tree_to_main: Dict[str, str] = {}
    expected_commit = main_commit
    saw_commit = False
    for raw_line in str(getattr(proc, "stdout", "") or "").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            return None, "main_tree_scan_failed"
        commit_sha, tree_sha = parts[0].lower(), parts[1].lower()
        parents = [p.lower() for p in parts[2:]]
        if not (is_hex40(commit_sha) and is_hex40(tree_sha)) or any(not is_hex40(p) for p in parents):
            return None, "main_tree_scan_failed"
        if commit_sha != expected_commit:
            return None, "merge_base_not_on_first_parent"
        saw_commit = True
        if tree_sha != merge_base_tree:
            tree_to_main.setdefault(tree_sha, commit_sha)
        if not parents:
            return None, "merge_base_not_on_first_parent"
        expected_commit = parents[0]
    if not saw_commit or expected_commit != merge_base:
        return None, "merge_base_not_on_first_parent"
    return tree_to_main, None


def _collect_queue_trees(
    normalized_shas: Sequence[str],
    *,
    tmpdir: str,
    run_git: Optional[Callable[[Sequence[str]], Any]],
) -> Optional[Dict[str, str]]:
    """Resolve commit -> tree SHA for every commit in the release queue (fail-closed)."""
    commit_to_tree: Dict[str, str] = {}
    for start in range(0, len(normalized_shas), _GIT_BATCH_SIZE):
        chunk = normalized_shas[start:start + _GIT_BATCH_SIZE]
        proc = _run_git_cmd(
            ["show", "-s", "--format=%H %T", *chunk],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(proc, "returncode", 1) != 0:
            return None
        for raw_line in str(getattr(proc, "stdout", "") or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) != 2:
                return None
            commit_sha, tree_sha = parts[0].lower(), parts[1].lower()
            if not (is_hex40(commit_sha) and is_hex40(tree_sha)):
                return None
            commit_to_tree[commit_sha] = tree_sha
    if any(sha not in commit_to_tree for sha in normalized_shas):
        return None
    return commit_to_tree


def _find_tree_equivalent_squash_prefix_shas(
    tmpdir: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    *,
    run_git: Optional[Callable[[Sequence[str]], Any]] = None,
) -> set[str]:
    """Return the longest release-queue prefix MAIN..X whose X^{tree} equals a main commit tree.

    Fail-closed contract:
    - Returns ``set()`` on empty queue, invalid SHAs, any non-zero git exit code, or git error.
    - Requires ``git rev-parse --verify X^{tree}`` and ``git rev-parse --verify M^{tree}`` to be
      100% byte-identical 40-hex tree SHAs where ``M`` is ``main_sha`` or a strict ancestor of
      ``main_sha`` after ``merge_base(main_sha, raw_commit_shas[0])``.
    - Requires every commit in ``raw_commit_shas[:cutoff_index + 1]`` to be contained in
      ``git rev-list main_sha..X`` so no commit outside ``X``'s ancestry can ever be skipped.
    """
    ordered_shas: List[str] = [str(s).strip() for s in raw_commit_shas if str(s).strip()]
    main_ref = str(main_sha or "").strip()
    if not ordered_shas or not main_ref:
        return set()

    normalized_shas = [s.lower() for s in ordered_shas]
    if any(not is_hex40(s) for s in normalized_shas):
        _log_fallback("invalid_queue_sha", main_ref, len(ordered_shas))
        return set()

    try:
        main_proc = _run_git_cmd(
            ["rev-parse", "--verify", "--quiet", f"{main_ref}^{{commit}}"],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(main_proc, "returncode", 1) != 0:
            _log_fallback("main_rev_parse_failed", main_ref, len(ordered_shas))
            return set()
        main_commit = str(getattr(main_proc, "stdout", "") or "").strip().lower()
        if not is_hex40(main_commit):
            _log_fallback("invalid_main_commit_sha", main_ref, len(ordered_shas))
            return set()

        mb_proc = _run_git_cmd(
            ["merge-base", "--all", main_commit, normalized_shas[0]],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(mb_proc, "returncode", 1) != 0:
            _log_fallback("merge_base_failed", main_commit, len(ordered_shas))
            return set()
        raw_merge_bases = [
            line.strip().lower()
            for line in str(getattr(mb_proc, "stdout", "") or "").splitlines()
            if line.strip()
        ]
        if not raw_merge_bases or any(not is_hex40(sha) for sha in raw_merge_bases):
            _log_fallback("invalid_merge_base_sha", main_commit, len(ordered_shas))
            return set()
        unique_merge_bases = list(dict.fromkeys(raw_merge_bases))
        if len(unique_merge_bases) != 1:
            _log_fallback("multiple_merge_bases", main_commit, len(ordered_shas))
            return set()
        merge_base = unique_merge_bases[0]
        if merge_base == main_commit:
            return set()

        merge_base_tree = _resolve_tree_sha(merge_base, tmpdir=tmpdir, run_git=run_git)
        if not merge_base_tree:
            _log_fallback("merge_base_tree_resolve_failed", main_commit, len(ordered_shas))
            return set()

        main_trees, main_scan_error = _collect_main_ancestor_trees(
            merge_base,
            main_commit,
            merge_base_tree=merge_base_tree,
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if main_trees is None:
            _log_fallback(main_scan_error or "main_tree_scan_failed", main_commit, len(ordered_shas))
            return set()
        if not main_trees:
            return set()

        queue_trees = _collect_queue_trees(normalized_shas, tmpdir=tmpdir, run_git=run_git)
        if queue_trees is None:
            _log_fallback("queue_tree_scan_failed", main_commit, len(ordered_shas))
            return set()

        cutoff_idx: Optional[int] = None
        matched_main_sha = ""
        for idx in range(len(normalized_shas) - 1, -1, -1):
            candidate_tree = queue_trees[normalized_shas[idx]]
            if candidate_tree in main_trees:
                cutoff_idx = idx
                matched_main_sha = main_trees[candidate_tree]
                break

        if cutoff_idx is None:
            return set()

        cutoff_sha = normalized_shas[cutoff_idx]
        x_tree = _resolve_tree_sha(cutoff_sha, tmpdir=tmpdir, run_git=run_git)
        m_tree = _resolve_tree_sha(matched_main_sha, tmpdir=tmpdir, run_git=run_git)
        if not x_tree or not m_tree or x_tree != m_tree:
            _log_fallback("tree_verification_mismatch", main_commit, len(ordered_shas))
            return set()
        if m_tree == merge_base_tree:
            _log_fallback("degenerate_merge_base_tree_match", main_commit, len(ordered_shas))
            return set()

        if matched_main_sha != main_commit:
            anc_proc = _run_git_cmd(
                ["merge-base", "--is-ancestor", matched_main_sha, main_commit],
                tmpdir=tmpdir,
                run_git=run_git,
            )
            if getattr(anc_proc, "returncode", 1) != 0:
                _log_fallback("main_ancestry_verification_failed", main_commit, len(ordered_shas))
                return set()

        reach_proc = _run_git_cmd(
            ["rev-list", f"{main_commit}..{cutoff_sha}"],
            tmpdir=tmpdir,
            run_git=run_git,
        )
        if getattr(reach_proc, "returncode", 1) != 0:
            _log_fallback("prefix_containment_check_failed", main_commit, len(ordered_shas))
            return set()
        reachable_in_cutoff = {
            line.strip().lower()
            for line in str(getattr(reach_proc, "stdout", "") or "").splitlines()
            if line.strip()
        }
        prefix_normalized = normalized_shas[:cutoff_idx + 1]
        if any(sha not in reachable_in_cutoff for sha in prefix_normalized):
            _log_fallback("prefix_not_contained_in_cutoff", main_commit, len(ordered_shas))
            return set()

        skipped = set(ordered_shas[:cutoff_idx + 1])
        print(
            "[release-train] event=replay_skipped_tree_equivalent_prefix "
            f"skipped_count={len(skipped)} cutoff_sha={cutoff_sha[:12]} "
            f"main_match_sha={matched_main_sha[:12]} tree_sha={x_tree[:12]} "
            f"main_sha={main_commit[:12]} matched_is_main_head={matched_main_sha == main_commit}",
            file=sys.stderr,
            flush=True,
        )
        return skipped
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as exc:
        _log_fallback(f"git_exception:{type(exc).__name__}", main_ref, len(ordered_shas))
        return set()


def _compute_verbatim_patch_id(gh: Any, tmpdir: str, sha: str, patch_ids: Dict[str, str]) -> str:
    """Compute and memoize git verbatim patch-id for cherry-pick footer checks (Fail-Closed).

    Intentionally uses ``git show --first-parent --unified=0`` rather than the shared
    plumbing ``_collect_diff_tree_patch_ids`` (``git diff-tree -p --binary`` with default
    3-line context): footer matching compares an original commit against a cherry-picked
    commit whose surrounding context lines may have drifted, and also handles merge commits
    via ``--first-parent``.
    """
    if sha in patch_ids:
        return patch_ids[sha]
    patch = gh._run(
        ["git", "show", "--first-parent", "--format=", "--unified=0", "--no-color", "--binary", sha],
        cwd=tmpdir,
    )
    result = _run_git_cancellable(tmpdir, ["patch-id", "--verbatim"], input_text=patch)
    if result.returncode:
        raise RuntimeError(f"Could not compute verbatim patch-id for {sha}: {result.stderr.strip()}")
    tokens = result.stdout.split()
    patch_ids[sha] = tokens[0] if tokens else ""
    return patch_ids[sha]


def resolve_patch_id_lookback(explicit: Optional[int] = None) -> int:
    """Resolve patch-id lookback window (env clamped to [1, 2000], explicit >= 1 honored verbatim)."""
    if explicit is not None:
        if isinstance(explicit, bool) or not isinstance(explicit, int) or explicit < MIN_PATCH_ID_LOOKBACK:
            raise ValueError("lookback must be >= 1")
        return explicit
    return int(
        parse_clamped_env(
            PATCH_ID_LOOKBACK_ENV, DEFAULT_PATCH_ID_LOOKBACK,
            min_value=MIN_PATCH_ID_LOOKBACK, max_value=MAX_PATCH_ID_LOOKBACK,
            as_int=True, log_prefix="[release-train]",
        )
    )


def resolve_skip_patch_id_promoted_replay(env: Optional[Mapping[str, str]] = None) -> bool:
    """Resolve kill-switch enabling pre-audit patch-id promoted queue deduplication (default True)."""
    return parse_bool_env(SKIP_PATCH_ID_PROMOTED_REPLAY_ENV, default=True, env=env, on_invalid="false", log_prefix="[release-train]")


def _resolve_patch_id_timeout(timeout: Optional[float] = None) -> float:
    return parse_bounded_float_env(
        "AIMBA_REPLAY_GIT_TIMEOUT_SECONDS", 60.0,
        min_value=0.0 if timeout is not None else 10.0, max_value=1800.0,
        strict_min=(timeout is not None), explicit=timeout,
    )


def _run_git_cancellable(
    repo_dir: str, args: Sequence[str], *, input_text: Optional[str] = None, timeout: Optional[float] = None,
) -> subprocess.CompletedProcess[str]:
    return run_cancellable_subprocess(
        ["git", *args], cwd=repo_dir, input_text=input_text, timeout=_resolve_patch_id_timeout(timeout),
    )


def _run_git_cancellable_bytes(
    repo_dir: str, args: Sequence[str], *, input_bytes: Optional[bytes] = None, timeout: Optional[float] = None,
) -> subprocess.CompletedProcess[bytes]:
    return run_cancellable_subprocess(
        ["git", *args], cwd=repo_dir, input_bytes=input_bytes, text=False, timeout=_resolve_patch_id_timeout(timeout),
    )


def _patch_ids_from_diff_stream_bytes(repo_dir: str, diff_stdout: bytes, *, timeout: Optional[float] = None) -> Dict[str, str]:
    if not diff_stdout:
        return {}
    proc = _run_git_cancellable_bytes(repo_dir, ["patch-id", "--verbatim"], input_bytes=diff_stdout, timeout=timeout)
    if proc.returncode != 0:
        err_txt = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Fail-Closed: git patch-id --verbatim failed: {err_txt}")
    mapping: Dict[str, str] = {}
    for line in proc.stdout.decode("ascii", errors="replace").splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        pid, sha = parts[0].strip().lower(), parts[1].strip().lower()
        if is_hex40(pid) and is_hex40(sha) and sha != "0" * 40:
            mapping[sha] = pid
    return mapping


def _extract_revert_trailer_targets(msg: str) -> List[str]:
    """Extract 40-hex SHAs from standalone revert lines.

    For `Revert ...` subjects, scan all body paragraphs so reason text, `Conflicts:`
    blocks, or GitHub squash sections after `This reverts commit <sha>.` do not hide
    the revert target; overlap/reverse-patch validation still gates unrelated refs.
    For non-Revert subjects, scan only trailing pure revert/trailer paragraphs.
    """
    paragraphs: List[List[str]] = []
    current: List[str] = []
    for raw_line in msg.splitlines():
        if raw_line.strip():
            current.append(raw_line)
        elif current:
            paragraphs.append(current)
            current = []
    if current:
        paragraphs.append(current)
    if len(paragraphs) < 2:
        return []
    subject = paragraphs[0][0].strip() if paragraphs[0] else ""
    if _REVERT_SUBJECT_RE.match(subject):
        found_all: List[str] = []
        for para in paragraphs[1:]:
            for line in para:
                match = _REVERT_REF_RE.match(line)
                if match:
                    found_all.append(match.group(1).lower())
        return list(dict.fromkeys(found_all))
    found: List[str] = []
    for para in reversed(paragraphs[1:]):
        para_refs: List[str] = []
        for line in para:
            match = _REVERT_REF_RE.match(line)
            if match:
                para_refs.append(match.group(1).lower())
            elif not _TRAILER_CONT_RE.match(line):
                return list(dict.fromkeys(found))
        found = para_refs + found
    return list(dict.fromkeys(found))


def _collect_window_log_and_reverts(
    repo_dir: str, promoted_ref: str, lookback: int, *, timeout: Optional[float] = None,
) -> Tuple[List[str], Dict[str, List[str]]]:
    proc = _run_git_cancellable_bytes(
        repo_dir, ["log", "--no-merges", "--reverse", "--format=%H%x00%B%x1e", "-n", str(lookback), promoted_ref],
        timeout=timeout,
    )
    if proc.returncode != 0:
        err_txt = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Fail-Closed: cannot inspect {promoted_ref} history for patch-id idempotency: {err_txt}")
    ordered: List[str] = []
    reverts: Dict[str, List[str]] = {}
    for rec in proc.stdout.decode("utf-8", errors="replace").split("\x1e"):
        rec = rec.strip("\r\n")
        if not rec or "\x00" not in rec:
            continue
        raw_sha, msg = rec.split("\x00", 1)
        sha = raw_sha.strip().lower()
        if not is_hex40(sha):
            continue
        ordered.append(sha)
        refs = _extract_revert_trailer_targets(msg)
        if refs:
            reverts[sha] = refs
    return ordered, reverts


def _collect_diff_tree_patch_ids(
    repo_dir: str,
    shas: Sequence[str],
    *,
    reverse: bool = False,
    timeout: Optional[float] = None,
) -> Dict[str, str]:
    """Compute single-commit or batch verbatim patch-ids via plumbing git diff-tree (raw bytes).

    Shared by ``release_train_evidence.compute_commit_patch_id`` (single commit) and
    promoted-window/queue scanning (batch). Uses default 3-line context without ``-M``
    so user diff/rename/color config cannot cause drift, and streams raw bytes into
    ``git patch-id --verbatim`` so non-UTF-8 commit diffs never crash or change patch-ids.
    """
    if not shas:
        return {}
    cmd = ["diff-tree", "--stdin", "--pretty=format:commit %H", "-p"]
    if reverse:
        cmd.extend(["-R", "--src-prefix=b/", "--dst-prefix=a/"])
    cmd.append("--binary")
    result: Dict[str, str] = {}
    for start in range(0, len(shas), _GIT_BATCH_SIZE):
        chunk = shas[start:start + _GIT_BATCH_SIZE]
        payload = ("\n".join(chunk) + "\n").encode("ascii")
        proc = _run_git_cancellable_bytes(repo_dir, cmd, input_bytes=payload, timeout=timeout)
        if proc.returncode != 0:
            err_txt = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Fail-Closed: diff-tree batch failed (reverse={reverse}): {err_txt}")
        result.update(_patch_ids_from_diff_stream_bytes(repo_dir, proc.stdout, timeout=timeout))
    return result


def _cancel_active_patch_sha(
    active_shas_by_pid: Dict[str, List[str]],
    pid: str,
) -> bool:
    active = active_shas_by_pid.get(pid) if pid else None
    if not active:
        return False
    active.pop()
    return True


def _collect_diff_tree_changed_files(
    repo_dir: str,
    shas: Sequence[str],
    *,
    timeout: Optional[float] = None,
) -> Dict[str, Set[bytes]]:
    """Collect changed raw file paths per commit via plumbing git diff-tree -z (no -M/config drift)."""
    if not shas:
        return {}
    cmd = ["diff-tree", "--root", "--stdin", "--pretty=format:%H", "--name-only", "-r", "--no-renames", "-z"]
    result: Dict[str, Set[bytes]] = {}
    for start in range(0, len(shas), _GIT_BATCH_SIZE):
        chunk = shas[start:start + _GIT_BATCH_SIZE]
        payload = ("\n".join(chunk) + "\n").encode("ascii")
        proc = _run_git_cancellable_bytes(repo_dir, cmd, input_bytes=payload, timeout=timeout)
        if proc.returncode != 0:
            err_txt = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Fail-Closed: diff-tree changed-files batch failed: {err_txt}")
        for rec in proc.stdout.split(b"\x00\x00"):
            if not rec or b"\n" not in rec:
                continue
            raw_sha, raw_paths = rec.split(b"\n", 1)
            sha = raw_sha.decode("ascii", errors="replace").strip().lower()
            if not is_hex40(sha):
                continue
            paths = {p for p in raw_paths.split(b"\x00") if p}
            if paths:
                result[sha] = paths
    return result


def _collect_needed_changed_files(
    repo_dir: str,
    ordered: Sequence[str],
    reverts_by_sha: Mapping[str, Sequence[str]],
    known_in_window: Set[str],
    fwd_by_sha: Mapping[str, str],
    rev_by_sha: Mapping[str, str],
    *,
    timeout: Optional[float] = None,
) -> Dict[str, Set[bytes]]:
    needed: Set[str] = set()
    for sha in ordered:
        rev = rev_by_sha.get(sha, "")
        for target in reverts_by_sha.get(sha, ()):
            target_fwd = fwd_by_sha.get(target, "")
            if target in known_in_window and not (rev and target_fwd and rev == target_fwd):
                needed.add(sha)
                needed.add(target)
    if not needed:
        return {}
    return _collect_diff_tree_changed_files(repo_dir, [s for s in ordered if s in needed], timeout=timeout)


def _evaluate_revert_trailers(
    sha: str,
    reverted_targets: Sequence[str],
    rev: str,
    *,
    known_in_window: Set[str],
    fwd_by_sha: Mapping[str, str],
    changed_files_by_sha: Mapping[str, Set[bytes]],
    active_shas_by_pid: Dict[str, List[str]],
    effective_revert_shas: Set[str],
) -> Tuple[bool, bool, bool]:
    """Return (cancelled, has_matched_other, has_out_of_window) for validated trailer targets."""
    cancelled = False
    has_matched_other = False
    has_out_of_window = False
    sha_files = changed_files_by_sha.get(sha)
    for reverted_sha in reverted_targets:
        if reverted_sha not in known_in_window:
            has_out_of_window = True
            continue
        rev_fwd = fwd_by_sha.get(reverted_sha, "")
        exact_rev = bool(rev and rev_fwd and rev == rev_fwd)
        target_files = changed_files_by_sha.get(reverted_sha)
        overlaps = bool(sha_files and target_files and (sha_files & target_files))
        if not (exact_rev or overlaps):
            continue
        active_tgt = active_shas_by_pid.get(rev_fwd) if rev_fwd else None
        if active_tgt and reverted_sha in active_tgt:
            active_tgt.remove(reverted_sha)
            cancelled = True
        elif reverted_sha not in effective_revert_shas:
            has_matched_other = True
    return cancelled, has_matched_other, has_out_of_window


def collect_net_promoted_patch_ids(
    repo_dir: str,
    promoted_ref: str = "origin/main",
    *,
    lookback: Optional[int] = None,
    timeout: Optional[float] = None,
) -> Set[str]:
    """Collect net active patch-ids on promoted_ref after chronological forward/reverse revert cancellation.

    Cross-window double reverts (A outside lookback, R=revert(A) and R2=revert(R) inside
    lookback) intentionally remain fail-safe (R2 is not added to promoted patch-ids):
    within a bounded window, [R, R2] is indistinguishable from [R1=revert(R0), R2=revert(R1)]
    where A0 -> R0 -> R1 -> R2 leaves A0 net-reverted (odd parity). Treating R2 as active
    without walking unbounded history could falsely skip a removal commit.
    """
    eff_lookback = resolve_patch_id_lookback(explicit=lookback)
    ordered, reverts_by_sha = _collect_window_log_and_reverts(repo_dir, promoted_ref, eff_lookback, timeout=timeout)
    if not ordered:
        return set()
    fwd_by_sha = _collect_diff_tree_patch_ids(repo_dir, ordered, reverse=False, timeout=timeout)
    rev_by_sha = _collect_diff_tree_patch_ids(repo_dir, ordered, reverse=True, timeout=timeout)
    known_in_window = set(ordered)
    changed_files_by_sha = _collect_needed_changed_files(
        repo_dir, ordered, reverts_by_sha, known_in_window, fwd_by_sha, rev_by_sha, timeout=timeout,
    )
    active_shas_by_pid: Dict[str, List[str]] = {}
    effective_revert_shas: Set[str] = set()
    for sha in ordered:
        fwd, rev = fwd_by_sha.get(sha, ""), rev_by_sha.get(sha, "")
        reverted_targets = reverts_by_sha.get(sha, ())
        cancelled, has_matched_other, has_out_of_window = _evaluate_revert_trailers(
            sha, reverted_targets, rev,
            known_in_window=known_in_window, fwd_by_sha=fwd_by_sha,
            changed_files_by_sha=changed_files_by_sha,
            active_shas_by_pid=active_shas_by_pid,
            effective_revert_shas=effective_revert_shas,
        )
        if not cancelled and not reverted_targets and fwd and fwd != rev:
            cancelled = _cancel_active_patch_sha(active_shas_by_pid, rev)
        if cancelled:
            effective_revert_shas.add(sha)
        elif fwd and fwd != rev and not has_matched_other and not has_out_of_window:
            active_shas_by_pid.setdefault(fwd, []).append(sha)
    return {pid for pid, shas in active_shas_by_pid.items() if shas}


def _filter_single_parent_shas(repo_dir: str, norms: Sequence[str], *, timeout: Optional[float] = None) -> List[str]:
    singles: List[str] = []
    for start in range(0, len(norms), _GIT_BATCH_SIZE):
        chunk = norms[start:start + _GIT_BATCH_SIZE]
        proc = _run_git_cancellable(repo_dir, ["rev-list", "--no-walk", "--parents", "--stdin"], input_text="\n".join(chunk) + "\n", timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(f"Fail-Closed: rev-list --parents failed: {proc.stderr.strip()}")
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) == 2 and all(is_hex40(p.lower()) for p in parts):
                singles.append(parts[0].lower())
    return singles


def _batch_compute_queue_patch_ids(
    repo_dir: str, singles: Sequence[str], cache: Dict[Tuple[str, str], Optional[str]], *, timeout: Optional[float] = None,
) -> None:
    missing = [s for s in singles if (repo_dir, s) not in cache]
    if not missing:
        return
    parsed = _collect_diff_tree_patch_ids(repo_dir, missing, reverse=False, timeout=timeout)
    for sha in missing:
        cache[(repo_dir, sha)] = parsed.get(sha)


def _find_patch_id_promoted_queue_shas(
    tmpdir: str,
    main_sha: str,
    raw_commit_shas: Sequence[str],
    already_replayed_shas: set[str],
    *,
    candidate_shas: Optional[set[str]] = None,
    lookback: Optional[int] = None,
    patch_id_cache: Optional[Dict[Tuple[str, str], Optional[str]]] = None,
    timeout: Optional[float] = None,
) -> set[str]:
    """Return raw queue SHAs whose net-active verbatim patch-id already sits on main's recent window."""
    if not resolve_skip_patch_id_promoted_replay():
        return set()
    replayed_norms = {str(s).strip().lower() for s in already_replayed_shas if str(s or "").strip()}
    cand_norms = {str(s).strip().lower() for s in candidate_shas if str(s or "").strip()} if candidate_shas is not None else None
    raw_by_norm: Dict[str, List[str]] = {}
    for raw in raw_commit_shas:
        norm = str(raw).strip().lower()
        if not is_hex40(norm) or norm in replayed_norms or (cand_norms is not None and norm not in cand_norms):
            continue
        raw_by_norm.setdefault(norm, []).append(raw)
    if not raw_by_norm:
        return set()
    eff_lookback = resolve_patch_id_lookback(explicit=lookback)
    cache: Dict[Tuple[str, str], Optional[str]] = patch_id_cache if patch_id_cache is not None else {}
    try:
        promoted = collect_net_promoted_patch_ids(tmpdir, main_sha, lookback=eff_lookback, timeout=timeout)
        if not promoted:
            return set()
        singles = _filter_single_parent_shas(tmpdir, list(raw_by_norm.keys()), timeout=timeout)
        _batch_compute_queue_patch_ids(tmpdir, singles, cache, timeout=timeout)
    except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
        print(
            f"[release-train] event=replay_patch_id_promoted_scan_fallback reason={type(exc).__name__} "
            f"main_sha={str(main_sha)[:12]} lookback={eff_lookback}",
            file=sys.stderr, flush=True,
        )
        return set()
    hits = {raw for norm in singles if (pid := cache.get((tmpdir, norm))) and pid in promoted for raw in raw_by_norm[norm]}
    if hits:
        print(
            f"[release-train] event=replay_skipped_patch_id_promoted skipped_count={len(hits)} "
            f"main_sha={str(main_sha)[:12]} lookback={eff_lookback}",
            file=sys.stderr, flush=True,
        )
    return hits

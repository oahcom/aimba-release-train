"""Read-only git state probes shared by the release-train replay, sync, and merge-back paths."""
from __future__ import annotations

import os, re, subprocess, sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_git_probes", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_git_probes", sys.modules[__name__])

try:
    from scripts.ci._release_train_turbo_runtime import parse_bounded_float_env
    from scripts.ci.release_train_common import is_hex40
    from scripts.ci.release_train_signal_guard import RunCancelledError, run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from _release_train_turbo_runtime import parse_bounded_float_env  # type: ignore[no-redef]
    from release_train_common import is_hex40  # type: ignore[no-redef]
    from release_train_signal_guard import RunCancelledError, run_cancellable_subprocess  # type: ignore[no-redef]

REPLAY_GIT_TIMEOUT_SECONDS_ENV = "AIMBA_REPLAY_GIT_TIMEOUT_SECONDS"
DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS = 120.0
DEFAULT_REPLAY_GIT_TERMINATE_GRACE_SECONDS = 2.0

ORIGIN_PROVEN_RELEASE = "PROVEN_RELEASE_ORIGINATED"
ORIGIN_UNPROVEN_CHERRY_PICK = "UNPROVEN_CHERRY_PICK"
ORIGIN_GENUINE_DIRECT_MAIN = "GENUINE_DIRECT_MAIN"
CHERRY_PICK_FOOTER_RE = re.compile(r"(?m)^\(cherry picked from commit ([0-9a-f]{40})\)$")
COMBINE_SUBJECT_PREFIX = "feat(combine):"
VERBATIM_U0_SHOW_FLAGS: Tuple[str, ...] = ("show", "--first-parent", "--format=", "--unified=0", "--no-color", "--binary")


def run_replay_git(
    repo_dir: str, args: Sequence[str], *, timeout: Optional[float] = None,
    default_timeout: float = DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, env: Optional[Mapping[str, str]] = None,
    grace_seconds: float = DEFAULT_REPLAY_GIT_TERMINATE_GRACE_SECONDS, allow_during_cleanup: bool = False,
    text: bool = True, input_bytes: Optional[bytes] = None, input_text: Optional[str] = None, lc_all_c: bool = False,
) -> subprocess.CompletedProcess[Any]:
    """Run a replay-stage git command in its own session/process group with SIGTERM->SIGKILL reaping."""
    eff_timeout = parse_bounded_float_env(
        REPLAY_GIT_TIMEOUT_SECONDS_ENV, default_timeout, min_value=0.0 if timeout is not None else 10.0,
        max_value=1800.0, strict_min=(timeout is not None), explicit=timeout, env=env,
    )
    run_env: Optional[Mapping[str, str]] = ({**(os.environ if env is None else env), "LC_ALL": "C"} if lc_all_c else env)
    extra_kw: Dict[str, Any] = {}
    if not text: extra_kw["text"] = False
    if input_bytes is not None: extra_kw["input_bytes"] = input_bytes
    if input_text is not None: extra_kw["input_text"] = input_text
    return run_cancellable_subprocess(
        ["git", *args], cwd=repo_dir, env=run_env, timeout=eff_timeout,
        grace_seconds=grace_seconds, allow_during_cleanup=allow_during_cleanup, **extra_kw,
    )


def _git_runner(
    repo_dir: str, run_git: Optional[Callable[[Sequence[str]], Any]], timeout: Optional[float],
    default_timeout: float, env: Optional[Mapping[str, str]],
) -> Callable[[Sequence[str]], Any]:
    if run_git is not None:
        return run_git
    return lambda a: run_replay_git(repo_dir, a, timeout=timeout, default_timeout=default_timeout, env=env, lc_all_c=True)


def parse_patch_id_stdout(raw: bytes | str) -> str:
    """Parse lowercase 40-hex patch-id from `git patch-id` stdout (Fail-Closed to '')."""
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    tokens = text.strip().split()
    return tokens[0].lower() if tokens and is_hex40(tokens[0].lower()) else ""


def is_git_ancestor_tri(
    repo_dir: str, anc: str, desc: str, *, run_git: Optional[Callable[[Sequence[str]], Any]] = None,
    timeout: Optional[float] = None, default_timeout: float = DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS,
    env: Optional[Mapping[str, str]] = None, cycle_memo: Any = None,
) -> Optional[bool]:
    """Tri-state `git merge-base --is-ancestor` (True/False/None on error), optionally memoized."""
    na, nd = (anc or "").strip().lower(), (desc or "").strip().lower()
    use_memo = cycle_memo is not None and na != nd and is_hex40(na) and is_hex40(nd)
    if use_memo and hasattr(cycle_memo, "get_is_strict_ancestor"):
        hit, val = cycle_memo.get_is_strict_ancestor(repo_dir, na, nd)
        if hit:
            return bool(val)
    proc = _git_runner(repo_dir, run_git, timeout, default_timeout, env)(["merge-base", "--is-ancestor", anc, desc])
    rc = getattr(proc, "returncode", None)
    if rc not in (0, 1):
        return None
    res = rc == 0
    if use_memo and hasattr(cycle_memo, "put_is_strict_ancestor"):
        cycle_memo.put_is_strict_ancestor(repo_dir, na, nd, res)
    return res


def compute_verbatim_patch_id_u0(
    repo_dir: str, commit_sha: str, *, run_git_bytes: Optional[Callable[..., Any]] = None,
    timeout: Optional[float] = None, env: Optional[Mapping[str, str]] = None,
    cache: Optional[Dict[str, str]] = None, cycle_memo: Any = None,
) -> str:
    """Compute `--first-parent --unified=0 --no-color --binary` verbatim patch-id (Fail-Closed '')."""
    sha = (commit_sha or "").strip().lower()
    if not is_hex40(sha):
        return ""
    if cache is not None and sha in cache:
        return cache[sha]
    getter = getattr(cycle_memo, "get_u0_patch_id", None) if cycle_memo is not None else None
    if callable(getter):
        hit, val = getter(repo_dir, sha)
        if hit:
            pid_c = str(val or "")
            if cache is not None: cache[sha] = pid_c
            return pid_c
    rb = run_git_bytes or (lambda a, inp=None: run_replay_git(repo_dir, a, timeout=timeout, env=env, text=False, input_bytes=inp, lc_all_c=True))
    show = rb([*VERBATIM_U0_SHOW_FLAGS, sha], None)
    if getattr(show, "returncode", 1) != 0 or not getattr(show, "stdout", None):
        return ""
    raw = bytes(show.stdout) if isinstance(show.stdout, (bytes, bytearray)) else str(show.stdout).encode("utf-8")
    pid_p = rb(["patch-id", "--verbatim"], raw)
    if getattr(pid_p, "returncode", 1) != 0 or not getattr(pid_p, "stdout", None):
        return ""
    pid = parse_patch_id_stdout(pid_p.stdout)
    if pid:
        if cache is not None: cache[sha] = pid
        setter = (getattr(cycle_memo, "put_u0_patch_id", None) or getattr(cycle_memo, "set_u0_patch_id", None)) if cycle_memo is not None else None
        if callable(setter): setter(repo_dir, sha, pid)
    return pid


def commit_touched_paths_z(
    repo_dir: str, commit_sha: str, *, run_git: Optional[Callable[[Sequence[str]], Any]] = None,
    timeout: Optional[float] = None, env: Optional[Mapping[str, str]] = None, no_renames: bool = True,
) -> Optional[set[str]]:
    """Return NUL-delimited touched paths for a commit (None on git error)."""
    runner = _git_runner(repo_dir, run_git, timeout, DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, env)
    args = ["diff-tree", "-z", "--no-commit-id", "--name-only", "-r", *(["--no-renames"] if no_renames else []), commit_sha]
    dt = runner(args)
    if getattr(dt, "returncode", 1) != 0:
        return None
    return {p for p in str(getattr(dt, "stdout", "") or "").split("\0") if p}


def is_combine_commit_covered_by_release(
    repo_dir: str, commit_sha: str, rel_footers: Sequence[str], *, release_sha: str,
    run_git: Optional[Callable[[Sequence[str]], Any]] = None, timeout: Optional[float] = None,
    env: Optional[Mapping[str, str]] = None,
) -> bool:
    """Verify every touched path of a combine commit matches release_sha or a touching rel_footer."""
    runner = _git_runner(repo_dir, run_git, timeout, DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, env)
    paths = commit_touched_paths_z(repo_dir, commit_sha, run_git=runner, no_renames=True)
    if not paths or not rel_footers:
        return False
    ft: List[Tuple[str, set[str]]] = []
    for orig in dict.fromkeys(rel_footers):
        touched = commit_touched_paths_z(repo_dir, orig, run_git=runner, no_renames=True)
        if touched is None:
            return False
        ft.append((orig, touched))
    for rel_path in paths:
        c_ok, c_ent = _ls_tree_entry_z(commit_sha, rel_path, runner)
        if not c_ok:
            return False
        r_ok, r_ent = _ls_tree_entry_z(release_sha, rel_path, runner)
        if r_ok and r_ent == c_ent:
            continue
        if not any((rel_path in t) and _ls_tree_entry_z(o, rel_path, runner) == (True, c_ent) for o, t in ft):
            return False
    return True


def _read_commit_msg(repo_dir: str, sha: str, runner: Callable[[Sequence[str]], Any], cycle_memo: Any) -> Optional[str]:
    norm = (sha or "").strip().lower()
    if cycle_memo is not None and is_hex40(norm) and hasattr(cycle_memo, "get_commit_message"):
        hit, cached = cycle_memo.get_commit_message(repo_dir, norm)
        if hit and isinstance(cached, str):
            return cached
    proc = runner(["show", "-s", "--format=%B", sha])
    if getattr(proc, "returncode", 1) != 0:
        return None
    msg = str(getattr(proc, "stdout", "") or "")
    if cycle_memo is not None and is_hex40(norm) and hasattr(cycle_memo, "put_commit_message"):
        cycle_memo.put_commit_message(repo_dir, norm, msg)
    return msg


def classify_main_commit_origin(
    repo_dir: str, commit_sha: str, *, release_sha: str, true_merge_base: str,
    run_git: Optional[Callable[[Sequence[str]], Any]] = None, run_git_bytes: Optional[Callable[..., Any]] = None,
    timeout: Optional[float] = None, env: Optional[Mapping[str, str]] = None,
    pid_cache: Optional[Dict[str, str]] = None, cycle_memo: Any = None,
    allow_combine: bool = True,
) -> str:
    """Fail-Closed 3-class origin classifier for a commit on main relative to true_merge_base..release_sha."""
    runner = _git_runner(repo_dir, run_git, timeout, DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, env)
    p_proc = runner(["rev-list", "--parents", "-n", "1", commit_sha])
    if getattr(p_proc, "returncode", 1) != 0 or len(str(getattr(p_proc, "stdout", "") or "").strip().split()) != 2:
        return ORIGIN_UNPROVEN_CHERRY_PICK
    body = _read_commit_msg(repo_dir, commit_sha, runner, cycle_memo)
    if body is None:
        return ORIGIN_UNPROVEN_CHERRY_PICK
    subject = body.splitlines()[0].strip() if body.splitlines() else ""
    footers = list(dict.fromkeys(s.lower() for s in CHERRY_PICK_FOOTER_RE.findall(body)))
    is_combine = subject.lower().startswith(COMBINE_SUBJECT_PREFIX)
    if not footers and not is_combine:
        return ORIGIN_GENUINE_DIRECT_MAIN
    rel_footers = [
        f for f in footers
        if is_git_ancestor_tri(repo_dir, f, release_sha, run_git=runner, cycle_memo=cycle_memo) is True
        and is_git_ancestor_tri(repo_dir, f, true_merge_base, run_git=runner, cycle_memo=cycle_memo) is False
    ]
    if not rel_footers:
        return ORIGIN_UNPROVEN_CHERRY_PICK
    pid_kw: Dict[str, Any] = {"run_git_bytes": run_git_bytes, "timeout": timeout, "env": env, "cache": pid_cache, "cycle_memo": cycle_memo}
    pid_main = compute_verbatim_patch_id_u0(repo_dir, commit_sha, **pid_kw)
    if pid_main and any(compute_verbatim_patch_id_u0(repo_dir, rf, **pid_kw) == pid_main for rf in rel_footers):
        return ORIGIN_PROVEN_RELEASE
    if allow_combine and is_combine and len(rel_footers) >= 2 and is_combine_commit_covered_by_release(repo_dir, commit_sha, rel_footers, release_sha=release_sha, run_git=runner):
        return ORIGIN_PROVEN_RELEASE
    return ORIGIN_UNPROVEN_CHERRY_PICK


def _validate_synced_marker_target(
    repo_dir: str, synced: str, norm_main: str, norm_rel: str, norm_mb: str, allow_equal_main: bool, runner: Callable[[Sequence[str]], Any],
) -> Optional[str]:
    if synced == norm_main:
        return synced if allow_equal_main else None
    chk = runner(["rev-parse", "--verify", "--quiet", f"{synced}^{{commit}}"])
    if getattr(chk, "returncode", 1) != 0 or str(getattr(chk, "stdout", "") or "").strip().lower() != synced:
        return None
    fp = runner(["rev-list", "--first-parent", f"{norm_mb}..{norm_main}"])
    if getattr(fp, "returncode", 1) != 0:
        return None
    main_fp = {ln.strip().lower() for ln in str(getattr(fp, "stdout", "") or "").splitlines() if ln.strip()}
    return synced if (synced in main_fp and is_git_ancestor_tri(repo_dir, synced, norm_rel, run_git=runner) is False) else None


def find_latest_trusted_synced_main_marker(
    repo_dir: str, *, release_sha: str, main_sha: str, true_merge_base: str,
    verify_commit_trusted_fn: Optional[Callable[[str], bool]], allow_equal_main: bool = True,
    scan_limit: Optional[int] = None, run_git: Optional[Callable[[Sequence[str]], Any]] = None,
    timeout: Optional[float] = None, env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Return latest REST-verified trusted Synced-Main-SHA on non-merge first-parent true_merge_base..release_sha."""
    n_rel, n_main, n_mb = (release_sha or "").strip().lower(), (main_sha or "").strip().lower(), (true_merge_base or "").strip().lower()
    if verify_commit_trusted_fn is None or not all(is_hex40(s) for s in (n_rel, n_main, n_mb)):
        return None
    runner = _git_runner(repo_dir, run_git, timeout, DEFAULT_REPLAY_GIT_TIMEOUT_SECONDS, env)
    proc = runner(["log", "--first-parent", "--no-merges", "--format=%x1e%H%x1f%(trailers:key=Synced-Main-SHA,valueonly)", f"{n_mb}..{n_rel}"])
    if getattr(proc, "returncode", 1) != 0:
        return None
    checks = 0
    for rec in str(getattr(proc, "stdout", "") or "").split("\x1e"):
        parts = rec.split("\x1f", 1)
        if len(parts) != 2:
            continue
        csha = parts[0].strip().lower()
        vals = [ln.strip().lower() for ln in parts[1].splitlines() if ln.strip()]
        if not vals or not is_hex40(csha):
            continue
        if scan_limit is not None and checks >= scan_limit:
            return None
        checks += 1
        try:
            trusted = verify_commit_trusted_fn(csha) is True
        except (InterruptedError, RunCancelledError):
            raise
        except Exception:
            return None
        if not trusted:
            continue
        if any(not is_hex40(v) for v in vals) or len(set(vals)) != 1:
            return None
        return _validate_synced_marker_target(repo_dir, vals[-1], n_main, n_rel, n_mb, allow_equal_main, runner)
    return None


def merge_tree_conflicts(
    convergence_ref: str, candidate_ref: str, run_git: Callable[[Sequence[str]], Any],
) -> Tuple[Optional[bool], List[str]]:
    """Return (has_conflict, conflict_files) via in-memory git merge-tree (None if unsupported)."""
    proc = run_git(["merge-tree", "--write-tree", "-z", "--name-only", convergence_ref, candidate_ref])
    rc = getattr(proc, "returncode", None)
    if rc == 0:
        return False, []
    if rc != 1:
        return None, []
    raw = str(getattr(proc, "stdout", "") or "")
    if "\0" in raw:
        parts = raw.split("\0")
        files = []
        for part in parts[1:]:
            if not part:
                break
            files.append(part)
        return True, files
    lines = raw.splitlines()
    files: List[str] = []
    for line in lines[1:]:
        if not line.strip():
            break
        files.append(line.strip())
    return True, files


def _read_head_hex40(run_git: Callable[[Sequence[str]], Any]) -> str:
    proc = run_git(["rev-parse", "HEAD"])
    sha = str(getattr(proc, "stdout", "") or "").strip().lower()
    return sha if getattr(proc, "returncode", 1) == 0 and is_hex40(sha) else ""


def _is_missing_ancestor_cherry_pick_conflict(
    sha: str, run_git: Callable[[Sequence[str]], Any], *, unmerged_files: Optional[set[str]] = None,
) -> bool:
    """Return True iff cherry-pick failed due to omitted release ancestors, not a real HEAD conflict."""
    if getattr(run_git(["rev-parse", "--verify", "--quiet", f"{sha}^2"]), "returncode", 1) == 0:
        return False
    parent_proc = run_git(["rev-parse", "--verify", "--quiet", f"{sha}^1"])
    parent_sha = str(getattr(parent_proc, "stdout", "") or "").strip() if getattr(parent_proc, "returncode", 1) == 0 else ""
    if not parent_sha or getattr(run_git(["merge-base", "--is-ancestor", parent_sha, "HEAD"]), "returncode", 1) != 1:
        return False
    if unmerged_files is None:
        up = run_git(["diff", "--name-only", "--diff-filter=U"])
        if getattr(up, "returncode", 1) != 0:
            return False
        unmerged_files = {ln.strip() for ln in str(getattr(up, "stdout", "") or "").splitlines() if ln.strip()}
    if not unmerged_files:
        return False
    mt_conflict, mt_files = merge_tree_conflicts("HEAD", sha, run_git)
    if mt_conflict is None:
        return False
    return (not mt_conflict) or (not bool(unmerged_files & set(mt_files)))


def _ls_tree_entry_z(
    ref: str, rel_path: str, run_git: Callable[[Sequence[str]], Any],
) -> Tuple[bool, Optional[Tuple[str, str]]]:
    """Return (ok, (mode, blob_oid) | None) via `-z`-safe `git ls-tree -z` (Fail-Closed)."""
    proc = run_git(["ls-tree", "-z", ref, "--", rel_path])
    if getattr(proc, "returncode", 1) != 0:
        return False, None
    recs = [r for r in str(getattr(proc, "stdout", "") or "").split("\0") if r]
    if not recs:
        return True, None
    if len(recs) != 1 or "\t" not in recs[0]:
        return False, None
    meta, epath = recs[0].split("\t", 1)
    parts = meta.split()
    if epath != rel_path or len(parts) != 3 or parts[1] != "blob" or not is_hex40(parts[2].lower()):
        return False, None
    return True, (parts[0], parts[2].lower())


def _resolve_first_parent(
    anc: str, run_git: Callable[[Sequence[str]], Any], parent_cache: Optional[Dict[str, Optional[str]]],
) -> Optional[str]:
    if parent_cache is not None and anc in parent_cache:
        return parent_cache[anc]
    p_proc = run_git(["rev-parse", "--verify", "--quiet", f"{anc}^1"])
    raw_p1 = str(getattr(p_proc, "stdout", "") or "").strip().lower()
    p1 = raw_p1 if (getattr(p_proc, "returncode", 1) == 0 and is_hex40(raw_p1)) else None
    if parent_cache is not None:
        parent_cache[anc] = p1
    return p1


def _is_ancestor_prefix_evolution_path(
    rel_path: str, *, release_ref: str, candidate_ref: str, merge_base_sha: str,
    ancestors: Sequence[str], run_git: Callable[[Sequence[str]], Any],
    parent_cache: Optional[Dict[str, Optional[str]]] = None,
    require_absent_in_merge_base: bool = False,
    existing_file_ancestors: Optional[Sequence[str]] = None,
    base_head_ref: Optional[str] = None,
) -> bool:
    """Return True iff `rel_path` satisfies all Fail-Closed ancestor-prefix iron conditions."""
    rel_ok, rel_entry = _ls_tree_entry_z(release_ref, rel_path, run_git)
    cand_ok, cand_entry = _ls_tree_entry_z(candidate_ref, rel_path, run_git)
    mb_ok, mb_entry = _ls_tree_entry_z(merge_base_sha, rel_path, run_git)
    if not (rel_ok and rel_entry is not None and cand_ok and cand_entry is not None and mb_ok):
        return False
    check_ancs: Sequence[str] = ancestors
    if mb_entry is not None:
        if require_absent_in_merge_base:
            return False
        if existing_file_ancestors is not None:
            check_ancs = existing_file_ancestors
            if not check_ancs:
                return False
        if base_head_ref is not None:
            bh_ok, bh_entry = _ls_tree_entry_z(base_head_ref, rel_path, run_git) if base_head_ref else (False, None)
            if not (bh_ok and bh_entry == mb_entry):
                return False
    for anc in check_ancs:
        s_ok, s_entry = _ls_tree_entry_z(anc, rel_path, run_git)
        if not s_ok or s_entry != cand_entry:
            continue
        if mb_entry is None:
            return True
        p1 = _resolve_first_parent(anc, run_git, parent_cache)
        if p1 is not None and _ls_tree_entry_z(p1, rel_path, run_git) == (True, mb_entry):
            return True
    return False

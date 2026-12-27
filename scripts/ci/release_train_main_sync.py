#!/usr/bin/env python3
"""Automatic main -> active release/YYYY-MM-DD back-sync via sync/main-to-release-* PRs.

Handles pure main-ahead (e.g. post-hotfix) and strict divergence while respecting
`required_linear_history: true` on `release/*`:
- Skips when `_is_git_ancestor` holds OR strict Git trailer `Synced-Main-SHA` matches `main_sha`.
- Reuses a trusted same-repo open `sync/main-to-release-YYYY-MM-DD` PR whose non-empty commits
  and body cover `main_sha`, auto-merging via `gh pr merge --squash --body "...Synced-Main-SHA"`
  once all required PR Gate checks pass (reusing `parse_ordered_status_check_rollup`).
- On conflict: Fail-Closed on oversized (`st_size` precheck + `>20000` chars), binary, symlink,
  or modify/delete conflicts (0 AI calls); otherwise invokes `ai_conflict_resolver` with
  `AIMBA_EXPECTED_MAIN_SHA` and enforces conflict-marker + `git diff --cached --check` gates.
- Serializes shared managed repo access via `managed_repo_lock`; NEVER force-pushes `main`/`release/*`.
"""
from __future__ import annotations

import json, os, re, shlex, shutil, subprocess, sys, tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

sys.modules.setdefault("release_train_main_sync", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_main_sync", sys.modules[__name__])

from scripts.ci._release_train_integration_helpers import _is_valid_release_branch_date
from scripts.ci._release_train_git_probes import _is_ancestor_prefix_evolution_path, _ls_tree_entry_z
from scripts.ci._release_train_state_io import StateIOError
from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env
from scripts.ci.release_train_common import parse_ordered_status_check_rollup
from scripts.ci.release_train_git_utils import _HEX40_RE, _is_git_ancestor, has_synced_main_trailer, managed_repo_lock
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci._release_train_locking_helpers import is_rest_commit_json_trusted
from scripts.ci.release_train_conflict_helpers import (
    ConflictContext, _extract_json_object, build_conflict_resolution_prompt,
    build_revert_conflict_resolution_prompt, default_ai_conflict_resolver,
)
from scripts.ci.release_train_locking import resolve_repo_trusted_logins
from scripts.ci.release_train_selection import load_required_checks
from scripts.ci.release_train_signal_guard import run_cancellable_subprocess
from scripts.ci.repo_profile import (
    SyncPrCompliance, build_sync_pr_body, compliance_desired_labels, extract_pr_file_paths,
    extract_pr_label_names, filter_compliance_audit_paths, has_sync_repair_attempt_remaining,
    open_sync_pr_needs_compliance_repair, resolve_sync_pr_compliance, resolve_sync_pr_compliance_limits,
    stage_zero_diff_compliance_files, try_consume_sync_repair_attempt,
)

_ORIG_SUBPROCESS_RUN = subprocess.run

RELEASE_BRANCH_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
SYNC_BRANCH_PREFIX = "sync/main-to-release-"
SYNC_LABEL = "sync-main-to-release"
SYNCED_TRAILER_RE = re.compile(r"(?im)^Synced-Main-SHA:\s*([0-9a-f]{40})\s*$")
CHERRY_PICK_FOOTER_RE = re.compile(r"(?m)^\(cherry picked from commit ([0-9a-f]{40})\)$")
CONFLICT_MARKER_RE = re.compile(r"^(<{7}\s|={7}\s*$|>{7}\s)", re.MULTILINE)
FAILED_CHECK_CONCLUSIONS = frozenset({"failure", "cancelled", "timed_out", "action_required", "startup_failure", "stale"})
REGULAR_FILE_MODES = frozenset({"100644", "100755"})
MAX_CONFLICT_FILE_CHARS = 20000
DEFAULT_SYNC_GIT_NAME = "oahcom"
DEFAULT_SYNC_GIT_EMAIL = "81014746+oahcom@users.noreply.github.com"
MAIN_SYNC_GIT_TIMEOUT_ENV = "AIMBA_MAIN_SYNC_GIT_TIMEOUT_SECONDS"
MIN_MAIN_SYNC_GIT_TIMEOUT_SECONDS = 5
DEFAULT_MAIN_SYNC_GIT_TIMEOUT_SECONDS = 60
MAX_MAIN_SYNC_GIT_TIMEOUT_SECONDS = 300
_CLEANUP_GIT_TIMEOUT_SECONDS = 30
_EMPTY_CHERRY_PICK_PHRASES = ("the previous cherry-pick is now empty", "nothing to commit")


@dataclass(frozen=True)
class MainSyncResult:
    action: str; active_release_branch: str; sync_branch: str
    main_sha: str = ""; release_sha: str = ""; pr_number: int | None = None
    had_conflicts: bool = False; detail: str = ""; blocked: bool = False; wait_mode: str = "none"


def sync_branch_for_release(active_release_branch: str) -> str:
    b = active_release_branch.strip()
    m = RELEASE_BRANCH_RE.fullmatch(b)
    if not m or not _is_valid_release_branch_date(b):
        raise ValueError(f"Invalid active release branch: {active_release_branch!r}")
    return f"{SYNC_BRANCH_PREFIX}{m.group(1)}"


def _assert_safe_sync_branch(branch: str) -> None:
    b = branch.strip()
    if b == "main" or b.startswith("release/") or not b.startswith(SYNC_BRANCH_PREFIX):
        raise ValueError(f"Refusing to push protected/non-sync branch: {branch!r}")
    if not _is_valid_release_branch_date(f"release/{b.removeprefix(SYNC_BRANCH_PREFIX)}"):
        raise ValueError(f"Refusing to push sync branch with invalid date: {branch!r}")


def _resolve_main_sync_git_timeout() -> int:
    return parse_bounded_int_env(MAIN_SYNC_GIT_TIMEOUT_ENV, DEFAULT_MAIN_SYNC_GIT_TIMEOUT_SECONDS, min_value=MIN_MAIN_SYNC_GIT_TIMEOUT_SECONDS, max_value=MAX_MAIN_SYNC_GIT_TIMEOUT_SECONDS)


def _run_git(
    args: Sequence[str], *, cwd: Path, check: bool = False,
    timeout: int | None = None, auth: bool = False, allow_during_cleanup: bool = False,
) -> subprocess.CompletedProcess[str]:
    eff_timeout = _resolve_main_sync_git_timeout() if timeout is None else timeout
    env = dict(build_github_git_env()) if auth else os.environ.copy()
    env["LC_ALL"] = "C"
    argv = ["git", *args]
    if subprocess.run is _ORIG_SUBPROCESS_RUN:
        proc = run_cancellable_subprocess(argv, cwd=str(cwd), env=env, timeout=eff_timeout, allow_during_cleanup=allow_during_cleanup)
        if check and proc.returncode != 0:
            raise subprocess.CalledProcessError(proc.returncode, argv, output=proc.stdout, stderr=proc.stderr)
        return proc
    return subprocess.run(argv, cwd=str(cwd), capture_output=True, text=True, timeout=eff_timeout, check=check, env=env)


def _gh_run(args: Sequence[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)


def _run_gh_with(
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None, args: Sequence[str], *, timeout: int = 30,
) -> subprocess.CompletedProcess[str]:
    return _gh_run(args, timeout=timeout) if gh_run_fn is None else gh_run_fn(["gh", *args], timeout=timeout)


def _extract_synced_shas(text: str) -> set[str]:
    return {m.group(1).lower() for m in SYNCED_TRAILER_RE.finditer(text or "")}


def _pr_author_login(pr: Mapping[str, Any]) -> str:
    for key in ("author", "user"):
        obj = pr.get(key)
        if isinstance(obj, Mapping):
            return str(obj.get("login") or "").strip().lower()
    return str(pr.get("author_login") or "").strip().lower()


def _commit_authors_trusted(commit: Mapping[str, Any], trusted_logins: frozenset[str]) -> bool:
    raw = commit.get("authors")
    if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
        authors = list(raw)
    elif isinstance(commit.get("author"), Mapping):
        authors = [commit["author"]]
    else:
        return False
    if not authors:
        return False
    for entry in authors:
        if not isinstance(entry, Mapping):
            return False
        user_obj = entry.get("user")
        login = str(entry.get("login") or (user_obj.get("login") if isinstance(user_obj, Mapping) else "") or "").strip().lower()
        if not login or login not in trusted_logins:
            return False
    return True


def is_trusted_sync_pr_for_main(
    pr: Mapping[str, Any], *, main_sha: str, trusted_logins: frozenset[str],
) -> bool:
    if bool(pr.get("isCrossRepository")) or _pr_author_login(pr) not in trusted_logins:
        return False
    norm = main_sha.strip().lower()
    head_oid = str(pr.get("headRefOid") or "").strip().lower()
    if not _HEX40_RE.fullmatch(head_oid) or norm not in _extract_synced_shas(str(pr.get("body") or "")):
        return False
    commits = pr.get("commits")
    if not isinstance(commits, Sequence) or isinstance(commits, (str, bytes)) or len(commits) == 0:
        return False
    if not all(isinstance(c, Mapping) and _commit_authors_trusted(c, trusted_logins) for c in commits):
        return False
    last = commits[-1]
    if str(last.get("oid") or "").strip().lower() != head_oid:
        return False
    last_text = f"{last.get('messageHeadline') or ''}\n{last.get('messageBody') or ''}\n{last.get('message') or ''}"
    return norm in _extract_synced_shas(last_text)


def _default_verify_commit_trusted(
    repo: str, commit_sha: str, trusted_logins: frozenset[str],
    *, gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> bool:
    norm = (commit_sha or "").strip().lower()
    if not repo or not _HEX40_RE.fullmatch(norm):
        return False
    proc = _run_gh_with(gh_run_fn, ["api", f"repos/{repo}/commits/{norm}"], timeout=20)
    if proc.returncode != 0:
        return False
    return is_rest_commit_json_trusted(proc.stdout, trusted_logins)


def is_main_already_synced(
    repo_dir: Path, *, main_sha: str, release_sha: str, repo: str = "",
    trusted_authors: Sequence[str] | None = None, verify_commit_trusted_fn: Callable[[str], bool] | None = None,
) -> bool:
    if _is_git_ancestor(str(repo_dir), main_sha, release_sha) is True:
        return True
    trusted = resolve_repo_trusted_logins(repo, trusted_authors)
    verifier = verify_commit_trusted_fn or ((lambda sha: _default_verify_commit_trusted(repo, sha, trusted)) if repo else None)
    return has_synced_main_trailer(str(repo_dir), release_sha, main_sha, verify_commit_trusted_fn=verifier)


def _commit_verbatim_patch_id(repo_dir: Path, commit_sha: str) -> str:
    """Compute verbatim (whitespace-sensitive) git patch-id; return '' on failure (Fail-Closed)."""
    show = subprocess.run(["git", "show", "--format=", commit_sha], cwd=str(repo_dir), capture_output=True, timeout=60, check=False)
    if show.returncode != 0 or not show.stdout:
        return ""
    pid = subprocess.run(["git", "patch-id", "--verbatim"], input=show.stdout, cwd=str(repo_dir), capture_output=True, timeout=60, check=False)
    if pid.returncode != 0:
        return ""
    tokens = pid.stdout.decode("utf-8", "replace").strip().split()
    return tokens[0].lower() if tokens and _HEX40_RE.fullmatch(tokens[0].lower()) else ""


def _is_mid_relay_cherry_pick_only(repo_dir: Path, *, main_sha: str, release_sha: str) -> bool:
    """Return True iff every commit in base..main is a verbatim cherry-pick from base..release (Fail-Closed)."""
    mb = _run_git(["merge-base", main_sha, release_sha], cwd=repo_dir)
    if mb.returncode != 0:
        return False
    base_sha = mb.stdout.strip().lower()
    if not _HEX40_RE.fullmatch(base_sha):
        return False
    rev = _run_git(["rev-list", f"{base_sha}..{main_sha}"], cwd=repo_dir)
    if rev.returncode != 0:
        return False
    ahead = [s.strip().lower() for s in rev.stdout.splitlines() if s.strip()]
    if not ahead:
        return False
    for sha in ahead:
        msg = _run_git(["show", "-s", "--format=%B", sha], cwd=repo_dir)
        if msg.returncode != 0:
            return False
        footers = CHERRY_PICK_FOOTER_RE.findall(msg.stdout or "")
        if not footers:
            return False
        orig_sha = footers[-1].lower()
        if _is_git_ancestor(str(repo_dir), orig_sha, release_sha) is not True or _is_git_ancestor(str(repo_dir), orig_sha, base_sha) is not False:
            return False
        pid_main = _commit_verbatim_patch_id(repo_dir, sha)
        pid_orig = _commit_verbatim_patch_id(repo_dir, orig_sha)
        if not pid_main or pid_main != pid_orig:
            return False
    return True


def _evaluate_sync_pr_checks(pr: Mapping[str, Any], *, required_checks: Sequence[str]) -> str:
    """Return 'ready_to_merge' | 'failed' | 'pending' using shared rollup parser."""
    mergeable = str(pr.get("mergeable") or "").strip().upper()
    if mergeable == "CONFLICTING":
        return "failed"
    raw_checks = [c for c in (pr.get("statusCheckRollup") or ()) if isinstance(c, Mapping)]
    conclusions = parse_ordered_status_check_rollup(raw_checks)
    all_green = True
    for req in required_checks:
        val = conclusions.get(req, "")
        if val in FAILED_CHECK_CONCLUSIONS:
            return "failed"
        if val != "success":
            all_green = False
    return "ready_to_merge" if (all_green and mergeable == "MERGEABLE") else "pending"


def _default_find_open_sync_pr(
    repo: str, sync_branch: str, active_release_branch: str, *, trusted_logins: frozenset[str] | None = None,
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> dict[str, Any] | None:
    proc = _run_gh_with(gh_run_fn, [
        "pr", "list", "--repo", repo, "--head", sync_branch, "--base", active_release_branch,
        "--state", "open", "--limit", "20",
        "--json", "number,body,headRefOid,mergeable,statusCheckRollup,author,commits,isCrossRepository,labels,files",
    ])
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr list sync PR failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    items = json.loads(proc.stdout or "[]")
    if not isinstance(items, list):
        return None
    trusted = resolve_repo_trusted_logins(repo, trusted_logins)
    for item in items:
        if isinstance(item, dict) and not bool(item.get("isCrossRepository")) and _pr_author_login(item) in trusted:
            return item
    return None


def _default_merge_sync_pr(
    repo: str, pr_number: int, *, main_sha: str = "",
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> None:
    cmd = ["pr", "merge", str(pr_number), "--repo", repo, "--squash", "--delete-branch"]
    if main_sha and _HEX40_RE.fullmatch(main_sha.strip().lower()):
        cmd.extend(["--body", f"Automated main-to-release sync.\n\nSynced-Main-SHA: {main_sha.strip().lower()}"])
    proc = _run_gh_with(gh_run_fn, cmd, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr merge #{pr_number} --squash failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")


def _default_create_or_update_sync_pr(
    repo: str, *, sync_branch: str, active_release_branch: str,
    main_sha: str, had_conflicts: bool, existing_pr_number: int | None,
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    compliance: SyncPrCompliance | None = None,
    audit_paths: Sequence[str] = (),
    existing_labels: Sequence[str] = (),
) -> int:
    title = f"chore(release-train): sync main ({main_sha[:12]}) into {active_release_branch}"
    body = build_sync_pr_body(active_release_branch, main_sha, had_conflicts, compliance, audit_paths=audit_paths)
    desired_labels = compliance_desired_labels(compliance, default_label=SYNC_LABEL)
    if existing_pr_number is not None:
        edit_cmd = ["pr", "edit", str(existing_pr_number), "--repo", repo, "--title", title, "--body", body]
        present = {str(lbl).strip().lower() for lbl in existing_labels if str(lbl).strip()}
        for lbl in desired_labels:
            if compliance is not None and lbl.lower() not in present:
                edit_cmd.extend(["--add-label", lbl])
        proc = _run_gh_with(gh_run_fn, edit_cmd)
        if proc.returncode != 0:
            raise RuntimeError(f"gh pr edit #{existing_pr_number} failed: {proc.stderr.strip()[:300]}")
        return existing_pr_number
    base_cmd = ["pr", "create", "--repo", repo, "--base", active_release_branch, "--head", sync_branch, "--title", title, "--body", body]
    lbl_args = [arg for lbl in desired_labels for arg in ("--label", lbl)]
    proc = _run_gh_with(gh_run_fn, [*base_cmd, *lbl_args])
    if proc.returncode != 0 and compliance is None:
        proc = _run_gh_with(gh_run_fn, base_cmd)
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr create sync PR failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    m = re.search(r"/pull/(\d+)", proc.stdout or "")
    return int(m.group(1)) if m else 0


def _validate_safe_conflict_paths(root: Path, conflict_paths: Sequence[str]) -> tuple[str, str]:
    """Fail-closed check rejecting absolute, traversal, symlink, or escaping conflict paths."""
    for rel in conflict_paths:
        rel_path = Path(rel)
        if rel_path.is_absolute() or ".." in rel_path.parts:
            return "unsafe_conflict_path", f"conflict path escapes worktree: {rel!r}"
        unresolved = root / rel_path
        if unresolved.is_symlink():
            return "unsupported_conflict_file", f"symlink conflict file: {rel}"
        try:
            unresolved.resolve().relative_to(root)
        except ValueError:
            return "unsafe_conflict_path", f"conflict path escapes worktree: {rel!r}"
    return "", ""


def _collect_safe_conflict_files(
    wt_dir: Path, conflict_paths: Sequence[str], *, max_chars: int = MAX_CONFLICT_FILE_CHARS,
) -> tuple[dict[str, str] | None, str, str]:
    """Fail-closed preflight for conflicts. Returns (files_map, error_action, detail)."""
    root = wt_dir.resolve()
    err_action, err_detail = _validate_safe_conflict_paths(root, conflict_paths)
    if err_action:
        return None, err_action, err_detail
    ls_u = _run_git(["ls-files", "-u", "--", *conflict_paths], cwd=root)
    if ls_u.returncode != 0:
        return None, "unsupported_conflict_type", f"git ls-files -u failed: {ls_u.stderr.strip()[:200]}"
    stages_by_path: dict[str, dict[str, str]] = {}
    for line in ls_u.stdout.splitlines():
        if "\t" not in line:
            continue
        meta, rel = line.split("\t", 1)
        parts = meta.split()
        if len(parts) >= 3:
            stages_by_path.setdefault(rel, {})[parts[2]] = parts[0]

    conflict_files: dict[str, str] = {}
    for rel in conflict_paths:
        stages = stages_by_path.get(rel, {})
        if "2" not in stages or "3" not in stages:
            return None, "unsupported_conflict_type", f"modify/delete or non-content conflict on {rel}"
        if any(mode not in REGULAR_FILE_MODES for mode in stages.values()):
            return None, "unsupported_conflict_type", f"non-regular file mode on {rel}: {stages}"
        fp = wt_dir / rel
        if fp.is_symlink() or not fp.is_file():
            return None, "unsupported_conflict_type", f"missing or non-regular file on disk: {rel}"
        if fp.stat().st_size > max_chars * 4:
            return None, "conflict_file_too_large", f"{rel} size {fp.stat().st_size} bytes > {max_chars * 4}"
        raw = fp.read_bytes()
        if b"\x00" in raw:
            return None, "unsupported_conflict_type", f"binary file conflict on {rel}"
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None, "unsupported_conflict_type", f"non-UTF-8 file conflict on {rel}"
        if len(text) > max_chars:
            return None, "conflict_file_too_large", f"{rel} length {len(text)} > {max_chars} chars"
        conflict_files[rel] = text
    return conflict_files, "", ""


def _apply_and_verify_conflict_resolution(
    wt_dir: Path, conflict_paths: Sequence[str], resolved_files: Mapping[str, str],
) -> None:
    wt_resolved = wt_dir.resolve()
    missing = [p for p in conflict_paths if p not in resolved_files]
    if missing:
        raise RuntimeError(f"AI conflict resolver omitted conflicted file(s): {', '.join(missing)}")
    for rel_path in conflict_paths:
        target = (wt_dir / rel_path).resolve()
        try:
            target.relative_to(wt_resolved)
        except ValueError as exc:
            raise RuntimeError(f"Unsafe conflict path outside worktree: {rel_path!r}") from exc
        content = resolved_files[rel_path]
        if CONFLICT_MARKER_RE.search(content):
            raise RuntimeError(f"Unresolved conflict markers remain in {rel_path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    if _run_git(["add", "--", *conflict_paths], cwd=wt_dir).returncode != 0:
        raise RuntimeError("git add resolved files failed")
    if _run_git(["diff", "--name-only", "--diff-filter=U"], cwd=wt_dir).stdout.strip():
        raise RuntimeError("Unmerged paths remain after resolution")
    diff_chk = _run_git(["diff", "--cached", "--check"], cwd=wt_dir)
    if diff_chk.returncode != 0:
        raise RuntimeError(f"git diff --cached --check failed: {diff_chk.stdout.strip()[:300]}")


_FORBIDDEN_EMAIL_TLDS = (".local", ".invalid", ".localhost")


def _validate_sync_git_email(email: str) -> str:
    clean = (email or "").strip()
    if not clean or clean.count("@") != 1 or any(ch.isspace() for ch in clean):
        raise ValueError(f"Invalid AIMBA_SYNC_GIT_EMAIL: {email!r}")
    local, domain = clean.split("@", 1)
    domain = domain.lower()
    if not local or not domain or domain == "localhost" or any(domain.endswith(suf) for suf in _FORBIDDEN_EMAIL_TLDS):
        raise ValueError(f"Refusing non-routable AIMBA_SYNC_GIT_EMAIL: {email!r}")
    return clean


def _resolve_sync_git_identity() -> tuple[str, str]:
    git_name = (os.environ.get("AIMBA_SYNC_GIT_NAME") or "").strip() or DEFAULT_SYNC_GIT_NAME
    raw_email = os.environ.get("AIMBA_SYNC_GIT_EMAIL")
    git_email = DEFAULT_SYNC_GIT_EMAIL if raw_email is None else _validate_sync_git_email(raw_email)
    return git_name, git_email


def _is_valid_incremental_base(
    repo_dir: Path, *, prev_sha: str, norm_main: str, norm_rel: str, merge_base: str,
) -> bool:
    if prev_sha == norm_main:
        return False
    chk = _run_git(["rev-parse", "--verify", "--quiet", f"{prev_sha}^{{commit}}"], cwd=repo_dir)
    if chk.returncode != 0 or chk.stdout.strip().lower() != prev_sha:
        return False
    if _is_git_ancestor(str(repo_dir), prev_sha, norm_main) is not True or _is_git_ancestor(str(repo_dir), prev_sha, norm_rel) is not False:
        return False
    fp_proc = _run_git(["rev-list", "--first-parent", f"{merge_base}..{norm_main}"], cwd=repo_dir)
    if fp_proc.returncode != 0:
        return False
    return prev_sha in {ln.strip().lower() for ln in fp_proc.stdout.splitlines() if ln.strip()}


def _find_latest_trusted_synced_main_sha(
    repo_dir: Path, *, release_sha: str, main_sha: str, verify_commit_trusted_fn: Callable[[str], bool] | None,
) -> str | None:
    """Return latest trusted Synced-Main-SHA in merge_base..release_sha if valid first-parent ancestor of main_sha."""
    norm_main = (main_sha or "").strip().lower()
    norm_rel = (release_sha or "").strip().lower()
    if verify_commit_trusted_fn is None or not _HEX40_RE.fullmatch(norm_main) or not _HEX40_RE.fullmatch(norm_rel):
        return None
    mb = _run_git(["merge-base", norm_main, norm_rel], cwd=repo_dir)
    merge_base = mb.stdout.strip().lower() if mb.returncode == 0 else ""
    if not _HEX40_RE.fullmatch(merge_base):
        return None
    proc = _run_git(["log", "--first-parent", "--format=%x1e%H%x1f%(trailers:key=Synced-Main-SHA,valueonly)", f"{merge_base}..{norm_rel}"], cwd=repo_dir)
    if proc.returncode != 0:
        return None
    for rec in proc.stdout.split("\x1e"):
        parts = rec.split("\x1f", 1)
        if len(parts) != 2:
            continue
        commit_sha = parts[0].strip().lower()
        raw_vals = [ln.strip().lower() for ln in parts[1].splitlines() if ln.strip()]
        if not raw_vals or not _HEX40_RE.fullmatch(commit_sha) or not verify_commit_trusted_fn(commit_sha):
            continue
        if any(not _HEX40_RE.fullmatch(val) for val in raw_vals) or len(set(raw_vals)) != 1:
            return None
        prev_sha = raw_vals[-1]
        return prev_sha if _is_valid_incremental_base(repo_dir, prev_sha=prev_sha, norm_main=norm_main, norm_rel=norm_rel, merge_base=merge_base) else None
    return None


def _abort_worktree_replay(wt_dir: Path, *, release_sha: str, mode: str) -> None:
    if mode == "merge":
        _run_git(["merge", "--abort"], cwd=wt_dir)
    elif mode == "cherry-pick":
        _run_git(["cherry-pick", "--abort"], cwd=wt_dir)
    _run_git(["reset", "--hard", release_sha], cwd=wt_dir)
    _run_git(["clean", "-fd"], cwd=wt_dir)


def _abort_and_fail(
    wt_dir: Path, *, active_release_branch: str, sync_branch: str, main_sha: str, release_sha: str,
    mode: str, detail: str, action: str = "conflict_resolution_failed", had_conflicts: bool = True,
) -> MainSyncResult:
    _abort_worktree_replay(wt_dir, release_sha=release_sha, mode=mode)
    return MainSyncResult(action=action, active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail=detail)


def _is_strict_release_ancestor(
    wt_dir: Path, sha: str, *, release_sha: str, base_sha: str, cache: dict[str, bool],
) -> bool:
    if sha in cache:
        return cache[sha]
    ok = (
        bool(_HEX40_RE.fullmatch(sha))
        and _is_git_ancestor(str(wt_dir), sha, release_sha) is True
        and _is_git_ancestor(str(wt_dir), sha, base_sha) is False
    )
    cache[sha] = ok
    return ok


def _collect_main_sync_ancestor_hints(
    wt_dir: Path, ahead: Sequence[str], *, release_sha: str, base_sha: str, anc_cache: dict[str, bool],
) -> list[str]:
    hints: list[str] = []
    seen: set[str] = set()
    for sha in ahead:
        msg_proc = _run_git(["show", "-s", "--format=%B", sha], cwd=wt_dir)
        if msg_proc.returncode != 0:
            continue
        body = msg_proc.stdout or ""
        raw_shas = [s.lower() for s in CHERRY_PICK_FOOTER_RE.findall(body)]
        if "combine" in body.lower():
            raw_shas.extend(s.lower() for s in _HEX40_RE.findall(body.lower()))
        for cand in raw_shas:
            if cand not in seen and _is_strict_release_ancestor(wt_dir, cand, release_sha=release_sha, base_sha=base_sha, cache=anc_cache):
                seen.add(cand); hints.append(cand)
    return hints


def _path_release_ancestors(
    wt_dir: Path, rel: str, hints: Sequence[str], *, release_sha: str, base_sha: str, anc_cache: dict[str, bool],
) -> list[str]:
    log_p = _run_git(["log", "--format=%H", f"{base_sha}..{release_sha}", "--", rel], cwd=wt_dir)
    cands = [s.strip().lower() for s in log_p.stdout.splitlines() if s.strip()] if log_p.returncode == 0 else []
    return list(dict.fromkeys([*hints, *(c for c in cands if _is_strict_release_ancestor(wt_dir, c, release_sha=release_sha, base_sha=base_sha, cache=anc_cache))]))


def _try_resolve_ancestor_prefix_conflicts(
    wt_dir: Path, conflict_paths: Sequence[str], *, main_sha: str, release_sha: str,
    theirs_ref: str, verify_commit_trusted_fn: Callable[[str], bool] | None,
) -> tuple[list[str], str]:
    """Fail-Closed: deterministically keep release (`--ours`) for strict ancestor-prefix paths."""
    n_main, n_rel, n_theirs = main_sha.strip().lower(), release_sha.strip().lower(), (theirs_ref or main_sha).strip().lower()
    if not conflict_paths or verify_commit_trusted_fn is None or not all(_HEX40_RE.fullmatch(s) for s in (n_main, n_rel, n_theirs)):
        return list(conflict_paths), ""
    mb = _run_git(["merge-base", n_main, n_rel], cwd=wt_dir)
    mb_sha = mb.stdout.strip().lower() if mb.returncode == 0 else ""
    rev = _run_git(["rev-list", f"{mb_sha}..{n_main}"], cwd=wt_dir) if _HEX40_RE.fullmatch(mb_sha) else None
    ahead = [s.strip().lower() for s in rev.stdout.splitlines() if _HEX40_RE.fullmatch(s.strip().lower())] if (rev and rev.returncode == 0) else []
    if not ahead:
        return list(conflict_paths), ""
    anc_cache: dict[str, bool] = {}
    parent_cache: dict[str, str | None] = {}
    hints = _collect_main_sync_ancestor_hints(wt_dir, ahead, release_sha=n_rel, base_sha=mb_sha, anc_cache=anc_cache)
    run_git = lambda args: _run_git(args, cwd=wt_dir)
    exempt, remaining = [], []
    for rel in conflict_paths:
        path_ancs = _path_release_ancestors(wt_dir, rel, hints, release_sha=n_rel, base_sha=mb_sha, anc_cache=anc_cache)
        ours_ok = n_theirs == n_main or all(_ls_tree_entry_z("HEAD", rel, run_git))
        is_ok = bool(path_ancs) and ours_ok and _is_ancestor_prefix_evolution_path(
            rel, release_ref=n_rel, candidate_ref=n_theirs, merge_base_sha=mb_sha,
            ancestors=path_ancs, run_git=run_git, parent_cache=parent_cache,
        )
        (exempt if is_ok else remaining).append(rel)
    if not exempt or not all(verify_commit_trusted_fn(sha) is True for sha in ahead):
        return list(conflict_paths), ""
    co = _run_git(["checkout", "--ours", "--", *exempt], cwd=wt_dir)
    if co.returncode != 0:
        return list(conflict_paths), f"git checkout --ours failed: {co.stderr.strip()[:200]}"
    ad = _run_git(["add", "--", *exempt], cwd=wt_dir)
    return (remaining, "") if ad.returncode == 0 else (list(conflict_paths), f"git add --ours failed: {ad.stderr.strip()[:200]}")


def _resolve_worktree_conflicts(
    wt_dir: Path, *, repo: str, active_release_branch: str, sync_branch: str, main_sha: str, release_sha: str,
    diff_cmd: Sequence[str], abort_mode: str, max_conflict_file_chars: int, eval_cmd: str,
    ai_conflict_resolver: Callable[[ConflictContext], Mapping[str, str]] | None,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None, theirs_ref: str = "",
) -> tuple[bool, MainSyncResult | None]:
    fail_kw: dict[str, Any] = {
        "active_release_branch": active_release_branch, "sync_branch": sync_branch,
        "main_sha": main_sha, "release_sha": release_sha, "mode": abort_mode,
    }
    u_proc = _run_git(["diff", "-z", "--name-only", "--diff-filter=U"], cwd=wt_dir)
    if u_proc.returncode != 0:
        return True, _abort_and_fail(wt_dir, detail=f"git diff --diff-filter=U failed (rc={u_proc.returncode}): {u_proc.stderr.strip()[:200]}", **fail_kw)
    conflict_paths = [p for p in u_proc.stdout.split("\0") if p]
    if not conflict_paths:
        return True, _abort_and_fail(wt_dir, detail=f"{abort_mode} failed with no unmerged file list", **fail_kw)
    conflict_paths, exempt_err = _try_resolve_ancestor_prefix_conflicts(
        wt_dir, conflict_paths, main_sha=main_sha, release_sha=release_sha,
        theirs_ref=theirs_ref or main_sha, verify_commit_trusted_fn=verify_commit_trusted_fn,
    )
    if exempt_err:
        return True, _abort_and_fail(wt_dir, detail=exempt_err, **fail_kw)
    if not conflict_paths:
        rem = _run_git(["diff", "--name-only", "--diff-filter=U"], cwd=wt_dir)
        if rem.returncode != 0 or rem.stdout.strip():
            return True, _abort_and_fail(wt_dir, detail="Unmerged paths remain after ancestor-prefix convergence", **fail_kw)
        return False, None
    conflict_files, err_action, err_detail = _collect_safe_conflict_files(wt_dir, conflict_paths, max_chars=max_conflict_file_chars)
    if conflict_files is None:
        return True, _abort_and_fail(wt_dir, action=err_action, detail=err_detail, **fail_kw)
    diff_proc = _run_git(diff_cmd, cwd=wt_dir)
    if diff_proc.returncode != 0:
        return True, _abort_and_fail(wt_dir, detail=f"git {' '.join(diff_cmd[:2])} failed (rc={diff_proc.returncode}): {diff_proc.stderr.strip()[:200]}", **fail_kw)
    ctx = ConflictContext(repo=repo, active_release_branch=active_release_branch, main_sha=main_sha, release_sha=release_sha, conflict_files=conflict_files, main_hotfix_diff=diff_proc.stdout)
    resolver = ai_conflict_resolver or (lambda c: default_ai_conflict_resolver(c, eval_cmd=eval_cmd))
    try:
        _apply_and_verify_conflict_resolution(wt_dir, conflict_paths, resolver(ctx))
    except Exception as exc:
        return True, _abort_and_fail(wt_dir, detail=str(exc), **fail_kw)
    return True, None


def _is_empty_cherry_pick(wt_dir: Path, cp_proc: subprocess.CompletedProcess[str]) -> bool:
    unmerged = _run_git(["diff", "--name-only", "--diff-filter=U"], cwd=wt_dir)
    if unmerged.returncode != 0 or unmerged.stdout.strip():
        return False
    if _run_git(["diff", "--cached", "--quiet"], cwd=wt_dir).returncode != 0:
        return False
    if _run_git(["diff", "--quiet"], cwd=wt_dir).returncode != 0:
        return False
    combined = f"{cp_proc.stdout}\n{cp_proc.stderr}".lower()
    return any(phrase in combined for phrase in _EMPTY_CHERRY_PICK_PHRASES)


def _commit_replay_step(
    wt_dir: Path, *, commit_sha: str, git_name: str, git_email: str, release_sha: str,
    main_sha: str, active_release_branch: str, sync_branch: str, had_conflicts: bool,
) -> MainSyncResult | None:
    fail_kw: dict[str, Any] = {
        "active_release_branch": active_release_branch, "sync_branch": sync_branch,
        "main_sha": main_sha, "release_sha": release_sha, "mode": "cherry-pick", "had_conflicts": had_conflicts,
    }
    cached_diff = _run_git(["diff", "--cached", "--quiet"], cwd=wt_dir)
    if cached_diff.returncode not in (0, 1):
        return _abort_and_fail(wt_dir, detail=f"git diff --cached --quiet failed (rc={cached_diff.returncode}) on {commit_sha[:12]}: {cached_diff.stderr.strip()[:200]}", **fail_kw)
    if cached_diff.returncode == 1:
        tmp_commit = _run_git(
            ["-c", f"user.name={git_name}", "-c", f"user.email={git_email}",
             "commit", "--no-verify", "-m", f"temp-incremental-replay {commit_sha[:12]}"],
            cwd=wt_dir,
        )
        if tmp_commit.returncode != 0:
            return _abort_and_fail(wt_dir, detail=f"temp replay commit failed on {commit_sha[:12]}: {tmp_commit.stderr.strip()[:200]}", **fail_kw)
        return None
    if _run_git(["rev-parse", "--verify", "--quiet", "CHERRY_PICK_HEAD"], cwd=wt_dir).returncode == 0:
        reset_proc = _run_git(["reset", "--merge"], cwd=wt_dir)
        if reset_proc.returncode != 0:
            return _abort_and_fail(wt_dir, detail=f"git reset --merge failed on empty replay {commit_sha[:12]}: {reset_proc.stderr.strip()[:200]}", **fail_kw)
    return None


def _replay_incremental_main_commits(
    wt_dir: Path, *, prev_sha: str, main_sha: str, release_sha: str, repo: str,
    active_release_branch: str, sync_branch: str, max_conflict_file_chars: int, eval_cmd: str,
    ai_conflict_resolver: Callable[[ConflictContext], Mapping[str, str]] | None,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
) -> tuple[bool, MainSyncResult | None]:
    fail_kw: dict[str, Any] = {
        "active_release_branch": active_release_branch, "sync_branch": sync_branch,
        "main_sha": main_sha, "release_sha": release_sha, "mode": "cherry-pick",
    }
    rev = _run_git(["rev-list", "--reverse", "--first-parent", f"{prev_sha}..{main_sha}"], cwd=wt_dir)
    if rev.returncode != 0:
        return False, _abort_and_fail(wt_dir, detail=f"rev-list failed for {prev_sha[:12]}..{main_sha[:12]}: {rev.stderr.strip()[:200]}", **fail_kw)
    commits = [s.strip().lower() for s in rev.stdout.splitlines() if s.strip()]
    if not commits:
        return False, None
    had_conflicts = False
    git_name, git_email = _resolve_sync_git_identity()
    for commit_sha in commits:
        parents_proc = _run_git(["rev-list", "--parents", "-n", "1", commit_sha], cwd=wt_dir)
        if parents_proc.returncode != 0 or not parents_proc.stdout.strip():
            return had_conflicts, _abort_and_fail(wt_dir, had_conflicts=had_conflicts, detail=f"rev-list --parents failed on {commit_sha[:12]}: {parents_proc.stderr.strip()[:200]}", **fail_kw)
        is_merge = len(parents_proc.stdout.strip().split()) > 2
        cp_proc = _run_git(
            ["cherry-pick", "--no-commit", *(["-m", "1"] if is_merge else []), commit_sha],
            cwd=wt_dir,
        )
        if cp_proc.returncode != 0:
            if _is_empty_cherry_pick(wt_dir, cp_proc):
                reset_proc = _run_git(["reset", "--merge"], cwd=wt_dir)
                if reset_proc.returncode != 0:
                    return had_conflicts, _abort_and_fail(wt_dir, had_conflicts=had_conflicts, detail=f"git reset --merge failed on empty cherry-pick {commit_sha[:12]}: {reset_proc.stderr.strip()[:200]}", **fail_kw)
                continue
            diff_cmd = ["show", "--format=", *(["-m", "--first-parent"] if is_merge else []), commit_sha]
            step_conflict, err_res = _resolve_worktree_conflicts(
                wt_dir, repo=repo, active_release_branch=active_release_branch, sync_branch=sync_branch,
                main_sha=main_sha, release_sha=release_sha, diff_cmd=diff_cmd, abort_mode="cherry-pick",
                max_conflict_file_chars=max_conflict_file_chars, eval_cmd=eval_cmd,
                ai_conflict_resolver=ai_conflict_resolver, verify_commit_trusted_fn=verify_commit_trusted_fn,
                theirs_ref=commit_sha,
            )
            had_conflicts = had_conflicts or step_conflict
            if err_res is not None:
                return had_conflicts, err_res
        step_err = _commit_replay_step(
            wt_dir, commit_sha=commit_sha, git_name=git_name, git_email=git_email,
            release_sha=release_sha, main_sha=main_sha, active_release_branch=active_release_branch,
            sync_branch=sync_branch, had_conflicts=had_conflicts,
        )
        if step_err is not None:
            return had_conflicts, step_err
    return had_conflicts, None


def _sync_via_merge(
    wt_dir: Path, *, main_sha: str, release_sha: str, git_timeout: int, repo: str,
    active_release_branch: str, sync_branch: str, max_conflict_file_chars: int, eval_cmd: str,
    ai_conflict_resolver: Callable[[ConflictContext], Mapping[str, str]] | None,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
) -> tuple[bool, MainSyncResult | None]:
    merge_proc = _run_git(["merge", "--no-commit", "--no-ff", main_sha], cwd=wt_dir, timeout=git_timeout)
    if merge_proc.returncode == 0:
        return False, None
    return _resolve_worktree_conflicts(
        wt_dir, repo=repo, active_release_branch=active_release_branch, sync_branch=sync_branch,
        main_sha=main_sha, release_sha=release_sha, diff_cmd=["diff", f"{release_sha}...{main_sha}"],
        abort_mode="merge", max_conflict_file_chars=max_conflict_file_chars, eval_cmd=eval_cmd,
        ai_conflict_resolver=ai_conflict_resolver, verify_commit_trusted_fn=verify_commit_trusted_fn,
        theirs_ref=main_sha,
    )


def _create_linear_sync_commit(wt_dir: Path, *, release_sha: str, main_sha: str, active_release_branch: str) -> str:
    tree = _run_git(["write-tree"], cwd=wt_dir)
    if tree.returncode != 0 or not tree.stdout.strip():
        raise RuntimeError(f"git write-tree failed: {tree.stderr.strip()}")
    git_name, git_email = _resolve_sync_git_identity()
    msg = f"chore(release-train): sync main ({main_sha[:12]}) into {active_release_branch}\n\nSynced-Main-SHA: {main_sha}\n"
    commit = _run_git(["-c", f"user.name={git_name}", "-c", f"user.email={git_email}", "commit-tree", tree.stdout.strip(), "-p", release_sha, "-m", msg], cwd=wt_dir)
    if commit.returncode != 0 or not _HEX40_RE.fullmatch(commit.stdout.strip().lower()):
        raise RuntimeError(f"git commit-tree failed: {commit.stderr.strip()}")
    new_sha = commit.stdout.strip().lower()
    _run_git(["reset", "--hard", new_sha], cwd=wt_dir, check=True)
    return new_sha


def _sync_pr_extra_kwargs(
    create_or_update_pr_fn: Callable[..., int], *, gh_run_fn: Any, compliance: SyncPrCompliance | None,
    audit_paths: Sequence[str], open_pr: Mapping[str, Any] | None,
) -> dict[str, Any]:
    if create_or_update_pr_fn is not _default_create_or_update_sync_pr:
        return {}
    return {
        "gh_run_fn": gh_run_fn, "compliance": compliance, "audit_paths": audit_paths,
        "existing_labels": extract_pr_label_names(open_pr) if open_pr is not None else (),
    }


def _needs_open_pr_commit_repair(
    open_pr: Mapping[str, Any],
    *,
    repo: str,
    repo_path: Path,
    main_sha: str,
    req_checks: Sequence[str],
    compliance: SyncPrCompliance | None,
    max_repairs: int,
) -> bool:
    if _evaluate_sync_pr_checks(open_pr, required_checks=req_checks) == "ready_to_merge":
        return False
    _, needs_commit = open_sync_pr_needs_compliance_repair(open_pr, compliance=compliance)
    if not needs_commit:
        return False
    repair_state = Path(f"{repo_path}.sync-compliance-repairs.json")
    return has_sync_repair_attempt_remaining(
        repair_state, repo=repo, pr_number=int(open_pr["number"]), main_sha=main_sha, max_attempts=max_repairs,
    )


def _sync_result_detail(pending_commit_repair_pr: int | None, audit_paths: Sequence[str]) -> str:
    if pending_commit_repair_pr is not None:
        return "compliance_commit_repaired"
    return "compliance_applied" if audit_paths else ""


def _cleanup_wt_parent(wt_parent: Path | None) -> None:
    if wt_parent is not None:
        shutil.rmtree(wt_parent, ignore_errors=True)


def _ledger_corrupt_result(active_release_branch: str, sync_branch: str, *, main_sha: str = "", release_sha: str = "", open_pr: Mapping[str, Any] | None = None, pr_number: int | None = None, had_conflicts: bool = False, exc: BaseException) -> MainSyncResult:
    pr_num = pr_number if pr_number is not None else (int(open_pr["number"]) if open_pr is not None else None)
    return MainSyncResult(
        action="compliance_ledger_corrupt", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha,
        release_sha=release_sha, pr_number=pr_num, had_conflicts=had_conflicts,
        detail=f"compliance repair ledger corrupt or unreadable: {exc}", blocked=True, wait_mode="permanent")


def _handle_existing_open_sync_pr(
    open_pr: Mapping[str, Any], *, repo: str, repo_path: Path, active_release_branch: str, sync_branch: str,
    main_sha: str, release_sha: str, req_checks: Sequence[str], compliance: SyncPrCompliance | None,
    max_repairs: int, merge_sync_pr_fn: Callable[..., None], create_or_update_pr_fn: Callable[..., int],
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None,
) -> MainSyncResult:
    pr_num = int(open_pr["number"])
    state = _evaluate_sync_pr_checks(open_pr, required_checks=req_checks)
    if state == "ready_to_merge":
        merge_kw: dict[str, Any] = {"main_sha": main_sha}
        if merge_sync_pr_fn is _default_merge_sync_pr and gh_run_fn is not None:
            merge_kw["gh_run_fn"] = gh_run_fn
        merge_sync_pr_fn(repo, pr_num, **merge_kw)
        return MainSyncResult(action="merged", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num)
    needs_meta, needs_commit = open_sync_pr_needs_compliance_repair(open_pr, compliance=compliance)
    detail = ""
    if needs_meta or needs_commit:
        repair_state = Path(f"{repo_path}.sync-compliance-repairs.json")
        try:
            has_remaining = has_sync_repair_attempt_remaining(repair_state, repo=repo, pr_number=pr_num, main_sha=main_sha, max_attempts=max_repairs)
            if has_remaining and needs_meta and not needs_commit:
                audit_paths = filter_compliance_audit_paths(extract_pr_file_paths(open_pr), compliance)
                pr_kw = _sync_pr_extra_kwargs(create_or_update_pr_fn, gh_run_fn=gh_run_fn, compliance=compliance, audit_paths=audit_paths, open_pr=open_pr)
                had_conflicts = not any(ln.strip() in {"- Mode: Clean merge with zero conflicts.", "Clean merge with zero conflicts."} for ln in str(open_pr.get("body") or "").splitlines())
                create_or_update_pr_fn(repo, sync_branch=sync_branch, active_release_branch=active_release_branch, main_sha=main_sha, had_conflicts=had_conflicts, existing_pr_number=pr_num, **pr_kw)
                try_consume_sync_repair_attempt(repair_state, repo=repo, pr_number=pr_num, main_sha=main_sha, max_attempts=max_repairs)
                return MainSyncResult(action="pr_updated", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num, had_conflicts=had_conflicts, detail="compliance_metadata_repaired")
            if not has_remaining:
                detail = "compliance_repair_cap_reached"
        except StateIOError as exc:
            return _ledger_corrupt_result(active_release_branch, sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num, exc=exc)
    return MainSyncResult(action="pr_checks_failed" if state == "failed" else "pr_pending", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num, detail=detail)


def _default_push_sync_branch(wt_dir: Path, *, sync_branch: str, commit_sha: str) -> None:
    _assert_safe_sync_branch(sync_branch)
    ls = _run_git(["ls-remote", "--heads", "origin", f"refs/heads/{sync_branch}"], cwd=wt_dir, auth=True)
    push_args = ["push"]
    if ls.returncode == 0 and ls.stdout.strip():
        push_args.append(f"--force-with-lease=refs/heads/{sync_branch}:{ls.stdout.strip().split()[0]}")
    push_args.extend(["origin", f"{commit_sha}:refs/heads/{sync_branch}"])
    proc = _run_git(push_args, cwd=wt_dir, auth=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git push {sync_branch} failed: {proc.stderr.strip()[:300]}")


def sync_main_to_active_release(
    repo: str, repo_dir: Path | None, *, active_release_branch: str, eval_cmd: str = "",
    required_checks: Sequence[str] | None = None, trusted_logins: Sequence[str] | None = None,
    max_conflict_file_chars: int = MAX_CONFLICT_FILE_CHARS,
    ai_conflict_resolver: Callable[[ConflictContext], Mapping[str, str]] | None = None,
    find_open_sync_pr_fn: Callable[..., dict[str, Any] | None] = _default_find_open_sync_pr,
    merge_sync_pr_fn: Callable[..., None] = _default_merge_sync_pr,
    create_or_update_pr_fn: Callable[..., int] = _default_create_or_update_sync_pr,
    push_sync_branch_fn: Callable[..., None] = _default_push_sync_branch,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    fetch_remote: bool = True,
    compliance: SyncPrCompliance | None = None,
) -> MainSyncResult:
    git_timeout = _resolve_main_sync_git_timeout()
    _, _, max_repairs = resolve_sync_pr_compliance_limits()
    eff_compliance = resolve_sync_pr_compliance(repo, explicit_compliance=compliance)
    sync_branch = sync_branch_for_release(active_release_branch)
    if repo_dir is None or not Path(repo_dir).is_dir():
        return MainSyncResult(action="skipped_no_repo_dir", active_release_branch=active_release_branch, sync_branch=sync_branch)
    repo_path = Path(repo_dir)
    trusted = resolve_repo_trusted_logins(repo, trusted_logins)

    wt_parent: Path | None = None
    wt_dir: Path | None = None
    pending_commit_repair_pr: int | None = None
    handle_open_pr_outside_lock = False
    main_sha = release_sha = ""
    open_pr: dict[str, Any] | None = None
    try:
        with managed_repo_lock(repo_path):
            if fetch_remote:
                fm = _run_git(["fetch", "origin", "main"], cwd=repo_path, timeout=git_timeout, auth=True)
                if fm.returncode != 0:
                    return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=fm.stderr.strip()[:300])
                ls_rel = _run_git(["ls-remote", "--heads", "origin", f"refs/heads/{active_release_branch}"], cwd=repo_path, timeout=git_timeout, auth=True)
                if ls_rel.returncode != 0:
                    return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=ls_rel.stderr.strip()[:300])
                if not ls_rel.stdout.strip():
                    return MainSyncResult(action="branch_missing", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=f"origin/{active_release_branch} does not exist yet")
                fr = _run_git(["fetch", "origin", active_release_branch], cwd=repo_path, timeout=git_timeout, auth=True)
                if fr.returncode != 0:
                    return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=fr.stderr.strip()[:300])
            main_res = _run_git(["rev-parse", "--verify", "origin/main^{commit}"], cwd=repo_path, timeout=git_timeout)
            if main_res.returncode != 0:
                return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail="origin/main not found")
            rel_res = _run_git(["rev-parse", "--verify", f"origin/{active_release_branch}^{{commit}}"], cwd=repo_path, timeout=git_timeout)
            if rel_res.returncode != 0:
                return MainSyncResult(action="branch_missing", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=f"origin/{active_release_branch} not found")
            main_sha, release_sha = main_res.stdout.strip().lower(), rel_res.stdout.strip().lower()

            verifier = verify_commit_trusted_fn or (
                (lambda sha: _default_verify_commit_trusted(repo, sha, trusted, gh_run_fn=gh_run_fn)) if repo else None
            )
            if is_main_already_synced(repo_path, main_sha=main_sha, release_sha=release_sha, repo=repo, trusted_authors=trusted, verify_commit_trusted_fn=verifier):
                return MainSyncResult(action="already_synced", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha)
            if _is_mid_relay_cherry_pick_only(repo_path, main_sha=main_sha, release_sha=release_sha):
                return MainSyncResult(action="skipped_mid_relay_cherry_pick", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, detail="all main commits ahead of release are verbatim cherry-picks from this release branch")

            req_checks = list(required_checks) if required_checks is not None else list(load_required_checks(repo_path))
            open_pr = (
                find_open_sync_pr_fn(repo, sync_branch, active_release_branch, trusted_logins=trusted, gh_run_fn=gh_run_fn)
                if find_open_sync_pr_fn is _default_find_open_sync_pr
                else find_open_sync_pr_fn(repo, sync_branch, active_release_branch)
            )
            if open_pr is not None and is_trusted_sync_pr_for_main(open_pr, main_sha=main_sha, trusted_logins=trusted):
                if _needs_open_pr_commit_repair(
                    open_pr, repo=repo, repo_path=repo_path, main_sha=main_sha,
                    req_checks=req_checks, compliance=eff_compliance, max_repairs=max_repairs,
                ):
                    pending_commit_repair_pr = int(open_pr["number"])
                else:
                    handle_open_pr_outside_lock = True

            if not handle_open_pr_outside_lock:
                wt_parent = Path(tempfile.mkdtemp(prefix="aimba-main-sync-"))
                wt_dir = wt_parent / "wt"
                add_wt = _run_git(["worktree", "add", "--detach", str(wt_dir), release_sha], cwd=repo_path, timeout=git_timeout)
                if add_wt.returncode != 0:
                    raise RuntimeError(f"git worktree add failed: {add_wt.stderr.strip()[:200]}")
    except TimeoutError as exc:
        _cleanup_wt_parent(wt_parent)
        return MainSyncResult(action="lock_timeout", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=str(exc))
    except StateIOError as exc:
        _cleanup_wt_parent(wt_parent)
        return _ledger_corrupt_result(active_release_branch, sync_branch, main_sha=main_sha, release_sha=release_sha, open_pr=open_pr, exc=exc)
    except BaseException:
        _cleanup_wt_parent(wt_parent)
        raise

    if handle_open_pr_outside_lock:
        assert open_pr is not None
        return _handle_existing_open_sync_pr(
            open_pr, repo=repo, repo_path=repo_path, active_release_branch=active_release_branch, sync_branch=sync_branch,
            main_sha=main_sha, release_sha=release_sha, req_checks=req_checks, compliance=eff_compliance, max_repairs=max_repairs, merge_sync_pr_fn=merge_sync_pr_fn,
            create_or_update_pr_fn=create_or_update_pr_fn, gh_run_fn=gh_run_fn,
        )

    had_conflicts = False
    try:
        assert wt_dir is not None
        prev_synced_sha = _find_latest_trusted_synced_main_sha(
            wt_dir, release_sha=release_sha, main_sha=main_sha, verify_commit_trusted_fn=verifier,
        )
        if prev_synced_sha is not None:
            had_conflicts, err_res = _replay_incremental_main_commits(
                wt_dir, prev_sha=prev_synced_sha, main_sha=main_sha, release_sha=release_sha,
                repo=repo, active_release_branch=active_release_branch, sync_branch=sync_branch,
                max_conflict_file_chars=max_conflict_file_chars, eval_cmd=eval_cmd,
                ai_conflict_resolver=ai_conflict_resolver, verify_commit_trusted_fn=verifier,
            )
        else:
            had_conflicts, err_res = _sync_via_merge(
                wt_dir, main_sha=main_sha, release_sha=release_sha, git_timeout=git_timeout,
                repo=repo, active_release_branch=active_release_branch, sync_branch=sync_branch,
                max_conflict_file_chars=max_conflict_file_chars, eval_cmd=eval_cmd,
                ai_conflict_resolver=ai_conflict_resolver, verify_commit_trusted_fn=verifier,
            )
        if err_res is not None:
            return err_res

        audit_paths = stage_zero_diff_compliance_files(wt_dir, release_sha=release_sha, main_sha=main_sha, active_release_branch=active_release_branch, compliance=eff_compliance, run_git_fn=_run_git)
        commit_sha = _create_linear_sync_commit(wt_dir, release_sha=release_sha, main_sha=main_sha, active_release_branch=active_release_branch)
        try:
            with managed_repo_lock(repo_path):
                if fetch_remote:
                    fm2 = _run_git(["fetch", "origin", "main", active_release_branch], cwd=repo_path, timeout=git_timeout, auth=True)
                    if fm2.returncode != 0:
                        return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail=fm2.stderr.strip()[:300])
                cur_m = _run_git(["rev-parse", "--verify", "origin/main^{commit}"], cwd=repo_path, timeout=git_timeout)
                cur_r = _run_git(["rev-parse", "--verify", f"origin/{active_release_branch}^{{commit}}"], cwd=repo_path, timeout=git_timeout)
                if cur_m.returncode != 0 or cur_r.returncode != 0 or cur_m.stdout.strip().lower() != main_sha or cur_r.stdout.strip().lower() != release_sha:
                    return MainSyncResult(action="snapshot_drifted", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail="origin/main or active release branch drifted during sync")
                push_sync_branch_fn(wt_dir, sync_branch=sync_branch, commit_sha=commit_sha)
        except TimeoutError as exc:
            return MainSyncResult(action="lock_timeout", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail=str(exc))
        except Exception as exc:
            return MainSyncResult(action="push_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail=str(exc))
        if pending_commit_repair_pr is not None:
            try:
                try_consume_sync_repair_attempt(Path(f"{repo_path}.sync-compliance-repairs.json"), repo=repo, pr_number=pending_commit_repair_pr, main_sha=main_sha, max_attempts=max_repairs)
            except StateIOError as exc:
                return _ledger_corrupt_result(active_release_branch, sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pending_commit_repair_pr, had_conflicts=had_conflicts, exc=exc)
        existing_num = int(open_pr["number"]) if (open_pr is not None and not bool(open_pr.get("isCrossRepository")) and _pr_author_login(open_pr) in trusted) else None
        pr_kw = _sync_pr_extra_kwargs(create_or_update_pr_fn, gh_run_fn=gh_run_fn, compliance=eff_compliance, audit_paths=audit_paths, open_pr=open_pr)
        pr_num = create_or_update_pr_fn(repo, sync_branch=sync_branch, active_release_branch=active_release_branch, main_sha=main_sha, had_conflicts=had_conflicts, existing_pr_number=existing_num, **pr_kw)
        return MainSyncResult(
            action="pr_updated" if existing_num is not None else "pr_created", active_release_branch=active_release_branch, sync_branch=sync_branch,
            main_sha=main_sha, release_sha=release_sha, pr_number=pr_num, had_conflicts=had_conflicts, detail=_sync_result_detail(pending_commit_repair_pr, audit_paths),
        )
    finally:
        if wt_dir is not None:
            try:
                with managed_repo_lock(repo_path, timeout_seconds=15.0):
                    _run_git(["worktree", "remove", "--force", str(wt_dir)], cwd=repo_path, timeout=_CLEANUP_GIT_TIMEOUT_SECONDS, allow_during_cleanup=True)
            except TimeoutError:
                pass
        _cleanup_wt_parent(wt_parent)

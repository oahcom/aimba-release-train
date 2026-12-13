#!/usr/bin/env python3
"""Automatic main -> active release/YYYY-MM-DD back-sync via sync/main-to-release-* PRs.

Handles pure main-ahead (e.g. post-hotfix) and strict divergence while respecting
`required_linear_history: true` on `release/*`:
- Skips when `merge-base --is-ancestor` holds OR `Synced-Main-SHA: <main_sha>` is already
  present in `release/*` history (prevents infinite loops after `--squash` merges).
- Reuses an open `sync/main-to-release-YYYY-MM-DD` PR covering `main_sha`: auto-merges via
  `gh pr merge --squash` once all required PR Gate checks pass and PR is MERGEABLE.
- On conflict: invokes injectable `ai_conflict_resolver` (defaulting to stateless `eval_cmd`
  preserving `main` hotfix logic and `release/*` changes), enforces local conflict-marker +
  `git diff --cached --check` gates, and aborts cleanly on any violation.
- NEVER force-pushes `main` or `release/*`.
"""
from __future__ import annotations

import json, re, shlex, shutil, subprocess, sys, tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci.release_train_selection import load_required_checks

RELEASE_BRANCH_RE = re.compile(r"^release/(\d{4}-\d{2}-\d{2})$")
SYNC_BRANCH_PREFIX = "sync/main-to-release-"
SYNC_LABEL = "sync-main-to-release"
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
SYNCED_TRAILER_RE = re.compile(r"(?im)^Synced-Main-SHA:\s*([0-9a-f]{40})\s*$")
CONFLICT_MARKER_RE = re.compile(r"^(<{7}\s|={7}\s*$|>{7}\s)", re.MULTILINE)
FAILED_CHECK_CONCLUSIONS = frozenset({"FAILURE", "CANCELLED", "TIMED_OUT", "ACTION_REQUIRED", "STARTUP_FAILURE", "STALE"})


@dataclass(frozen=True)
class ConflictContext:
    repo: str
    active_release_branch: str
    main_sha: str
    release_sha: str
    conflict_files: Mapping[str, str]
    main_hotfix_diff: str


@dataclass(frozen=True)
class MainSyncResult:
    action: str
    active_release_branch: str
    sync_branch: str
    main_sha: str = ""
    release_sha: str = ""
    pr_number: int | None = None
    had_conflicts: bool = False
    detail: str = ""


def sync_branch_for_release(active_release_branch: str) -> str:
    m = RELEASE_BRANCH_RE.fullmatch(active_release_branch.strip())
    if not m:
        raise ValueError(f"Invalid active release branch: {active_release_branch!r}")
    return f"{SYNC_BRANCH_PREFIX}{m.group(1)}"


def _assert_safe_sync_branch(branch: str) -> None:
    b = branch.strip()
    if b == "main" or b.startswith("release/") or not b.startswith(SYNC_BRANCH_PREFIX):
        raise ValueError(f"Refusing to push protected/non-sync branch: {branch!r}")


def _run_git(args: Sequence[str], *, cwd: Path, check: bool = False, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, timeout=timeout, check=check)


def _gh_run(args: Sequence[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)


def _extract_synced_shas(text: str) -> set[str]:
    return {m.group(1).lower() for m in SYNCED_TRAILER_RE.finditer(text or "")}


def is_main_already_synced(repo_dir: Path, *, main_sha: str, release_sha: str, lookback: int = 50) -> bool:
    if _run_git(["merge-base", "--is-ancestor", main_sha, release_sha], cwd=repo_dir).returncode == 0:
        return True
    log = _run_git(["log", f"-n{lookback}", "--format=%B", release_sha], cwd=repo_dir)
    return log.returncode == 0 and main_sha.lower() in _extract_synced_shas(log.stdout)


def classify_sync_pr_checks(pr: Mapping[str, Any], *, required_checks: Sequence[str]) -> str:
    """Return 'ready_to_merge' | 'failed' | 'pending'."""
    mergeable = str(pr.get("mergeable") or "").strip().upper()
    if mergeable == "CONFLICTING":
        return "failed"
    latest: dict[str, tuple[str, str]] = {}
    for item in (pr.get("statusCheckRollup") or ()):
        if not isinstance(item, Mapping):
            continue
        name = str(item.get("name") or item.get("context") or "").strip()
        if name:
            latest[name] = (
                str(item.get("status") or "").strip().upper(),
                str(item.get("conclusion") or item.get("state") or "").strip().upper(),
            )
    all_green = True
    for req in required_checks:
        entry = latest.get(req)
        if entry is None:
            all_green = False
            continue
        status, conclusion = entry
        if conclusion in FAILED_CHECK_CONCLUSIONS:
            return "failed"
        if conclusion != "SUCCESS" or (status and status != "COMPLETED"):
            all_green = False
    return "ready_to_merge" if (all_green and mergeable == "MERGEABLE") else "pending"


def _default_find_open_sync_pr(repo: str, sync_branch: str, active_release_branch: str) -> dict[str, Any] | None:
    proc = _gh_run([
        "pr", "list", "--repo", repo, "--head", sync_branch, "--base", active_release_branch,
        "--state", "open", "--limit", "5", "--json", "number,body,headRefOid,mergeable,statusCheckRollup",
    ])
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr list sync PR failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    items = json.loads(proc.stdout or "[]")
    return items[0] if (isinstance(items, list) and items and isinstance(items[0], dict)) else None


def _default_merge_sync_pr(repo: str, pr_number: int) -> None:
    proc = _gh_run(["pr", "merge", str(pr_number), "--repo", repo, "--squash", "--delete-branch"], timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr merge #{pr_number} --squash failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")


def _default_create_or_update_sync_pr(
    repo: str, *, sync_branch: str, active_release_branch: str,
    main_sha: str, had_conflicts: bool, existing_pr_number: int | None,
) -> int:
    title = f"chore(release-train): sync main ({main_sha[:12]}) into {active_release_branch}"
    note = "Resolved merge conflicts via AI conflict resolver (preserving main hotfix logic)." if had_conflicts else "Clean merge with zero conflicts."
    body = (
        f"Automated back-sync of `main` (`{main_sha[:12]}`) into `{active_release_branch}`.\n\n"
        f"- Mode: {note}\n- Linear history safe: merge via `--squash` after required PR Gate checks pass.\n\n"
        f"Synced-Main-SHA: {main_sha}\n"
    )
    if existing_pr_number is not None:
        proc = _gh_run(["pr", "edit", str(existing_pr_number), "--repo", repo, "--title", title, "--body", body])
        if proc.returncode != 0:
            raise RuntimeError(f"gh pr edit #{existing_pr_number} failed: {proc.stderr.strip()[:300]}")
        return existing_pr_number
    base_cmd = ["pr", "create", "--repo", repo, "--base", active_release_branch, "--head", sync_branch, "--title", title, "--body", body]
    proc = _gh_run([*base_cmd, "--label", SYNC_LABEL])
    if proc.returncode != 0:
        proc = _gh_run(base_cmd)
    if proc.returncode != 0:
        raise RuntimeError(f"gh pr create sync PR failed (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    m = re.search(r"/pull/(\d+)", proc.stdout or "")
    return int(m.group(1)) if m else 0


def build_conflict_resolution_prompt(ctx: ConflictContext) -> str:
    parts = [
        "You are resolving Git merge conflicts while syncing `main` back into an active release branch.",
        f"Repository: {ctx.repo} | Release: {ctx.active_release_branch} ({ctx.release_sha[:12]}) | Main: {ctx.main_sha[:12]}",
        "MANDATORY RULES:",
        "1. PRESERVE all emergency hotfix logic from `main` — never drop or revert hotfix fixes.",
        "2. PRESERVE non-conflicting and compatible changes already on the active `release/*` branch.",
        '3. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "4. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
        "\n### Main Hotfix Diff Context (truncated)", ctx.main_hotfix_diff[:20000], "\n### Conflicted Files",
    ]
    for path, content in sorted(ctx.conflict_files.items()):
        parts.append(f"--- FILE: {path} ---\n{content[:20000]}")
    return "\n".join(parts)


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = (raw or "").strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    candidate = fence.group(1) if fence else text
    if not candidate.startswith("{"):
        s, e = candidate.find("{"), candidate.rfind("}")
        if s != -1 and e > s:
            candidate = candidate[s : e + 1]
    parsed = json.loads(candidate)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("files"), dict):
        raise ValueError("AI conflict resolver output must be JSON object with 'files' mapping")
    return parsed


def default_ai_conflict_resolver(ctx: ConflictContext, *, eval_cmd: str, timeout_seconds: int = 600) -> dict[str, str]:
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for AI conflict resolution")
    proc = subprocess.run(
        shlex.split(eval_cmd), input=build_conflict_resolution_prompt(ctx),
        capture_output=True, text=True, timeout=timeout_seconds, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"AI conflict resolver exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    return {str(k): str(v) for k, v in _extract_json_object(proc.stdout)["files"].items()}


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
    add_proc = _run_git(["add", "--", *conflict_paths], cwd=wt_dir)
    if add_proc.returncode != 0:
        raise RuntimeError(f"git add resolved files failed: {add_proc.stderr.strip()[:200]}")
    unmerged = _run_git(["diff", "--name-only", "--diff-filter=U"], cwd=wt_dir)
    if unmerged.stdout.strip():
        raise RuntimeError(f"Unmerged paths remain after resolution: {unmerged.stdout.strip()}")
    diff_chk = _run_git(["diff", "--cached", "--check"], cwd=wt_dir)
    if diff_chk.returncode != 0:
        raise RuntimeError(f"git diff --cached --check failed: {diff_chk.stdout.strip()[:300]}")


def _create_linear_sync_commit(wt_dir: Path, *, release_sha: str, main_sha: str, active_release_branch: str) -> str:
    tree = _run_git(["write-tree"], cwd=wt_dir)
    if tree.returncode != 0 or not tree.stdout.strip():
        raise RuntimeError(f"git write-tree failed: {tree.stderr.strip()}")
    msg = f"chore(release-train): sync main ({main_sha[:12]}) into {active_release_branch}\n\nSynced-Main-SHA: {main_sha}\n"
    commit = subprocess.run(
        [
            "git", "-c", "user.name=aimba-release-train", "-c", "user.email=release-train@aimba.local",
            "commit-tree", tree.stdout.strip(), "-p", release_sha, "-m", msg,
        ],
        cwd=str(wt_dir), capture_output=True, text=True, timeout=30, check=False,
    )
    if commit.returncode != 0 or not HEX40_RE.fullmatch(commit.stdout.strip().lower()):
        raise RuntimeError(f"git commit-tree failed: {commit.stderr.strip()}")
    new_sha = commit.stdout.strip().lower()
    _run_git(["reset", "--hard", new_sha], cwd=wt_dir, check=True)
    return new_sha


def _default_push_sync_branch(wt_dir: Path, *, sync_branch: str, commit_sha: str) -> None:
    _assert_safe_sync_branch(sync_branch)
    ls = _run_git(["ls-remote", "--heads", "origin", f"refs/heads/{sync_branch}"], cwd=wt_dir)
    push_args = ["push"]
    if ls.returncode == 0 and ls.stdout.strip():
        push_args.append(f"--force-with-lease=refs/heads/{sync_branch}:{ls.stdout.strip().split()[0]}")
    push_args.extend(["origin", f"{commit_sha}:refs/heads/{sync_branch}"])
    proc = _run_git(push_args, cwd=wt_dir, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"git push {sync_branch} failed: {proc.stderr.strip()[:300]}")


def sync_main_to_active_release(
    repo: str,
    repo_dir: Path | None,
    *,
    active_release_branch: str,
    eval_cmd: str = "",
    required_checks: Sequence[str] | None = None,
    ai_conflict_resolver: Callable[[ConflictContext], Mapping[str, str]] | None = None,
    find_open_sync_pr_fn: Callable[[str, str, str], dict[str, Any] | None] = _default_find_open_sync_pr,
    merge_sync_pr_fn: Callable[[str, int], None] = _default_merge_sync_pr,
    create_or_update_pr_fn: Callable[..., int] = _default_create_or_update_sync_pr,
    push_sync_branch_fn: Callable[..., None] = _default_push_sync_branch,
    fetch_remote: bool = True,
) -> MainSyncResult:
    sync_branch = sync_branch_for_release(active_release_branch)
    if repo_dir is None or not Path(repo_dir).is_dir():
        return MainSyncResult(action="skipped_no_repo_dir", active_release_branch=active_release_branch, sync_branch=sync_branch)
    repo_path = Path(repo_dir)
    if fetch_remote:
        f = _run_git(["fetch", "origin", "main", active_release_branch], cwd=repo_path, timeout=60)
        if f.returncode != 0:
            return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=f.stderr.strip()[:300])
    main_res = _run_git(["rev-parse", "--verify", "origin/main^{commit}"], cwd=repo_path)
    rel_res = _run_git(["rev-parse", "--verify", f"origin/{active_release_branch}^{{commit}}"], cwd=repo_path)
    if main_res.returncode != 0 or rel_res.returncode != 0:
        return MainSyncResult(action="branch_missing", active_release_branch=active_release_branch, sync_branch=sync_branch, detail="origin/main or active release branch not found")
    main_sha, release_sha = main_res.stdout.strip().lower(), rel_res.stdout.strip().lower()

    if is_main_already_synced(repo_path, main_sha=main_sha, release_sha=release_sha):
        return MainSyncResult(action="already_synced", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha)

    req_checks = list(required_checks) if required_checks is not None else list(load_required_checks(Path(_REPO_ROOT)))
    open_pr = find_open_sync_pr_fn(repo, sync_branch, active_release_branch)
    if open_pr is not None and main_sha in _extract_synced_shas(str(open_pr.get("body") or "")):
        pr_num = int(open_pr["number"])
        state = classify_sync_pr_checks(open_pr, required_checks=req_checks)
        if state == "ready_to_merge":
            merge_sync_pr_fn(repo, pr_num)
            return MainSyncResult(action="merged", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num)
        action = "pr_checks_failed" if state == "failed" else "pr_pending"
        return MainSyncResult(action=action, active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num)

    wt_parent = Path(tempfile.mkdtemp(prefix="aimba-main-sync-"))
    wt_dir = wt_parent / "wt"
    had_conflicts = False
    try:
        add_wt = _run_git(["worktree", "add", "--detach", str(wt_dir), release_sha], cwd=repo_path)
        if add_wt.returncode != 0:
            raise RuntimeError(f"git worktree add failed: {add_wt.stderr.strip()[:200]}")
        merge_proc = _run_git(["merge", "--no-commit", "--no-ff", main_sha], cwd=wt_dir)
        if merge_proc.returncode != 0:
            had_conflicts = True
            conflict_paths = [p.strip() for p in _run_git(["diff", "--name-only", "--diff-filter=U"], cwd=wt_dir).stdout.splitlines() if p.strip()]
            if not conflict_paths:
                _run_git(["merge", "--abort"], cwd=wt_dir)
                return MainSyncResult(action="conflict_resolution_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=True, detail="merge failed with no unmerged file list")
            ctx = ConflictContext(
                repo=repo, active_release_branch=active_release_branch, main_sha=main_sha, release_sha=release_sha,
                conflict_files={p: (wt_dir / p).read_text(encoding="utf-8", errors="replace") for p in conflict_paths if (wt_dir / p).is_file()},
                main_hotfix_diff=_run_git(["diff", f"{release_sha}...{main_sha}"], cwd=wt_dir).stdout,
            )
            resolver = ai_conflict_resolver or (lambda c: default_ai_conflict_resolver(c, eval_cmd=eval_cmd))
            try:
                _apply_and_verify_conflict_resolution(wt_dir, conflict_paths, resolver(ctx))
            except Exception as exc:
                _run_git(["merge", "--abort"], cwd=wt_dir)
                return MainSyncResult(action="conflict_resolution_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=True, detail=str(exc))

        commit_sha = _create_linear_sync_commit(wt_dir, release_sha=release_sha, main_sha=main_sha, active_release_branch=active_release_branch)
        push_sync_branch_fn(wt_dir, sync_branch=sync_branch, commit_sha=commit_sha)
        existing_num = int(open_pr["number"]) if open_pr is not None else None
        pr_num = create_or_update_pr_fn(
            repo, sync_branch=sync_branch, active_release_branch=active_release_branch,
            main_sha=main_sha, had_conflicts=had_conflicts, existing_pr_number=existing_num,
        )
        return MainSyncResult(
            action="pr_updated" if existing_num is not None else "pr_created",
            active_release_branch=active_release_branch, sync_branch=sync_branch,
            main_sha=main_sha, release_sha=release_sha, pr_number=pr_num, had_conflicts=had_conflicts,
        )
    finally:
        _run_git(["worktree", "remove", "--force", str(wt_dir)], cwd=repo_path)
        shutil.rmtree(wt_parent, ignore_errors=True)

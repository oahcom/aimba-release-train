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
from scripts.ci.release_train_common import parse_ordered_status_check_rollup
from scripts.ci.release_train_git_utils import (
    _HEX40_RE,
    _is_git_ancestor,
    has_synced_main_trailer,
    managed_repo_lock,
)
from scripts.ci.release_train_github import build_github_git_env
from scripts.ci.owner_gate_state import resolve_trusted_logins
from scripts.ci.release_train_locking import resolve_repo_trusted_logins
from scripts.ci.release_train_selection import load_required_checks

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


@dataclass(frozen=True)
class ConflictContext:
    repo: str; active_release_branch: str; main_sha: str; release_sha: str
    conflict_files: Mapping[str, str]; main_hotfix_diff: str


@dataclass(frozen=True)
class MainSyncResult:
    action: str; active_release_branch: str; sync_branch: str
    main_sha: str = ""; release_sha: str = ""; pr_number: int | None = None
    had_conflicts: bool = False; detail: str = ""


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


def _run_git(
    args: Sequence[str], *, cwd: Path, check: bool = False, timeout: int = 60, auth: bool = False,
) -> subprocess.CompletedProcess[str]:
    env = build_github_git_env() if auth else None
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, timeout=timeout, check=check, env=env)


def _gh_run(args: Sequence[str], *, timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["gh", *args], capture_output=True, text=True, timeout=timeout, check=False)


def _run_gh_with(
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None,
    args: Sequence[str],
    *,
    timeout: int = 30,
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
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return False
    if not isinstance(data, Mapping):
        return False
    author = data.get("author")
    committer = data.get("committer")
    a_login = str(author.get("login") or "").strip().lower() if isinstance(author, Mapping) else ""
    c_login = str(committer.get("login") or "").strip().lower() if isinstance(committer, Mapping) else ""
    return bool(a_login and a_login in trusted_logins and c_login and c_login in (trusted_logins | {"web-flow"}))


def is_main_already_synced(
    repo_dir: Path,
    *,
    main_sha: str,
    release_sha: str,
    repo: str = "",
    trusted_authors: Sequence[str] | None = None,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
) -> bool:
    if _is_git_ancestor(str(repo_dir), main_sha, release_sha) is True:
        return True
    trusted = resolve_repo_trusted_logins(repo, trusted_authors)
    verifier = verify_commit_trusted_fn or ((lambda sha: _default_verify_commit_trusted(repo, sha, trusted)) if repo else None)
    return has_synced_main_trailer(
        str(repo_dir), release_sha, main_sha, verify_commit_trusted_fn=verifier,
    )


def _commit_verbatim_patch_id(repo_dir: Path, commit_sha: str) -> str:
    """Compute verbatim (whitespace-sensitive) git patch-id; return '' on failure (Fail-Closed)."""
    show = subprocess.run(
        ["git", "show", "--format=", commit_sha], cwd=str(repo_dir),
        capture_output=True, timeout=60, check=False,
    )
    if show.returncode != 0 or not show.stdout:
        return ""
    pid = subprocess.run(
        ["git", "patch-id", "--verbatim"], input=show.stdout, cwd=str(repo_dir),
        capture_output=True, timeout=60, check=False,
    )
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
        if (
            _is_git_ancestor(str(repo_dir), orig_sha, release_sha) is not True
            or _is_git_ancestor(str(repo_dir), orig_sha, base_sha) is not False
        ):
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
        "--json", "number,body,headRefOid,mergeable,statusCheckRollup,author,commits,isCrossRepository",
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
) -> int:
    title = f"chore(release-train): sync main ({main_sha[:12]}) into {active_release_branch}"
    note = "Resolved merge conflicts via AI conflict resolver (preserving main hotfix logic)." if had_conflicts else "Clean merge with zero conflicts."
    body = (
        f"Automated back-sync of `main` (`{main_sha[:12]}`) into `{active_release_branch}`.\n\n"
        f"- Mode: {note}\n- Linear history safe: merge via `--squash` after required PR Gate checks pass.\n\n"
        f"Synced-Main-SHA: {main_sha}\n"
    )
    if existing_pr_number is not None:
        proc = _run_gh_with(gh_run_fn, ["pr", "edit", str(existing_pr_number), "--repo", repo, "--title", title, "--body", body])
        if proc.returncode != 0:
            raise RuntimeError(f"gh pr edit #{existing_pr_number} failed: {proc.stderr.strip()[:300]}")
        return existing_pr_number
    base_cmd = ["pr", "create", "--repo", repo, "--base", active_release_branch, "--head", sync_branch, "--title", title, "--body", body]
    proc = _run_gh_with(gh_run_fn, [*base_cmd, "--label", SYNC_LABEL])
    if proc.returncode != 0:
        proc = _run_gh_with(gh_run_fn, base_cmd)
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
        parts.append(f"--- FILE: {path} ---\n{content}")
    return "\n".join(parts)



def build_revert_conflict_resolution_prompt(ctx: ConflictContext) -> str:
    """Prompt for `git revert target_sha`: remove A while preserving downstream work."""
    parts = [
        "You are resolving conflicts produced by `git revert --no-commit target_sha`.",
        f"Repository: {ctx.repo} | Release branch: {ctx.active_release_branch} | target_sha: {ctx.main_sha}",
        "MANDATORY REVERT SEMANTICS:",
        f"1. Revert target_sha {ctx.main_sha}: completely remove/undo every change introduced by ancestor A.",
        "2. Preserve all valid downstream PR changes and later commits that are not part of target_sha.",
        "3. Where the same lines conflict, choose content that excludes target_sha's contribution while retaining downstream intent.",
        "4. Do not restore target_sha's feature/hotfix logic merely because it appears in the conflict context.",
        '5. Output ONLY valid JSON: {"files": {"<relative_path>": "<full resolved file content>"}}.',
        "6. Resolved files MUST contain ZERO Git conflict markers (<<<<<<<, =======, >>>>>>>).",
        "\n### Target commit diff (the changes to remove)", ctx.main_hotfix_diff[:20000],
        "\n### Conflicted files",
    ]
    for path, content in sorted(ctx.conflict_files.items()):
        parts.append(f"--- FILE: {path} ---\n{content}")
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


def default_ai_conflict_resolver(
    ctx: ConflictContext, *, eval_cmd: str, timeout_seconds: int = 600,
    prompt_builder_fn: Callable[[ConflictContext], str] = build_conflict_resolution_prompt,
) -> dict[str, str]:
    if not (eval_cmd or "").strip():
        raise RuntimeError("eval_cmd is not configured for AI conflict resolution")
    proc_env = dict(os.environ)
    proc_env["AIMBA_EXPECTED_MAIN_SHA"] = ctx.main_sha.strip().lower()
    proc = subprocess.run(
        shlex.split(eval_cmd), input=prompt_builder_fn(ctx),
        capture_output=True, text=True, timeout=timeout_seconds, check=False, env=proc_env,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"AI conflict resolver exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    return {str(k): str(v) for k, v in _extract_json_object(proc.stdout)["files"].items()}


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


def _create_linear_sync_commit(wt_dir: Path, *, release_sha: str, main_sha: str, active_release_branch: str) -> str:
    tree = _run_git(["write-tree"], cwd=wt_dir)
    if tree.returncode != 0 or not tree.stdout.strip():
        raise RuntimeError(f"git write-tree failed: {tree.stderr.strip()}")
    git_name = (os.environ.get("AIMBA_SYNC_GIT_NAME") or "").strip() or DEFAULT_SYNC_GIT_NAME
    raw_email = os.environ.get("AIMBA_SYNC_GIT_EMAIL")
    git_email = DEFAULT_SYNC_GIT_EMAIL if raw_email is None else _validate_sync_git_email(raw_email)
    msg = f"chore(release-train): sync main ({main_sha[:12]}) into {active_release_branch}\n\nSynced-Main-SHA: {main_sha}\n"
    commit = subprocess.run(
        [
            "git", "-c", f"user.name={git_name}", "-c", f"user.email={git_email}",
            "commit-tree", tree.stdout.strip(), "-p", release_sha, "-m", msg,
        ],
        cwd=str(wt_dir), capture_output=True, text=True, timeout=30, check=False,
    )
    if commit.returncode != 0 or not _HEX40_RE.fullmatch(commit.stdout.strip().lower()):
        raise RuntimeError(f"git commit-tree failed: {commit.stderr.strip()}")
    new_sha = commit.stdout.strip().lower()
    _run_git(["reset", "--hard", new_sha], cwd=wt_dir, check=True)
    return new_sha


def _default_push_sync_branch(wt_dir: Path, *, sync_branch: str, commit_sha: str) -> None:
    _assert_safe_sync_branch(sync_branch)
    ls = _run_git(["ls-remote", "--heads", "origin", f"refs/heads/{sync_branch}"], cwd=wt_dir, auth=True)
    push_args = ["push"]
    if ls.returncode == 0 and ls.stdout.strip():
        push_args.append(f"--force-with-lease=refs/heads/{sync_branch}:{ls.stdout.strip().split()[0]}")
    push_args.extend(["origin", f"{commit_sha}:refs/heads/{sync_branch}"])
    proc = _run_git(push_args, cwd=wt_dir, timeout=60, auth=True)
    if proc.returncode != 0:
        raise RuntimeError(f"git push {sync_branch} failed: {proc.stderr.strip()[:300]}")


def sync_main_to_active_release(
    repo: str,
    repo_dir: Path | None,
    *,
    active_release_branch: str,
    eval_cmd: str = "",
    required_checks: Sequence[str] | None = None,
    trusted_logins: Sequence[str] | None = None,
    max_conflict_file_chars: int = MAX_CONFLICT_FILE_CHARS,
    ai_conflict_resolver: Callable[[ConflictContext], Mapping[str, str]] | None = None,
    find_open_sync_pr_fn: Callable[..., dict[str, Any] | None] = _default_find_open_sync_pr,
    merge_sync_pr_fn: Callable[..., None] = _default_merge_sync_pr,
    create_or_update_pr_fn: Callable[..., int] = _default_create_or_update_sync_pr,
    push_sync_branch_fn: Callable[..., None] = _default_push_sync_branch,
    verify_commit_trusted_fn: Callable[[str], bool] | None = None,
    gh_run_fn: Callable[..., subprocess.CompletedProcess[str]] | None = None,
    fetch_remote: bool = True,
) -> MainSyncResult:
    sync_branch = sync_branch_for_release(active_release_branch)
    if repo_dir is None or not Path(repo_dir).is_dir():
        return MainSyncResult(action="skipped_no_repo_dir", active_release_branch=active_release_branch, sync_branch=sync_branch)
    repo_path = Path(repo_dir)
    trusted = resolve_repo_trusted_logins(repo, trusted_logins)

    wt_parent: Path | None = None
    wt_dir: Path | None = None
    try:
        with managed_repo_lock(repo_path):
            if fetch_remote:
                fm = _run_git(["fetch", "origin", "main"], cwd=repo_path, timeout=60, auth=True)
                if fm.returncode != 0:
                    return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=fm.stderr.strip()[:300])
                ls_rel = _run_git(["ls-remote", "--heads", "origin", f"refs/heads/{active_release_branch}"], cwd=repo_path, timeout=30, auth=True)
                if ls_rel.returncode != 0:
                    return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=ls_rel.stderr.strip()[:300])
                if not ls_rel.stdout.strip():
                    return MainSyncResult(action="branch_missing", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=f"origin/{active_release_branch} does not exist yet")
                fr = _run_git(["fetch", "origin", active_release_branch], cwd=repo_path, timeout=60, auth=True)
                if fr.returncode != 0:
                    return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=fr.stderr.strip()[:300])
            main_res = _run_git(["rev-parse", "--verify", "origin/main^{commit}"], cwd=repo_path)
            if main_res.returncode != 0:
                return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, detail="origin/main not found")
            rel_res = _run_git(["rev-parse", "--verify", f"origin/{active_release_branch}^{{commit}}"], cwd=repo_path)
            if rel_res.returncode != 0:
                return MainSyncResult(action="branch_missing", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=f"origin/{active_release_branch} not found")
            main_sha, release_sha = main_res.stdout.strip().lower(), rel_res.stdout.strip().lower()

            verifier = verify_commit_trusted_fn or (
                (lambda sha: _default_verify_commit_trusted(repo, sha, trusted, gh_run_fn=gh_run_fn)) if repo else None
            )
            if is_main_already_synced(repo_path, main_sha=main_sha, release_sha=release_sha, repo=repo, trusted_authors=trusted, verify_commit_trusted_fn=verifier):
                return MainSyncResult(action="already_synced", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha)
            if _is_mid_relay_cherry_pick_only(repo_path, main_sha=main_sha, release_sha=release_sha):
                return MainSyncResult(
                    action="skipped_mid_relay_cherry_pick",
                    active_release_branch=active_release_branch,
                    sync_branch=sync_branch,
                    main_sha=main_sha,
                    release_sha=release_sha,
                    detail="all main commits ahead of release are verbatim cherry-picks from this release branch",
                )

            if required_checks is not None:
                req_checks = list(required_checks)
            else:
                from scripts.ci.release_train_locking import resolve_optional_repo_profile
                req_checks = list(load_required_checks(repo_path, profile=resolve_optional_repo_profile(repo), repo=repo))
            open_pr = (
                find_open_sync_pr_fn(repo, sync_branch, active_release_branch, trusted_logins=trusted, gh_run_fn=gh_run_fn)
                if find_open_sync_pr_fn is _default_find_open_sync_pr
                else find_open_sync_pr_fn(repo, sync_branch, active_release_branch)
            )
            if open_pr is not None and is_trusted_sync_pr_for_main(open_pr, main_sha=main_sha, trusted_logins=trusted):
                pr_num = int(open_pr["number"])
                state = _evaluate_sync_pr_checks(open_pr, required_checks=req_checks)
                if state == "ready_to_merge":
                    merge_kwargs: dict[str, Any] = {"main_sha": main_sha}
                    if merge_sync_pr_fn is _default_merge_sync_pr and gh_run_fn is not None:
                        merge_kwargs["gh_run_fn"] = gh_run_fn
                    merge_sync_pr_fn(repo, pr_num, **merge_kwargs)
                    return MainSyncResult(action="merged", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num)
                action = "pr_checks_failed" if state == "failed" else "pr_pending"
                return MainSyncResult(action=action, active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, pr_number=pr_num)

            wt_parent = Path(tempfile.mkdtemp(prefix="aimba-main-sync-"))
            wt_dir = wt_parent / "wt"
            add_wt = _run_git(["worktree", "add", "--detach", str(wt_dir), release_sha], cwd=repo_path)
            if add_wt.returncode != 0:
                raise RuntimeError(f"git worktree add failed: {add_wt.stderr.strip()[:200]}")
    except TimeoutError as exc:
        if wt_parent is not None:
            shutil.rmtree(wt_parent, ignore_errors=True)
        return MainSyncResult(action="lock_timeout", active_release_branch=active_release_branch, sync_branch=sync_branch, detail=str(exc))
    except BaseException:
        if wt_parent is not None:
            shutil.rmtree(wt_parent, ignore_errors=True)
        raise

    had_conflicts = False
    try:
        assert wt_dir is not None
        merge_proc = _run_git(["merge", "--no-commit", "--no-ff", main_sha], cwd=wt_dir)
        if merge_proc.returncode != 0:
            had_conflicts = True
            conflict_paths = [p.strip() for p in _run_git(["diff", "--name-only", "--diff-filter=U"], cwd=wt_dir).stdout.splitlines() if p.strip()]
            if not conflict_paths:
                _run_git(["merge", "--abort"], cwd=wt_dir)
                return MainSyncResult(action="conflict_resolution_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=True, detail="merge failed with no unmerged file list")
            conflict_files, err_action, err_detail = _collect_safe_conflict_files(wt_dir, conflict_paths, max_chars=max_conflict_file_chars)
            if conflict_files is None:
                _run_git(["merge", "--abort"], cwd=wt_dir)
                return MainSyncResult(action=err_action, active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=True, detail=err_detail)
            ctx = ConflictContext(
                repo=repo, active_release_branch=active_release_branch, main_sha=main_sha, release_sha=release_sha,
                conflict_files=conflict_files, main_hotfix_diff=_run_git(["diff", f"{release_sha}...{main_sha}"], cwd=wt_dir).stdout,
            )
            resolver = ai_conflict_resolver or (lambda c: default_ai_conflict_resolver(c, eval_cmd=eval_cmd))
            try:
                _apply_and_verify_conflict_resolution(wt_dir, conflict_paths, resolver(ctx))
            except Exception as exc:
                _run_git(["merge", "--abort"], cwd=wt_dir)
                return MainSyncResult(action="conflict_resolution_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=True, detail=str(exc))

        commit_sha = _create_linear_sync_commit(wt_dir, release_sha=release_sha, main_sha=main_sha, active_release_branch=active_release_branch)
        try:
            with managed_repo_lock(repo_path):
                if fetch_remote:
                    fm2 = _run_git(["fetch", "origin", "main", active_release_branch], cwd=repo_path, timeout=60, auth=True)
                    if fm2.returncode != 0:
                        return MainSyncResult(action="fetch_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail=fm2.stderr.strip()[:300])
                cur_m = _run_git(["rev-parse", "--verify", "origin/main^{commit}"], cwd=repo_path)
                cur_r = _run_git(["rev-parse", "--verify", f"origin/{active_release_branch}^{{commit}}"], cwd=repo_path)
                if cur_m.returncode != 0 or cur_r.returncode != 0 or cur_m.stdout.strip().lower() != main_sha or cur_r.stdout.strip().lower() != release_sha:
                    return MainSyncResult(action="snapshot_drifted", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail="origin/main or active release branch drifted during sync")
                push_sync_branch_fn(wt_dir, sync_branch=sync_branch, commit_sha=commit_sha)
        except TimeoutError as exc:
            return MainSyncResult(action="lock_timeout", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail=str(exc))
        except Exception as exc:
            return MainSyncResult(action="push_failed", active_release_branch=active_release_branch, sync_branch=sync_branch, main_sha=main_sha, release_sha=release_sha, had_conflicts=had_conflicts, detail=str(exc))
        existing_num = int(open_pr["number"]) if (open_pr is not None and not bool(open_pr.get("isCrossRepository")) and _pr_author_login(open_pr) in trusted) else None
        pr_num = create_or_update_pr_fn(
            repo, sync_branch=sync_branch, active_release_branch=active_release_branch,
            main_sha=main_sha, had_conflicts=had_conflicts, existing_pr_number=existing_num,
            **({"gh_run_fn": gh_run_fn} if create_or_update_pr_fn is _default_create_or_update_sync_pr else {}),
        )
        return MainSyncResult(
            action="pr_updated" if existing_num is not None else "pr_created",
            active_release_branch=active_release_branch, sync_branch=sync_branch,
            main_sha=main_sha, release_sha=release_sha, pr_number=pr_num, had_conflicts=had_conflicts,
        )
    finally:
        if wt_dir is not None:
            try:
                with managed_repo_lock(repo_path, timeout_seconds=15.0):
                    _run_git(["worktree", "remove", "--force", str(wt_dir)], cwd=repo_path)
            except TimeoutError:
                pass
        if wt_parent is not None:
            shutil.rmtree(wt_parent, ignore_errors=True)

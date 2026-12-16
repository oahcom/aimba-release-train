"""Bounded convergence evidence collection and release-branch ancestor scanning."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_convergence_evidence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_convergence_evidence", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import (
        extract_pr_label_names,
        is_hex40,
        is_positive_int,
        owner_reject_isolation_comment_state,
    )
except ImportError:  # pragma: no cover
    from release_train_common import (  # type: ignore[no-redef]
        extract_pr_label_names,
        is_hex40,
        is_positive_int,
        owner_reject_isolation_comment_state,
    )

_ISSUE_REF_RE = re.compile(r"(?i)(?:issues?/|#)(\d+)")
_EJECTED_LABELS = frozenset({"release-ejected", "release-train-ejected"})


def _run_subprocess(
    args: Sequence[str],
    *,
    cwd: Optional[str] = None,
    timeout: int = 20,
) -> Tuple[Optional[subprocess.CompletedProcess[str]], str]:
    """Run a bounded subprocess and return ``(completed_process, error_message)``."""
    try:
        proc = subprocess.run(
            list(args), cwd=cwd, capture_output=True, text=True, check=False, timeout=timeout,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"{type(exc).__name__}: {exc}"
    return proc, ""


def _gh_json(
    args: Sequence[str],
    *,
    timeout: int = 20,
) -> Tuple[Optional[Any], str]:
    """Execute a ``gh`` JSON command and return ``(parsed_payload, error_message)``."""
    proc, err = _run_subprocess(args, timeout=timeout)
    if proc is None:
        return None, f"collection error {err}"
    if proc.returncode != 0:
        return None, f"unavailable rc={proc.returncode}: {(proc.stderr or '').strip()[:300]}"
    try:
        return json.loads(proc.stdout or "{}"), ""
    except ValueError:
        return None, "invalid JSON response"


def _collect_one_downstream_pr(repo: str, number: int) -> Tuple[str, bool]:
    view, view_err = _run_subprocess(
        ["gh", "pr", "view", str(number), "--repo", repo, "--json", "number,title,state,body"],
        timeout=20,
    )
    if view is None:
        return f"PR #{number}: evidence collection error {view_err}", False
    diff, diff_err = _run_subprocess(
        ["gh", "pr", "diff", str(number), "--repo", repo],
        timeout=20,
    )
    if diff is None:
        return f"PR #{number}: evidence collection error {diff_err}", False
    if view.returncode != 0 or diff.returncode != 0:
        return f"PR #{number}: evidence incomplete (view_rc={view.returncode}, diff_rc={diff.returncode})", False
    try:
        data = json.loads(view.stdout or "{}")
    except ValueError:
        return f"PR #{number}: invalid gh pr view JSON", False
    if (
        not isinstance(data, Mapping)
        or not all(key in data for key in ("number", "title", "state", "body"))
        or data.get("number") != number
    ):
        return f"PR #{number}: incomplete or mismatched PR metadata", False
    raw_body = str(data.get("body") or "")
    raw_diff = diff.stdout or ""
    title = str(data.get("title") or "")
    complete = len(raw_body) <= 3000 and len(raw_diff) <= 2500 and len(title) <= 300
    body = raw_body[:3000]
    refs = sorted(set(_ISSUE_REF_RE.findall(body)))
    chunk = (
        f"PR #{number} title={title[:300]} state={str(data.get('state') or '')} "
        f"issue_refs={refs}\nbody_excerpt={body}\ndiff_summary={raw_diff[:2500]}"
    )
    return chunk, complete


def default_downstream_context(
    repo: str, downstream_prs: Sequence[int], *, max_chars: int = 12000,
) -> Tuple[str, bool]:
    """Collect bounded title/state/body/issue references/diff evidence for downstream PRs."""
    if not downstream_prs:
        return "No downstream PRs identified.", True
    chunks: List[str] = []
    complete = True
    for number in downstream_prs:
        chunk, item_ok = _collect_one_downstream_pr(repo, number)
        chunks.append(chunk)
        complete = complete and item_ok
    text = "\n\n".join(chunks)
    if len(text) > max_chars:
        return text[:max_chars], False
    return text, complete


def _verify_origin_main_ref(repo_dir: str) -> Tuple[bool, str]:
    proc, err = _run_subprocess(
        ["git", "rev-parse", "--verify", "refs/remotes/origin/main^{commit}"],
        cwd=repo_dir,
        timeout=15,
    )
    if proc is None:
        return False, f"origin/main ref verification error: {err}"
    main_sha = (proc.stdout or "").strip().lower()
    if proc.returncode == 0 and is_hex40(main_sha):
        return True, f"Verified origin/main commit: {main_sha}"
    return (
        False,
        f"origin/main ref unavailable or invalid (rc={proc.returncode}): {(proc.stderr or '').strip()[:300]}",
    )


def _fetch_linked_issue_states(repo: str, issue_refs: Sequence[str]) -> Tuple[List[str], bool]:
    complete = len(issue_refs) <= 20
    states: List[str] = []
    for issue in issue_refs[:20]:
        data, err = _gh_json(
            ["gh", "issue", "view", issue, "--repo", repo, "--json", "number,title,state"],
            timeout=20,
        )
        if err:
            complete = False
            states.append(f"#{issue}: {err}")
            continue
        if not isinstance(data, Mapping) or str(data.get("number")) != issue:
            complete = False
            states.append(f"#{issue}: malformed metadata")
            continue
        states.append(f"#{issue}: state={data.get('state')} title={str(data.get('title') or '')[:200]}")
    return states, complete


def _fetch_ancestor_pr_and_issues(
    repo: str, pr_number: int, ejection_reason: str,
) -> Tuple[List[str], List[str], bool, bool]:
    """Return ``(chunks, issue_refs, complete, fatal_early_return)``."""
    data, err = _gh_json(
        [
            "gh", "pr", "view", str(pr_number), "--repo", repo,
            "--json", "number,title,state,body,labels,closingIssuesReferences",
        ],
        timeout=20,
    )
    if err:
        return [f"Ancestor PR #{pr_number} metadata {err}"], [], False, True
    required = ("number", "title", "state", "body", "labels", "closingIssuesReferences")
    if not isinstance(data, Mapping) or data.get("number") != pr_number or not all(k in data for k in required):
        return [f"Ancestor PR #{pr_number} metadata malformed/incomplete"], [], False, True
    labels = data.get("labels")
    closing_refs = data.get("closingIssuesReferences")
    if not isinstance(labels, list) or not isinstance(closing_refs, list):
        return [f"Ancestor PR #{pr_number} labels/closingIssuesReferences malformed"], [], False, True
    body = str(data.get("body") or "")
    title = str(data.get("title") or "")
    label_names = [str(x.get("name") if isinstance(x, Mapping) else x) for x in labels]
    complete = len(body) <= 3000 and len(title) <= 300
    ejection_chunk = f"Original ejection reason: {ejection_reason or 'MISSING'}"
    if not ejection_reason.strip():
        if _EJECTED_LABELS & {lb.strip().lower() for lb in label_names}:
            ejection_chunk = "Original ejection reason: historical release-ejected label"
        else:
            complete = False
    pr_chunk = (
        f"Ancestor PR #{pr_number}: title={title[:300]} state={data.get('state')} "
        f"labels={label_names}\nbody_excerpt={body[:3000]}"
    )
    issue_refs_set = set(_ISSUE_REF_RE.findall(f"{title}\n{body}"))
    for issue_ref in closing_refs:
        if isinstance(issue_ref, Mapping) and issue_ref.get("number") is not None:
            issue_refs_set.add(str(issue_ref["number"]))
    issue_refs = sorted(issue_refs_set, key=int)
    issue_states, issues_ok = _fetch_linked_issue_states(repo, issue_refs)
    issue_chunk = f"Linked Issue evidence: {issue_states if issue_states else 'no issue references found'}"
    return [ejection_chunk, pr_chunk, issue_chunk], issue_refs, (complete and issues_ok), False


def _scan_main_path_history(
    repo_dir: str, sha: str,
) -> Tuple[List[str], List[str], bool]:
    """Scan origin/main commits touching the same paths as ``sha``."""
    changed, err = _run_subprocess(
        ["git", "diff-tree", "--root", "--no-commit-id", "--name-only", "--no-renames", "-r", "-m", sha],
        cwd=repo_dir,
        timeout=20,
    )
    if changed is None:
        return [], [f"ancestor changed-path scan error: {err}"], False
    if changed.returncode != 0:
        return [], [f"ancestor changed-path scan incomplete rc={changed.returncode}: {(changed.stderr or '').strip()[:300]}"], False
    paths = sorted({line for line in changed.stdout.splitlines() if line})
    complete = len(paths) <= 50
    paths = paths[:50]
    if not paths:
        return [], [
            "ancestor changed-path scan returned no paths; path-history coverage unavailable",
            "Ancestor changed paths scanned on main: []",
        ], False
    history, hist_err = _run_subprocess(
        ["git", "log", "origin/main", "--max-count=100", "--format=%H%x09%s", "--", *paths],
        cwd=repo_dir,
        timeout=30,
    )
    chunks: List[str] = []
    candidates: List[str] = []
    if history is None:
        complete = False
        chunks.append(f"main path-history scan error: {hist_err}")
    elif history.returncode != 0:
        complete = False
        chunks.append(f"main path-history scan incomplete rc={history.returncode}: {(history.stderr or '').strip()[:300]}")
    else:
        path_lines = history.stdout.splitlines()
        if len(path_lines) >= 100:
            complete = False
            chunks.append("main path-history scan reached its 100-commit bound")
        candidates.extend(
            f"changed-path: {line}" for line in path_lines if line.split("\t", 1)[0].strip() != sha
        )
    chunks.append(f"Ancestor changed paths scanned on main: {paths}")
    return candidates, chunks, complete


def _scan_main_replacements(
    repo_dir: str, sha: str, pr_number: int, issue_refs: Sequence[str],
) -> Tuple[List[str], bool]:
    """Scan origin/main for replacement commits using one combined multi-``--grep`` query + path history."""
    chunks: List[str] = []
    candidates: List[str] = []
    complete = True
    grep_cmd = ["git", "log", "origin/main", "--max-count=100", "--format=%H%x09%s", "--grep", f"#{pr_number}"]
    for issue in issue_refs[:20]:
        grep_cmd.extend(["--grep", f"#{issue}"])
    rep_proc, rep_err = _run_subprocess(grep_cmd, cwd=repo_dir, timeout=30)
    if rep_proc is None:
        complete = False
        chunks.append(f"main PR/Issue replacement scan error: {rep_err}")
    elif rep_proc.returncode != 0:
        complete = False
        chunks.append(
            f"main PR/Issue replacement scan incomplete rc={rep_proc.returncode}: {(rep_proc.stderr or '').strip()[:300]}"
        )
    else:
        rep_lines = rep_proc.stdout.splitlines()
        if len(rep_lines) >= 100:
            complete = False
            chunks.append("main PR/Issue replacement scan reached its 100-commit bound")
        candidates.extend(
            f"PR/Issue ref: {line}" for line in rep_lines if line.split("\t", 1)[0].strip() != sha
        )
    path_candidates, path_chunks, path_ok = _scan_main_path_history(repo_dir, sha)
    candidates.extend(path_candidates)
    chunks.extend(path_chunks)
    complete = complete and path_ok
    deduped = list(dict.fromkeys(candidates))
    chunks.append(
        f"Potential replacement commits on origin/main for PR #{pr_number} "
        f"(PR/Issue/path-history scans, max 100 commits per query): {deduped[:30] or 'none found'}"
    )
    return chunks, complete


def default_ancestor_context(
    repo: str, ancestor: object, *, ejection_reason: str, repo_dir: str, max_chars: int = 10000,
) -> Tuple[str, bool]:
    """Collect fail-closed evidence about ancestor A, linked issues and main replacements."""
    pr_number = getattr(ancestor, "pr_number", None)
    sha = str(getattr(ancestor, "sha", "") or "").strip()
    main_ok, main_chunk = _verify_origin_main_ref(repo_dir)
    if not is_positive_int(pr_number):
        chunks = [
            f"Original ejection reason: {ejection_reason or 'MISSING'}",
            main_chunk,
            "Ancestor PR metadata: unavailable (bare commit / invalid PR number)",
        ]
        return "\n".join(chunks), False
    pr_chunks, issue_refs, pr_ok, fatal = _fetch_ancestor_pr_and_issues(repo, pr_number, ejection_reason)
    if fatal:
        chunks = [f"Original ejection reason: {ejection_reason or 'MISSING'}", main_chunk, *pr_chunks]
        return "\n".join(chunks), False
    chunks = [pr_chunks[0], main_chunk, *pr_chunks[1:]]
    complete = main_ok and pr_ok
    if main_ok:
        rep_chunks, rep_ok = _scan_main_replacements(repo_dir, sha, pr_number, issue_refs)
        chunks.extend(rep_chunks)
        complete = complete and rep_ok
    else:
        complete = False
        chunks.append("main replacement scan skipped because origin/main ref is not verified")
    text = "\n\n".join(chunks)
    if len(text) > max_chars:
        return text[:max_chars], False
    return text, complete


def _validate_context_callback_result(callback_name: str, result: Any) -> Tuple[str, bool, str]:
    """Validate strict ``(str, bool)`` callback contract and return ``(text, complete, malformed_error)``."""
    if (
        type(result) is not tuple
        or len(result) != 2
        or not isinstance(result[0], str)
        or type(result[1]) is not bool
    ):
        err = f"malformed {callback_name} callback result: expected exact tuple[str, bool]"
        return err, False, err
    return result[0], result[1], ""


def collect_convergence_context(
    repo: str, ancestor: Any, ejection_reason: str, repo_dir: str,
    downstream_fn: Callable[..., Any], ancestor_fn: Callable[..., Any],
) -> Tuple[str, bool, str, bool, str]:
    """Collect both evidence contexts and report malformed callback contracts separately."""
    try:
        ds_text, ds_ok, ds_malformed = _validate_context_callback_result(
            "downstream_fn", downstream_fn(repo, ancestor.downstream_prs),
        )
    except Exception as exc:
        ds_text, ds_ok, ds_malformed = f"context collection failed: {type(exc).__name__}: {exc}", False, ""
    try:
        anc_text, anc_ok, anc_malformed = _validate_context_callback_result(
            "ancestor_fn",
            ancestor_fn(repo, ancestor, ejection_reason=ejection_reason, repo_dir=repo_dir),
        )
    except Exception as exc:
        anc_text, anc_ok, anc_malformed = f"ancestor evidence collection failed: {type(exc).__name__}: {exc}", False, ""
    return ds_text, ds_ok, anc_text, anc_ok, (ds_malformed or anc_malformed)


def _fetch_pr_labels_fail_closed(
    gh: Any,
    pr_num: int,
    sha: str,
    labels_by_pr: Dict[int, Tuple[str, ...]],
    reasons_by_sha: Dict[str, str],
) -> None:
    if pr_num in labels_by_pr:
        return
    get_meta = getattr(gh, "get_pr_metadata_for_integration_audit", None)
    if not callable(get_meta):
        return
    try:
        meta = get_meta(pr_num)
    except Exception as exc:
        detail = f"{type(exc).__name__}: {exc}"[:400]
        print(f"WARNING: failed to fetch PR #{pr_num} metadata: {detail}", file=sys.stderr)
        reasons_by_sha[f"scan_incomplete:pr_metadata:{sha}"] = detail
        return
    lbls = extract_pr_label_names(meta, missing_ok=True)
    comment_state = owner_reject_isolation_comment_state(meta)
    if lbls is None or comment_state is None:
        detail = f"malformed metadata for PR #{pr_num}"
        print(f"WARNING: {detail} while scanning {sha}", file=sys.stderr)
        reasons_by_sha[f"scan_incomplete:pr_metadata:{sha}"] = detail
        labels_by_pr[pr_num] = ("owner-reject",)
        return
    if comment_state and "owner-reject" not in lbls:
        lbls.append("owner-reject")
    labels_by_pr[pr_num] = tuple(lbls)


def _inspect_release_commit(
    gh: Any,
    tmpdir: str,
    line: str,
    *,
    resolve_pr_number_fn: Optional[Callable[[str], Optional[int]]],
    pr_cache: Dict[str, Optional[int]],
    labels_by_pr: Dict[int, Tuple[str, ...]],
    reasons_by_sha: Dict[str, str],
) -> Optional[Dict[str, Any]]:
    """Inspect a single release commit line and return its structured record or None on error."""
    if "\t" not in line:
        return None
    raw_sha, subject = line.split("\t", 1)
    sha = raw_sha.strip().lower()
    if not is_hex40(sha):
        return None
    files_proc = subprocess.run(
        ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", sha],
        cwd=tmpdir, capture_output=True, text=True, check=False, timeout=30,
    )
    if files_proc.returncode != 0:
        detail = (files_proc.stderr or "git diff-tree failed").strip()[:500]
        print(f"WARNING: git diff-tree failed for {sha} (rc={files_proc.returncode}): {detail}", file=sys.stderr)
        reasons_by_sha[f"__git_diff_tree_error__:{sha}"] = f"rc={files_proc.returncode}: {detail}"
        return None
    files = [ln.strip() for ln in files_proc.stdout.splitlines() if ln.strip()]
    pr_num: Optional[int] = None
    if resolve_pr_number_fn is not None:
        if sha in pr_cache:
            pr_num = pr_cache[sha]
        else:
            try:
                pr_num = resolve_pr_number_fn(sha)
                pr_cache[sha] = pr_num
            except Exception as exc:
                detail = f"{type(exc).__name__}: {exc}"[:400]
                print(f"WARNING: failed to resolve PR for {sha}: {detail}", file=sys.stderr)
                reasons_by_sha[f"scan_incomplete:resolve_pr:{sha}"] = detail
                return None
    if is_positive_int(pr_num):
        _fetch_pr_labels_fail_closed(gh, pr_num, sha, labels_by_pr, reasons_by_sha)
    return {"sha": sha, "subject": subject.strip(), "pr_number": pr_num, "files": files}


def collect_blocking_ancestors_for_summary(
    gh: Any,
    repo: str,
    tmpdir: str,
    main_sha: str,
    today_branch: str,
    ejected: Sequence[Mapping[str, Any]],
    *,
    resolve_pr_number_fn: Optional[Callable[[str], Optional[int]]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    """Collect blocking ancestors from intact release history before diverged branch cleanup."""
    try:
        from scripts.ci.release_train_convergence import find_blocking_ancestors
    except ImportError:  # pragma: no cover
        from release_train_convergence import find_blocking_ancestors  # type: ignore[no-redef]

    del repo
    downstream_prs = [
        int(item["number"])
        for item in ejected
        if is_positive_int(item.get("number")) and bool(item.get("transient"))
    ]
    reasons_by_sha = {
        str(item.get("commit") or "").strip().lower(): str(item.get("reason") or "")
        for item in ejected
        if str(item.get("commit") or "").strip() and str(item.get("reason") or "").strip()
    }
    if not downstream_prs:
        return [], reasons_by_sha
    log_proc = subprocess.run(
        ["git", "log", "--reverse", "--first-parent", "--no-merges", "--format=%H%x09%s", f"{main_sha}..origin/{today_branch}"],
        cwd=tmpdir, capture_output=True, text=True, check=False, timeout=60,
    )
    if log_proc.returncode != 0:
        detail = (log_proc.stderr or "git log failed").strip()[:500]
        print(f"WARNING: git log failed while collecting blocking ancestors (rc={log_proc.returncode}): {detail}", file=sys.stderr)
        reasons_by_sha["__git_log_error__"] = f"rc={log_proc.returncode}: {detail}"
        return [], reasons_by_sha
    commits: List[Dict[str, Any]] = []
    labels_by_pr: Dict[int, Tuple[str, ...]] = {}
    pr_cache: Dict[str, Optional[int]] = {}
    for line in log_proc.stdout.splitlines():
        rec = _inspect_release_commit(
            gh,
            tmpdir,
            line,
            resolve_pr_number_fn=resolve_pr_number_fn,
            pr_cache=pr_cache,
            labels_by_pr=labels_by_pr,
            reasons_by_sha=reasons_by_sha,
        )
        if rec is not None:
            commits.append(rec)
    ancestors = find_blocking_ancestors(commits, downstream_prs, labels_by_pr=labels_by_pr)
    payload = [
        {
            "sha": a.sha,
            "pr_number": a.pr_number,
            "subject": a.subject,
            "downstream_prs": list(a.downstream_prs),
            "overlapping_files": list(a.overlapping_files),
            "labels": list(a.labels),
        }
        for a in ancestors
    ]
    return payload, reasons_by_sha


def safe_collect_blocking_ancestors_for_summary(
    gh: Any, repo: str, tmpdir: str, main_sha: str, today_branch: str, ejected: Sequence[Mapping[str, Any]],
    resolve_pr_number_fn: Optional[Callable[[str], Optional[int]]] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, str]]:
    try:
        return collect_blocking_ancestors_for_summary(
            gh, repo, tmpdir, main_sha, today_branch, ejected, resolve_pr_number_fn=resolve_pr_number_fn,
        )
    except Exception as exc:
        print(f"WARNING: failed to collect blocking_ancestors: {type(exc).__name__}: {exc}", file=sys.stderr)
        return [], {"__scan_error__": f"scan_incomplete:exception:{type(exc).__name__}: {str(exc)[:400]}"}

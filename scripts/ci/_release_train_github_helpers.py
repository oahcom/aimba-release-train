"""Private helpers for GitHubCLI branch-lock restoration and PR listing/enrichment."""
from __future__ import annotations

import contextlib
import json
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from release_train_selection import BLOCKING_LABELS, CandidatePR
try:
    from scripts.ci.release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess  # type: ignore[no-redef]

_ORIG_SUBPROCESS_RUN = subprocess.run


@contextlib.contextmanager
def cleanup_relock_scope(flag_var: Any, active: bool = True) -> Any:
    if not active:
        yield
        return
    token = flag_var.set(True)
    try:
        yield
    finally:
        flag_var.reset(token)


def _extract_enabled_flag(prot: Dict[str, Any], key: str) -> Any:
    obj = prot.get(key)
    return obj.get("enabled") if isinstance(obj, dict) and "enabled" in obj else "unknown"


def verify_brief_unlock_restored(
    get_branch_protection_fn: Callable[[str], Dict[str, Any]],
    branch: str,
    *,
    allow_force_push: bool,
    allow_merge_commit: bool,
    restore_locked: bool = True,
) -> Tuple[bool, str]:
    try:
        live_prot = get_branch_protection_fn(branch)
        live_locked = _extract_enabled_flag(live_prot, "lock_branch")
        live_force = _extract_enabled_flag(live_prot, "allow_force_pushes")
        live_linear = _extract_enabled_flag(live_prot, "required_linear_history")
        live_admins = _extract_enabled_flag(live_prot, "enforce_admins")
        restored = (
            (live_locked is bool(restore_locked))
            and (not allow_force_push or live_force is False)
            and (not allow_merge_commit or (live_linear is True and live_admins is True))
        )
        verify_status = (
            f"live_locked={live_locked}, live_allow_force_pushes={live_force}, "
            f"live_linear={live_linear}, live_admins={live_admins}"
        )
        return restored, verify_status
    except Exception as get_exc:
        return False, f"independent_get_failed={type(get_exc).__name__}: {get_exc}"


def relock_after_brief_unlock(
    update_protection_fn: Callable[..., None],
    get_branch_protection_fn: Callable[[str], Dict[str, Any]],
    branch: str,
    *,
    allow_force_push: bool,
    allow_merge_commit: bool,
    sleep_fn: Callable[[float], None],
    restore_locked: bool = True,
) -> None:
    merge_relock = {"allow_merge_commit": False} if allow_merge_commit else {}
    last_exc: Optional[Exception] = None
    for attempt in range(3):
        try:
            update_protection_fn(
                branch,
                allow_force=False if allow_force_push else None,
                locked=bool(restore_locked),
                **merge_relock,
            )
            return
        except Exception as exc:
            last_exc = exc
            if attempt < 2:
                sleep_fn(1.0 * (attempt + 1))
    assert last_exc is not None
    restored, verify_status = verify_brief_unlock_restored(
        get_branch_protection_fn,
        branch,
        allow_force_push=allow_force_push,
        allow_merge_commit=allow_merge_commit,
        restore_locked=bool(restore_locked),
    )
    if restored:
        print(
            f"WARNING: brief_unlock relock PUT failed on {branch} after 3 attempts "
            f"({type(last_exc).__name__}: {last_exc}), but independent GET confirmed "
            f"protection restored ({verify_status})",
            file=sys.stderr,
        )
        return
    print(
        f"CRITICAL: brief_unlock failed to restore lock on {branch} after 3 attempts "
        f"({type(last_exc).__name__}: {last_exc}); {verify_status}",
        file=sys.stderr,
    )
    raise last_exc


def collect_ready_pr_metadata(
    run_with_retry_fn: Callable[[Sequence[str]], str],
    repo: str,
    bases: Sequence[str],
) -> Dict[int, Dict[str, Any]]:
    metadata_by_number: Dict[int, Dict[str, Any]] = {}
    for base in bases:
        out = run_with_retry_fn([
            "gh", "pr", "list", "-R", repo,
            "--base", base,
            "--state", "open",
            "--limit", "500",
            "--json", "number,title,headRefOid,baseRefName,isDraft,labels,createdAt,updatedAt",
        ])
        for item in json.loads(out):
            if not isinstance(item, dict):
                raise ValueError(f"Malformed PR metadata entry for base {base}: expected object")
            num = int(item["number"])
            if num in metadata_by_number:
                continue
            actual_base = item.get("baseRefName") or base
            if not isinstance(actual_base, str) or actual_base not in bases:
                continue
            item["_actual_base"] = actual_base
            metadata_by_number[num] = item
    return metadata_by_number


def parse_pr_labels(num: int, item: Dict[str, Any]) -> List[str]:
    raw_labels = [] if item.get("labels") is None else item.get("labels")
    if not isinstance(raw_labels, list):
        raise ValueError(f"Malformed labels for PR #{num}: expected list or null")
    labels: List[str] = []
    for index, label in enumerate(raw_labels):
        if not isinstance(label, dict) or not isinstance(label.get("name"), str):
            raise ValueError(f"Malformed label at index {index} for PR #{num}: expected object with string name")
        labels.append(label["name"])
    return labels


def build_enrichment_plan(
    metadata_by_number: Dict[int, Dict[str, Any]],
) -> List[Tuple[int, Dict[str, Any], List[str], bool, bool]]:
    items_meta: List[Tuple[int, Dict[str, Any], List[str], bool, bool]] = []
    for num, item in metadata_by_number.items():
        labels = parse_pr_labels(num, item)
        is_draft = bool(item.get("isDraft", False))
        should = not is_draft and not any(lb in BLOCKING_LABELS for lb in labels)
        items_meta.append((num, item, labels, is_draft, should))
    return items_meta


def _parse_enriched_comments(num: int, details: Dict[str, Any]) -> List[str]:
    raw_comments = details.get("comments")
    if raw_comments is None:
        return []
    if not isinstance(raw_comments, list):
        raise ValueError(f"Malformed comments for PR #{num}: expected list or null")
    for index, comment in enumerate(raw_comments):
        if not isinstance(comment, dict):
            raise ValueError(f"Malformed comment entry at index {index} for PR #{num}: expected object")
        if comment.get("body") is not None and not isinstance(comment.get("body"), str):
            raise ValueError(f"Malformed comment body at index {index} for PR #{num}: expected string or null")
    return [c.get("body") or "" for c in raw_comments]


def parse_enriched_pr_payload(
    num: int,
    item: Dict[str, Any],
    details: Any,
    parse_checks_fn: Callable[[List[Dict[str, Any]]], Dict[str, str]],
) -> Tuple[Dict[str, str], List[str]]:
    if not isinstance(details, dict):
        raise ValueError(f"Malformed enrichment payload for PR #{num}: expected object")
    if "headRefOid" in details:
        detail_head_sha = details["headRefOid"]
        if not isinstance(detail_head_sha, str):
            raise ValueError(f"Malformed headRefOid for PR #{num}: expected string when present")
        if detail_head_sha:
            item["headRefOid"] = detail_head_sha
    raw_checks = [] if details.get("statusCheckRollup") is None else details.get("statusCheckRollup")
    if not isinstance(raw_checks, list):
        raise ValueError(f"Malformed statusCheckRollup for PR #{num}: expected list or null")
    for index, c in enumerate(raw_checks):
        if not isinstance(c, dict):
            raise ValueError(f"Malformed statusCheckRollup entry at index {index} for PR #{num}: expected object")
    checks = parse_checks_fn(raw_checks)
    comments = _parse_enriched_comments(num, details)
    return checks, comments


def build_candidate_prs(
    items_meta: Sequence[Tuple[int, Dict[str, Any], List[str], bool, bool]],
    enriched_by_num: Dict[int, Any],
    parse_checks_fn: Callable[[List[Dict[str, Any]]], Dict[str, str]],
    extract_issue_fields_fn: Optional[Callable[[Dict[str, Any], int], Tuple[str, List[int]]]] = None,
) -> List[CandidatePR]:
    candidates: List[CandidatePR] = []
    for num, item, labels, is_draft, should_enrich in items_meta:
        checks: Dict[str, str] = {}
        comments: List[str] = []
        body, closing_issues = "", []
        if should_enrich:
            details = enriched_by_num[num]
            checks, comments = parse_enriched_pr_payload(num, item, details, parse_checks_fn)
            if extract_issue_fields_fn is not None:
                body, closing_issues = extract_issue_fields_fn(details, num)
        candidates.append(CandidatePR(
            number=num,
            title=str(item.get("title") or ""),
            head_sha=str(item.get("headRefOid") or ""),
            created_at=str(item.get("createdAt") or item.get("updatedAt") or ""),
            is_draft=is_draft,
            labels=labels,
            checks=checks,
            comments=comments,
            base_branch=str(item["_actual_base"]),
            body=body,
            closing_issues=closing_issues,
        ))
    return candidates


_NONEMPTY_SUPERSEDES_COMMENTS_RE = re.compile(
    r'"supersedes_commits"\s*:\s*\[\s*"[0-9a-fA-F]{7,40}"'
)


def _split_repo_owner_name(repo: str) -> Optional[Tuple[str, str]]:
    parts = str(repo or "").strip().split("/")
    if len(parts) != 2 or not (parts[0] and parts[1]):
        return None
    return parts[0], parts[1]


def _normalize_unique_pr_numbers(pr_numbers: Sequence[int]) -> List[int]:
    return list(dict.fromkeys(
        int(n) for n in pr_numbers
        if isinstance(n, int) and not isinstance(n, bool) and n > 0
    ))


def _run_graphql_chunk(
    args: Sequence[str],
    *,
    run_proc: Optional[Callable[[Sequence[str], int], Any]] = None,
    timeout: int = 30,
) -> Tuple[int, str]:
    try:
        if run_proc is not None:
            proc = run_proc(args, timeout)
        else:
            guard = get_active_signal_guard()
            if guard is not None and subprocess.run is _ORIG_SUBPROCESS_RUN:
                proc = run_cancellable_subprocess(list(args), timeout=timeout, guard=guard)
            else:
                proc = subprocess.run(
                    list(args), capture_output=True, text=True, check=False, timeout=timeout,
                )
    except (OSError, subprocess.SubprocessError):
        return 1, ""
    return int(getattr(proc, "returncode", 1)), str(getattr(proc, "stdout", "") or "")


def _all_errors_not_found(errors: Any) -> bool:
    return (
        isinstance(errors, list)
        and bool(errors)
        and all(isinstance(err, dict) and err.get("type") == "NOT_FOUND" for err in errors)
    )


def _parse_graphql_repo_data(rc: int, stdout: str) -> Optional[Dict[str, Any]]:
    try:
        payload = json.loads(stdout)
    except (ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    errors = payload.get("errors")
    if rc != 0 and not _all_errors_not_found(errors):
        return None
    if rc == 0 and errors and not _all_errors_not_found(errors):
        return None
    data = payload.get("data")
    repo_node = data.get("repository") if isinstance(data, dict) else None
    return repo_node if isinstance(repo_node, dict) else None


def _run_chunks_parallel(
    chunks: Sequence[List[int]],
    worker: Callable[[List[int]], Dict[int, Any]],
    max_workers: int,
) -> Dict[int, Any]:
    out: Dict[int, Any] = {}
    if not chunks:
        return out
    if len(chunks) == 1 or max_workers <= 1:
        for chunk in chunks:
            try:
                out.update(worker(chunk))
            except Exception as exc:
                print(
                    f"[release-train] WARNING: batch GraphQL chunk failed ({type(exc).__name__}: {str(exc)[:240]}); falling back Fail-Closed",
                    file=sys.stderr,
                    flush=True,
                )
                continue
        return out
    with ThreadPoolExecutor(max_workers=min(max_workers, len(chunks))) as pool:
        futs = [pool.submit(worker, chunk) for chunk in chunks]
        for fut in futs:
            try:
                out.update(fut.result())
            except Exception as exc:
                print(
                    f"[release-train] WARNING: batch GraphQL chunk failed ({type(exc).__name__}: {str(exc)[:240]}); falling back Fail-Closed",
                    file=sys.stderr,
                    flush=True,
                )
                continue
    return out


def _parse_light_meta_node(node: Any) -> Tuple[bool, Optional[Dict[str, Any]]]:
    if node is None:
        return True, None
    if not isinstance(node, dict):
        return False, None
    if node.get("__typename") != "PullRequest":
        return True, None
    labels_conn = node.get("labels")
    issues_conn = node.get("closingIssuesReferences")
    if not (isinstance(labels_conn, dict) and isinstance(issues_conn, dict)):
        return False, None
    lbl_pi = labels_conn.get("pageInfo")
    iss_pi = issues_conn.get("pageInfo")
    if not (isinstance(lbl_pi, dict) and lbl_pi.get("hasNextPage") is False):
        return False, None
    if not (isinstance(iss_pi, dict) and iss_pi.get("hasNextPage") is False):
        return False, None
    lbl_nodes = labels_conn.get("nodes")
    iss_nodes = issues_conn.get("nodes")
    if not (isinstance(lbl_nodes, list) and isinstance(iss_nodes, list)):
        return False, None
    entry = dict(node)
    entry.pop("__typename", None)
    entry["labels"] = list(lbl_nodes)
    entry["closingIssuesReferences"] = list(iss_nodes)
    return True, entry


def batch_fetch_tail_pr_light_meta(
    repo: str,
    pr_numbers: Sequence[int],
    *,
    batch_size: int = 50,
    max_workers: int = 4,
    run_proc: Optional[Callable[[Sequence[str], int], Any]] = None,
) -> Dict[int, Optional[Dict[str, Any]]]:
    """Batch-fetch lightweight PR metadata via GraphQL issueOrPullRequest (Fail-Closed)."""
    split = _split_repo_owner_name(repo)
    nums = _normalize_unique_pr_numbers(pr_numbers)
    if split is None or not nums:
        return {}
    owner, name = split
    step = max(1, int(batch_size))
    chunks = [nums[i:i + step] for i in range(0, len(nums), step)]

    def _fetch_chunk(chunk: List[int]) -> Dict[int, Optional[Dict[str, Any]]]:
        fields = " ".join(
            f"p{idx}: issueOrPullRequest(number: {pn}) {{ __typename ... on PullRequest {{ "
            f"number title body state mergedAt createdAt headRefOid mergeCommit {{ oid }} "
            f"labels(first: 30) {{ pageInfo {{ hasNextPage }} nodes {{ name }} }} "
            f"closingIssuesReferences(first: 50) {{ pageInfo {{ hasNextPage }} "
            f"nodes {{ number url repository {{ nameWithOwner }} }} }} }} }}"
            for idx, pn in enumerate(chunk)
        )
        query = f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}"
        rc, stdout = _run_graphql_chunk(
            ["gh", "api", "graphql", "-f", f"owner={owner}", "-f", f"name={name}", "-f", f"query={query}"],
            run_proc=run_proc,
        )
        repo_node = _parse_graphql_repo_data(rc, stdout)
        if repo_node is None:
            return {}
        chunk_out: Dict[int, Optional[Dict[str, Any]]] = {}
        for idx, pn in enumerate(chunk):
            alias = f"p{idx}"
            if alias not in repo_node:
                continue
            ok, parsed = _parse_light_meta_node(repo_node[alias])
            if ok:
                chunk_out[pn] = parsed
        return chunk_out

    return _run_chunks_parallel(chunks, _fetch_chunk, max_workers)


def _parse_comment_conn_node(node: Any, page_flag: str) -> Tuple[bool, Tuple[str, ...], bool]:
    if node is None:
        return True, (), False
    if not isinstance(node, dict):
        return False, (), True
    if node.get("__typename") != "PullRequest":
        return True, (), False
    conn = node.get("comments")
    if not isinstance(conn, dict):
        return False, (), True
    pi = conn.get("pageInfo")
    nodes = conn.get("nodes")
    if not (isinstance(pi, dict) and isinstance(nodes, list)):
        return False, (), True
    has_more = pi.get(page_flag) is not False
    bodies = tuple(str(c.get("body") or "") for c in nodes if isinstance(c, dict))
    return True, bodies, has_more


def _bodies_have_supersedes_commits(bodies: Sequence[str]) -> bool:
    return any(_NONEMPTY_SUPERSEDES_COMMENTS_RE.search(body) is not None for body in bodies)


def batch_fetch_tail_pr_comments(
    repo: str,
    pr_numbers: Sequence[int],
    *,
    batch_size: int = 30,
    max_workers: int = 4,
    run_proc: Optional[Callable[[Sequence[str], int], Any]] = None,
) -> Dict[int, Tuple[Tuple[str, ...], bool]]:
    """Batch-fetch PR comments in 2 passes (last: 30, then first: 100 if truncated; Fail-Closed)."""
    split = _split_repo_owner_name(repo)
    nums = _normalize_unique_pr_numbers(pr_numbers)
    if split is None or not nums:
        return {}
    owner, name = split
    step = max(1, int(batch_size))

    def _run_pass(target_nums: List[int], selector: str, page_flag: str) -> Dict[int, Tuple[Tuple[str, ...], bool]]:
        chunks = [target_nums[i:i + step] for i in range(0, len(target_nums), step)]

        def _fetch_chunk(chunk: List[int]) -> Dict[int, Tuple[Tuple[str, ...], bool]]:
            fields = " ".join(
                f"p{idx}: issueOrPullRequest(number: {pn}) {{ __typename ... on PullRequest {{ "
                f"comments({selector}) {{ pageInfo {{ {page_flag} }} nodes {{ body }} }} }} }}"
                for idx, pn in enumerate(chunk)
            )
            query = f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}"
            rc, stdout = _run_graphql_chunk(
                ["gh", "api", "graphql", "-f", f"owner={owner}", "-f", f"name={name}", "-f", f"query={query}"],
                run_proc=run_proc,
            )
            repo_node = _parse_graphql_repo_data(rc, stdout)
            if repo_node is None:
                return {}
            chunk_out: Dict[int, Tuple[Tuple[str, ...], bool]] = {}
            for idx, pn in enumerate(chunk):
                alias = f"p{idx}"
                if alias not in repo_node:
                    continue
                ok, bodies, has_more = _parse_comment_conn_node(repo_node[alias], page_flag)
                if ok:
                    chunk_out[pn] = (bodies, has_more)
            return chunk_out

        return _run_chunks_parallel(chunks, _fetch_chunk, max_workers)

    pass1 = _run_pass(nums, "last: 30", "hasPreviousPage")
    need_pass2 = [
        pn for pn, (bodies, has_prev) in pass1.items()
        if has_prev and not _bodies_have_supersedes_commits(bodies)
    ]
    if not need_pass2:
        return pass1
    pass2 = _run_pass(need_pass2, "first: 100", "hasNextPage")
    for pn, (p2_bodies, has_next) in pass2.items():
        p1_bodies, _ = pass1[pn]
        pass1[pn] = (tuple(dict.fromkeys((*p2_bodies, *p1_bodies))), has_next)
    return pass1

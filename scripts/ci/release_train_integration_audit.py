#!/usr/bin/env python3
"""Integrated-commit audit and superseded-PR diagnostic helpers."""
from __future__ import annotations

import posixpath
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from release_train_forward_fix import resolve_forward_fix_superseding_audit

_HEX40_RE = re.compile(r"[0-9a-fA-F]{40}")


def _append_verified_via(record: Dict[str, Any], method: str) -> None:
    cur = str(record.get("verified_via") or "")
    methods = cur.split("+") if cur else []
    if method not in methods:
        methods.append(method)
    record["verified_via"] = "+".join(methods)


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _commit_subject(commit: Any) -> str:
    if isinstance(commit, str):
        return commit.splitlines()[0] if commit else ""
    if isinstance(commit, Mapping):
        if commit.get("subject") is not None:
            return str(commit.get("subject"))
        nested = commit.get("commit")
        if isinstance(nested, Mapping):
            return str(nested.get("message") or "").splitlines()[0]
    return ""


def _resolve_by_num(sha: str, ctx: Dict[str, Any]) -> Tuple[Optional[int], Any, str]:
    res = ctx["resolve_pr_number"](sha)
    if res is None:
        return None, None, "no merged PR associated with commit SHA"
    if not _is_strict_int(res) or res <= 0:
        return None, None, f"invalid resolved PR number: {res!r}"
    meta = ctx["fetch_pr_meta"](res)
    if not isinstance(meta, Mapping) or meta.get("number") != res:
        return None, None, (
            "reverse-resolved PR metadata is unavailable or "
            "does not carry the associated PR number"
        )
    err = ctx["ct"](meta, sha, ctx["integration_branch"], verify_ancestor_release_base=ctx.get("verify_ancestor_release_base"))
    return (None, None, "reverse-resolved PR metadata rejected: " + err) if err is not None else (res, meta, "")


def _resolve_pr(num: Optional[int], sha: str, ctx: Dict[str, Any], rec: Dict[str, Any]) -> Tuple[Optional[int], Any, Optional[str]]:
    fetch, branch, anc = ctx["fetch_pr_meta"], ctx["integration_branch"], ctx.get("verify_ancestor_release_base")
    meta = fetch(num) if num is not None else None
    if num is not None and isinstance(meta, Mapping) and meta.get("number") != num:
        viol: Optional[str] = f"PR metadata returned for #{meta.get('number')} does not match requested #{num}"
    else:
        viol = ctx["ct"](meta, sha, branch, verify_ancestor_release_base=anc)
    if viol is None:
        return num, meta, None

    suffix = num
    if ctx.get("resolve_pr_number") is not None:
        rec["pr_number"] = None
        num, meta, lerr = _resolve_by_num(sha, ctx)
    elif ctx.get("fetch_prs_for_commit") is not None:
        num, meta, lerr = ctx["rv"](ctx["fetch_prs_for_commit"](sha), sha, str(branch or ""), fetch, verify_ancestor_release_base=anc)
    else:
        num, meta, lerr = None, None, "no authoritative commit-to-PR resolver is configured"
    if num is None:
        prefix = "commit subject has no (#PR) reference" if suffix is None else viol
        return None, None, f"{prefix}; reverse lookup: {lerr}"
    return num, meta, None


def _eval_evidence(meta: Any, sha: str, verify: Callable[[Any], Any]) -> Tuple[bool, str]:
    vmeta = dict(meta) if isinstance(meta, Mapping) else meta
    if isinstance(vmeta, dict):
        vmeta["_integration_commit_sha"] = sha
    out = verify(vmeta)
    if not isinstance(out, tuple):
        return False, "evidence verifier returned no decision tuple"
    return (bool(out[0]) if out else False), (str(out[1]) if len(out) > 1 else "evidence rejected")


def _audit_one(commit: Any, ctx: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    nums = ctx["ex"]([_commit_subject(commit)])
    num = nums[0] if nums else None
    rec: Dict[str, Any] = {"commit": commit, "pr_number": num}
    try:
        sha = str(commit.get("sha") or "") if isinstance(commit, Mapping) else ""
        if _HEX40_RE.fullmatch(sha) is None:
            rec["reason"] = "integrated commit SHA is missing or invalid"
            return "unverified", rec
        if ctx["br"](
            sha, repo_dir=ctx.get("repo_dir"), main_sha=ctx.get("main_sha"),
            integration_branch=ctx["integration_branch"],
            list_earlier_release_bases=ctx.get("list_earlier_release_bases"),
            verify_ancestor_release_base=ctx.get("verify_ancestor_release_base"),
        ) is not None:
            return "skip", rec
        num, meta, err = _resolve_pr(num, sha, ctx, rec)
        if err is not None:
            rec["pr_number"], rec["reason"] = None, err
            return "unverified", rec
        rec["pr_number"], rec["pr_meta"] = num, meta
        ok, reason = _eval_evidence(meta, sha, ctx["verify_evidence"])
        if ok:
            if "verified_via=rebase_tree_equivalence" in reason:
                _append_verified_via(rec, "rebase_tree_equivalence")
            return "verified", rec
        rec["reason"] = reason
        return "unverified", rec
    except Exception as exc:
        if type(exc).__name__ == "UnsupportedGitVersionError":
            raise
        rec["reason"] = f"audit error: {exc}"
        return "unverified", rec


def audit_integrated_commits_impl(
    *, helpers: Tuple[Callable[..., Any], ...], **opts: Any,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Fail-closed audit of one squash PR per integrated commit."""
    ex, ct, rv, br = helpers
    ctx = {**opts, "ex": ex, "ct": ct, "rv": rv, "br": br}
    verified, unverified = [], []
    for commit in ctx["commits"]:
        st, rec = _audit_one(commit, ctx)
        if st == "verified":
            verified.append(rec)
        elif st == "unverified":
            unverified.append(rec)
    return resolve_forward_fix_superseding_audit(
        ctx["commits"], verified, unverified, ctx["verify_evidence"],
        repo_dir=ctx.get("repo_dir"), append_verified_via=_append_verified_via,
    )


def _valid_seq(v: Any) -> bool:
    return isinstance(v, Sequence) and not isinstance(v, (str, bytes, bytearray))


def _valid_issues(v: Any) -> bool:
    return _valid_seq(v) and all(_is_strict_int(n) and n > 0 for n in v)


def _norm_files(v: Any) -> Tuple[Optional[List[str]], str]:
    if not _valid_seq(v):
        return None, "changed_files must be a sequence"
    out: List[str] = []
    for raw in v:
        if not isinstance(raw, str) or not raw.strip():
            return None, "changed_files must contain non-empty paths"
        p = posixpath.normpath(raw.strip().replace("\\", "/"))
        if p in ("", ".", "..") or p.startswith(("/", "../")):
            return None, f"invalid repository-relative changed file path: {raw!r}"
        out.append(p)
    return sorted(set(out)), ""


def _parse_entry(item: Any, *, is_commit: bool) -> Tuple[Optional[Dict[str, Any]], str]:
    kind = "integrated commit" if is_commit else "open PR"
    if not isinstance(item, Mapping):
        return None, f"{kind} must be a mapping"
    pr_num = item.get("pr_number" if is_commit else "number")
    issues = item.get("issue_numbers")
    sha = item.get("sha") if is_commit else ""
    if is_commit and (not isinstance(sha, str) or not sha.strip()):
        reason = "missing or invalid commit SHA"
    elif not _is_strict_int(pr_num) or pr_num <= 0:
        reason = "missing or invalid integrated PR number" if is_commit else "missing or invalid PR number"
    elif not _valid_issues(issues):
        reason = "missing or invalid issue_numbers"
    else:
        reason = ""
    files: Optional[List[str]] = None
    if "changed_files" in item:
        files, ferr = _norm_files(item.get("changed_files"))
        reason = reason or ferr
    if reason:
        return None, reason
    if is_commit:
        return {"sha": str(sha).strip(), "pr_number": pr_num, "issue_numbers": sorted(set(issues)), "changed_files": files}, ""
    return {"pr_number": pr_num, "issue_numbers": issues, "changed_files": files}, ""


def _match_pr(pr: Mapping[str, Any], integrations: Sequence[Mapping[str, Any]]) -> Optional[Dict[str, Any]]:
    iset, fset = set(pr["issue_numbers"]), set(pr["changed_files"] or [])
    imatches = [ig for ig in integrations if iset.intersection(ig["issue_numbers"])]
    fmatches = [
        ig for ig in integrations
        if fset and ig["changed_files"] is not None and fset.intersection(ig["changed_files"])
    ]
    by_key = {(ig["sha"], ig["pr_number"]): ig for ig in imatches + fmatches}
    if not by_key:
        return None
    matched = [by_key[k] for k in sorted(by_key)]
    return {
        "status": "superseded-by-integration",
        "pr_number": pr["pr_number"],
        "issue_numbers": sorted({i for ig in imatches for i in iset.intersection(ig["issue_numbers"])}),
        "overlapping_files": sorted({p for ig in fmatches for p in fset.intersection(ig["changed_files"] or [])}),
        "integrated_commits": [{"sha": ig["sha"], "pr_number": ig["pr_number"]} for ig in matched],
    }


def diagnose_superseded_integrations(
    open_prs: Sequence[Mapping[str, Any]],
    integrated_commits: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    """Diagnose open PRs superseded by integrated Issues or overlapping files."""
    report: Dict[str, Any] = {"status": "complete", "matches": [], "invalid_open_prs": [], "invalid_integrated_commits": []}
    for key, val, msg in (
        ("invalid_open_prs", open_prs, "open_prs must be a sequence"),
        ("invalid_integrated_commits", integrated_commits, "integrated_commits must be a sequence"),
    ):
        if not _valid_seq(val):
            report["status"] = "incomplete"
            report[key].append({"index": None, "reason": msg})
            return report

    integrations: List[Dict[str, Any]] = []
    for idx, item in enumerate(integrated_commits):
        parsed, reason = _parse_entry(item, is_commit=True)
        if reason:
            report["invalid_integrated_commits"].append({"index": idx, "reason": reason})
        elif parsed is not None:
            integrations.append(parsed)

    for idx, item in enumerate(open_prs):
        parsed_pr, reason = _parse_entry(item, is_commit=False)
        if reason:
            report["invalid_open_prs"].append({"index": idx, "reason": reason})
            continue
        match = _match_pr(parsed_pr, integrations)
        if match is not None:
            report["matches"].append(match)

    if report["invalid_open_prs"] or report["invalid_integrated_commits"]:
        report["status"] = "incomplete"
    return report

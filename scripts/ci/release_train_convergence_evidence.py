"""Bounded downstream PR evidence collection for convergence decisions."""
from __future__ import annotations

import json
import re
import subprocess
from typing import List, Mapping, Sequence, Tuple


def default_downstream_context(
    repo: str, downstream_prs: Sequence[int], *, max_chars: int = 12000,
) -> Tuple[str, bool]:
    """Collect bounded title/state/body/issue references/diff evidence for downstream PRs."""
    chunks: List[str] = []
    complete = True
    if not downstream_prs:
        return "No downstream PRs identified.", True
    for number in downstream_prs:
        try:
            view = subprocess.run(
                ["gh", "pr", "view", str(number), "--repo", repo, "--json", "number,title,state,body"],
                capture_output=True, text=True, check=False, timeout=20,
            )
            diff = subprocess.run(
                ["gh", "pr", "diff", str(number), "--repo", repo],
                capture_output=True, text=True, check=False, timeout=20,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            complete = False
            chunks.append(f"PR #{number}: evidence collection error {type(exc).__name__}: {exc}")
            continue
        if view.returncode != 0 or diff.returncode != 0:
            complete = False
            chunks.append(f"PR #{number}: evidence incomplete (view_rc={view.returncode}, diff_rc={diff.returncode})")
            continue
        try:
            data = json.loads(view.stdout or "{}")
        except ValueError:
            complete = False
            chunks.append(f"PR #{number}: invalid gh pr view JSON")
            continue
        if not isinstance(data, Mapping) or not all(
            key in data for key in ("number", "title", "state", "body")
        ) or data.get("number") != number:
            complete = False
            chunks.append(f"PR #{number}: incomplete or mismatched PR metadata")
            continue
        raw_body = str(data.get("body") or "")
        raw_diff = diff.stdout or ""
        title = str(data.get("title") or "")
        if len(raw_body) > 3000 or len(raw_diff) > 2500 or len(title) > 300:
            complete = False
        body = raw_body[:3000]
        refs = sorted(set(re.findall(r"(?i)(?:issues?/|#)(\d+)", body)))
        chunks.append(
            f"PR #{number} title={title[:300]} state={str(data.get('state') or '')} "
            f"issue_refs={refs}\nbody_excerpt={body}\ndiff_summary={raw_diff[:2500]}"
        )
    text = "\n\n".join(chunks)
    if len(text) > max_chars:
        text = text[:max_chars]
        complete = False
    return text, complete


def default_ancestor_context(
    repo: str, ancestor: object, *, ejection_reason: str, repo_dir: str, max_chars: int = 10000,
) -> Tuple[str, bool]:
    """Collect fail-closed evidence about ancestor A, linked issues and main replacements."""
    pr_number = getattr(ancestor, "pr_number", None)
    sha = str(getattr(ancestor, "sha", "") or "").strip()
    chunks: List[str] = [f"Original ejection reason: {ejection_reason or 'MISSING'}"]
    complete = bool(ejection_reason.strip())
    if not isinstance(pr_number, int) or isinstance(pr_number, bool) or pr_number <= 0:
        return "\n".join(chunks + ["Ancestor PR metadata: unavailable (bare commit / invalid PR number)"]), False
    try:
        view = subprocess.run(
            ["gh", "pr", "view", str(pr_number), "--repo", repo, "--json", "number,title,state,body,labels,closingIssuesReferences"],
            capture_output=True, text=True, check=False, timeout=20,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return "\n".join(chunks + [f"Ancestor PR #{pr_number} metadata error: {type(exc).__name__}: {exc}"]), False
    if view.returncode != 0:
        return "\n".join(chunks + [f"Ancestor PR #{pr_number} metadata unavailable rc={view.returncode}: {view.stderr[:300]}"]), False
    try:
        data = json.loads(view.stdout or "{}")
    except ValueError:
        data = None
    required = ("number", "title", "state", "body", "labels", "closingIssuesReferences")
    if not isinstance(data, Mapping) or data.get("number") != pr_number or not all(k in data for k in required):
        return "\n".join(chunks + [f"Ancestor PR #{pr_number} metadata malformed/incomplete"]), False
    labels = data.get("labels")
    closing_refs = data.get("closingIssuesReferences")
    if not isinstance(labels, list) or not isinstance(closing_refs, list):
        return "\n".join(chunks + [f"Ancestor PR #{pr_number} labels/closingIssuesReferences malformed"]), False
    body = str(data.get("body") or "")
    title = str(data.get("title") or "")
    label_names = [str(x.get("name") if isinstance(x, Mapping) else x) for x in labels]
    if len(body) > 3000 or len(title) > 300:
        complete = False
    chunks.append(f"Ancestor PR #{pr_number}: title={title[:300]} state={data.get('state')} labels={label_names}\nbody_excerpt={body[:3000]}")
    issue_refs_set = set(re.findall(r"(?i)(?:issues?/|#)(\d+)", title + "\n" + body))
    for issue_ref in closing_refs:
        if isinstance(issue_ref, Mapping) and issue_ref.get("number") is not None:
            issue_refs_set.add(str(issue_ref["number"]))
    issue_refs = sorted(issue_refs_set, key=lambda value: int(value))
    if len(issue_refs) > 20:
        complete = False
    issue_states: List[str] = []
    for issue in issue_refs[:20]:
        try:
            proc = subprocess.run(["gh", "issue", "view", issue, "--repo", repo, "--json", "number,title,state"], capture_output=True, text=True, check=False, timeout=20)
        except (OSError, subprocess.SubprocessError) as exc:
            complete = False
            issue_states.append(f"#{issue}: collection error {type(exc).__name__}")
            continue
        if proc.returncode != 0:
            complete = False
            issue_states.append(f"#{issue}: unavailable rc={proc.returncode}")
            continue
        try:
            issue_data = json.loads(proc.stdout or "{}")
        except ValueError:
            issue_data = {}
        if not isinstance(issue_data, Mapping) or str(issue_data.get("number")) != issue:
            complete = False
            issue_states.append(f"#{issue}: malformed metadata")
        else:
            issue_states.append(f"#{issue}: state={issue_data.get('state')} title={str(issue_data.get('title') or '')[:200]}")
    chunks.append(f"Linked Issue evidence: {issue_states if issue_states else 'no issue references found'}")
    try:
        replacement = subprocess.run(["git", "log", "origin/main", "--format=%H%x09%s", "--grep", f"#{pr_number}"], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        complete = False
        chunks.append(f"main replacement scan error: {type(exc).__name__}: {exc}")
    else:
        if replacement.returncode != 0:
            complete = False
            chunks.append(f"main replacement scan incomplete rc={replacement.returncode}: {replacement.stderr[:300]}")
        else:
            candidates = [line for line in replacement.stdout.splitlines() if line.split("\t", 1)[0].strip() != sha]
            chunks.append(f"Potential replacement commits on origin/main for PR #{pr_number}: {candidates[:10] or 'none found'}")
    text = "\n\n".join(chunks)
    if len(text) > max_chars:
        text = text[:max_chars]
        complete = False
    return text, complete

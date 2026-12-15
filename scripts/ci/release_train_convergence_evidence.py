"""Bounded downstream PR evidence collection for convergence decisions."""
from __future__ import annotations

import json
import re
import subprocess
from typing import Any, Callable, List, Mapping, Sequence, Tuple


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
    has_ejection_reason = bool(ejection_reason.strip())
    complete = True
    main_ref_available = False
    try:
        main_ref = subprocess.run(
            ["git", "rev-parse", "--verify", "refs/remotes/origin/main^{commit}"],
            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        complete = False
        chunks.append(f"origin/main ref verification error: {type(exc).__name__}: {exc}")
    else:
        main_sha = (main_ref.stdout or "").strip().lower()
        if main_ref.returncode == 0 and re.fullmatch(r"[0-9a-f]{40}", main_sha):
            main_ref_available = True
            chunks.append(f"Verified origin/main commit: {main_sha}")
        else:
            complete = False
            chunks.append(
                f"origin/main ref unavailable or invalid (rc={main_ref.returncode}): "
                f"{(main_ref.stderr or '').strip()[:300]}"
            )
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
    if not has_ejection_reason:
        if {"release-ejected", "release-train-ejected"} & {lb.strip().lower() for lb in label_names}:
            chunks[0] = "Original ejection reason: historical release-ejected label"
        else:
            complete = False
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
    if main_ref_available:
        replacement_candidates: List[str] = []
        scan_specs = [(f"PR #{pr_number}", f"#{pr_number}")]
        scan_specs.extend((f"Issue #{issue}", f"#{issue}") for issue in issue_refs[:20])
        for description, marker in scan_specs:
            try:
                replacement = subprocess.run(
                    ["git", "log", "origin/main", "--max-count=100", "--format=%H%x09%s", "--grep", marker],
                    cwd=repo_dir, capture_output=True, text=True, check=False, timeout=30,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                complete = False
                chunks.append(f"main {description} replacement scan error: {type(exc).__name__}: {exc}")
                continue
            if replacement.returncode != 0:
                complete = False
                chunks.append(
                    f"main {description} replacement scan incomplete rc={replacement.returncode}: "
                    f"{(replacement.stderr or '').strip()[:300]}"
                )
                continue
            replacement_lines = replacement.stdout.splitlines()
            if len(replacement_lines) >= 100:
                complete = False
                chunks.append(f"main {description} replacement scan reached its 100-commit bound")
            replacement_candidates.extend(
                f"{description}: {line}" for line in replacement_lines
                if line.split("\t", 1)[0].strip() != sha
            )
        try:
            changed = subprocess.run(
                ["git", "diff-tree", "--root", "--no-commit-id", "--name-only", "--no-renames", "-r", "-m", sha],
                cwd=repo_dir, capture_output=True, text=True, check=False, timeout=20,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            complete = False
            chunks.append(f"ancestor changed-path scan error: {type(exc).__name__}: {exc}")
        else:
            if changed.returncode != 0:
                complete = False
                chunks.append(
                    f"ancestor changed-path scan incomplete rc={changed.returncode}: "
                    f"{(changed.stderr or '').strip()[:300]}"
                )
            else:
                paths = sorted(set(line for line in changed.stdout.splitlines() if line))
                if len(paths) > 50:
                    complete = False
                    paths = paths[:50]
                if not paths:
                    complete = False
                    chunks.append("ancestor changed-path scan returned no paths; path-history coverage unavailable")
                else:
                    try:
                        path_history = subprocess.run(
                            ["git", "log", "origin/main", "--max-count=100", "--format=%H%x09%s", "--", *paths],
                            cwd=repo_dir, capture_output=True, text=True, check=False, timeout=30,
                        )
                    except (OSError, subprocess.SubprocessError) as exc:
                        complete = False
                        chunks.append(f"main path-history scan error: {type(exc).__name__}: {exc}")
                    else:
                        if path_history.returncode != 0:
                            complete = False
                            chunks.append(
                                f"main path-history scan incomplete rc={path_history.returncode}: "
                                f"{(path_history.stderr or '').strip()[:300]}"
                            )
                        else:
                            path_lines = path_history.stdout.splitlines()
                            if len(path_lines) >= 100:
                                complete = False
                                chunks.append("main path-history scan reached its 100-commit bound")
                            replacement_candidates.extend(
                                f"changed-path: {line}" for line in path_lines
                                if line.split("\t", 1)[0].strip() != sha
                            )
                chunks.append(f"Ancestor changed paths scanned on main: {paths[:50] if changed.returncode == 0 else 'unavailable'}")
        deduped = list(dict.fromkeys(replacement_candidates))
        chunks.append(
            f"Potential replacement commits on origin/main for PR #{pr_number} "
            f"(PR/Issue/path-history scans, max 100 commits per query): {deduped[:30] or 'none found'}"
        )
    else:
        complete = False
        chunks.append("main replacement scan skipped because origin/main ref is not verified")
    text = "\n\n".join(chunks)
    if len(text) > max_chars:
        text = text[:max_chars]
        complete = False
    return text, complete



def _validate_context_callback_result(callback_name: str, result: Any) -> Tuple[str, bool]:
    """Normalize the production evidence callback contract without truthiness coercion."""
    if (
        type(result) is not tuple or len(result) != 2
        or not isinstance(result[0], str) or type(result[1]) is not bool
    ):
        return (f"malformed {callback_name} callback result: expected exact tuple[str, bool]", False)
    return result


def collect_convergence_context(
    repo: str, ancestor: Any, ejection_reason: str, repo_dir: str,
    downstream_fn: Callable[..., Any], ancestor_fn: Callable[..., Any],
) -> Tuple[str, bool, str, bool, str]:
    """Collect both evidence contexts and report malformed callback contracts separately."""
    try:
        downstream_text, downstream_complete = _validate_context_callback_result(
            "downstream_fn", downstream_fn(repo, ancestor.downstream_prs),
        )
    except Exception as exc:
        downstream_text, downstream_complete = f"context collection failed: {type(exc).__name__}: {exc}", False
    try:
        ancestor_text, ancestor_complete = _validate_context_callback_result(
            "ancestor_fn", ancestor_fn(
                repo, ancestor, ejection_reason=ejection_reason, repo_dir=repo_dir,
            ),
        )
    except Exception as exc:
        ancestor_text, ancestor_complete = f"ancestor evidence collection failed: {type(exc).__name__}: {exc}", False
    malformed = next((
        text for text, complete, name in (
            (downstream_text, downstream_complete, "downstream_fn"),
            (ancestor_text, ancestor_complete, "ancestor_fn"),
        ) if not complete and text.startswith(f"malformed {name} callback result:")
    ), "")
    return downstream_text, downstream_complete, ancestor_text, ancestor_complete, malformed

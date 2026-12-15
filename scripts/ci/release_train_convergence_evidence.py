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

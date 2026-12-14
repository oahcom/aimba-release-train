"""Per-PR conjunctive Stage 1 Owner scope reuse helper (extracted to keep dispatch module compact)."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import release_approval as _default_ra
from release_train_owner_scope import collect_disjoint_pr_owner_scopes
from release_train_owner_state import (
    DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    _find_domain_scope_approval,
    _scan_dual_db,
    _select_unblocked_approve,
    _validate_reuse_lookup_inputs,
    canonical_prompt_sha256,
)


def _collect_approval_session_ids(approval: Any) -> List[str]:
    raw_sids = (getattr(approval, "session_id", ""), *(getattr(approval, "reused_session_ids", ()) or ()))
    return list(dict.fromkeys(str(s).strip() for s in raw_sids if s and str(s).strip()))


def find_per_pr_owner_scope_approval_in_receipts(
    session_db: Path,
    *,
    release_sha: str,
    expected_owner: str,
    expected_prompt: str,
    owner_prompt_matcher: Callable[[str, str], bool],
    forbidden_sessions: Sequence[str] = (),
    verify_owner_session_fn: Optional[Callable[..., Tuple[bool, str]]] = None,
    base_sha: Optional[str] = None,
    domain_scope_fingerprint: Optional[str] = None,
    chief_owner: str = "A",
    domain_scope_max_age_seconds: Optional[float] = DEFAULT_DOMAIN_SCOPE_MAX_AGE_SECONDS,
    now_ts: Optional[float] = None,
    repo: Optional[str] = None,
    repo_root: Optional[Path] = None,
    owners_cfg: Optional[Mapping[str, Any]] = None,
    pr_head_shas: Optional[Mapping[int, str]] = None,
    expected_pr_numbers: Optional[Sequence[int]] = None,
    batch_raw_diff_entries: Optional[Mapping[str, Any]] = None,
    pr_raw_diff_cache: Optional[Dict[str, Optional[Dict[str, Any]]]] = None,
) -> Optional[Tuple[Any, str]]:
    """Fail-Closed conjunctive per-PR Stage 1 Owner reuse after whole-domain fingerprint miss."""
    if not (base_sha and domain_scope_fingerprint and pr_head_shas and repo_root is not None and owners_cfg is not None):
        return None
    validated = _validate_reuse_lookup_inputs(
        session_db, expected_owner=expected_owner, release_sha=release_sha, expected_prompt=expected_prompt, repo=repo
    )
    if validated is None:
        return None
    oid, r_sha, effective_repo = validated
    if oid == (chief_owner or "A").strip().upper():
        return None
    b_sha = base_sha.strip().lower()
    canon_sha = canonical_prompt_sha256(expected_prompt)
    forbidden = {s.strip().lower() for s in (forbidden_sessions or ()) if s and s.strip()}
    exact_recs = _scan_dual_db(
        session_db, r_sha=r_sha, oid=oid, canon_sha=canon_sha, owner_prompt_matcher=owner_prompt_matcher,
        verify_owner_session_fn=verify_owner_session_fn, scope_match=None, expected_repo=effective_repo,
    )
    if exact_recs is None or _select_unblocked_approve(exact_recs, forbidden)[1]:
        return None
    _dom_hit, had_dom_reject = _find_domain_scope_approval(
        session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=domain_scope_fingerprint.strip().lower(),
        canon_sha=canon_sha, expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
        forbidden=forbidden, verify_owner_session_fn=verify_owner_session_fn,
        max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
    )
    if had_dom_reject:
        return None
    impacted = collect_disjoint_pr_owner_scopes(
        Path(repo_root), owner_id=oid, owners_cfg=owners_cfg, base_sha=b_sha, release_sha=r_sha,
        pr_head_shas=pr_head_shas, expected_pr_numbers=expected_pr_numbers, repo=effective_repo,
        batch_raw_diff_entries=batch_raw_diff_entries, pr_raw_diff_cache=pr_raw_diff_cache,
    )
    if impacted is None:
        return None
    used_sessions = set(forbidden)
    matched: List[Tuple[int, str, Any]] = []
    for pr_num, _h_sha, pr_fp in impacted:
        pr_hit, _had_pr_rej = _find_domain_scope_approval(
            session_db, oid=oid, r_sha=r_sha, b_sha=b_sha, fp=pr_fp, canon_sha=canon_sha,
            expected_prompt=expected_prompt, owner_prompt_matcher=owner_prompt_matcher,
            forbidden=used_sessions, verify_owner_session_fn=verify_owner_session_fn,
            max_age_seconds=domain_scope_max_age_seconds, now_ts=now_ts, expected_repo=effective_repo,
            require_prompt_fp_match=False,
        )
        if pr_hit is None:
            return None
        ap = pr_hit[0]
        used_sessions.add(ap.session_id.lower())
        matched.append((pr_num, pr_fp, ap))
    pr_tags = ",".join(f"#{n}@{fp[:12]}({ap.session_id})" for n, fp, ap in matched)
    primary = matched[0][2]
    rebound = _default_ra.OwnerApproval(
        owner=primary.owner, release_sha=r_sha, session_id=primary.session_id,
        verdict=primary.verdict, rejected_prs=primary.rejected_prs, batch_block=primary.batch_block,
        summary=f"[reused per_pr_owner_scope_fingerprint:{pr_tags}] {primary.summary}",
        reused_session_ids=tuple(ap.session_id for _, _, ap in matched),
    )
    return rebound, f"per_pr_owner_scope_fingerprint:{pr_tags}"



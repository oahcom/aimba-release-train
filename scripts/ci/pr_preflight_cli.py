#!/usr/bin/env python3
"""Opt-in self-service PR preflight CLI reusing exact release-train prompt builders & receipts.

Strictly opt-in for developer/agent self-checks before opening or merging a PR.
NOT a mandatory CI gate. Reuses `build_pr_review_prompt`, `build_owner_review_prompt`,
`compute_owner_domain_scope_fingerprint`, `prompt_core_spec_sha256`, `parse_owner_approval_tristate`,
`prompt_requires_eleven_questions`, and the immutable SQLite receipts ledger directly so
preflight prompts and Stage 1 Owner B-K receipts never drift from the production release train.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
sys.modules.setdefault("pr_preflight_cli", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.pr_preflight_cli", sys.modules[__name__])

from scripts.ci.owner_verdict import (
    PR_CANDIDATE_APPROVAL_TAG,
    VERDICT_APPROVE,
    VERDICT_CLASSIFICATION_BUG,
    VERDICT_UNKNOWN,
    build_owner_review_prompt,
    build_pr_review_prompt,
    parse_owner_approval_tristate,
)
from scripts.ci.release_train_drift_gate import (
    compute_owner_domain_scope_fingerprint,
    normalize_repo_id,
)
from scripts.ci.owner_scope_roster import (
    DEFAULT_CONFIG_PATH,
    _resolve_unique_merge_base,
    collect_pr_git_raw_diff_entries,
    find_orphan_paths,
    load_release_owners,
    resolve_impacted_owners,
)
from scripts.ci.release_train_common import VALID_EVAL_PROVIDERS, parse_strict_final_verdict
from scripts.ci._pr_preflight_stamp import (
    dispatch_succeeded as _dispatch_succeeded,
    validate_expected_main_sha as _validate_expected_main_sha,
)
from scripts.ci.release_train_eleven_questions import prompt_requires_eleven_questions
from scripts.ci.release_train_evidence import DEFAULT_SESSION_DB, _owner_prompt_matches
from scripts.ci.release_train_receipt_ledger import receipts_db_path_for
from scripts.ci._release_train_auto_merge_helpers import _resolve_bounded_int
from scripts.ci._release_train_diff_fingerprint import compute_pr_diff_fingerprint
from scripts.ci.owner_gate_state import (
    PreDispatchBudgetExhaustedError,
    _DISPATCH_SESSION_RE,
    find_reusable_owner_approval_in_receipts,
    prompt_core_spec_sha256,
)

_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
_UNSAFE_REF_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\s]")
DEFAULT_EVAL_PROVIDER = "gemini_with_chatgpt_fallback"
DEFAULT_PREFLIGHT_MAX_WORKERS = 4
MAX_ALLOWED_PREFLIGHT_MAX_WORKERS = 16
PREFLIGHT_MAX_WORKERS_ENV = "AIMBA_PREFLIGHT_MAX_WORKERS"


def resolve_preflight_max_workers(
    max_workers: int | None = None,
    *,
    env: Mapping[str, Any] | None = None,
) -> int:
    return _resolve_bounded_int(
        max_workers,
        env_var=PREFLIGHT_MAX_WORKERS_ENV,
        default=DEFAULT_PREFLIGHT_MAX_WORKERS,
        min_value=1,
        max_value=MAX_ALLOWED_PREFLIGHT_MAX_WORKERS,
        env=env,
    )


def _resolve_eval_provider(
    provider: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    if provider is not None and provider.strip():
        normalized = provider.strip().lower()
        if normalized not in VALID_EVAL_PROVIDERS:
            raise ValueError(
                f"Invalid --provider value {provider!r}; expected one of {', '.join(VALID_EVAL_PROVIDERS)}"
            )
        return normalized
    env_map = os.environ if env is None else env
    env_val = env_map.get("AIMBA_EVAL_PROVIDER")
    env_raw = (env_val or "").strip().lower()
    if env_raw:
        if env_raw not in VALID_EVAL_PROVIDERS:
            raise ValueError(
                f"Invalid AIMBA_EVAL_PROVIDER value {env_val!r}; expected one of {', '.join(VALID_EVAL_PROVIDERS)}"
            )
        return env_raw
    return DEFAULT_EVAL_PROVIDER


def _validate_ref_syntax(ref: str, *, label: str) -> str:
    raw = (ref or "").strip()
    if not raw or raw.startswith("-") or _UNSAFE_REF_CHARS_RE.search(raw):
        raise ValueError(f"Invalid {label} git ref (option-like or unsafe): {ref!r}")
    return raw


def _remaining_git_timeout(
    default_timeout: float | None,
    deadline_monotonic: float | None,
    *,
    clock_fn: Callable[[], float] = time.monotonic,
    context: str = "git subprocess",
) -> float | None:
    if deadline_monotonic is None:
        return default_timeout
    remaining = deadline_monotonic - clock_fn()
    if remaining <= 0.0:
        raise PreDispatchBudgetExhaustedError(f"deadline reached before {context}")
    return remaining if default_timeout is None else min(float(default_timeout), remaining)


def _run_git_with_deadline(
    cmd: Sequence[str],
    *,
    cwd: Path,
    check: bool,
    default_timeout: float | None = None,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
    context: str = "git subprocess",
) -> subprocess.CompletedProcess[str]:
    timeout = _remaining_git_timeout(default_timeout, deadline_monotonic, clock_fn=clock_fn, context=context)
    run_kw: dict[str, Any] = {"cwd": str(cwd), "capture_output": True, "text": True, "check": check}
    if timeout is not None:
        run_kw["timeout"] = timeout
    try:
        return subprocess.run(list(cmd), **run_kw)
    except subprocess.TimeoutExpired as exc:
        if deadline_monotonic is not None:
            raise PreDispatchBudgetExhaustedError(f"deadline reached during {context}") from exc
        raise


def _validate_and_resolve_commit_ref(
    repo_root: Path,
    ref: str,
    *,
    label: str,
    allow_raw_hex40: bool = False,
    allow_fetch: bool = False,
    pr_number: int | None = None,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> str:
    """Strictly validate a git ref (reject '-' option injection) and resolve to a 40-hex commit SHA."""
    raw = _validate_ref_syntax(ref, label=label)
    if allow_raw_hex40 and _HEX40_RE.fullmatch(raw.lower()):
        return raw.lower()
    proc = _run_git_with_deadline(
        ["git", "rev-parse", "--verify", "--end-of-options", f"{raw}^{{commit}}"],
        cwd=repo_root,
        check=False,
        default_timeout=30.0 if deadline_monotonic is not None else None,
        deadline_monotonic=deadline_monotonic,
        clock_fn=clock_fn,
        context=f"git rev-parse ({label})",
    )
    resolved = (proc.stdout or "").strip().lower()
    if proc.returncode == 0 and _HEX40_RE.fullmatch(resolved):
        return resolved
    if allow_raw_hex40:
        raise ValueError(
            f"--changed-file requires a 40-hex commit SHA or git-resolvable {label} ref "
            f"(refusing to propagate symbolic ref {ref!r})"
        )
    if allow_fetch and _has_local_git_repo(repo_root, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn):
        from scripts.ci._pr_preflight_stamp import resolve_commit_ref_with_fetch
        return resolve_commit_ref_with_fetch(
            repo_root, raw, label=label, pr_number=pr_number, deadline_monotonic=deadline_monotonic,
        )
    raise ValueError(f"Unable to resolve {label} git ref to a 40-hex commit SHA: {ref!r}")


def _resolve_diff_refs(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    resolved: bool,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> tuple[str, str]:
    rb = (
        base_sha.strip().lower()
        if (resolved and _HEX40_RE.fullmatch(base_sha.strip().lower()))
        else _validate_and_resolve_commit_ref(
            repo_root, base_sha, label="--base", deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
        )
    )
    rh = (
        head_sha.strip().lower()
        if (resolved and _HEX40_RE.fullmatch(head_sha.strip().lower()))
        else _validate_and_resolve_commit_ref(
            repo_root, head_sha, label="--head", deadline_monotonic=deadline_monotonic, clock_fn=clock_fn
        )
    )
    return rb, rh


def _run_merge_base_diff(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    diff_args: Sequence[str],
    context: str,
    resolved: bool = False,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> str | None:
    resolved_base, resolved_head = _resolve_diff_refs(
        repo_root, base_sha, head_sha, resolved=resolved,
        deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
    )
    if resolved_base == resolved_head:
        return None
    mb = _resolve_unique_merge_base(
        repo_root, resolved_base, resolved_head,
        deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
    )
    if mb is None:
        raise ValueError(
            f"Unable to resolve unique merge-base for {resolved_base}..{resolved_head} (Fail-Closed)"
        )
    proc = _run_git_with_deadline(
        ["git", "-c", "core.quotePath=false", "diff", *diff_args, "--ignore-submodules=none", "--no-ext-diff", f"{mb}..{resolved_head}", "--"],
        cwd=repo_root, check=True,
        default_timeout=60.0 if deadline_monotonic is not None else None,
        deadline_monotonic=deadline_monotonic, clock_fn=clock_fn, context=context,
    )
    return proc.stdout


def _git_changed_files(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    resolved: bool = False,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> list[str]:
    out = _run_merge_base_diff(
        repo_root, base_sha, head_sha,
        diff_args=("--name-only", "--no-renames", "-z"), context="git diff --name-only",
        resolved=resolved, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
    )
    return [p for p in out.split("\x00") if p] if out is not None else []


def _git_diff_stat(
    repo_root: Path,
    base_sha: str,
    head_sha: str,
    *,
    resolved: bool = False,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> str:
    out = _run_merge_base_diff(
        repo_root, base_sha, head_sha,
        diff_args=("--stat",), context="git diff --stat",
        resolved=resolved, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
    )
    return out.strip() if out is not None else ""


def _has_local_git_repo(
    repo_root: Path,
    *,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> bool:
    root = Path(repo_root)
    if not root.exists():
        return False
    if (root / ".git").exists():
        return True
    proc = _run_git_with_deadline(
        ["git", "rev-parse", "--git-dir"],
        cwd=root,
        check=False,
        default_timeout=10.0 if deadline_monotonic is not None else None,
        deadline_monotonic=deadline_monotonic,
        clock_fn=clock_fn,
        context="git rev-parse --git-dir",
    )
    return proc.returncode == 0


def _resolve_default_session_db() -> str:
    return (
        os.environ.get("AIMBA_PREFLIGHT_SESSION_DB")
        or os.environ.get("AIMBA_SESSION_DB")
        or DEFAULT_SESSION_DB
    )


def check_reusable_owner_receipts(
    plan: Mapping[str, Any],
    *,
    session_db: Path | str | None,
) -> dict[str, dict[str, Any]]:
    """Read-only lookup of existing trusted Stage 1 Owner B-K receipts (NEVER writes or creates DB files)."""
    results: dict[str, dict[str, Any]] = {}
    if session_db is None or not str(session_db).strip():
        return results
    db_path = Path(session_db)
    r_db = receipts_db_path_for(db_path)
    base_sha = str(plan.get("base_sha") or "").strip().lower()
    head_sha = str(plan.get("head_sha") or "").strip().lower()
    chief_owner = str(plan.get("chief_owner") or "A").strip().upper()
    plan_repo = plan.get("repo_normalized") or plan.get("repo")

    for key, entry in (plan.get("prompts") or {}).items():
        if "owner" not in entry:
            continue
        oid = str(entry["owner"]).strip().upper()
        if bool(entry.get("is_chief_owner")) or oid == chief_owner:
            results[key] = {"reusable": False, "status": "skipped_chief_owner"}
            continue
        if not db_path.exists() and not r_db.exists():
            results[key] = {"reusable": False, "status": "no_receipts_db"}
            continue
        hit = find_reusable_owner_approval_in_receipts(
            db_path,
            release_sha=head_sha,
            expected_owner=oid,
            expected_prompt=str(entry.get("prompt") or ""),
            owner_prompt_matcher=_owner_prompt_matches,
            base_sha=base_sha,
            domain_scope_fingerprint=entry.get("domain_scope_fingerprint"),
            chief_owner=chief_owner,
            repo=str(plan_repo) if plan_repo else None,
            expected_approval_tag=PR_CANDIDATE_APPROVAL_TAG,
        )
        if hit is None:
            results[key] = {"reusable": False, "status": "miss"}
        else:
            approval, via = hit
            results[key] = {
                "reusable": True,
                "status": "hit",
                "session_id": approval.session_id,
                "verdict": approval.verdict,
                "via": via,
            }
    return results


def build_preflight_plan(
    *,
    repo: str,
    repo_root: Path,
    pr_number: int,
    base_sha: str,
    head_sha: str,
    changed_files: Sequence[str],
    pr_title: str = "",
    release_branch: str = "release/preflight",
    diff_summary: str = "",
    layer: str = "both",
    config: Mapping[str, Any] | None = None,
    strict_orphans: bool = False,
    trusted_ref: str | None = None,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Build exact Layer 1 and/or Layer 2 slim prompts aligned 100% with release-train reuse."""
    _remaining_git_timeout(None, deadline_monotonic, clock_fn=clock_fn, context="build_preflight_plan")
    cfg = dict(config) if config is not None else load_release_owners(DEFAULT_CONFIG_PATH)
    norm_repo = normalize_repo_id(repo)
    if norm_repo is None:
        raise ValueError(f"Invalid repository identifier: {repo!r}")
    files = list(changed_files)
    norm_base = base_sha.strip().lower()
    norm_head = head_sha.strip().lower()
    effective_trusted_ref = (
        trusted_ref.strip() if (trusted_ref and trusted_ref.strip()) else norm_base
    )
    orphans = find_orphan_paths(files, cfg)
    impacted_owners, chief_owner = resolve_impacted_owners(files, cfg)
    chief_upper = str(chief_owner or "A").strip().upper()
    include_layer2 = layer in ("2", "both")
    orphan_fallback_owner = (
        chief_upper if (include_layer2 and orphans and not strict_orphans) else None
    )
    owners_map = cfg.get("owners") or {}

    prompts: dict[str, dict[str, Any]] = {}
    if layer in ("1", "both"):
        l1 = build_pr_review_prompt(
            repo=repo,
            pr_number=pr_number,
            base_sha=norm_base,
            head_sha=norm_head,
            changed_files=files,
            pr_title=pr_title,
            impacted_owners=impacted_owners,
        )
        prompts["layer1"] = {
            "prompt": l1,
            "sha256": hashlib.sha256(l1.encode("utf-8")).hexdigest(),
            "bytes": len(l1.encode("utf-8")),
        }

    owner_ids_for_plan: list[str] = list(impacted_owners) if include_layer2 else []
    if include_layer2 and orphan_fallback_owner and orphan_fallback_owner not in owner_ids_for_plan:
        owner_ids_for_plan.append(orphan_fallback_owner)

    if owner_ids_for_plan:
        effective_diff_summary = diff_summary
        if (
            include_layer2
            and files
            and not (effective_diff_summary or "").strip()
            and _HEX40_RE.fullmatch(norm_base)
            and _HEX40_RE.fullmatch(norm_head)
            and norm_base != norm_head
            and _has_local_git_repo(
                repo_root,
                deadline_monotonic=deadline_monotonic,
                clock_fn=clock_fn,
            )
        ):
            _validate_and_resolve_commit_ref(
                repo_root, norm_base, label="--base",
                deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
            )
            _validate_and_resolve_commit_ref(
                repo_root, norm_head, label="--head",
                deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
            )
            effective_diff_summary = _git_diff_stat(
                repo_root,
                norm_base,
                norm_head,
                resolved=True,
                deadline_monotonic=deadline_monotonic,
                clock_fn=clock_fn,
            )
        has_non_chief = any(
            not (
                str(oid).strip().upper() == chief_upper
                or bool((owners_map.get(oid) or {}).get("is_chief_owner"))
            )
            for oid in owner_ids_for_plan
        )
        raw_diff_entries = (
            collect_pr_git_raw_diff_entries(
                repo_root, norm_base, norm_head,
                deadline_monotonic=deadline_monotonic, clock_fn=clock_fn,
            )
            if has_non_chief
            else None
        )
        for oid in owner_ids_for_plan:
            _remaining_git_timeout(None, deadline_monotonic, clock_fn=clock_fn, context=f"build_preflight_plan owner_{oid}")
            oid_upper = str(oid).strip().upper()
            spec = owners_map.get(oid, {})
            is_chief = (oid_upper == chief_upper) or bool(spec.get("is_chief_owner"))
            is_orphan_fallback = orphan_fallback_owner is not None and oid_upper == orphan_fallback_owner
            scope_fp = (
                None
                if (is_chief or raw_diff_entries is None)
                else compute_owner_domain_scope_fingerprint(
                    repo_root,
                    oid_upper,
                    cfg,
                    base_sha=norm_base,
                    release_sha=norm_head,
                    changed_files=files,
                    repo=norm_repo,
                    raw_diff_entries=raw_diff_entries,
                    deadline_monotonic=deadline_monotonic,
                    clock_fn=clock_fn,
                )
            )
            l2 = build_owner_review_prompt(
                repo_root,
                oid_upper,
                cfg,
                release_branch=release_branch,
                release_sha=norm_head,
                pr_numbers=(pr_number,),
                changed_files=files,
                diff_summary=effective_diff_summary,
                trusted_ref=effective_trusted_ref,
                impacted_owners=impacted_owners,
                domain_scoped=not is_chief,
                base_sha=norm_base,
                slim_prompt=True,
                domain_scope_fingerprint=scope_fp,
                repo=norm_repo,
                deadline_monotonic=deadline_monotonic,
                clock_fn=clock_fn,
                pr_candidate_mode=True,
            )
            core_sha = None if is_chief else prompt_core_spec_sha256(l2, release_sha=norm_head)
            prompts[f"owner_{oid_upper}"] = {
                "owner": oid_upper,
                "is_chief_owner": is_chief,
                "orphan_fallback": is_orphan_fallback,
                "prompt": l2,
                "sha256": hashlib.sha256(l2.encode("utf-8")).hexdigest(),
                "prompt_core_spec_sha256": core_sha,
                "domain_scope_fingerprint": scope_fp,
                "domain_scoped": not is_chief,
                "trusted_ref": effective_trusted_ref,
                "bytes": len(l2.encode("utf-8")),
            }

    return {
        "opt_in": True,
        "repo": repo,
        "repo_normalized": norm_repo,
        "pr_number": pr_number,
        "base_sha": norm_base,
        "head_sha": norm_head,
        "trusted_ref": effective_trusted_ref,
        "changed_files_count": len(files),
        "impacted_owners": impacted_owners,
        "chief_owner": chief_upper,
        "orphan_paths": orphans,
        "orphan_fallback_owner": orphan_fallback_owner,
        "orphan_check_passed": (len(orphans) == 0) if strict_orphans else True,
        "prompts": prompts,
    }


def _validate_owner_dispatch(
    *,
    entry: Mapping[str, Any],
    prompt_text: str,
    head_sha: str,
    chief_owner: str,
    returncode: int,
    stdout: str,
    session_id: str | None,
) -> dict[str, Any]:
    """Read-only tri-state validation of an Owner dispatch via parse_owner_approval_tristate + 11Q (NEVER writes receipts)."""
    oid = str(entry["owner"]).strip().upper()
    is_chief = bool(entry.get("is_chief_owner")) or oid == chief_owner
    if returncode != 0:
        return {
            "validation_ok": False,
            "validation_reason": f"Owner {oid}: eval_cmd exited with status {returncode}",
            "verdict": VERDICT_UNKNOWN,
            "verdict_classification": VERDICT_CLASSIFICATION_BUG,
            "is_bug": True,
            "bug_code": "dispatch_protocol_error",
            "receipt_persisted": False,
            "receipt_status": "skipped_nonzero_exit",
        }
    if not session_id:
        return {
            "validation_ok": False,
            "validation_reason": f"Owner {oid}: missing verified_conversation_id on stderr (Fail-Closed)",
            "verdict": VERDICT_UNKNOWN,
            "verdict_classification": VERDICT_CLASSIFICATION_BUG,
            "is_bug": True,
            "bug_code": "dispatch_protocol_error",
            "receipt_persisted": False,
            "receipt_status": "skipped_missing_session_id",
        }
    parsed, reason = parse_owner_approval_tristate(
        stdout,
        expected_owner=oid,
        expected_sha=head_sha,
        expected_session_id=session_id,
        require_expected_session_id=True,
        require_eleven_questions=prompt_requires_eleven_questions(prompt_text),
        expected_approval_tag=PR_CANDIDATE_APPROVAL_TAG,
    )
    if parsed.is_bug or parsed.verdict == VERDICT_UNKNOWN:
        return {
            "validation_ok": False,
            "validation_reason": reason,
            "verdict": VERDICT_UNKNOWN,
            "verdict_classification": VERDICT_CLASSIFICATION_BUG,
            "is_bug": True,
            "bug_code": parsed.bug_code,
            "receipt_persisted": False,
            "receipt_status": "skipped_validation_failed",
        }
    out: dict[str, Any] = {
        "validation_ok": True,
        "validation_reason": reason,
        "verdict": parsed.verdict,
        "verdict_classification": parsed.verdict_classification,
        "is_bug": False,
        "bug_code": "",
        "summary": parsed.summary,
        "receipt_persisted": False,
    }
    if parsed.verdict != VERDICT_APPROVE:
        out["receipt_status"] = "skipped_non_approve"
        return out
    if is_chief:
        out["receipt_status"] = "skipped_chief_owner"
        return out
    # Authoritative receipts may only be persisted by trusted dispatchers (chatgpt_eval_dispatch / Gemini bridge).
    out["receipt_status"] = "read_only_not_persisted"
    return out


def _validate_layer1_dispatch(*, returncode: int, stdout: str) -> dict[str, Any]:
    """Fail-Closed validation of Layer 1 PR review stdout via parse_strict_final_verdict."""
    if returncode != 0:
        return {"validation_ok": False, "validation_reason": f"Layer 1: eval_cmd exited with status {returncode}", "verdict": VERDICT_UNKNOWN}
    if not (stdout or "").strip():
        return {"validation_ok": False, "validation_reason": "Layer 1: empty output (Fail-Closed)", "verdict": VERDICT_UNKNOWN}
    ok, reason = parse_strict_final_verdict(stdout)
    if ok:
        return {"validation_ok": True, "validation_reason": reason, "verdict": VERDICT_APPROVE}
    verdict = "REJECT" if "reject" in reason.lower() else VERDICT_UNKNOWN
    return {"validation_ok": False, "validation_reason": f"Layer 1: {reason}", "verdict": verdict}


def _validate_dispatch_entry(*, key: str, entry: Mapping[str, Any], prompt_text: str, head_sha: str, chief_owner: str, returncode: int, stdout: str, session_id: str | None) -> dict[str, Any]:
    if "owner" in entry:
        return _validate_owner_dispatch(entry=entry, prompt_text=prompt_text, head_sha=head_sha, chief_owner=chief_owner, returncode=returncode, stdout=stdout, session_id=session_id)
    if key == "layer1":
        return _validate_layer1_dispatch(returncode=returncode, stdout=stdout)
    return {}


def _acquire_semaphore_interruptible(
    semaphore: Any,
    *,
    stop_requested_fn: Any = None,
    deadline_monotonic: float | None = None,
    clock_fn: Callable[[], float] = time.monotonic,
) -> bool:
    while True:
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError("stop requested while waiting for dispatch slot")
        if deadline_monotonic is not None and clock_fn() >= deadline_monotonic:
            raise PreDispatchBudgetExhaustedError("cycle deadline reached while waiting for dispatch slot")
        if semaphore.acquire(timeout=0.05):
            return True


def _apply_extra_env(proc_env: dict[str, str], extra_env: Mapping[str, str | None] | None) -> None:
    if not extra_env:
        return
    for ek, ev in extra_env.items():
        if ev is None:
            proc_env.pop(str(ek), None)
        else:
            proc_env[str(ek)] = str(ev)


def dispatch_preflight_prompts(
    plan: Mapping[str, Any],
    *,
    eval_cmd: str,
    timeout_seconds: int | float = 7200,
    provider: str | None = None,
    expected_main_sha: str | None = None,
    stop_requested_fn: Any = None,
    reusable_receipts: Mapping[str, Mapping[str, Any]] | None = None,
    dispatch_semaphore: Any = None,
    submit_stagger_fn: Callable[[], None] | None = None,
    deadline_monotonic: float | None = None,
    min_dispatch_budget_seconds: float = 0.0,
    clock_fn: Callable[[], float] = time.monotonic,
    shutdown_deadline_fn: Callable[[], float | None] | None = None,
    grace_seconds: float | None = None,
    max_workers: int | None = None,
    extra_env: Mapping[str, str | None] | None = None,
) -> dict[str, dict[str, Any]]:
    """Optional live dispatch of preflight prompts via an external eval command (strictly read-only; never writes receipts)."""
    argv = shlex.split(eval_cmd)
    if not argv:
        raise ValueError("eval_cmd must be non-empty")
    if (
        timeout_seconds is not None
        and not isinstance(timeout_seconds, bool)
        and isinstance(timeout_seconds, (int, float))
        and float(timeout_seconds) > 0
    ):
        eff_timeout: int | float = int(timeout_seconds) if isinstance(timeout_seconds, int) else float(timeout_seconds)
    else:
        eff_timeout = 7200
    base_sha = str(plan.get("base_sha") or "").strip().lower()
    head_sha = str(plan.get("head_sha") or "").strip().lower()
    chief_owner = str(plan.get("chief_owner") or "A").strip().upper()
    proc_env = dict(os.environ)
    _apply_extra_env(proc_env, extra_env)
    proc_env.pop("AIMBA_EXPECTED_MAIN_SHA", None)
    effective_main_sha = (expected_main_sha or "").strip().lower() or base_sha
    if _HEX40_RE.fullmatch(effective_main_sha):
        proc_env["AIMBA_EXPECTED_MAIN_SHA"] = effective_main_sha
    proc_env["AIMBA_EVAL_PROVIDER"] = _resolve_eval_provider(provider, env=proc_env)

    prompts_map = plan.get("prompts") or {}
    prompt_keys = list(prompts_map.keys())
    results_by_key: dict[str, dict[str, Any]] = {}
    pending: list[tuple[str, Mapping[str, Any]]] = []
    for key in prompt_keys:
        entry = prompts_map[key]
        if stop_requested_fn is not None and stop_requested_fn():
            raise InterruptedError("stop requested before preflight dispatch")
        if "owner" in entry and isinstance(reusable_receipts, Mapping):
            oid = str(entry["owner"]).strip().upper()
            is_chief = bool(entry.get("is_chief_owner")) or oid == chief_owner
            reused = reusable_receipts.get(key)
            if (
                not is_chief
                and isinstance(reused, Mapping)
                and reused.get("reusable") is True
                and str(reused.get("verdict") or "").strip().upper() == "APPROVE"
                and str(reused.get("session_id") or "").strip()
            ):
                results_by_key[key] = {
                    "returncode": 0, "stdout": "", "stderr": "",
                    "verified_conversation_id": str(reused["session_id"]).strip(),
                    "receipt_persisted": True, "receipt_status": "reused",
                    "reused": True, "reused_via": str(reused.get("via") or "receipts"),
                    "validation_ok": True, "validation_reason": "reused verified APPROVE receipt",
                    "verdict": "APPROVE", "summary": "",
                }
                continue
        pending.append((key, entry))

    any_live_dispatched = threading.Event()
    local_abort = threading.Event()

    def _worker_stop_requested() -> bool:
        if local_abort.is_set():
            return True
        if stop_requested_fn is not None and stop_requested_fn():
            local_abort.set()
            return True
        return False

    def _run_one(key: str, entry: Mapping[str, Any]) -> dict[str, Any]:
        if _worker_stop_requested():
            raise InterruptedError("stop requested before preflight dispatch")
        prompt_text = str(entry["prompt"])
        acquired = False
        try:
            if dispatch_semaphore is not None:
                acquired = _acquire_semaphore_interruptible(
                    dispatch_semaphore,
                    stop_requested_fn=_worker_stop_requested,
                    deadline_monotonic=deadline_monotonic,
                    clock_fn=clock_fn,
                )
            if submit_stagger_fn is not None:
                submit_stagger_fn()
            if _worker_stop_requested():
                raise InterruptedError("stop requested before preflight dispatch")
            attempt_timeout: int | float = eff_timeout
            if deadline_monotonic is not None:
                remaining = deadline_monotonic - clock_fn()
                if remaining <= max(0.0, float(min_dispatch_budget_seconds)):
                    raise PreDispatchBudgetExhaustedError(
                        f"cycle deadline budget exhausted before preflight dispatch ({remaining:.1f}s remaining)"
                    )
                attempt_timeout = min(float(eff_timeout), remaining)
            any_live_dispatched.set()
            if stop_requested_fn is not None:
                try:
                    from scripts.ci._release_train_turbo_helpers import run_interruptible_subprocess
                except ImportError:
                    from _release_train_turbo_helpers import run_interruptible_subprocess  # type: ignore[no-redef]
                run_kw: dict[str, Any] = {
                    "input_text": prompt_text, "timeout_seconds": attempt_timeout,
                    "env": proc_env, "stop_requested_fn": _worker_stop_requested,
                }
                if shutdown_deadline_fn is not None:
                    run_kw["shutdown_deadline_fn"] = shutdown_deadline_fn
                if grace_seconds is not None:
                    run_kw["grace_seconds"] = grace_seconds
                proc = run_interruptible_subprocess(argv, **run_kw)
            else:
                proc = subprocess.run(argv, input=prompt_text, capture_output=True, text=True, timeout=attempt_timeout, check=False, env=proc_env)
        except PreDispatchBudgetExhaustedError as exc:
            local_abort.set()
            if any_live_dispatched.is_set():
                raise TimeoutError(str(exc)) from exc
            raise
        except BaseException:
            local_abort.set()
            raise
        finally:
            if acquired:
                dispatch_semaphore.release()
        m_sid = _DISPATCH_SESSION_RE.search(proc.stderr or "")
        sid = m_sid.group(1) if m_sid else None
        result: dict[str, Any] = {
            "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr[:2000],
            "verified_conversation_id": sid, "receipt_persisted": False,
        }
        result.update(_validate_dispatch_entry(key=key, entry=entry, prompt_text=prompt_text, head_sha=head_sha, chief_owner=chief_owner, returncode=proc.returncode, stdout=proc.stdout, session_id=sid))
        return result

    effective_workers = resolve_preflight_max_workers(max_workers, env=proc_env)
    if len(pending) > 1 and effective_workers > 1:
        workers = min(effective_workers, len(pending))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            fut_to_key = {pool.submit(_run_one, key, entry): key for key, entry in pending}
            first_err: BaseException | None = None
            all_futs = tuple(fut_to_key)
            try:
                for fut in as_completed(fut_to_key):
                    if fut.cancelled():
                        continue
                    try:
                        results_by_key[fut_to_key[fut]] = fut.result()
                    except BaseException as exc:
                        local_abort.set()
                        if first_err is None or (
                            isinstance(first_err, InterruptedError)
                            and not isinstance(exc, InterruptedError)
                            and not (stop_requested_fn is not None and stop_requested_fn())
                        ):
                            first_err = exc
                        for f in all_futs:
                            if f is not fut:
                                f.cancel()
            except BaseException:
                local_abort.set()
                for f in all_futs:
                    f.cancel()
                raise
        if first_err is not None:
            if isinstance(first_err, PreDispatchBudgetExhaustedError) and any_live_dispatched.is_set():
                raise TimeoutError(str(first_err)) from first_err
            raise first_err
    else:
        for key, entry in pending:
            results_by_key[key] = _run_one(key, entry)

    return {k: results_by_key[k] for k in prompt_keys if k in results_by_key}


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Opt-in self-service PR preflight CLI (reuses exact release-train prompt builders & receipts)."
    )
    parser.add_argument("--repo", default="oahcom/AiMemoryBrainArchitecture")
    parser.add_argument("--repo-root", default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument("--pr", type=int, required=True, help="PR number")
    parser.add_argument("--base", required=True, help="Base commit SHA")
    parser.add_argument("--head", required=True, help="Head commit SHA")
    parser.add_argument(
        "--expected-main-sha",
        default=None,
        help="Expected 40-char hex main HEAD SHA for AIMBA_EXPECTED_MAIN_SHA (distinct from --base when base is release/*)",
    )
    parser.add_argument("--title", default="", help="Optional PR title")
    parser.add_argument("--changed-file", action="append", default=[], help="Explicit changed file (repeatable)")
    parser.add_argument("--layer", choices=("1", "2", "both"), default="both")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG_PATH))
    parser.add_argument("--trusted-ref", default=None, help="Trusted Git ref for baseline prompts (default: --base)")
    parser.add_argument("--strict-orphans", action="store_true", help="Fail closed on unmapped paths instead of safe fallback to Chief Owner A")
    parser.add_argument("--allow-orphan-paths", action="store_true", help="Deprecated no-op (safe fallback to Chief Owner A is now the default)")
    parser.add_argument("--dispatch", action="store_true", help="Dispatch prompts via --eval-cmd")
    parser.add_argument("--eval-cmd", default="", help="Stateless command reading prompt on stdin")
    parser.add_argument(
        "--provider", choices=VALID_EVAL_PROVIDERS, default=None,
        help="Eval provider injected as AIMBA_EVAL_PROVIDER on --dispatch (default: inherit AIMBA_EVAL_PROVIDER if set, else gemini_with_chatgpt_fallback)",
    )
    parser.add_argument(
        "--session-db", default=_resolve_default_session_db(),
        help="Read-only path to so-mcp SQLite DB for checking reusable Stage 1 Owner receipts (never written)",
    )
    parser.add_argument("--max-workers", type=int, default=None, help="Max concurrent preflight dispatch workers (default: AIMBA_PREFLIGHT_MAX_WORKERS or 4, cap 16)")
    parser.add_argument("--include-prompts", action="store_true", help="Include full prompt text in JSON output")
    parser.add_argument("--stamp-release-gate", action="store_true", help="Stamp PR -> release owner-gate receipt comment (requires --dispatch and --layer both)")
    parser.add_argument("--attempt-state-file", default=None, help="Path to owner-gate attempt state JSON (for --stamp-release-gate)")
    parser.add_argument("--post-comment-cmd", default="", help="Optional command reading receipt comment body on stdin (for --stamp-release-gate)")
    args = parser.parse_args(argv)
    if args.strict_orphans and args.allow_orphan_paths:
        print("ERROR: --strict-orphans and --allow-orphan-paths are mutually exclusive", file=sys.stderr)
        return 2
    if args.stamp_release_gate and (not args.dispatch or args.layer != "both"):
        print("ERROR: --stamp-release-gate requires --dispatch and --layer both", file=sys.stderr)
        return 2

    repo_root = Path(args.repo_root).resolve()
    try:
        resolved_provider = _resolve_eval_provider(args.provider)
        expected_main_sha = _validate_expected_main_sha(args.expected_main_sha)
        if args.trusted_ref is not None:
            _validate_ref_syntax(args.trusted_ref, label="--trusted-ref")
        if args.changed_file:
            base_sha = _validate_and_resolve_commit_ref(repo_root, args.base, label="--base", allow_raw_hex40=True)
            head_sha = _validate_and_resolve_commit_ref(repo_root, args.head, label="--head", allow_raw_hex40=True)
            changed_files = list(args.changed_file)
            diff_summary = ""
        else:
            base_sha = _validate_and_resolve_commit_ref(repo_root, args.base, label="--base", allow_fetch=True, pr_number=args.pr)
            head_sha = _validate_and_resolve_commit_ref(repo_root, args.head, label="--head", allow_fetch=True, pr_number=args.pr)
            changed_files = _git_changed_files(repo_root, base_sha, head_sha, resolved=True)
            diff_summary = _git_diff_stat(repo_root, base_sha, head_sha, resolved=True)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if args.stamp_release_gate and base_sha == head_sha:
        print("ERROR: --stamp-release-gate rejected: --base and --head must not be identical", file=sys.stderr)
        return 2
    cfg = load_release_owners(Path(args.config))

    plan = build_preflight_plan(
        repo=args.repo,
        repo_root=repo_root,
        pr_number=args.pr,
        base_sha=base_sha,
        head_sha=head_sha,
        changed_files=changed_files,
        pr_title=args.title,
        diff_summary=diff_summary,
        layer=args.layer,
        config=cfg,
        strict_orphans=bool(args.strict_orphans),
        trusted_ref=args.trusted_ref,
    )
    plan["eval_provider"] = resolved_provider
    plan["reusable_receipts"] = check_reusable_owner_receipts(plan, session_db=args.session_db)

    dispatch_ok = True
    if args.dispatch and not args.eval_cmd.strip():
        print("ERROR: --eval-cmd is required with --dispatch", file=sys.stderr)
        return 2
    if args.stamp_release_gate:
        from scripts.ci._pr_preflight_stamp import run_stamped_preflight_dispatch
        diff_fp = compute_pr_diff_fingerprint(repo_root, base_sha, head_sha) if _has_local_git_repo(repo_root) else None
        try:
            stamp_res, disp_res = run_stamped_preflight_dispatch(
                repo=args.repo, pr_number=args.pr, base_sha=base_sha, head_sha=head_sha, layer=args.layer,
                dispatched=bool(args.dispatch), orphan_check_passed=bool(plan["orphan_check_passed"]),
                dispatch_fn=lambda: dispatch_preflight_prompts(plan, eval_cmd=args.eval_cmd, provider=resolved_provider, expected_main_sha=expected_main_sha, reusable_receipts=plan["reusable_receipts"], max_workers=args.max_workers),
                attempt_state_path=Path(args.attempt_state_file) if args.attempt_state_file else None,
                post_comment_cmd=args.post_comment_cmd, diff_fingerprint=diff_fp,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1
        plan["release_gate_stamp"] = stamp_res
        if disp_res is not None:
            plan["dispatch_results"] = disp_res
            dispatch_ok = _dispatch_succeeded(disp_res)
    elif args.dispatch:
        plan["dispatch_results"] = dispatch_preflight_prompts(
            plan,
            eval_cmd=args.eval_cmd,
            provider=resolved_provider,
            expected_main_sha=expected_main_sha,
            reusable_receipts=plan["reusable_receipts"],
            max_workers=args.max_workers,
        )
        dispatch_ok = _dispatch_succeeded(plan["dispatch_results"])

    if not args.include_prompts:
        for entry in plan["prompts"].values():
            entry.pop("prompt", None)

    print(json.dumps(plan, ensure_ascii=False, indent=2))
    from scripts.ci._pr_preflight_stamp import preflight_gate_passed
    return 0 if preflight_gate_passed(plan, stamp_release_gate=bool(args.stamp_release_gate), dispatch_ok=dispatch_ok) else 1


if __name__ == "__main__":
    raise SystemExit(main())

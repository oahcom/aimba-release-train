"""Shared Fail-Closed integrated PR ejection and conflict replay escalation guard."""
from __future__ import annotations

import hashlib
import inspect
import json
import os
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple, Union

NEEDS_OWNER_TRIAGE_LABEL = "needs-owner-triage"
INTEGRATED_CONFLICT_ESCALATION_THRESHOLD = 2
_MIN_CONFLICT_ESCALATION_THRESHOLD = 1
_MAX_CONFLICT_ESCALATION_THRESHOLD = 20
_DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME = "integrated_conflict_replay_state.json"
_DEFAULT_PERSISTENT_STATE_DIR = "/var/lib/aimba-release-train"


def _resolve_integrated_conflict_escalation_threshold() -> int:
    raw = (os.environ.get("AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD") or "").strip()
    if not raw:
        return INTEGRATED_CONFLICT_ESCALATION_THRESHOLD
    try:
        val = int(raw)
    except ValueError as exc:
        raise ValueError(
            f"Invalid AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD={raw!r}: must be an integer in "
            f"[{_MIN_CONFLICT_ESCALATION_THRESHOLD}, {_MAX_CONFLICT_ESCALATION_THRESHOLD}]"
        ) from exc
    if val < _MIN_CONFLICT_ESCALATION_THRESHOLD or val > _MAX_CONFLICT_ESCALATION_THRESHOLD:
        raise ValueError(
            f"Out-of-bounds AIMBA_INTEGRATED_CONFLICT_ESCALATION_THRESHOLD={val}: must be in "
            f"[{_MIN_CONFLICT_ESCALATION_THRESHOLD}, {_MAX_CONFLICT_ESCALATION_THRESHOLD}]"
        )
    return val


def _invoke_integrated_eject(eject_fn: Callable[..., Any], pr_number: int, reason_text: str) -> None:
    try:
        eject_fn(pr_number, reason_text, is_integrated=True)
    except TypeError:
        eject_fn(pr_number, reason_text)


def invoke_eject_replay_failures(
    eject_replay_failures_fn: Callable[..., Any],
    gh: Any,
    replay_ejections: Any,
    today_branch: str,
    *,
    main_sha: str = "",
    lock_file: Optional[Union[str, Path]] = None,
) -> None:
    kwargs: Dict[str, Any] = {}
    try:
        sig = inspect.signature(eject_replay_failures_fn)
        has_var_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if has_var_kw or "main_sha" in sig.parameters:
            kwargs["main_sha"] = main_sha
        if lock_file is not None and (has_var_kw or "lock_file" in sig.parameters):
            kwargs["lock_file"] = lock_file
    except (TypeError, ValueError):
        pass
    eject_replay_failures_fn(gh, replay_ejections, today_branch, **kwargs)


def _conflict_detail_fingerprint(raw_reason: Any) -> str:
    normalized = " ".join(str(raw_reason or "").strip().split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]


def _default_conflict_state_path(
    conflict_state_path: Optional[Path] = None,
    *,
    lock_file: Optional[Union[str, Path]] = None,
) -> Path:
    if conflict_state_path is not None:
        return Path(conflict_state_path)
    state_dir = (
        (os.environ.get("AIMBA_RELEASE_TRAIN_STATE_DIR") or "").strip()
        or (os.environ.get("AIMBA_STATE_DIR") or "").strip()
    )
    if state_dir:
        return Path(state_dir) / _DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME
    if lock_file is not None and str(lock_file).strip():
        return Path(str(lock_file).strip()).parent / _DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME
    return Path(_DEFAULT_PERSISTENT_STATE_DIR) / _DEFAULT_INTEGRATED_CONFLICT_STATE_FILENAME


def _load_conflict_state(state_path: Path) -> Dict[str, Any]:
    try:
        if state_path.exists():
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                return loaded
    except Exception as exc:
        print(f"WARNING: failed to read integrated conflict state {state_path}: {type(exc).__name__}: {exc}", file=sys.stderr)
    return {}


def _write_conflict_state_atomic(state_path: Path, data: Dict[str, Any]) -> None:
    state_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".conflict_replay_", suffix=".tmp", dir=str(state_path.parent))
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, state_path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _record_integrated_conflict_hit(
    state_path: Path,
    *,
    pr_number: int,
    main_sha: str,
    fingerprint: str,
    threshold: Optional[int] = None,
) -> Tuple[int, bool, bool]:
    """Atomically increment consecutive conflict count for (pr_number, main_sha, fingerprint).

    Returns (new_count, need_label, need_comment). Any change in main_sha or fingerprint resets prior state.
    """
    eff_threshold = _resolve_integrated_conflict_escalation_threshold() if threshold is None else int(threshold)
    if eff_threshold < _MIN_CONFLICT_ESCALATION_THRESHOLD or eff_threshold > _MAX_CONFLICT_ESCALATION_THRESHOLD:
        raise ValueError(
            f"Out-of-bounds conflict escalation threshold={eff_threshold}: must be in "
            f"[{_MIN_CONFLICT_ESCALATION_THRESHOLD}, {_MAX_CONFLICT_ESCALATION_THRESHOLD}]"
        )
    data = _load_conflict_state(state_path)

    pr_key = str(pr_number)
    prev = data.get(pr_key)
    if (
        isinstance(prev, dict)
        and str(prev.get("main_sha") or "") == main_sha
        and str(prev.get("fingerprint") or "") == fingerprint
    ):
        count = max(0, int(prev.get("count") or 0)) + 1
        label_applied = bool(prev.get("label_applied"))
        comment_posted = bool(prev.get("comment_posted"))
    else:
        count = 1
        label_applied = False
        comment_posted = False

    should_escalate = count >= eff_threshold
    need_label = should_escalate and not label_applied
    need_comment = should_escalate and not comment_posted
    data[pr_key] = {
        "main_sha": main_sha,
        "fingerprint": fingerprint,
        "count": count,
        "label_applied": label_applied,
        "comment_posted": comment_posted,
        "escalated": label_applied and comment_posted,
    }
    _write_conflict_state_atomic(state_path, data)
    return count, need_label, need_comment


def _mark_integrated_conflict_escalation(
    state_path: Path,
    *,
    pr_number: int,
    main_sha: str,
    fingerprint: str,
    label_applied: Optional[bool] = None,
    comment_posted: Optional[bool] = None,
) -> None:
    """Persist per-action escalation completion flags only after GitHub API calls succeed."""
    data = _load_conflict_state(state_path)
    pr_key = str(pr_number)
    entry = data.get(pr_key)
    if (
        not isinstance(entry, dict)
        or str(entry.get("main_sha") or "") != main_sha
        or str(entry.get("fingerprint") or "") != fingerprint
    ):
        return
    if label_applied is True:
        entry["label_applied"] = True
    if comment_posted is True:
        entry["comment_posted"] = True
    entry["escalated"] = bool(entry.get("label_applied")) and bool(entry.get("comment_posted"))
    _write_conflict_state_atomic(state_path, data)


def _escalate_repeated_integrated_conflict(
    gh: Any,
    *,
    pr_number: int,
    today_branch: str,
    main_sha: str,
    fingerprint: str,
    count: int,
    need_label: bool,
    need_comment: bool,
    reason: str,
) -> Tuple[bool, bool]:
    label_succeeded = False
    comment_succeeded = False
    if need_label:
        add_label_fn = getattr(gh, "add_pr_label", None) or getattr(gh, "add_label", None)
        if callable(add_label_fn):
            try:
                add_label_fn(pr_number, NEEDS_OWNER_TRIAGE_LABEL)
                label_succeeded = True
            except Exception as label_exc:
                print(
                    f"WARNING: failed to add {NEEDS_OWNER_TRIAGE_LABEL} to integrated PR #{pr_number}: "
                    f"{type(label_exc).__name__}: {label_exc}",
                    file=sys.stderr,
                )
        else:
            print(
                f"WARNING: gh client lacks add_pr_label/add_label; cannot add {NEEDS_OWNER_TRIAGE_LABEL} "
                f"to integrated PR #{pr_number} (count={count}, main_sha={main_sha}, fp={fingerprint})",
                file=sys.stderr,
            )

    if need_comment:
        comment_fn = getattr(gh, "comment_pr", None)
        if callable(comment_fn):
            try:
                if label_succeeded or not need_label:
                    label_clause = f"Added `{NEEDS_OWNER_TRIAGE_LABEL}`"
                else:
                    label_clause = (
                        f"Attempted to add `{NEEDS_OWNER_TRIAGE_LABEL}` "
                        "(label application failed and will be retried)"
                    )
                comment_fn(
                    pr_number,
                    (
                        f"**[Release Train Conflict Escalation]** Integrated PR #{pr_number} hit consecutive "
                        f"`merge_back_conflict_with_release_branch` {count} times against `main@{main_sha or 'unknown'}` "
                        f"(branch `{today_branch}`, fingerprint `{fingerprint}`). {label_clause} "
                        f"to break infinite replay loop until resolved.\n\nReason: {reason}"
                    ),
                )
                comment_succeeded = True
            except Exception as comment_exc:
                print(
                    f"WARNING: failed to post triage comment for integrated PR #{pr_number}: "
                    f"{type(comment_exc).__name__}: {comment_exc}",
                    file=sys.stderr,
                )
    return label_succeeded, comment_succeeded


def _eject_integrated_pr(
    gh: Any,
    pr_number: int,
    today_branch: str,
    raw_reason: Any,
    reason: str,
    stage: str = "",
    *,
    main_sha: str = "",
    conflict_state_path: Optional[Path] = None,
    lock_file: Optional[Union[str, Path]] = None,
    eject_message: Optional[str] = None,
    escalation_threshold: Optional[int] = None,
) -> None:
    if stage == "owner_reject_cascade":
        print(f"WARNING: deferring integrated PR #{pr_number} without release-ejected label ({reason})", file=sys.stderr)
        return
    if "merge_back_conflict_with_release_branch" in str(raw_reason or ""):
        threshold = (
            _resolve_integrated_conflict_escalation_threshold()
            if escalation_threshold is None
            else int(escalation_threshold)
        )
        fp = _conflict_detail_fingerprint(raw_reason)
        state_file = _default_conflict_state_path(conflict_state_path, lock_file=lock_file)
        try:
            count, need_label, need_comment = _record_integrated_conflict_hit(
                state_file, pr_number=pr_number, main_sha=str(main_sha or ""), fingerprint=fp,
                threshold=threshold,
            )
        except Exception as state_exc:
            print(
                f"WARNING: failed to persist conflict replay count for PR #{pr_number}: "
                f"{type(state_exc).__name__}: {state_exc}; deferring without label",
                file=sys.stderr,
            )
            return
        if count < threshold:
            print(
                f"WARNING: deferring integrated PR #{pr_number} without release-ejected label "
                f"(conflict_count={count}/{threshold}, main_sha={main_sha}, fp={fp}; {reason})",
                file=sys.stderr,
            )
            return
        if need_label or need_comment:
            label_ok, comment_ok = _escalate_repeated_integrated_conflict(
                gh,
                pr_number=pr_number,
                today_branch=today_branch,
                main_sha=str(main_sha or ""),
                fingerprint=fp,
                count=count,
                need_label=need_label,
                need_comment=need_comment,
                reason=reason,
            )
            if label_ok or comment_ok:
                try:
                    _mark_integrated_conflict_escalation(
                        state_file,
                        pr_number=pr_number,
                        main_sha=str(main_sha or ""),
                        fingerprint=fp,
                        label_applied=(True if label_ok else None),
                        comment_posted=(True if comment_ok else None),
                    )
                except Exception as ack_exc:
                    print(
                        f"WARNING: failed to persist escalation ack for PR #{pr_number}: "
                        f"{type(ack_exc).__name__}: {ack_exc}",
                        file=sys.stderr,
                    )
        return
    eject_fn = getattr(gh, "eject_pr", None)
    if not callable(eject_fn):
        return
    msg = eject_message if eject_message is not None else f"Failed promotion batch on {today_branch} ({reason})"
    try:
        _invoke_integrated_eject(eject_fn, pr_number, msg)
    except Exception as eject_exc:
        print(f"WARNING: failed to eject integrated PR #{pr_number}: {type(eject_exc).__name__}: {eject_exc}", file=sys.stderr)

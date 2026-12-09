#!/usr/bin/env python3
"""Public release-train status and read-only PR boarding preflight."""
from __future__ import annotations

import argparse
import datetime as dt
import errno
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

try:
    from .gh_transient_retry import is_not_found_error, run_with_transient_retry
except ImportError:
    _ci_dir = str(Path(__file__).resolve().parent)
    if _ci_dir not in sys.path:
        sys.path.insert(0, _ci_dir)
    from gh_transient_retry import is_not_found_error, run_with_transient_retry

DEFAULT_STATUS_FILE = "/var/lib/aimba-release-train/status.json"
MAX_LOCK_HOLD_SECONDS = 5400


def status_path_for_lock(lock_file: str) -> Path:
    return Path(lock_file).parent / "status.json"


def tx_checkpoint_path_for_lock(lock_file: str) -> Path:
    lock_path = Path(lock_file)
    return lock_path.with_suffix(lock_path.suffix + ".tx.json")


def _safe_error(value: str) -> str:
    text = str(value or "")

    if re.search(
        r"(?i)\b(?:prompt|system_prompt|developer_prompt|environment|env|"
        r"environment_variables|env_vars)\s*[:=]",
        text,
    ):
        return "[REDACTED]"

    text = re.sub(
        r"gh[pousr]_[A-Za-z0-9_]{12,}|github_pat_[A-Za-z0-9_]+|Bearer\s+\S+",
        "[REDACTED]",
        text,
        flags=re.IGNORECASE,
    )
    text = re.sub(
        r"(?i)\b(?:GH_TOKEN|GITHUB_TOKEN|AIMBA_[A-Z0-9_]+)\s*[=:]\s*\S+",
        "[REDACTED]",
        text,
    )
    text = re.sub(r"(?i)\btoken\s*[=:]\s*\S+", "[REDACTED]", text)

    return text[:500]


def _int_list(values: Sequence[Any]) -> List[int]:
    result = []
    for value in values or ():
        try:
            result.append(int(value))
        except (TypeError, ValueError):
            continue
    return result


def write_train_status(
    status_path: Any,
    *,
    state: str,
    phase: str,
    today_branch: str,
    next_branch: str,
    target_sha: str = "",
    accepted_prs: Sequence[Any] = (),
    ejected_prs: Sequence[Any] = (),
    error: str = "",
    started_at: str = "",
    pid: Optional[int] = None,
) -> bool:
    path = Path(status_path)
    now = dt.datetime.now(dt.timezone.utc).isoformat()

    ejected = []
    for item in ejected_prs or ():
        if isinstance(item, dict):
            try:
                ejected.append({
                    "number": int(item["number"]),
                    "reason": _safe_error(item.get("reason") or "")[:200],
                })
            except (KeyError, TypeError, ValueError):
                continue
        else:
            try:
                ejected.append(int(item))
            except (TypeError, ValueError):
                continue

    payload = {
        "schema_version": 1,
        "state": str(state),
        "phase": str(phase),
        "today_branch": str(today_branch),
        "next_branch": str(next_branch),
        "target_sha": str(target_sha),
        "accepted_prs": _int_list(accepted_prs),
        "ejected_prs": ejected,
        "error": _safe_error(error),
        "started_at": str(started_at),
        "updated_at": now,
        "pid": int(pid if pid is not None else os.getpid()),
    }

    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(
            prefix=".release-status-", dir=str(path.parent)
        )
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
        return True
    except Exception:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass
        return False


def read_train_status(status_path: Any) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(Path(status_path).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


class _TrainStatusScope:
    def __init__(
        self,
        lock_file: str,
        dry_run: bool,
        status_file: Optional[str] = None,
    ):
        self.path = (
            Path(status_file)
            if status_file
            else status_path_for_lock(lock_file)
        )
        self.dry_run = dry_run
        self.running = False
        self.finished = False
        self.today = ""
        self.next = ""
        self.started = ""
        self.final: Dict[str, Any] = {}

    def mark_running(
        self,
        today_branch: str,
        next_branch: str,
        phase: str = "started",
    ) -> None:
        if self.dry_run:
            return

        self.today = today_branch
        self.next = next_branch
        self.started = dt.datetime.now(dt.timezone.utc).isoformat()
        self.running = True

        write_train_status(
            self.path,
            state="running",
            phase=phase,
            today_branch=self.today,
            next_branch=self.next,
            started_at=self.started,
        )

    def mark_finished(
        self,
        *,
        state: str,
        phase: str,
        target_sha: str = "",
        accepted_prs: Sequence[Any] = (),
        ejected_prs: Sequence[Any] = (),
        error: str = "",
    ) -> None:
        if self.dry_run or not self.running:
            return

        self.final = {
            "state": state,
            "phase": phase,
            "target_sha": target_sha,
            "accepted_prs": accepted_prs,
            "ejected_prs": ejected_prs,
            "error": error,
        }
        self.finished = True

    def __enter__(self) -> "_TrainStatusScope":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        if self.dry_run or not self.running:
            return False

        if exc is not None:
            final = {
                "state": "failed",
                "phase": "failed",
                "error": str(exc),
            }
        elif self.finished:
            final = self.final
        else:
            return False

        try:
            write_train_status(
                self.path,
                today_branch=self.today,
                next_branch=self.next,
                started_at=self.started,
                **final,
            )
        except Exception:
            pass

        return False


def train_status_scope(
    lock_file: str,
    *,
    dry_run: bool = False,
    status_file: Optional[str] = None,
) -> _TrainStatusScope:
    return _TrainStatusScope(lock_file, dry_run, status_file=status_file)


from release_train_boarding import (
    _comments,
    _labels,
    classify_train_state,
    evaluate_pr_boarding,
)


def _gh_api(path: str, *, paginate: bool = False) -> Any:
    command = ["gh", "api"]
    if paginate:
        command.extend(["--paginate", "--slurp"])
    command.append(path)

    def _run_once() -> Any:
        proc = subprocess.run(
            command,
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode:
            raise RuntimeError(
                f"gh api failed ({proc.returncode}): {_safe_error(proc.stderr)}"
            )
        return json.loads(proc.stdout)

    return run_with_transient_retry(_run_once, sleep_fn=time.sleep)


def _gh_optional(path: str) -> Optional[Any]:
    try:
        return _gh_api(path)
    except Exception as exc:
        if is_not_found_error(str(exc)):
            return None
        raise


def _resolve_local_train_status(lock_file: str, status_file: Optional[str]) -> tuple[Path, Optional[Dict[str, Any]]]:
    local_path = Path(status_file) if status_file else status_path_for_lock(lock_file)
    local = read_train_status(local_path)
    default_path = Path(DEFAULT_STATUS_FILE)
    if local is None and not status_file and local_path != default_path:
        fallback = read_train_status(default_path)
        if fallback is not None:
            return default_path, fallback
    return local_path, local


def _fetch_preflight_pr_data(repo: str, pr_number: int) -> Dict[str, Any]:
    pr = _gh_api(f"repos/{repo}/pulls/{int(pr_number)}")
    comments = _gh_api(f"repos/{repo}/issues/{int(pr_number)}/comments?per_page=100", paginate=True)
    sha = str(pr.get("head", {}).get("sha") or "")
    checks = _gh_api(f"repos/{repo}/commits/{sha}/check-runs?per_page=100", paginate=True)

    flattened_comments: List[Any] = []
    for page in (comments if isinstance(comments, list) else []):
        flattened_comments.extend(page if isinstance(page, list) else [page])

    merged_check_runs: List[Any] = []
    for page in (checks if isinstance(checks, list) else [checks]):
        runs = page.get("check_runs") if isinstance(page, dict) else None
        if isinstance(runs, list):
            merged_check_runs.extend(runs)

    return {
        "number": pr.get("number"),
        "head_sha": sha,
        "base_branch": pr.get("base", {}).get("ref"),
        "state": pr.get("state"),
        "is_draft": pr.get("draft"),
        "labels": pr.get("labels") or [],
        "comments": flattened_comments,
        "check_runs": merged_check_runs,
    }


def run_preflight(
    repo: str,
    *,
    pr_number: Optional[int] = None,
    lock_file: str = "/var/lib/aimba-release-train/release-train.lock",
    status_file: Optional[str] = None,
    now: Optional[dt.datetime] = None,
) -> Dict[str, Any]:
    import release_train as rt

    today, nxt = rt.daily_release_branches(now)
    tag = rt.daily_release_tag(now)
    local_path, local = _resolve_local_train_status(lock_file, status_file)
    tx_path = tx_checkpoint_path_for_lock(lock_file)
    try:
        os.stat(tx_path)
    except FileNotFoundError:
        recovery_pending = False
    except OSError:
        recovery_pending = True
    else:
        recovery_pending = True
    tag_ref = _gh_optional(f"repos/{repo}/git/ref/tags/{tag}")
    protection = _gh_optional(f"repos/{repo}/branches/{urllib.parse.quote(today, safe='')}/protection")
    if protection is not None:
        today_exists = True
    else:
        today_ref = _gh_optional(f"repos/{repo}/git/ref/heads/{urllib.parse.quote(today, safe='/')}")
        today_exists = today_ref is not None
    refs = _gh_api(f"repos/{repo}/git/matching-refs/heads/release-staging/")

    expected_staging_refs = {
        f"refs/heads/{today.replace('release/', 'release-staging/', 1)}",
        f"refs/heads/{nxt.replace('release/', 'release-staging/', 1)}",
    }
    staging_active = any(
        isinstance(ref, dict) and ref.get("ref") in expected_staging_refs
        for ref in (refs or [])
    )

    # GitHub returns lock_branch as {"enabled": bool} (or bool in tests).
    # Missing or unreadable protection on an existing branch MUST fail closed.
    today_protected = False
    locked: Optional[bool] = None
    if isinstance(protection, dict):
        lb = protection.get("lock_branch")
        if isinstance(lb, dict) and isinstance(lb.get("enabled"), bool):
            today_protected = True
            locked = lb["enabled"]
        elif isinstance(lb, bool):
            today_protected = True
            locked = lb

    train = classify_train_state(
        today_branch=today,
        next_branch=nxt,
        promoted_today=tag_ref is not None,
        today_branch_locked=locked,
        staging_branch_active=staging_active,
        local_status=local,
        now=now,
        today_branch_exists=today_exists,
        today_branch_protected=today_protected,
        recovery_pending=recovery_pending,
    )
    result: Dict[str, Any] = {
        "repo": repo, "tag": tag, **train, "status_file": str(local_path), "local_status": local,
    }
    if pr_number is not None:
        result["boarding"] = evaluate_pr_boarding(
            _fetch_preflight_pr_data(repo, pr_number),
            train_state=train, required_checks=rt.load_required_checks(), repo=repo,
        )
        result["eligible"] = result["boarding"]["eligible"]
    return result


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only release train status/preflight"
    )
    parser.add_argument(
        "--repo",
        default="oahcom/AiMemoryBrainArchitecture",
    )
    parser.add_argument("--pr", type=int, default=None)
    parser.add_argument(
        "--lock-file",
        default="/var/lib/aimba-release-train/release-train.lock",
    )
    parser.add_argument("--status-file", default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        result = run_preflight(
            args.repo,
            pr_number=args.pr,
            lock_file=args.lock_file,
            status_file=args.status_file,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return int(
            args.pr is not None and not result.get("eligible", False)
        )
    except Exception as exc:
        print(json.dumps(
            {"error": _safe_error(str(exc))},
            ensure_ascii=False,
            indent=2,
        ))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())

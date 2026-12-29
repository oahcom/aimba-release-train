"""GitHub CLI wrapper and required-checks polling for the daily release train."""
from __future__ import annotations

import base64
import contextlib
from contextvars import ContextVar
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

import gh_transient_retry as _gh_transient_retry_mod

from gh_transient_retry import (
    enrich_pr_via_rest,
    enrich_pr_with_rest_fallback,
    is_not_found_error,
    is_transient_error,
    run_git_clone_with_retry,
    run_with_transient_retry,
)
_DEFAULT_RUN_WITH_TRANSIENT_RETRY = run_with_transient_retry
from release_train_common import PR_METADATA_JSON_FIELDS, validate_git_branch_name
from release_train_check_runs import fetch_check_runs, wait_for_required_checks_loop
from release_train_integration import build_integration_protection_payload
from _release_train_github_helpers import (
    batch_fetch_tail_pr_comments, batch_fetch_tail_pr_light_meta,
    build_candidate_prs, build_enrichment_plan, cleanup_relock_scope, collect_ready_pr_metadata, relock_after_brief_unlock,
)
from release_train_issue_close import _extract_enrichment_issue_fields
from release_train_selection import (
    BLOCKING_LABELS, CandidatePR, EJECTED_LABEL, READY_LABEL,
    REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID, evaluate_checks,
)
try:
    from scripts.ci.release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from release_train_signal_guard import get_active_signal_guard, run_cancellable_subprocess  # type: ignore[no-redef]

_ORIG_SUBPROCESS_RUN = subprocess.run
_CLEANUP_RELOCK_ACTIVE: ContextVar[bool] = ContextVar("_CLEANUP_RELOCK_ACTIVE", default=False)

_AUTH_DEDUP_KEYS = frozenset({"http.https://github.com/.extraheader", "credential.helper"})


def build_github_git_env(
    base_env: Optional[Dict[str, str]] = None,
    *,
    token: Optional[str] = None,
) -> Dict[str, str]:
    """Build git env with deduplicated in-memory GitHub HTTPS extraheader auth."""
    env = dict(os.environ if base_env is None else base_env)
    env["GIT_TERMINAL_PROMPT"] = "0"
    existing: List[Tuple[str, str]] = []
    try:
        raw_count = int((env.get("GIT_CONFIG_COUNT") or "0").strip() or "0")
    except ValueError:
        raw_count = 0
    for idx in range(max(0, raw_count)):
        k = env.pop(f"GIT_CONFIG_KEY_{idx}", None)
        v = env.pop(f"GIT_CONFIG_VALUE_{idx}", None)
        if k is not None and v is not None and k.strip().lower() not in _AUTH_DEDUP_KEYS:
            existing.append((k, v))
    tok = (token if token is not None else (env.get("GH_TOKEN") or env.get("GITHUB_TOKEN") or "")).strip()
    cfg_items: List[Tuple[str, str]] = [
        *existing,
        ("http.version", "HTTP/1.1"),
        ("http.lowSpeedLimit", "1000"),
        ("http.lowSpeedTime", "30"),
    ]
    if tok:
        b64 = base64.b64encode(f"x-access-token:{tok}".encode("utf-8")).decode("ascii")
        cfg_items.extend([
            ("credential.helper", ""),
            ("http.https://github.com/.extraheader", f"AUTHORIZATION: basic {b64}"),
        ])
    env["GIT_CONFIG_COUNT"] = str(len(cfg_items))
    for idx, (k, v) in enumerate(cfg_items):
        env[f"GIT_CONFIG_KEY_{idx}"] = k
        env[f"GIT_CONFIG_VALUE_{idx}"] = v
    return env


class GitHubCLI:
    def __init__(self, repo: str, dry_run: bool = False) -> None:
        self.repo = repo
        self.dry_run = dry_run

    def _run(self, args: Sequence[str], *, input_text: Optional[str] = None, cwd: Optional[str] = None, env: Optional[Dict[str, str]] = None, timeout: Optional[int] = 120, allow_during_cleanup: bool = False) -> str:
        guard = get_active_signal_guard()
        if guard is not None and subprocess.run is _ORIG_SUBPROCESS_RUN:
            proc = run_cancellable_subprocess(list(args), cwd=cwd, env=env, input_text=input_text, timeout=timeout, guard=guard, allow_during_cleanup=allow_during_cleanup)
        else:
            run_kwargs: Dict[str, Any] = {"text": True, "capture_output": True}
            if input_text is not None:
                run_kwargs["input"] = input_text
            if cwd is not None:
                run_kwargs["cwd"] = cwd
            if env is not None:
                run_kwargs["env"] = env
            if timeout is not None:
                run_kwargs["timeout"] = timeout
            proc = subprocess.run(list(args), **run_kwargs)
        if proc.returncode != 0:
            raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(args)}\n{proc.stderr.strip()}")
        return proc.stdout

    def _run_with_transient_retry(
        self,
        args: Sequence[str],
        *,
        attempts: int = 3,
        backoff_seconds: float = 0.5,
        jitter_ratio: float = 0.25,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = None,
        input_text: Optional[str] = None,
        allow_during_cleanup: bool = False,
    ) -> str:
        """Retry bounded GitHub/git transient failures with exponential backoff + jitter."""
        run_kwargs: Dict[str, Any] = {
            k: v
            for k, v in (("cwd", cwd), ("env", env), ("timeout", timeout), ("input_text", input_text))
            if v is not None
        }
        if allow_during_cleanup:
            run_kwargs["allow_during_cleanup"] = True
        _rt_mod = sys.modules.get("scripts.ci.release_train") or sys.modules.get("release_train")
        _rt_retry = getattr(_rt_mod, "run_with_transient_retry", None) if _rt_mod is not None else None
        if _rt_retry is not None and _rt_retry is not _DEFAULT_RUN_WITH_TRANSIENT_RETRY:
            retry_fn = _rt_retry
        elif run_with_transient_retry is not _DEFAULT_RUN_WITH_TRANSIENT_RETRY:
            retry_fn = run_with_transient_retry
        else:
            retry_fn = _gh_transient_retry_mod.run_with_transient_retry
        return retry_fn(
            lambda: self._run(args, **run_kwargs),
            attempts=attempts,
            backoff_seconds=backoff_seconds,
            jitter_ratio=jitter_ratio,
            sleep_fn=time.sleep,
            rate_limit_query_fn=(
                (lambda: json.loads(self._run(["gh", "api", "rate_limit"], allow_during_cleanup=True)))
                if allow_during_cleanup
                else (lambda: json.loads(self._run(["gh", "api", "rate_limit"])))
            ),
        )

    def _gh_exists(self, args: Sequence[str], *, timeout: int = 60) -> bool:
        """Return True if resource exists, False ONLY on 404/Not Found; retry transient errors."""
        try:
            self._run_with_transient_retry(args, timeout=timeout)
            return True
        except RuntimeError as exc:
            if is_not_found_error(str(exc)):
                return False
            raise

    def _git_remote(
        self,
        subargs: Sequence[str],
        *,
        cwd: Optional[str] = None,
        timeout: Optional[int] = 180,
        allow_during_cleanup: bool = False,
    ) -> str:
        """Run a remote git command with GH_TOKEN injected strictly via env (zero argv /proc/cmdline or disk exposure)."""
        env = build_github_git_env()
        extra_kw: Dict[str, Any] = {"allow_during_cleanup": True} if allow_during_cleanup else {}
        if subargs and subargs[0] in ("fetch", "ls-remote", "push"):
            return self._run_with_transient_retry(["git", *subargs], cwd=cwd, env=env, timeout=timeout, **extra_kw)
        if subargs and subargs[0] == "clone":
            return run_git_clone_with_retry(
                subargs,
                lambda args=subargs: self._run(["git", *args], cwd=cwd, env=env, timeout=timeout, **extra_kw),
                sleep_fn=time.sleep,
            )
        return self._run(["git", *subargs], cwd=cwd, env=env, timeout=timeout, **extra_kw)

    def reconcile_main_protection(self, required_checks: Sequence[str], *, locked: bool = True, strict: bool = True, enforce_admins: bool = True, allow_force_pushes: bool = False, allow_deletions: bool = False, required_linear_history: Optional[bool] = None, required_conversation_resolution: Optional[bool] = None, check_specs: Optional[Sequence[Tuple[str, int]]] = None, allow_during_cleanup: bool = False, branch: str = "main") -> None:
        """Declaratively reconcile target default-branch protection against authoritative required contexts."""
        if self.dry_run: return
        eff_branch = urllib.parse.quote(validate_git_branch_name(branch, label="branch"), safe="")
        payload: Dict[str, Any] = {
            "required_status_checks": {
                "strict": strict,
                "checks": [{"context": ctx, "app_id": aid} for ctx, aid in check_specs] if check_specs is not None else [{"context": c, "app_id": REQUIRED_CHECKS_APP_ID} for c in required_checks],
            },
            "enforce_admins": enforce_admins,
            "required_pull_request_reviews": None,
            "restrictions": None,
            "allow_force_pushes": allow_force_pushes,
            "allow_deletions": allow_deletions,
            "lock_branch": locked,
        }
        if required_linear_history is not None: payload["required_linear_history"] = required_linear_history
        if required_conversation_resolution is not None: payload["required_conversation_resolution"] = required_conversation_resolution
        extra_kw: Dict[str, Any] = {"allow_during_cleanup": True} if allow_during_cleanup else {}
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT", f"repos/{self.repo}/branches/{eff_branch}/protection", "--input", "-"],
            input_text=json.dumps(payload),
            **extra_kw,
        )

    def reconcile_integration_release_protection(
        self,
        branch: str,
        required_checks: Sequence[str],
        *,
        locked: bool = False,
        allow_during_cleanup: bool = False,
    ) -> None:
        """Reconcile a release/* branch to the daytime integration policy (strict=False)."""
        if self.dry_run:
            return
        payload = build_integration_protection_payload(required_checks, locked=locked)
        extra_kw: Dict[str, Any] = {"allow_during_cleanup": True} if allow_during_cleanup else {}
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT",
             f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection",
             "--input", "-"],
            input_text=json.dumps(payload),
            **extra_kw,
        )

    def branch_exists(self, branch: str) -> bool:
        return self._gh_exists(["gh", "api", f"repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}"])

    def list_release_branches(self) -> List[str]:
        """List remote release/* branches via GitHub REST API (paginated, Fail-Closed)."""
        url = f"repos/{self.repo}/git/matching-refs/heads/release/?per_page=100"
        out = self._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", url])
        try:
            payload = json.loads(out)
        except (TypeError, ValueError) as exc:
            raise RuntimeError(f"Malformed matching-refs payload: not JSON ({exc})") from exc
        if not isinstance(payload, list):
            raise RuntimeError(f"Malformed matching-refs payload: expected list, got {type(payload).__name__}")
        items: List[Any] = []
        for entry in payload:
            if isinstance(entry, list):
                items.extend(entry)
            elif isinstance(entry, dict):
                items.append(entry)
            else:
                raise RuntimeError(f"Malformed matching-refs page: expected list or object, got {type(entry).__name__}")
        branches: List[str] = []
        for item in items:
            if not isinstance(item, dict):
                raise RuntimeError(f"Malformed matching-refs entry: expected object, got {type(item).__name__}")
            ref = item.get("ref")
            if not isinstance(ref, str) or not ref.startswith("refs/heads/release/") or len(ref) <= len("refs/heads/release/"):
                raise RuntimeError(f"Malformed remote release branch name: {ref!r}")
            branches.append(ref.removeprefix("refs/heads/"))
        return list(dict.fromkeys(branches))

    def get_branch_sha(self, branch: str) -> str:
        out = self._run_with_transient_retry([
            "gh", "api",
            f"repos/{self.repo}/git/ref/heads/{urllib.parse.quote(branch, safe='/')}",
        ])
        payload = json.loads(out)
        sha = str((payload.get("object") or {}).get("sha") or "").strip()
        if not sha:
            raise RuntimeError(f"Branch {branch} has no resolvable SHA")
        return sha

    def _compare_branches_via_graphql(self, base: str, head: str) -> Optional[Dict[str, Any]]:
        b, h = str(base or "").strip(), str(head or "").strip()
        if "/" not in self.repo or not b or not h or re.fullmatch(r"[0-9a-fA-F]{40}", b):
            return None
        owner, name = self.repo.split("/", 1)
        q = "query($o:String!,$n:String!,$b:String!,$h:String!){repository(owner:$o,name:$n){ref(qualifiedName:$b){compare(headRef:$h){status aheadBy behindBy}}}}"
        try:
            payload = json.loads(self._run_with_transient_retry(["gh", "api", "graphql", "-f", f"o={owner}", "-f", f"n={name}", "-f", f"b={b}", "-f", f"h={h}", "-f", f"query={q}"]))
        except (KeyboardInterrupt, InterruptedError):
            raise
        except Exception:
            return None
        cmp_obj = (((payload.get("data") or {}).get("repository") or {}).get("ref") or {}).get("compare") if isinstance(payload, dict) and not payload.get("errors") else None
        if not isinstance(cmp_obj, dict):
            return None
        st, ab, bb = str(cmp_obj.get("status") or "").strip().lower(), cmp_obj.get("aheadBy"), cmp_obj.get("behindBy")
        if st not in ("ahead", "behind", "identical", "diverged") or type(ab) is not int or ab < 0 or type(bb) is not int or bb < 0:
            return None
        return {"status": st, "ahead_by": ab, "behind_by": bb}

    def compare_branches(self, base: str, head: str) -> Dict[str, Any]:
        gql = self._compare_branches_via_graphql(base, head)
        if gql is not None:
            return gql
        qb, qh = urllib.parse.quote(base, safe=""), urllib.parse.quote(head, safe="")
        payload = json.loads(self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/compare/{qb}...{qh}"]))
        if not isinstance(payload, dict):
            raise RuntimeError("GitHub compare API returned an invalid response")
        return payload

    def fast_forward_branch(self, branch: str, sha: str) -> None:
        if self.dry_run:
            return
        self._run_with_transient_retry(["gh", "api", "-X", "PATCH", f"repos/{self.repo}/git/refs/heads/{urllib.parse.quote(branch, safe='/')}", "--input", "-"], input_text=json.dumps({"sha": sha, "force": False}))

    def list_open_prs_by_base(self, base: str) -> List[Dict[str, Any]]:
        out = self._run_with_transient_retry(["gh", "pr", "list", "-R", self.repo, "--base", base, "--state", "open", "--limit", "1000", "--json", "number"])
        items = json.loads(out)
        if isinstance(items, list) and len(items) >= 1000:
            raise RuntimeError(f"Fail-Closed: list_open_prs_by_base({base!r}) returned {len(items)} open PRs (reached --limit 1000) for {self.repo}")
        return items

    def retarget_pr_base(self, pr_number: int, new_base: str) -> None:
        if self.dry_run:
            return
        self._run_with_transient_retry(["gh", "pr", "edit", str(pr_number), "-R", self.repo, "--base", new_base])

    def get_pr_metadata(self, pr_number: int) -> Dict[str, Any]:
        out = self._run_with_transient_retry([
            "gh", "pr", "view", str(pr_number), "-R", self.repo,
            "--json", PR_METADATA_JSON_FIELDS,
        ])
        return json.loads(out)

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Optional[Dict[str, Any]]:
        """Return None only when the numbered PR does not exist; propagate other failures."""
        try:
            return self.get_pr_metadata(pr_number)
        except RuntimeError as exc:
            message = str(exc)
            if is_not_found_error(message) or "could not resolve to a pullrequest" in message.lower():
                return None
            raise

    def list_open_prs_for_diagnostics(self, *, fields: str = "number,baseRefName,closingIssuesReferences,files", fail_on_truncation: bool = False) -> List[Dict[str, Any]]:
        """Fetch read-only open-PR metadata for integration diagnostics or rollover base discovery."""
        out = self._run_with_transient_retry(["gh", "pr", "list", "-R", self.repo, "--state", "open", "--limit", "1000", "--json", fields])
        items = json.loads(out)
        if isinstance(items, list) and len(items) >= 1000:
            msg = f"list_open_prs_for_diagnostics returned {len(items)} open PRs (reached --limit 1000); results may be truncated for {self.repo}"
            if fail_on_truncation:
                raise RuntimeError(f"Fail-Closed: {msg}")
            print(f"[release-train] WARNING: {msg}", file=sys.stderr)
        return items

    def tag_exists(self, tag: str) -> bool:
        return self._gh_exists(["gh", "api", f"repos/{self.repo}/git/ref/tags/{urllib.parse.quote(tag, safe='')}"])

    def ensure_branch(self, branch: str, sha: str) -> bool:
        """Ensure branch exists at sha; return True only when newly created by this call."""
        if self.dry_run or self.branch_exists(branch):
            return False
        try:
            self._run_with_transient_retry([
                "gh", "api", "-X", "POST", f"repos/{self.repo}/git/refs",
                "-f", f"ref=refs/heads/{branch}", "-f", f"sha={sha}",
            ])
            return True
        except RuntimeError as exc:
            if "422" in str(exc).lower() and "reference already exists" in str(exc).lower():
                remote_sha = self.get_branch_sha(branch)
                if remote_sha == sha:
                    return False
                raise RuntimeError(f"Branch {branch} already exists at {remote_sha}, expected {sha}") from exc
            raise

    def delete_branch(self, branch: str, *, expected_sha: Optional[str] = None) -> None:
        """Delete a remote branch ref; refuse if HEAD moved (narrow REST GET->DELETE window)."""
        if self.dry_run:
            return
        try:
            if expected_sha is not None:
                live_sha = self.get_branch_sha(branch)
                if live_sha != expected_sha:
                    raise RuntimeError(f"Refusing to delete {branch}: live SHA {live_sha} != expected {expected_sha}")
            ref_path = f"repos/{self.repo}/git/refs/heads/{urllib.parse.quote(branch, safe='/')}"
            self._run_with_transient_retry(["gh", "api", "-X", "DELETE", ref_path])
        except RuntimeError as exc:
            if is_not_found_error(str(exc)):
                return
            raise

    def get_branch_protection(self, branch: str, *, allow_during_cleanup: bool = False) -> Dict[str, Any]:
        kw: Dict[str, Any] = {"allow_during_cleanup": True} if (allow_during_cleanup or _CLEANUP_RELOCK_ACTIVE.get()) else {}
        out = self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection"], **kw)
        return json.loads(out)

    def _update_protection(self, branch: str, *, allow_force: Optional[bool], locked: bool, allow_merge_commit: Optional[bool] = None, allow_during_cleanup: bool = False) -> None:
        if self.dry_run:
            return
        eff_cleanup = allow_during_cleanup or _CLEANUP_RELOCK_ACTIVE.get()
        with cleanup_relock_scope(_CLEANUP_RELOCK_ACTIVE, eff_cleanup):
            cur = self.get_branch_protection(branch)
        rsc = cur.get("required_status_checks")
        payload: Dict[str, Any] = {
            "required_status_checks": {"strict": bool(rsc.get("strict", False)), "checks": rsc.get("checks", [])} if rsc else None,
            "enforce_admins": (not allow_merge_commit) if allow_merge_commit is not None else bool((cur.get("enforce_admins") or {}).get("enabled", True)),
            "required_pull_request_reviews": None,
            "restrictions": None,
            "required_linear_history": (not allow_merge_commit) if allow_merge_commit is not None else bool((cur.get("required_linear_history") or {}).get("enabled", False)),
            "allow_force_pushes": allow_force if allow_force is not None else bool((cur.get("allow_force_pushes") or {}).get("enabled", False)),
            "allow_deletions": bool((cur.get("allow_deletions") or {}).get("enabled", False)),
            "block_creations": bool((cur.get("block_creations") or {}).get("enabled", False)),
            "required_conversation_resolution": bool((cur.get("required_conversation_resolution") or {}).get("enabled", False)),
            "lock_branch": locked,
            "allow_fork_syncing": bool((cur.get("allow_fork_syncing") or {}).get("enabled", False)),
        }
        kw: Dict[str, Any] = {"allow_during_cleanup": True} if eff_cleanup else {}
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT", f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection", "--input", "-"],
            input_text=json.dumps(payload), **kw,
        )

    def set_branch_lock(self, branch: str, locked: bool) -> None:
        self._update_protection(branch, allow_force=None, locked=locked)

    @contextlib.contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False, allow_merge_commit: bool = False, restore_locked: bool = True) -> Iterator[None]:
        if self.dry_run:
            yield
            return
        merge_unlock = {"allow_merge_commit": True} if allow_merge_commit else {}
        try:
            self._update_protection(branch, allow_force=True if allow_force_push else None, locked=False, **merge_unlock)
            yield
        finally:
            with cleanup_relock_scope(_CLEANUP_RELOCK_ACTIVE, True):
                relock_after_brief_unlock(
                    self._update_protection, self.get_branch_protection, branch,
                    allow_force_push=allow_force_push, allow_merge_commit=allow_merge_commit,
                    sleep_fn=time.sleep, restore_locked=bool(restore_locked),
                )

    def _enrich_pr_via_rest(self, pr_number: int) -> Dict[str, Any]:
        return enrich_pr_via_rest(self.repo, pr_number, self._run)

    def list_ready_prs(self, *, today_branch: Optional[str] = None, include_main: bool = True) -> List[CandidatePR]:
        bases: List[str] = ["main"] if include_main else []
        if today_branch and re.fullmatch(r"release/\d{4}-\d{2}-\d{2}", today_branch) and today_branch not in bases:
            bases.append(today_branch)
        if not bases:
            return []
        metadata_by_number = collect_ready_pr_metadata(self._run_with_transient_retry, self.repo, bases)

        from release_train_common import enrich_prs_parallel, parse_ordered_status_check_rollup

        items_meta = build_enrichment_plan(metadata_by_number)
        enriched_by_num = enrich_prs_parallel(
            [num for num, _item, _labels, _is_draft, should in items_meta if should],
            lambda num: enrich_pr_with_rest_fallback(
                lambda: self._run_with_transient_retry([
                    "gh", "pr", "view", str(num), "-R", self.repo, "--json", "headRefOid,statusCheckRollup,comments,body,closingIssuesReferences",
                ]),
                lambda: self._enrich_pr_via_rest(num),
            ),
        )
        return build_candidate_prs(
            items_meta,
            enriched_by_num,
            parse_ordered_status_check_rollup,
            extract_issue_fields_fn=lambda details, num: _extract_enrichment_issue_fields(details, self.repo, num),
        )

    def get_check_runs(self, sha: str) -> List[Dict[str, Any]]:
        return fetch_check_runs(
            lambda args: self._run_with_transient_retry(args, attempts=5, backoff_seconds=1.0),
            self.repo,
            sha,
        )

    def add_pr_label(self, pr_number: int, label: str) -> None:
        if self.dry_run:
            return
        self._run_with_transient_retry(
            ["gh", "api", "-X", "POST", f"repos/{self.repo}/issues/{pr_number}/labels", "--input", "-"],
            input_text=json.dumps({"labels": [label]}),
        )

    def list_pr_comments(self, pr_number: int) -> List[Dict[str, Any]]:
        raw = self._run_with_transient_retry(["gh", "api", "--paginate", "--slurp", f"repos/{self.repo}/issues/{pr_number}/comments?per_page=100"])
        pages = json.loads(raw) if raw.strip() else []
        if not isinstance(pages, list):
            raise ValueError(f"Malformed REST comments response for PR #{pr_number}")
        return [c for p in pages for c in (p if isinstance(p, list) else [p]) if isinstance(c, dict)]

    def comment_pr(self, pr_number: int, body: str) -> None:
        if self.dry_run:
            return
        self._run_with_transient_retry(
            ["gh", "api", "-X", "POST", f"repos/{self.repo}/issues/{pr_number}/comments", "--input", "-"],
            input_text=json.dumps({"body": body}),
        )

    def eject_pr(self, pr_number: int, reason: str, *, is_integrated: bool = False) -> None:
        if self.dry_run:
            return
        subprocess.run(
            ["gh", "api", "-X", "DELETE", f"repos/{self.repo}/issues/{pr_number}/labels/{READY_LABEL}"],
            capture_output=True, timeout=60,
        )
        self.add_pr_label(pr_number, EJECTED_LABEL)
        prefix = (
            f"**[Release Train Ejected]** Marked `{EJECTED_LABEL}` on integrated PR (skipped on future runs until label is removed; `main` untouched)."
            if is_integrated
            else f"**[Release Train Ejected]** Removed `{READY_LABEL}` and reverted release branch cleanly (`main` untouched)."
        )
        self.comment_pr(pr_number, f"{prefix}\n\nReason: {reason}")
        try:
            from release_train_issue_close import bounce_back_linked_issues
            bounce_back_linked_issues(self, pr_number, reason)
        except Exception as exc:
            print(f"WARNING: failed to bounce back linked issues for PR #{pr_number}: {type(exc).__name__}: {exc}", file=sys.stderr)

    def _resolve_tag_commit_sha(self, ref_payload: Dict[str, Any]) -> Optional[str]:
        obj = ref_payload.get("object") or {}
        sha = str(obj.get("sha") or "").strip()
        if not sha:
            return None
        if obj.get("type") == "tag":
            tag_obj = json.loads(self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/git/tags/{sha}"]))
            return str((tag_obj.get("object") or {}).get("sha") or "").strip() or None
        return sha

    _MAX_RELEASE_TAG_SUFFIX = 1000

    def create_github_release(self, tag: str, target_sha: str, notes: str) -> str:
        if self.dry_run:
            return tag
        final_tag = tag
        for suffix in range(2, self._MAX_RELEASE_TAG_SUFFIX + 1):
            try:
                tag_out = self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/git/ref/tags/{urllib.parse.quote(final_tag, safe='')}"], timeout=60)
            except RuntimeError as exc:
                if is_not_found_error(str(exc)):
                    break
                raise
            if not tag_out.strip():
                break
            if self._resolve_tag_commit_sha(json.loads(tag_out)) == target_sha:
                if not self._gh_exists(["gh", "release", "view", final_tag, "-R", self.repo]):
                    self._run(["gh", "release", "create", final_tag, "-R", self.repo, "--title", f"Daily Release {final_tag}", "--notes", notes])
                return final_tag
            final_tag = f"{tag}-r{suffix}"
        else:
            raise RuntimeError(f"Exhausted release tag suffixes for {tag} (limit={self._MAX_RELEASE_TAG_SUFFIX})")
        self._run(["gh", "release", "create", final_tag, "-R", self.repo, "--target", target_sha, "--title", f"Daily Release {final_tag}", "--notes", notes])
        return final_tag

    def _run_raw_proc(self, args: Sequence[str], timeout: int = 30) -> Any:
        guard = get_active_signal_guard()
        if guard is not None and subprocess.run is _ORIG_SUBPROCESS_RUN:
            return run_cancellable_subprocess(list(args), timeout=timeout, guard=guard)
        return subprocess.run(list(args), capture_output=True, text=True, check=False, timeout=timeout)

    def batch_fetch_tail_pr_light_meta(self, pr_numbers: Sequence[int], *, batch_size: int = 50, max_workers: int = 4) -> Dict[int, Optional[Dict[str, Any]]]:
        return batch_fetch_tail_pr_light_meta(self.repo, pr_numbers, batch_size=batch_size, max_workers=max_workers, run_proc=self._run_raw_proc)

    def batch_fetch_tail_pr_comments(self, pr_numbers: Sequence[int], *, batch_size: int = 30, max_workers: int = 4) -> Dict[int, Tuple[Tuple[str, ...], bool]]:
        return batch_fetch_tail_pr_comments(self.repo, pr_numbers, batch_size=batch_size, max_workers=max_workers, run_proc=self._run_raw_proc)


def wait_for_required_checks(
    fetch_runs: Callable[[str], List[Dict[str, Any]]],
    sha: str,
    *,
    required: Sequence[str] = REQUIRED_CHECKS,
    timeout_seconds: int = 2700,
    poll_interval_seconds: int = 20,
    max_transient_timeouts: int = 5,
    sleep_fn: Callable[[float], None] = time.sleep,
    clock_fn: Callable[[], float] = time.monotonic,
) -> Tuple[bool, List[str]]:
    return wait_for_required_checks_loop(
        fetch_runs,
        sha,
        required=required,
        evaluate_checks_fn=evaluate_checks,
        timeout_seconds=timeout_seconds,
        poll_interval_seconds=poll_interval_seconds,
        max_transient_timeouts=max_transient_timeouts,
        sleep_fn=sleep_fn,
        clock_fn=clock_fn,
    )

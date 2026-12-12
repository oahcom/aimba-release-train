"""GitHub CLI wrapper and required-checks polling for the daily release train."""
from __future__ import annotations

import base64
import contextlib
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
from release_train_check_runs import fetch_check_runs, wait_for_required_checks_loop
from release_train_integration import build_integration_protection_payload
from release_train_issue_close import _extract_enrichment_issue_fields
from release_train_selection import (
    BLOCKING_LABELS, CandidatePR, EJECTED_LABEL, READY_LABEL,
    REQUIRED_CHECKS, REQUIRED_CHECKS_APP_ID, evaluate_checks,
)


class GitHubCLI:
    def __init__(self, repo: str, dry_run: bool = False) -> None:
        self.repo = repo
        self.dry_run = dry_run

    def _run(
        self,
        args: Sequence[str],
        *,
        input_text: Optional[str] = None,
        cwd: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: Optional[int] = 120,
    ) -> str:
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
    ) -> str:
        """Retry bounded GitHub/git transient failures with exponential backoff + jitter."""
        run_kwargs = {k: v for k, v in (("cwd", cwd), ("env", env), ("timeout", timeout), ("input_text", input_text)) if v is not None}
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
            rate_limit_query_fn=lambda: json.loads(self._run(["gh", "api", "rate_limit"])),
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

    def _git_remote(self, subargs: Sequence[str], *, cwd: Optional[str] = None, timeout: Optional[int] = 180) -> str:
        """Run a remote git command with GH_TOKEN injected strictly via env (zero argv /proc/cmdline or disk exposure)."""
        token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
        env = dict(os.environ)
        cfg_items = [
            ("http.version", "HTTP/1.1"),
            ("http.lowSpeedLimit", "1000"),
            ("http.lowSpeedTime", "30"),
        ]
        if token:
            b64 = base64.b64encode(f"x-access-token:{token}".encode("utf-8")).decode("ascii")
            cfg_items.extend([
                ("credential.helper", ""),
                ("http.https://github.com/.extraheader", f"AUTHORIZATION: basic {b64}"),
            ])
        env["GIT_CONFIG_COUNT"] = str(len(cfg_items))
        for idx, (k, v) in enumerate(cfg_items):
            env[f"GIT_CONFIG_KEY_{idx}"] = k
            env[f"GIT_CONFIG_VALUE_{idx}"] = v
        if subargs and subargs[0] in ("fetch", "ls-remote", "push"):
            return self._run_with_transient_retry(["git", *subargs], cwd=cwd, env=env, timeout=timeout)
        if subargs and subargs[0] == "clone":
            return run_git_clone_with_retry(
                subargs, lambda args=subargs: self._run(["git", *args], cwd=cwd, env=env, timeout=timeout), sleep_fn=time.sleep,
            )
        return self._run(["git", *subargs], cwd=cwd, env=env, timeout=timeout)

    def reconcile_main_protection(self, required_checks: Sequence[str], *, locked: bool = True) -> None:
        """Declaratively reconcile main branch protection against the authoritative required contexts."""
        if self.dry_run:
            return
        payload = {
            "required_status_checks": {
                "strict": True,
                "checks": [{"context": c, "app_id": REQUIRED_CHECKS_APP_ID} for c in required_checks],
            },
            "enforce_admins": True,
            "required_pull_request_reviews": None,
            "restrictions": None,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "lock_branch": locked,
        }
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT", f"repos/{self.repo}/branches/main/protection", "--input", "-"],
            input_text=json.dumps(payload),
        )

    def reconcile_integration_release_protection(
        self, branch: str, required_checks: Sequence[str], *, locked: bool = False
    ) -> None:
        """Reconcile a release/* branch to the strict daytime integration policy."""
        if self.dry_run:
            return
        payload = build_integration_protection_payload(required_checks, locked=locked)
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT",
             f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection",
             "--input", "-"],
            input_text=json.dumps(payload),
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

    def compare_branches(self, base: str, head: str) -> Dict[str, Any]:
        out = self._run_with_transient_retry([
            "gh", "api",
            f"repos/{self.repo}/compare/"
            f"{urllib.parse.quote(base, safe='')}...{urllib.parse.quote(head, safe='')}",
        ])
        payload = json.loads(out)
        if not isinstance(payload, dict):
            raise RuntimeError("GitHub compare API returned an invalid response")
        return payload

    def fast_forward_branch(self, branch: str, sha: str) -> None:
        if self.dry_run:
            return
        self._run_with_transient_retry([
            "gh", "api", "-X", "PATCH",
            f"repos/{self.repo}/git/refs/heads/{urllib.parse.quote(branch, safe='/')}",
            "--input", "-",
        ], input_text=json.dumps({"sha": sha, "force": False}))

    def list_open_prs_by_base(self, base: str) -> List[Dict[str, Any]]:
        out = self._run_with_transient_retry([
            "gh", "pr", "list", "-R", self.repo, "--base", base,
            "--state", "open", "--limit", "1000", "--json", "number",
        ])
        return json.loads(out)

    def retarget_pr_base(self, pr_number: int, new_base: str) -> None:
        if self.dry_run:
            return
        self._run_with_transient_retry(["gh", "pr", "edit", str(pr_number), "-R", self.repo, "--base", new_base])

    def get_pr_metadata(self, pr_number: int) -> Dict[str, Any]:
        out = self._run_with_transient_retry([
            "gh", "pr", "view", str(pr_number), "-R", self.repo,
            "--json", "number,title,body,headRefOid,createdAt,isDraft,labels,statusCheckRollup,comments,baseRefName,state,mergedAt,mergeCommit,closingIssuesReferences,files",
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

    def list_open_prs_for_diagnostics(self) -> List[Dict[str, Any]]:
        """Fetch read-only open-PR issue/base metadata for integration diagnostics."""
        out = self._run_with_transient_retry([
            "gh", "pr", "list", "-R", self.repo, "--state", "open",
            "--limit", "1000", "--json", "number,baseRefName,closingIssuesReferences,files",
        ])
        return json.loads(out)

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

    def get_branch_protection(self, branch: str) -> Dict[str, Any]:
        out = self._run_with_transient_retry(["gh", "api", f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection"])
        return json.loads(out)

    def _update_protection(self, branch: str, *, allow_force: Optional[bool], locked: bool, allow_merge_commit: Optional[bool] = None) -> None:
        if self.dry_run:
            return
        cur = self.get_branch_protection(branch)
        rsc = cur.get("required_status_checks")
        payload: Dict[str, Any] = {
            "required_status_checks": (
                {"strict": bool(rsc.get("strict", False)), "checks": rsc.get("checks", [])}
                if rsc
                else None
            ),
            "enforce_admins": (not allow_merge_commit) if allow_merge_commit is not None else bool((cur.get("enforce_admins") or {}).get("enabled", True)),
            "required_pull_request_reviews": None,
            "restrictions": None,
            "required_linear_history": (not allow_merge_commit) if allow_merge_commit is not None else bool((cur.get("required_linear_history") or {}).get("enabled", False)),
            "allow_force_pushes": (
                allow_force
                if allow_force is not None
                else bool((cur.get("allow_force_pushes") or {}).get("enabled", False))
            ),
            "allow_deletions": bool((cur.get("allow_deletions") or {}).get("enabled", False)),
            "block_creations": bool((cur.get("block_creations") or {}).get("enabled", False)),
            "required_conversation_resolution": bool((cur.get("required_conversation_resolution") or {}).get("enabled", False)),
            "lock_branch": locked,
            "allow_fork_syncing": bool((cur.get("allow_fork_syncing") or {}).get("enabled", False)),
        }
        self._run_with_transient_retry(
            ["gh", "api", "-X", "PUT", f"repos/{self.repo}/branches/{urllib.parse.quote(branch, safe='')}/protection", "--input", "-"],
            input_text=json.dumps(payload),
        )

    def set_branch_lock(self, branch: str, locked: bool) -> None:
        self._update_protection(branch, allow_force=None, locked=locked)

    @contextlib.contextmanager
    def brief_unlock(self, branch: str, *, allow_force_push: bool = False, allow_merge_commit: bool = False) -> Iterator[None]:
        if self.dry_run:
            yield
            return
        merge_unlock = {"allow_merge_commit": True} if allow_merge_commit else {}
        merge_relock = {"allow_merge_commit": False} if allow_merge_commit else {}
        try:
            self._update_protection(branch, allow_force=True if allow_force_push else None, locked=False, **merge_unlock)
            yield
        finally:
            last_exc: Optional[Exception] = None
            for attempt in range(3):
                try:
                    self._update_protection(branch, allow_force=False if allow_force_push else None, locked=True, **merge_relock)
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    if attempt < 2:
                        time.sleep(1.0 * (attempt + 1))
            if last_exc is not None:
                verify_status = "unknown"
                restored = False
                try:
                    live_prot = self.get_branch_protection(branch)
                    lb_obj = live_prot.get("lock_branch")
                    af_obj = live_prot.get("allow_force_pushes")
                    rl_obj = live_prot.get("required_linear_history")
                    ea_obj = live_prot.get("enforce_admins")
                    live_locked = lb_obj.get("enabled") if isinstance(lb_obj, dict) and "enabled" in lb_obj else "unknown"
                    live_force = af_obj.get("enabled") if isinstance(af_obj, dict) and "enabled" in af_obj else "unknown"
                    live_linear = rl_obj.get("enabled") if isinstance(rl_obj, dict) and "enabled" in rl_obj else "unknown"
                    live_admins = ea_obj.get("enabled") if isinstance(ea_obj, dict) and "enabled" in ea_obj else "unknown"
                    restored = (live_locked is True) and (not allow_force_push or live_force is False) and (not allow_merge_commit or (live_linear is True and live_admins is True))
                    verify_status = f"live_locked={live_locked}, live_allow_force_pushes={live_force}, live_linear={live_linear}, live_admins={live_admins}"
                except Exception as get_exc:
                    verify_status = f"independent_get_failed={type(get_exc).__name__}: {get_exc}"
                if restored:
                    print(
                        f"WARNING: brief_unlock relock PUT failed on {branch} after 3 attempts "
                        f"({type(last_exc).__name__}: {last_exc}), but independent GET confirmed "
                        f"protection restored ({verify_status})",
                        file=sys.stderr,
                    )
                else:
                    print(
                        f"CRITICAL: brief_unlock failed to restore lock on {branch} after 3 attempts "
                        f"({type(last_exc).__name__}: {last_exc}); {verify_status}",
                        file=sys.stderr,
                    )
                    raise last_exc

    def _enrich_pr_via_rest(self, pr_number: int) -> Dict[str, Any]:
        return enrich_pr_via_rest(self.repo, pr_number, self._run)

    def list_ready_prs(self, *, today_branch: Optional[str] = None) -> List[CandidatePR]:
        bases = ["main"]
        if today_branch and re.fullmatch(r"release/\d{4}-\d{2}-\d{2}", today_branch) and today_branch not in bases:
            bases.append(today_branch)
        metadata_by_number: Dict[int, Dict[str, Any]] = {}
        for base in bases:
            out = self._run_with_transient_retry([
                "gh", "pr", "list", "-R", self.repo,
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

        from release_train_common import enrich_prs_parallel, parse_ordered_status_check_rollup

        items_meta: List[Tuple[int, Dict[str, Any], List[str], bool, bool]] = []
        for num, item in metadata_by_number.items():
            raw_labels = [] if item.get("labels") is None else item.get("labels")
            if not isinstance(raw_labels, list):
                raise ValueError(f"Malformed labels for PR #{num}: expected list or null")
            labels: List[str] = []
            for index, label in enumerate(raw_labels):
                if not isinstance(label, dict) or not isinstance(label.get("name"), str):
                    raise ValueError(f"Malformed label at index {index} for PR #{num}: expected object with string name")
                labels.append(label["name"])
            is_draft = bool(item.get("isDraft", False))
            items_meta.append((num, item, labels, is_draft, not is_draft and not any(lb in BLOCKING_LABELS for lb in labels)))

        enriched_by_num = enrich_prs_parallel(
            [num for num, _item, _labels, _is_draft, should in items_meta if should],
            lambda num: enrich_pr_with_rest_fallback(
                lambda: self._run_with_transient_retry([
                    "gh", "pr", "view", str(num), "-R", self.repo, "--json", "headRefOid,statusCheckRollup,comments,body,closingIssuesReferences",
                ]),
                lambda: self._enrich_pr_via_rest(num),
            ),
        )
        candidates: List[CandidatePR] = []
        for num, item, labels, is_draft, should_enrich in items_meta:
            checks: Dict[str, str] = {}
            comments: List[str] = []
            body, closing_issues = "", []
            if should_enrich:
                details = enriched_by_num[num]
                if not isinstance(details, dict):
                    raise ValueError(f"Malformed enrichment payload for PR #{num}: expected object")
                body, closing_issues = _extract_enrichment_issue_fields(details, self.repo, num)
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
                checks = parse_ordered_status_check_rollup(raw_checks)
                raw_comments = details.get("comments")
                if raw_comments is None:
                    raw_comments = []
                if not isinstance(raw_comments, list):
                    raise ValueError(f"Malformed comments for PR #{num}: expected list or null")
                for index, comment in enumerate(raw_comments):
                    if not isinstance(comment, dict):
                        raise ValueError(f"Malformed comment entry at index {index} for PR #{num}: expected object")
                    if comment.get("body") is not None and not isinstance(comment.get("body"), str):
                        raise ValueError(f"Malformed comment body at index {index} for PR #{num}: expected string or null")
                comments = [c.get("body") or "" for c in raw_comments]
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

    def create_github_release(self, tag: str, target_sha: str, notes: str) -> str:
        if self.dry_run:
            return tag
        final_tag = tag
        for suffix in range(2, 10):
            try:
                tag_out = self._run_with_transient_retry([
                    "gh", "api", f"repos/{self.repo}/git/ref/tags/{urllib.parse.quote(final_tag, safe='')}",
                ], timeout=60)
            except RuntimeError as exc:
                if is_not_found_error(str(exc)):
                    break
                raise
            if not tag_out.strip():
                break
            existing_sha = self._resolve_tag_commit_sha(json.loads(tag_out))
            if existing_sha == target_sha:
                # Idempotent recovery: tag already points to target_sha; ensure release exists and reuse tag
                if not self._gh_exists(["gh", "release", "view", final_tag, "-R", self.repo]):
                    # Bare on purpose: retry after lost response hits 422; tag check + tx checkpoint handle recovery.
                    self._run(["gh", "release", "create", final_tag, "-R", self.repo, "--title", f"Daily Release {final_tag}", "--notes", notes])
                return final_tag
            final_tag = f"{tag}-r{suffix}"
        # Bare on purpose: retrying an already-created release yields 422; tag-exists check handles recovery.
        self._run(["gh", "release", "create", final_tag, "-R", self.repo, "--target", target_sha, "--title", f"Daily Release {final_tag}", "--notes", notes])
        return final_tag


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

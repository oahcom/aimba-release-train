"""Retroactive PR attestation parsing and owner-reject isolation guardrails."""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_attestation_helpers", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_attestation_helpers", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import _FENCED_CODE_RE, _INLINE_CODE_RE, extract_pr_label_names as _extract_pr_label_names, is_hex40, is_positive_int, owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state
    from scripts.ci.release_train_convergence import HARD_NON_CONVERGEABLE_LABELS as _HARD_NON_CONVERGEABLE_LABELS
    from scripts.ci._release_train_combine_commit import parse_combine_with_commit_refs
    from scripts.ci.release_train_signal_guard import run_cancellable_subprocess
except ImportError:  # pragma: no cover
    from release_train_common import _FENCED_CODE_RE, _INLINE_CODE_RE, extract_pr_label_names as _extract_pr_label_names, is_hex40, is_positive_int, owner_reject_isolation_comment_state as _owner_reject_isolation_comment_state  # type: ignore[no-redef]
    from release_train_convergence import HARD_NON_CONVERGEABLE_LABELS as _HARD_NON_CONVERGEABLE_LABELS  # type: ignore[no-redef]
    from _release_train_combine_commit import parse_combine_with_commit_refs  # type: ignore[no-redef]
    from release_train_signal_guard import run_cancellable_subprocess  # type: ignore[no-redef]

_ORIG_SUBPROCESS_RUN = subprocess.run


def _run_git(
    argv: Sequence[str],
    *,
    cwd: str,
    input_text: Optional[str] = None,
    timeout: float = 60.0,
) -> subprocess.CompletedProcess[str]:
    if subprocess.run is _ORIG_SUBPROCESS_RUN:
        return run_cancellable_subprocess(argv, cwd=cwd, input_text=input_text, timeout=timeout)
    kw: Dict[str, Any] = {"cwd": cwd, "capture_output": True, "text": True, "check": False, "timeout": timeout}
    if input_text is not None:
        kw["input"] = input_text
    return subprocess.run(list(argv), **kw)

_RETROACTIVE_ATTESTATION_MARKER_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\b|aimba-retroactive-attestation\s*:", re.IGNORECASE)
_RETROACTIVE_ATTESTATION_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\s*:\s*(\{.*?\})\s*-->", re.DOTALL)
_ALLOWED_ATTESTATION_KEYS = frozenset({"version", "attested_commits", "reason"})


def _parse_single_attestation_block(raw_json: str) -> Optional[List[str]]:
    try:
        data = json.loads(raw_json)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    keys = set(data.keys())
    if not ({"version", "attested_commits"} <= keys <= _ALLOWED_ATTESTATION_KEYS):
        return None
    if not is_positive_int(data.get("version")) or data.get("version") != 1:
        return None
    if "reason" in data and (not isinstance(data["reason"], str) or not data["reason"].strip()):
        return None
    commits = data.get("attested_commits")
    if not isinstance(commits, list) or not commits:
        return None
    if any(not is_hex40(sha) for sha in commits):
        return None
    return commits


def parse_retroactive_attestation_commits(carrier: Any) -> frozenset[str]:
    """Parse strict 40-char lowercase hex SHAs from immutable attestation blocks (Fail-Closed)."""
    if not isinstance(carrier, str) or "aimba-retroactive-attestation" not in carrier.lower():
        return frozenset()
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", carrier))
    marker_matches = _RETROACTIVE_ATTESTATION_MARKER_RE.findall(cleaned)
    if not marker_matches:
        return frozenset()
    matches = _RETROACTIVE_ATTESTATION_RE.findall(cleaned)
    if len(matches) != len(marker_matches):
        return frozenset()
    attested: set[str] = set()
    for raw_json in matches:
        commits = _parse_single_attestation_block(raw_json)
        if commits is None:
            return frozenset()
        attested.update(commits)
    return frozenset(attested)


def _is_strict_git_ancestor(
    repo_dir: str,
    ancestor_sha: str,
    descendant_sha: str,
    *,
    cycle_memo: Any = None,
) -> bool:
    if ancestor_sha == descendant_sha:
        return False
    if cycle_memo is not None:
        hit, val = cycle_memo.get_is_strict_ancestor(repo_dir, ancestor_sha, descendant_sha)
        if hit:
            return val
    try:
        proc = _run_git(["git", "merge-base", "--is-ancestor", ancestor_sha, descendant_sha], cwd=repo_dir, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return False
    if proc.returncode in (0, 1):
        res = proc.returncode == 0
        if cycle_memo is not None:
            cycle_memo.put_is_strict_ancestor(repo_dir, ancestor_sha, descendant_sha, res)
        return res
    return False


def _read_git_commit_message(
    repo_dir: str,
    commit_sha: str,
    *,
    cycle_memo: Any = None,
) -> Optional[str]:
    if cycle_memo is not None:
        hit, cached = cycle_memo.get_commit_message(repo_dir, commit_sha)
        if hit:
            return cached
    try:
        proc = _run_git(["git", "show", "-s", "--format=%B", commit_sha], cwd=repo_dir, timeout=60)
    except (subprocess.TimeoutExpired, OSError) as exc:
        print(f"WARNING: git show failed while reading commit message for {commit_sha[:12]}: {type(exc).__name__}: {exc}", file=sys.stderr)
        return None
    if proc.returncode != 0:
        print(f"WARNING: git show exited with rc={proc.returncode} for {commit_sha[:12]}: {(proc.stderr or proc.stdout or '').strip()[:200]}", file=sys.stderr)
        return None
    if cycle_memo is not None:
        cycle_memo.put_commit_message(repo_dir, commit_sha, proc.stdout)
    return proc.stdout


def _is_retroactively_promoted(item: Mapping[str, Any]) -> bool:
    return item.get("attested_by_pr") is not None or "retroactive_pr_attestation" in {p.strip().lower() for p in str(item.get("verified_via") or "").split("+") if p.strip()}


def _collect_verified_attestors(
    verified: Sequence[Mapping[str, Any]],
    *,
    repo_dir: Optional[str] = None,
    cycle_memo: Any = None,
) -> List[Tuple[int, str, frozenset[str]]]:
    attestors: List[Tuple[int, str, frozenset[str]]] = []
    for item in verified:
        if _is_retroactively_promoted(item):
            continue
        pr_num = item.get("pr_number")
        meta = item.get("pr_meta")
        commit = item.get("commit")
        v_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if not (is_positive_int(pr_num) and isinstance(meta, Mapping) and is_hex40(v_sha)):
            continue
        merge_obj = meta.get("mergeCommit")
        merge_sha = str(merge_obj.get("oid") or "").strip().lower() if isinstance(merge_obj, Mapping) else ""
        if str(meta.get("state") or "").upper() != "MERGED" or not meta.get("mergedAt") or merge_sha != v_sha:
            continue
        raw_message = commit.get("message") if isinstance(commit, Mapping) else None
        if isinstance(raw_message, str) and raw_message.strip():
            commit_message: Optional[str] = raw_message
        elif repo_dir:
            commit_message = _read_git_commit_message(repo_dir, v_sha, cycle_memo=cycle_memo)
        else:
            commit_message = None
        attested = parse_retroactive_attestation_commits(commit_message)
        if attested:
            attestors.append((pr_num, v_sha, attested))
    return attestors


def _has_hard_non_convergeable_label(rec: Mapping[str, Any]) -> bool:
    meta = rec.get("pr_meta")
    labels = _extract_pr_label_names(meta)
    return labels is None or any(n in _HARD_NON_CONVERGEABLE_LABELS for n in labels) or (_owner_reject_isolation_comment_state(meta) is not False)


def _match_verified_attestor(
    target_sha: str,
    attestors: Sequence[Tuple[int, str, frozenset[str]]],
    repo_dir: str,
    *,
    cycle_memo: Any = None,
) -> Optional[int]:
    if not is_hex40(target_sha):
        return None
    for pr_num, attest_sha, attested_set in attestors:
        if target_sha in attested_set and _is_strict_git_ancestor(repo_dir, target_sha, attest_sha, cycle_memo=cycle_memo):
            return pr_num
    return None


def _promote_attested_blocked_records(
    blocked_attestors: Sequence[Dict[str, Any]],
    attestors: Sequence[Tuple[int, str, frozenset[str]]],
    *,
    repo_dir: str,
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
    cycle_memo: Any = None,
) -> List[Dict[str, Any]]:
    """Promote blocked/ejected commits explicitly converged by a later verified PR attestation."""
    if not (blocked_attestors and attestors):
        return []
    promoted: List[Dict[str, Any]] = []
    for rec in blocked_attestors:
        if rec.get("metadata_validation_error") or rec.get("structural_skip"):
            continue
        if _has_hard_non_convergeable_label(rec):
            continue
        commit = rec.get("commit")
        b_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        matched_pr = _match_verified_attestor(b_sha, attestors, repo_dir, cycle_memo=cycle_memo)
        if matched_pr is None:
            continue
        upgraded = dict(rec)
        prior_reason = upgraded.pop("reason", None)
        if prior_reason is not None:
            upgraded["prior_reason"] = prior_reason
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded["attested_by_pr"] = matched_pr
        promoted.append(upgraded)
    return promoted


def apply_retroactive_pr_attestations(
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_dir: Optional[str],
    commit_order: Mapping[str, int],
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
    blocked_attestors: Sequence[Dict[str, Any]] = (),
    extra_attestor_verified: Sequence[Mapping[str, Any]] = (),
    cycle_memo: Any = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Promote unverified historical commits covered by a later verified merged PR attestation."""
    has_attestors = bool(verified or extra_attestor_verified)
    if not (repo_dir and ((unverified and (has_attestors or blocked_attestors)) or (blocked_attestors and has_attestors))):
        return list(verified), list(unverified)
    ejected_attestors = _collect_verified_attestors(blocked_attestors, repo_dir=repo_dir, cycle_memo=cycle_memo) if blocked_attestors else []
    attestors = _collect_verified_attestors((*verified, *extra_attestor_verified), repo_dir=repo_dir, cycle_memo=cycle_memo) if has_attestors else []
    if not attestors and not ejected_attestors:
        return list(verified), list(unverified)
    verified_shas = {sha for rec in verified if isinstance(rec.get("commit"), Mapping) and (sha := str(rec["commit"].get("sha") or "").strip().lower())}
    pending_blocked = [rec for rec in blocked_attestors if not (isinstance(rec.get("commit"), Mapping) and str(rec["commit"].get("sha") or "").strip().lower() in verified_shas)]
    promoted: List[Dict[str, Any]] = _promote_attested_blocked_records(pending_blocked, attestors, repo_dir=repo_dir, append_verified_via_fn=append_verified_via_fn, cycle_memo=cycle_memo)
    remaining: List[Dict[str, Any]] = []
    for rec in unverified:
        if rec.get("metadata_validation_error") or rec.get("structural_skip"):
            # Structural skips (zero-diff bridge parents) are accounting rows only; an attestation
            # can never promote them into the verified ledger.
            remaining.append(rec)
            continue
        if rec.get("pr_number") is None and rec.get("confirmed_bare_commit") is not True:
            remaining.append(rec)
            continue
        commit = rec.get("commit")
        u_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if rec.get("pr_number") is None and ejected_attestors and is_hex40(u_sha):
            ejected_by = _match_verified_attestor(u_sha, ejected_attestors, repo_dir, cycle_memo=cycle_memo)
            if ejected_by is not None:
                memo_log_once(cycle_memo, ("skip_bare_ejected", u_sha, str(ejected_by)), f"INFO: skipping bare commit {u_sha[:12]} retroactively attested by blocked/ejected PR #{ejected_by}")
                continue
        matched_pr = _match_verified_attestor(u_sha, attestors, repo_dir, cycle_memo=cycle_memo)
        if matched_pr is None:
            remaining.append(rec)
            continue
        upgraded = dict(rec)
        prior_reason = upgraded.pop("reason", None)
        if prior_reason is not None:
            upgraded["prior_reason"] = prior_reason
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded["attested_by_pr"] = matched_pr
        promoted.append(upgraded)
    if not promoted:
        return list(verified), remaining
    combined = list(verified) + promoted
    combined.sort(key=lambda item: commit_order.get(str((item.get("commit") or {}).get("sha") or "").strip().lower() if isinstance(item.get("commit"), Mapping) else "", len(commit_order)))
    return combined, remaining


_SUPERSEDES_HTML_COMMIT_RE = re.compile(r"<!--\s*aimba-supersedes-commit:\s*([0-9a-fA-F,\s]+?)\s*-->", re.IGNORECASE)
_SUPERSEDES_TRAILER_COMMIT_RE = re.compile(r"(?im)^Aimba-Supersedes-Commit:\s*([0-9a-fA-F,\s]+?)\s*$")


def parse_supersedes_commit_refs(carrier: Any) -> frozenset[str]:
    """Parse strict 40-char lowercase hex SHAs from immutable supersedes markers."""
    if not isinstance(carrier, str) or "aimba-supersedes-commit" not in carrier.lower():
        return frozenset()
    cleaned = _INLINE_CODE_RE.sub("", _FENCED_CODE_RE.sub("", carrier))
    tokens = [t for rx in (_SUPERSEDES_HTML_COMMIT_RE, _SUPERSEDES_TRAILER_COMMIT_RE) for g in rx.findall(cleaned) for t in re.split(r"[,\s]+", g.strip()) if t]
    return frozenset(tokens) if all(is_hex40(t) for t in tokens) else frozenset()


def _extract_main_verified_commit_refs(message: Optional[str]) -> frozenset[str]:
    return (
        parse_retroactive_attestation_commits(message)
        | parse_supersedes_commit_refs(message)
        | parse_combine_with_commit_refs(message)
    ) if isinstance(message, str) and message else frozenset()


AUDIT_CYCLE_MEMO_ENABLED_ENV = "AIMBA_AUDIT_CYCLE_MEMO"
AUDIT_CYCLE_MEMO_MAX_ENTRIES_ENV = "AIMBA_AUDIT_CYCLE_MEMO_MAX_ENTRIES"
DEFAULT_AUDIT_CYCLE_MEMO_MAX_ENTRIES = 4096
MIN_AUDIT_CYCLE_MEMO_MAX_ENTRIES = 64
MAX_AUDIT_CYCLE_MEMO_MAX_ENTRIES = 50000
_AuditTriple = Tuple[Tuple[Dict[str, Any], ...], Tuple[Dict[str, Any], ...], Tuple[Dict[str, Any], ...]]


def resolve_cycle_memo_enabled(env: Optional[Mapping[str, str]] = None) -> bool:
    try:
        from scripts.ci.release_train_common import parse_bool_env
    except ImportError:  # pragma: no cover
        from release_train_common import parse_bool_env  # type: ignore[no-redef]
    return parse_bool_env(AUDIT_CYCLE_MEMO_ENABLED_ENV, default=True, env=env, on_invalid="false", log_prefix="[release-train]")


def resolve_cycle_memo_max_entries(env: Optional[Mapping[str, str]] = None) -> int:
    try:
        from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env
    except ImportError:  # pragma: no cover
        from _release_train_turbo_runtime import parse_bounded_int_env  # type: ignore[no-redef]
    return parse_bounded_int_env(
        AUDIT_CYCLE_MEMO_MAX_ENTRIES_ENV, DEFAULT_AUDIT_CYCLE_MEMO_MAX_ENTRIES,
        min_value=MIN_AUDIT_CYCLE_MEMO_MAX_ENTRIES, max_value=MAX_AUDIT_CYCLE_MEMO_MAX_ENTRIES, env=env,
    )


def _audit_file_entry_key(entry: Any) -> Tuple[str, str, str]:
    if isinstance(entry, Mapping):
        return ("rule", str(entry.get("allowed_path_prefix") or ""), str(entry.get("path_template") or ""))
    if hasattr(entry, "path_template") or hasattr(entry, "allowed_path_prefix"):
        return ("rule", str(getattr(entry, "allowed_path_prefix", "") or ""), str(getattr(entry, "path_template", "") or ""))
    return ("raw", "", str(entry))


def _compliance_fingerprint(compliance: Any) -> str:
    if not (compliance is not None and getattr(compliance, "enabled", False)):
        return "0"
    files = getattr(compliance, "zero_diff_audit_files", ()) or ()
    return "1:" + json.dumps(sorted(_audit_file_entry_key(f) for f in files), ensure_ascii=True)


def build_single_audit_memo_key(
    *, repo_dir: Optional[str], repo: Optional[str], integration_branch: str, main_sha: Optional[str],
    commit_sha: str, subject: str, message: str, sync_pr_compliance: Any,
    has_commit_trusted_fn: bool, has_ancestor_base_fn: bool, has_earlier_bases_fn: bool,
    has_prs_for_commit_fn: bool, has_resolve_pr_fn: bool,
) -> Tuple[str, ...]:
    flags = "".join("1" if b else "0" for b in (
        has_commit_trusted_fn, has_ancestor_base_fn, has_earlier_bases_fn, has_prs_for_commit_fn, has_resolve_pr_fn,
    ))
    return (
        os.path.realpath(repo_dir) if repo_dir else "", str(repo or "").strip().lower(),
        str(integration_branch or ""), str(main_sha or "").strip().lower(),
        commit_sha.strip().lower(), subject, message.strip(), _compliance_fingerprint(sync_pr_compliance), flags,
    )


class CycleAuditMemo:
    """In-cycle, bounded, thread-safe, Fail-Closed memo for immutable audit/git/REST facts."""

    def __init__(self, *, enabled: bool = True, max_entries: int = DEFAULT_AUDIT_CYCLE_MEMO_MAX_ENTRIES) -> None:
        self.enabled = bool(enabled)
        self.max_entries = max(MIN_AUDIT_CYCLE_MEMO_MAX_ENTRIES, min(MAX_AUDIT_CYCLE_MEMO_MAX_ENTRIES, int(max_entries)))
        self._lock = threading.RLock()
        self._commit_messages: Dict[Tuple[str, str], str] = {}
        self._patch_ids: Dict[Tuple[str, str], Optional[str]] = {}
        self._u0_patch_ids: Dict[Tuple[str, str], str] = {}
        self._clean_merges: Dict[Tuple[str, str, str, bool], bool] = {}
        self._main_mentions: Dict[Tuple[str, str, str], Tuple[str, ...]] = {}
        self._ancestors: Dict[Tuple[str, str, str], bool] = {}
        self._rest_trust: Dict[Tuple[str, str], bool] = {}
        self._single_audit: Dict[Tuple[str, ...], _AuditTriple] = {}
        self._logged_once: set[Tuple[str, ...]] = set()
        self._hits: Dict[str, int] = {}
        self._misses: Dict[str, int] = {}

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "CycleAuditMemo":
        enabled = resolve_cycle_memo_enabled(env)
        if not enabled:
            return cls(enabled=False, max_entries=DEFAULT_AUDIT_CYCLE_MEMO_MAX_ENTRIES)
        return cls(enabled=True, max_entries=resolve_cycle_memo_max_entries(env))

    def _put_bounded(self, table: Dict[Any, Any], key: Any, value: Any) -> None:
        if key in table or len(table) < self.max_entries:
            table[key] = value

    def _get(self, table: Dict[Any, Any], bucket: str, key: Any) -> Tuple[bool, Any]:
        with self._lock:
            if key in table:
                self._hits[bucket] = self._hits.get(bucket, 0) + 1
                return True, table[key]
            self._misses[bucket] = self._misses.get(bucket, 0) + 1
        return False, None

    def get_commit_message(self, repo_dir: str, sha: str) -> Tuple[bool, Optional[str]]:
        norm = str(sha or "").strip().lower()
        return self._get(self._commit_messages, "commit_message", (os.path.realpath(repo_dir), norm)) if (self.enabled and repo_dir and is_hex40(norm)) else (False, None)

    def put_commit_message(self, repo_dir: str, sha: str, message: str) -> None:
        norm = str(sha or "").strip().lower()
        if self.enabled and repo_dir and is_hex40(norm) and isinstance(message, str):
            with self._lock:
                self._put_bounded(self._commit_messages, (os.path.realpath(repo_dir), norm), message)

    def prefetch_commit_messages(self, repo_dir: str, shas: Sequence[str], batch_loader: Callable[[str, Sequence[str]], Mapping[str, str]]) -> int:
        if not (self.enabled and repo_dir and shas):
            return 0
        ndir = os.path.realpath(repo_dir)
        with self._lock:
            missing = list(dict.fromkeys(
                norm for raw in shas if is_hex40(norm := str(raw or "").strip().lower()) and (ndir, norm) not in self._commit_messages
            ))
        if not missing:
            return 0
        fetched = batch_loader(repo_dir, missing)
        if not isinstance(fetched, Mapping):
            return 0
        stored = 0
        with self._lock:
            for raw_sha, msg in fetched.items():
                norm = str(raw_sha or "").strip().lower()
                key = (ndir, norm)
                if is_hex40(norm) and isinstance(msg, str) and key not in self._commit_messages and len(self._commit_messages) < self.max_entries:
                    self._commit_messages[key] = msg
                    stored += 1
        return stored

    def get_patch_id(self, repo_dir: str, sha: str) -> Tuple[bool, Optional[str]]:
        norm = str(sha or "").strip().lower()
        return self._get(self._patch_ids, "patch_id", (os.path.realpath(repo_dir), norm)) if (self.enabled and repo_dir and is_hex40(norm)) else (False, None)

    def put_patch_id(self, repo_dir: str, sha: str, patch_id: Optional[str]) -> None:
        norm = str(sha or "").strip().lower()
        if self.enabled and repo_dir and is_hex40(norm) and (patch_id is None or is_hex40(patch_id)):
            with self._lock:
                self._put_bounded(self._patch_ids, (os.path.realpath(repo_dir), norm), patch_id)

    def get_main_mentions(self, repo_dir: str, main_sha: str, target_sha: str) -> Tuple[bool, List[str]]:
        nm, nt = str(main_sha or "").strip().lower(), str(target_sha or "").strip().lower()
        if not (self.enabled and repo_dir and is_hex40(nm) and is_hex40(nt)):
            return False, []
        hit, val = self._get(self._main_mentions, "main_mentions", (os.path.realpath(repo_dir), nm, nt))
        return (True, list(val)) if hit else (False, [])

    def put_main_mentions(self, repo_dir: str, main_sha: str, target_sha: str, matches: Sequence[str]) -> None:
        nm, nt = str(main_sha or "").strip().lower(), str(target_sha or "").strip().lower()
        if self.enabled and repo_dir and is_hex40(nm) and is_hex40(nt):
            clean = tuple(s for raw in matches if is_hex40(s := str(raw or "").strip().lower()))
            with self._lock:
                self._put_bounded(self._main_mentions, (os.path.realpath(repo_dir), nm, nt), clean)

    def get_is_strict_ancestor(self, repo_dir: str, anc_sha: str, desc_sha: str) -> Tuple[bool, bool]:
        na, nd = str(anc_sha or "").strip().lower(), str(desc_sha or "").strip().lower()
        if not (self.enabled and repo_dir and is_hex40(na) and is_hex40(nd)):
            return False, False
        hit, val = self._get(self._ancestors, "ancestor", (os.path.realpath(repo_dir), na, nd))
        return (True, bool(val)) if hit else (False, False)

    def put_is_strict_ancestor(self, repo_dir: str, anc_sha: str, desc_sha: str, value: bool) -> None:
        na, nd = str(anc_sha or "").strip().lower(), str(desc_sha or "").strip().lower()
        if self.enabled and repo_dir and is_hex40(na) and is_hex40(nd):
            with self._lock:
                self._put_bounded(self._ancestors, (os.path.realpath(repo_dir), na, nd), bool(value))

    def get_rest_commit_trust(self, repo: str, sha: str) -> Tuple[bool, bool]:
        nr, ns = str(repo or "").strip().lower(), str(sha or "").strip().lower()
        if not (self.enabled and nr and is_hex40(ns)):
            return False, False
        hit, val = self._get(self._rest_trust, "rest_trust", (nr, ns))
        return (True, bool(val)) if hit else (False, False)

    def put_rest_commit_trust(self, repo: str, sha: str, trusted: bool) -> None:
        nr, ns = str(repo or "").strip().lower(), str(sha or "").strip().lower()
        if self.enabled and nr and is_hex40(ns):
            with self._lock:
                self._put_bounded(self._rest_trust, (nr, ns), bool(trusted))

    def get_single_audit(self, key: Tuple[str, ...]) -> Optional[Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]]:
        if not self.enabled:
            return None
        hit, snap = self._get(self._single_audit, "single_audit", key)
        if not hit:
            return None
        v_s, u_s, ba_s = snap
        return [copy.deepcopy(r) for r in v_s], [copy.deepcopy(r) for r in u_s], [copy.deepcopy(r) for r in ba_s]

    def put_single_audit(self, key: Tuple[str, ...], verified: Sequence[Dict[str, Any]], unverified: Sequence[Dict[str, Any]], blocked: Sequence[Dict[str, Any]]) -> None:
        if not self.enabled:
            return
        snap: _AuditTriple = (
            tuple(copy.deepcopy(r) for r in verified),
            tuple(copy.deepcopy(r) for r in unverified),
            tuple(copy.deepcopy(r) for r in blocked),
        )
        with self._lock:
            self._put_bounded(self._single_audit, key, snap)

    def should_log_once(self, key: Tuple[str, ...]) -> bool:
        if not self.enabled:
            return True
        with self._lock:
            if key in self._logged_once:
                return False
            if len(self._logged_once) < self.max_entries:
                self._logged_once.add(key)
            return True

    def get_u0_patch_id(self, repo_dir: str, sha: str) -> Tuple[bool, str]:
        norm = str(sha or "").strip().lower()
        if not (self.enabled and repo_dir and is_hex40(norm)):
            return False, ""
        hit, val = self._get(self._u0_patch_ids, "u0_patch_id", (os.path.realpath(repo_dir), norm))
        return (True, str(val)) if hit else (False, "")

    def put_u0_patch_id(self, repo_dir: str, sha: str, patch_id: str) -> None:
        norm = str(sha or "").strip().lower()
        if self.enabled and repo_dir and is_hex40(norm) and isinstance(patch_id, str):
            with self._lock:
                self._put_bounded(self._u0_patch_ids, (os.path.realpath(repo_dir), norm), patch_id)

    def get_clean_merge(self, repo_dir: str, commit_sha: str, main_sha: str, has_trust_verifier: bool) -> Tuple[bool, bool]:
        nc, nm = str(commit_sha or "").strip().lower(), str(main_sha or "").strip().lower()
        if not (self.enabled and repo_dir and is_hex40(nc) and is_hex40(nm)):
            return False, False
        hit, val = self._get(self._clean_merges, "clean_merge", (os.path.realpath(repo_dir), nc, nm, bool(has_trust_verifier)))
        return (True, bool(val)) if hit else (False, False)

    def put_clean_merge(self, repo_dir: str, commit_sha: str, main_sha: str, has_trust_verifier: bool, value: bool) -> None:
        nc, nm = str(commit_sha or "").strip().lower(), str(main_sha or "").strip().lower()
        if self.enabled and repo_dir and is_hex40(nc) and is_hex40(nm):
            with self._lock:
                self._put_bounded(self._clean_merges, (os.path.realpath(repo_dir), nc, nm, bool(has_trust_verifier)), bool(value))

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "hits": dict(self._hits),
                "misses": dict(self._misses),
                "entries": {
                    "commit_message": len(self._commit_messages), "patch_id": len(self._patch_ids),
                    "main_mentions": len(self._main_mentions), "ancestor": len(self._ancestors),
                    "rest_trust": len(self._rest_trust), "single_audit": len(self._single_audit),
                },
            }


def memo_log_once(cycle_memo: Any, key: Tuple[str, ...], message: str) -> None:
    if cycle_memo is None or cycle_memo.should_log_once(key):
        print(message, file=sys.stderr)


def maybe_prefetch_tail_messages(cycle_memo: Any, repo_dir: Optional[str], tail_shas: Sequence[str], batch_loader: Callable[[str, Sequence[str]], Mapping[str, str]]) -> None:
    if cycle_memo is not None and repo_dir and tail_shas:
        cycle_memo.prefetch_commit_messages(repo_dir, tail_shas, batch_loader)


def _compute_git_patch_id(
    repo_dir: str,
    commit_sha: str,
    *,
    cycle_memo: Any = None,
) -> Optional[str]:
    if not is_hex40(commit_sha):
        return None
    if cycle_memo is not None:
        hit, cached = cycle_memo.get_patch_id(repo_dir, commit_sha)
        if hit:
            return cached
    try:
        sp = _run_git(["git", "show", "--no-color", commit_sha], cwd=repo_dir, timeout=60)
        if sp.returncode != 0 or not sp.stdout:
            return None
        pp = _run_git(["git", "patch-id", "--stable"], cwd=repo_dir, input_text=sp.stdout, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return None
    if pp.returncode != 0:
        return None
    first = pp.stdout.strip().splitlines()[0].split() if pp.stdout.strip() else []
    pid = first[0].lower() if first and is_hex40(first[0].lower()) else None
    if cycle_memo is not None:
        cycle_memo.put_patch_id(repo_dir, commit_sha, pid)
    return pid


def _find_main_commits_mentioning_sha(
    repo_dir: str,
    main_sha: str,
    target_sha: str,
    *,
    cycle_memo: Any = None,
) -> List[str]:
    if not (is_hex40(main_sha) and is_hex40(target_sha)):
        return []
    if cycle_memo is not None:
        hit, cached = cycle_memo.get_main_mentions(repo_dir, main_sha, target_sha)
        if hit:
            return cached
    try:
        proc = _run_git(["git", "log", "--format=%H", f"--grep={target_sha}", main_sha], cwd=repo_dir, timeout=60)
    except (subprocess.TimeoutExpired, OSError):
        return []
    if proc.returncode != 0:
        return []
    matches = [ln.strip().lower() for ln in proc.stdout.splitlines() if is_hex40(ln.strip().lower())]
    if cycle_memo is not None:
        cycle_memo.put_main_mentions(repo_dir, main_sha, target_sha, matches)
    return matches


def _matching_replayed_sources(
    u_sha: str,
    m_sha: str,
    repo_dir: str,
    replayed_pool: Sequence[str],
    patch_cache: Dict[str, Optional[str]],
    *,
    ref_extractor: Callable[[Optional[str]], frozenset[str]] = _extract_main_verified_commit_refs,
    cycle_memo: Any = None,
) -> List[str]:
    if _is_strict_git_ancestor(repo_dir, u_sha, m_sha, cycle_memo=cycle_memo):
        return [m_sha]
    if not replayed_pool:
        return []
    if m_sha not in patch_cache:
        m_pid = _compute_git_patch_id(repo_dir, m_sha, cycle_memo=cycle_memo)
        patch_cache[m_sha] = m_pid
    else:
        m_pid = patch_cache[m_sha]
    if not m_pid:
        return []
    out: List[str] = []
    for s_sha in replayed_pool:
        if not (
            u_sha in ref_extractor(_read_git_commit_message(repo_dir, s_sha, cycle_memo=cycle_memo))
            and _is_strict_git_ancestor(repo_dir, u_sha, s_sha, cycle_memo=cycle_memo)
        ):
            continue
        if s_sha not in patch_cache:
            patch_cache[s_sha] = _compute_git_patch_id(repo_dir, s_sha, cycle_memo=cycle_memo)
        if patch_cache[s_sha] == m_pid:
            out.append(s_sha)
    return out


def _verify_promoted_source_pr(
    s_sha: str,
    repo_dir: str,
    audit_commit_fn: Callable[[Dict[str, Any]], List[Dict[str, Any]]],
    *,
    cycle_memo: Any = None,
) -> Optional[int]:
    msg = _read_git_commit_message(repo_dir, s_sha, cycle_memo=cycle_memo) or ""
    for item in audit_commit_fn({"sha": s_sha, "subject": msg.splitlines()[0] if msg else "", "message": msg}):
        meta, commit, pr_num = item.get("pr_meta"), item.get("commit"), item.get("pr_number")
        v_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        merge_sha = str((meta.get("mergeCommit") or {}).get("oid") or "").strip().lower() if isinstance(meta, Mapping) and isinstance(meta.get("mergeCommit"), Mapping) else ""
        if not _is_retroactively_promoted(item) and is_positive_int(pr_num) and v_sha == s_sha and isinstance(meta, Mapping) and str(meta.get("state") or "").upper() == "MERGED" and meta.get("mergedAt") and merge_sha == s_sha:
            return pr_num
    return None


def skip_bare_commits_superseded_on_main(
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_dir: Optional[str],
    main_sha: Optional[str],
    already_replayed_shas: Sequence[str] | set[str] = (),
    audit_commit_fn: Optional[Callable[[Dict[str, Any]], List[Dict[str, Any]]]] = None,
    cycle_memo: Any = None,
) -> List[Dict[str, Any]]:
    """Fail-closed skip for bare commits superseded/attested by a verified PR on main."""
    norm_main = str(main_sha or "").strip().lower()
    if not (unverified and repo_dir and is_hex40(norm_main) and audit_commit_fn is not None):
        return list(unverified)
    replayed_pool = [sha for raw in already_replayed_shas if is_hex40(sha := str(raw or "").strip().lower())]
    patch_cache: Dict[str, Optional[str]] = {}
    remaining: List[Dict[str, Any]] = []
    for rec in unverified:
        commit = rec.get("commit")
        u_sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
        if rec.get("metadata_validation_error") or rec.get("structural_skip") or rec.get("pr_number") is not None or rec.get("confirmed_bare_commit") is not True or not is_hex40(u_sha):
            remaining.append(rec)
            continue
        matched = next(
            (
                (pr, s_sha, m_sha)
                for m_sha in _find_main_commits_mentioning_sha(repo_dir, norm_main, u_sha, cycle_memo=cycle_memo)
                if u_sha in _extract_main_verified_commit_refs(_read_git_commit_message(repo_dir, m_sha, cycle_memo=cycle_memo))
                for s_sha in _matching_replayed_sources(u_sha, m_sha, repo_dir, replayed_pool, patch_cache, cycle_memo=cycle_memo)
                if (pr := _verify_promoted_source_pr(s_sha, repo_dir, audit_commit_fn, cycle_memo=cycle_memo)) is not None
            ),
            None,
        )
        if matched is None:
            remaining.append(rec)
            continue
        memo_log_once(cycle_memo, ("skip_bare_main", u_sha, str(matched[0]), matched[1], matched[2]), f"INFO: skipping bare commit {u_sha[:12]} already superseded/attested on main by verified PR #{matched[0]} ({matched[1][:12]} -> {matched[2][:12]})")
    return remaining


def _find_promoted_main_attestor(
    u_sha: str,
    repo_dir: str,
    norm_main: str,
    replayed_pool: Sequence[str],
    patch_cache: Dict[str, Optional[str]],
    audit_commit_fn: Callable[[Dict[str, Any]], List[Dict[str, Any]]],
    *,
    cycle_memo: Any = None,
) -> Optional[Tuple[int, str]]:
    for m_sha in _find_main_commits_mentioning_sha(repo_dir, norm_main, u_sha, cycle_memo=cycle_memo):
        if u_sha in parse_retroactive_attestation_commits(_read_git_commit_message(repo_dir, m_sha, cycle_memo=cycle_memo)):
            for s_sha in _matching_replayed_sources(u_sha, m_sha, repo_dir, replayed_pool, patch_cache, ref_extractor=parse_retroactive_attestation_commits, cycle_memo=cycle_memo):
                if (pr := _verify_promoted_source_pr(s_sha, repo_dir, audit_commit_fn, cycle_memo=cycle_memo)) is not None:
                    return pr, m_sha
    return None


def _eligible_promoted_pr_sha(rec: Mapping[str, Any], verified_shas: set[str]) -> str:
    commit = rec.get("commit")
    sha = str(commit.get("sha") or "").strip().lower() if isinstance(commit, Mapping) else ""
    if not is_hex40(sha) or sha in verified_shas or not is_positive_int(rec.get("pr_number")) or rec.get("metadata_validation_error") or rec.get("structural_skip") or _has_hard_non_convergeable_label(rec):
        return ""
    return sha


def promote_pr_records_attested_on_main(
    verified: Sequence[Dict[str, Any]],
    unverified: Sequence[Dict[str, Any]],
    *,
    repo_dir: Optional[str],
    main_sha: Optional[str],
    already_replayed_shas: Sequence[str] | set[str],
    audit_commit_fn: Optional[Callable[[Dict[str, Any]], List[Dict[str, Any]]]],
    append_verified_via_fn: Callable[[Dict[str, Any], str], None],
    blocked_attestors: Optional[Sequence[Dict[str, Any]]] = None,
    commit_order: Optional[Mapping[str, int]] = None,
    cycle_memo: Any = None,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Promote PR records retroactively attested by a verified PR already promoted to main."""
    norm_main = str(main_sha or "").strip().lower()
    if not (repo_dir and is_hex40(norm_main) and audit_commit_fn is not None and (unverified or blocked_attestors)):
        return list(verified), list(unverified)
    replayed_pool = [sha for raw in already_replayed_shas if is_hex40(sha := str(raw or "").strip().lower())]
    verified_shas = {str(rec["commit"].get("sha") or "").strip().lower() for rec in verified if isinstance(rec.get("commit"), Mapping)}
    patch_cache: Dict[str, Optional[str]] = {}; promoted: List[Dict[str, Any]] = []; remaining: List[Dict[str, Any]] = []
    for from_blocked, rec in [*((False, r) for r in unverified), *((True, r) for r in (blocked_attestors or ()))]:
        u_sha = _eligible_promoted_pr_sha(rec, verified_shas)
        hit = _find_promoted_main_attestor(u_sha, repo_dir, norm_main, replayed_pool, patch_cache, audit_commit_fn, cycle_memo=cycle_memo) if u_sha else None
        if hit is None:
            if not from_blocked:
                remaining.append(rec)
            continue
        verified_shas.add(u_sha)
        upgraded = dict(rec)
        if (prior_reason := upgraded.pop("reason", None)) is not None:
            upgraded["prior_reason"] = prior_reason
        append_verified_via_fn(upgraded, "retroactive_pr_attestation")
        upgraded.update({"attested_by_pr": hit[0], "attested_by_promoted_main_pr": True, "attested_by_promoted_main_sha": hit[1]})
        promoted.append(upgraded)
    if not promoted:
        return list(verified), remaining
    combined = list(verified) + promoted
    if commit_order:
        combined.sort(key=lambda item: commit_order.get(str(item["commit"].get("sha") or "").strip().lower() if isinstance(item.get("commit"), Mapping) else "", len(commit_order)))
    return combined, remaining

"""Single-cycle, bounded, thread-safe, Fail-Closed memoization for integration audits."""
from __future__ import annotations

import copy
import os
import sys
import threading
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("_release_train_cycle_memo", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._release_train_cycle_memo", sys.modules[__name__])

try:
    from scripts.ci.release_train_common import is_hex40, parse_bool_env
    from scripts.ci._release_train_turbo_runtime import parse_bounded_int_env
except ImportError:  # pragma: no cover
    from release_train_common import is_hex40, parse_bool_env  # type: ignore[no-redef]
    from _release_train_turbo_runtime import parse_bounded_int_env  # type: ignore[no-redef]

AUDIT_CYCLE_MEMO_ENABLED_ENV = "AIMBA_AUDIT_CYCLE_MEMO"
AUDIT_CYCLE_MEMO_MAX_ENTRIES_ENV = "AIMBA_AUDIT_CYCLE_MEMO_MAX_ENTRIES"
DEFAULT_AUDIT_CYCLE_MEMO_MAX_ENTRIES = 4096
MIN_AUDIT_CYCLE_MEMO_MAX_ENTRIES = 64
MAX_AUDIT_CYCLE_MEMO_MAX_ENTRIES = 50000

_AuditTriple = Tuple[Tuple[Dict[str, Any], ...], Tuple[Dict[str, Any], ...], Tuple[Dict[str, Any], ...]]


def _norm_dir(repo_dir: str) -> str:
    return os.path.realpath(repo_dir) if repo_dir else ""


def _norm_sha(sha: str) -> str:
    return str(sha or "").strip().lower()


def resolve_cycle_memo_enabled(env: Optional[Mapping[str, str]] = None) -> bool:
    return parse_bool_env(
        AUDIT_CYCLE_MEMO_ENABLED_ENV,
        default=True,
        env=env,
        on_invalid="false",
        log_prefix="[release-train]",
    )


def resolve_cycle_memo_max_entries(env: Optional[Mapping[str, str]] = None) -> int:
    return parse_bounded_int_env(
        AUDIT_CYCLE_MEMO_MAX_ENTRIES_ENV,
        DEFAULT_AUDIT_CYCLE_MEMO_MAX_ENTRIES,
        min_value=MIN_AUDIT_CYCLE_MEMO_MAX_ENTRIES,
        max_value=MAX_AUDIT_CYCLE_MEMO_MAX_ENTRIES,
        env=env,
    )


class CycleAuditMemo:
    """In-cycle only, Fail-Closed memo for immutable audit/git/REST facts.

    - Exceptions, timeouts, non-zero exit codes, transient outcomes, and malformed
      metadata errors are never cached.
    - Every sub-table is capped at ``max_entries`` to prevent unbounded memory growth.
    - Mutable audit records are deep-copied on store and load to prevent aliasing bugs.
    - Never persisted to disk and never shared across cycles.
    """

    def __init__(self, *, enabled: bool = True, max_entries: int = DEFAULT_AUDIT_CYCLE_MEMO_MAX_ENTRIES) -> None:
        self.enabled = bool(enabled)
        self.max_entries = max(
            MIN_AUDIT_CYCLE_MEMO_MAX_ENTRIES,
            min(MAX_AUDIT_CYCLE_MEMO_MAX_ENTRIES, int(max_entries)),
        )
        self._lock = threading.RLock()
        self._commit_messages: Dict[Tuple[str, str], str] = {}
        self._patch_ids: Dict[Tuple[str, str], Optional[str]] = {}
        self._main_mentions: Dict[Tuple[str, str, str], Tuple[str, ...]] = {}
        self._ancestors: Dict[Tuple[str, str, str], bool] = {}
        self._rest_trust: Dict[Tuple[str, str], bool] = {}
        self._single_audit: Dict[Tuple[str, ...], _AuditTriple] = {}
        self._logged_once: set[Tuple[str, ...]] = set()
        self._hits: Dict[str, int] = {}
        self._misses: Dict[str, int] = {}

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "CycleAuditMemo":
        return cls(
            enabled=resolve_cycle_memo_enabled(env),
            max_entries=resolve_cycle_memo_max_entries(env),
        )

    def _hit(self, bucket: str) -> None:
        self._hits[bucket] = self._hits.get(bucket, 0) + 1

    def _miss(self, bucket: str) -> None:
        self._misses[bucket] = self._misses.get(bucket, 0) + 1

    def _put_bounded(self, table: Dict[Any, Any], key: Any, value: Any) -> None:
        if key in table or len(table) < self.max_entries:
            table[key] = value

    def get_commit_message(self, repo_dir: str, commit_sha: str) -> Tuple[bool, Optional[str]]:
        norm = _norm_sha(commit_sha)
        if not (self.enabled and repo_dir and is_hex40(norm)):
            return False, None
        key = (_norm_dir(repo_dir), norm)
        with self._lock:
            if key in self._commit_messages:
                self._hit("commit_message")
                return True, self._commit_messages[key]
            self._miss("commit_message")
        return False, None

    def put_commit_message(self, repo_dir: str, commit_sha: str, message: str) -> None:
        norm = _norm_sha(commit_sha)
        if not (self.enabled and repo_dir and is_hex40(norm) and isinstance(message, str)):
            return
        key = (_norm_dir(repo_dir), norm)
        with self._lock:
            self._put_bounded(self._commit_messages, key, message)

    def prefetch_commit_messages(
        self,
        repo_dir: str,
        shas: Sequence[str],
        batch_loader: Callable[[str, Sequence[str]], Mapping[str, str]],
    ) -> int:
        if not (self.enabled and repo_dir and shas):
            return 0
        ndir = _norm_dir(repo_dir)
        missing: List[str] = []
        seen: set[str] = set()
        with self._lock:
            for raw in shas:
                norm = _norm_sha(raw)
                if not is_hex40(norm) or norm in seen:
                    continue
                seen.add(norm)
                if (ndir, norm) not in self._commit_messages:
                    missing.append(norm)
        if not missing:
            return 0
        fetched = batch_loader(repo_dir, missing)
        if not isinstance(fetched, Mapping):
            return 0
        stored = 0
        with self._lock:
            for raw_sha, msg in fetched.items():
                norm = _norm_sha(raw_sha)
                if is_hex40(norm) and isinstance(msg, str):
                    key = (ndir, norm)
                    if key not in self._commit_messages and len(self._commit_messages) < self.max_entries:
                        self._commit_messages[key] = msg
                        stored += 1
        return stored

    def get_patch_id(self, repo_dir: str, commit_sha: str) -> Tuple[bool, Optional[str]]:
        norm = _norm_sha(commit_sha)
        if not (self.enabled and repo_dir and is_hex40(norm)):
            return False, None
        key = (_norm_dir(repo_dir), norm)
        with self._lock:
            if key in self._patch_ids:
                self._hit("patch_id")
                return True, self._patch_ids[key]
            self._miss("patch_id")
        return False, None

    def put_patch_id(self, repo_dir: str, commit_sha: str, patch_id: Optional[str]) -> None:
        norm = _norm_sha(commit_sha)
        if not (self.enabled and repo_dir and is_hex40(norm)):
            return
        if patch_id is not None and not is_hex40(patch_id):
            return
        with self._lock:
            self._put_bounded(self._patch_ids, (_norm_dir(repo_dir), norm), patch_id)

    def get_main_mentions(self, repo_dir: str, main_sha: str, target_sha: str) -> Tuple[bool, List[str]]:
        n_main, n_target = _norm_sha(main_sha), _norm_sha(target_sha)
        if not (self.enabled and repo_dir and is_hex40(n_main) and is_hex40(n_target)):
            return False, []
        key = (_norm_dir(repo_dir), n_main, n_target)
        with self._lock:
            if key in self._main_mentions:
                self._hit("main_mentions")
                return True, list(self._main_mentions[key])
            self._miss("main_mentions")
        return False, []

    def put_main_mentions(self, repo_dir: str, main_sha: str, target_sha: str, matches: Sequence[str]) -> None:
        n_main, n_target = _norm_sha(main_sha), _norm_sha(target_sha)
        if not (self.enabled and repo_dir and is_hex40(n_main) and is_hex40(n_target)):
            return
        clean = tuple(s for raw in matches if is_hex40(s := _norm_sha(raw)))
        with self._lock:
            self._put_bounded(self._main_mentions, (_norm_dir(repo_dir), n_main, n_target), clean)

    def get_is_strict_ancestor(self, repo_dir: str, ancestor_sha: str, descendant_sha: str) -> Tuple[bool, bool]:
        n_anc, n_desc = _norm_sha(ancestor_sha), _norm_sha(descendant_sha)
        if not (self.enabled and repo_dir and is_hex40(n_anc) and is_hex40(n_desc)):
            return False, False
        key = (_norm_dir(repo_dir), n_anc, n_desc)
        with self._lock:
            if key in self._ancestors:
                self._hit("ancestor")
                return True, self._ancestors[key]
            self._miss("ancestor")
        return False, False

    def put_is_strict_ancestor(self, repo_dir: str, ancestor_sha: str, descendant_sha: str, value: bool) -> None:
        n_anc, n_desc = _norm_sha(ancestor_sha), _norm_sha(descendant_sha)
        if not (self.enabled and repo_dir and is_hex40(n_anc) and is_hex40(n_desc)):
            return
        with self._lock:
            self._put_bounded(self._ancestors, (_norm_dir(repo_dir), n_anc, n_desc), bool(value))

    def get_rest_commit_trust(self, repo: str, commit_sha: str) -> Tuple[bool, bool]:
        n_repo, n_sha = str(repo or "").strip().lower(), _norm_sha(commit_sha)
        if not (self.enabled and n_repo and is_hex40(n_sha)):
            return False, False
        key = (n_repo, n_sha)
        with self._lock:
            if key in self._rest_trust:
                self._hit("rest_trust")
                return True, self._rest_trust[key]
            self._miss("rest_trust")
        return False, False

    def put_rest_commit_trust(self, repo: str, commit_sha: str, trusted: bool) -> None:
        n_repo, n_sha = str(repo or "").strip().lower(), _norm_sha(commit_sha)
        if not (self.enabled and n_repo and is_hex40(n_sha)):
            return
        with self._lock:
            self._put_bounded(self._rest_trust, (n_repo, n_sha), bool(trusted))

    def get_single_audit(
        self, key: Tuple[str, ...]
    ) -> Optional[Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[Dict[str, Any]]]]:
        if not self.enabled:
            return None
        with self._lock:
            snap = self._single_audit.get(key)
            if snap is None:
                self._miss("single_audit")
                return None
            self._hit("single_audit")
            v_s, u_s, ba_s = snap
            return (
                [copy.deepcopy(r) for r in v_s],
                [copy.deepcopy(r) for r in u_s],
                [copy.deepcopy(r) for r in ba_s],
            )

    def put_single_audit(
        self,
        key: Tuple[str, ...],
        verified: Sequence[Dict[str, Any]],
        unverified: Sequence[Dict[str, Any]],
        blocked_attestors: Sequence[Dict[str, Any]],
    ) -> None:
        if not self.enabled:
            return
        snap: _AuditTriple = (
            tuple(copy.deepcopy(r) for r in verified),
            tuple(copy.deepcopy(r) for r in unverified),
            tuple(copy.deepcopy(r) for r in blocked_attestors),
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

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "hits": dict(self._hits),
                "misses": dict(self._misses),
                "entries": {
                    "commit_message": len(self._commit_messages),
                    "patch_id": len(self._patch_ids),
                    "main_mentions": len(self._main_mentions),
                    "ancestor": len(self._ancestors),
                    "rest_trust": len(self._rest_trust),
                    "single_audit": len(self._single_audit),
                },
            }

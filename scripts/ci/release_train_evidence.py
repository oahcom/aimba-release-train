"""Machine-verifiable review evidence, V1/V2 schema cutoff, strict verdict parsing, and integration rebase verification."""
from __future__ import annotations

import inspect, json, os, re, sqlite3, subprocess, sys, time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, Mapping, Optional, Sequence, Tuple

sys.modules.setdefault("release_train_evidence", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_evidence", sys.modules[__name__])

if __package__:
    from ._release_train_diff_fingerprint import check_pr_evidence_inheritance
    from . import release_train_common as _common
    from . import release_train_receipt_ledger as _ledger
else:
    from _release_train_diff_fingerprint import check_pr_evidence_inheritance
    import release_train_common as _common
    import release_train_receipt_ledger as _ledger

_comment_body = _common.extract_comment_body
ra = _common._ra
for _k in (
    "parse_strict_final_verdict", "_strip_markdown_code", "_normalize_verdict_value",
    "_HTML_TAG_RE", "_ATX_HEADING_RE", "_VERDICT_HEADING_RE", "_VERDICT_KV_LINE_RE",
    "_NARRATIVE_SUMMARY_KV_LINE_RE", "_LEADING_VERDICT_TOKEN_RE", "_VERDICT_JSON_RE",
    "_STANDALONE_VERDICT_TOKENS", "_HARD_VETO_RE", "_GLOBAL_CONFLICT_RE",
    "_NARRATIVE_CONFLICT_RE", "_has_global_conflict", "_has_hard_veto",
):
    globals()[_k] = getattr(_common, _k)
ALLOWED_REVIEW_PROVIDERS, CHATGPT_REVIEW_PROVIDERS, GEMINI_REVIEW_PROVIDERS = _ledger.ALLOWED_REVIEW_PROVIDERS, _ledger.CHATGPT_REVIEW_PROVIDERS, _ledger.GEMINI_REVIEW_PROVIDERS
HEX40_RE, HEX_SHA_RE, SHA256_HEX_RE, UUID_SESSION_RE = _ledger.HEX40_RE, _ledger.HEX_SHA_RE, _ledger.SHA256_HEX_RE, _ledger.UUID_SESSION_RE
NON_CHATGPT_WORKER_RE, GEMINI_REVIEWER_RE, REVIEW_PROMPT_INTENT_RE = _ledger.NON_CHATGPT_WORKER_RE, _ledger.GEMINI_REVIEWER_RE, _ledger.REVIEW_PROMPT_INTENT_RE
CANONICAL_NON_CHATGPT_WORKER_RE, WORKER_PLACEHOLDER_SUFFIX_RE = _common.CANONICAL_NON_CHATGPT_WORKER_RE, _common.WORKER_PLACEHOLDER_SUFFIX_RE
validate_canonical_worker_session, check_pr_body_static_hazards = _common.validate_canonical_worker_session, _common.check_pr_body_static_hazards
_REVIEW_PROMPT_INTENT_RE, sha256_text, validate_repo_slug = REVIEW_PROMPT_INTENT_RE, _ledger.sha256_text, _ledger.validate_repo_slug
normalize_review_provider, is_gemini_review_provider, resolve_reviewer_providers = _ledger.normalize_review_provider, _ledger.is_gemini_review_provider, _ledger.resolve_reviewer_providers
validate_session_ids, open_readonly_sqlite = _ledger.validate_session_ids, _ledger.open_readonly_sqlite
owner_prompt_matches = _owner_prompt_matches = _ledger.owner_prompt_matches
validate_reviewer_prompt_bindings, validate_reviewer_receipt_digests = _ledger.validate_reviewer_prompt_bindings, _ledger.validate_reviewer_receipt_digests
find_sha_bound_send_turn, _read_snapshot_reply, _resolve_verified_raw_reply = _ledger.find_sha_bound_send_turn, _ledger._read_snapshot_reply, _ledger._resolve_verified_raw_reply
_text_hints_sha, _valid_row_bound_to_owner, _corrupt_row_bound_to_owner = _ledger._text_hints_sha, _ledger._valid_row_bound_to_owner, _ledger._corrupt_row_bound_to_owner
_parse_durable_owner_reply, _PROMPT_EXPLICIT_OWNER_RE, _crbo = _ledger._parse_durable_owner_reply, _ledger._PROMPT_EXPLICIT_OWNER_RE, _ledger._corrupt_row_bound_to_owner
verify_owner_session_in_sqlite, find_verified_owner_session_in_sqlite = _ledger.verify_owner_session_in_sqlite, _ledger.find_verified_owner_session_in_sqlite
verify_gemini_owner_session_in_receipts, find_verified_gemini_owner_session_in_receipts = _ledger.verify_gemini_owner_session_in_receipts, _ledger.find_verified_gemini_owner_session_in_receipts
verify_gemini_pr_review_receipt = _ledger.verify_gemini_pr_review_receipt
extract_reviewer_receipt_from_sqlite = _ledger.extract_reviewer_receipt_from_sqlite
verify_review_sessions_with_providers = _ledger.verify_review_sessions_with_providers

DEFAULT_SESSION_DB = "/var/lib/so-mcp/work-items.sqlite3"
EVIDENCE_SCHEMA_V1, EVIDENCE_SCHEMA_V2, LATEST_EVIDENCE_SCHEMA_VERSION = 1, 2, 2
DEFAULT_SCHEMA_V2_CUTOFF_UTC, SCHEMA_CUTOFF_ENV_VAR = "2026-12-10T06:00:00Z", "AIMBA_EVIDENCE_SCHEMA_V2_CUTOFF"
MIN_GIT_VERSION_FOR_MERGE_TREE = (2, 40)
CANONICAL_EVIDENCE_FIELDS: Tuple[str, ...] = (
    "head_sha", "worker_session", "reviewer_1", "reviewer_2", "verdict",
    "reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256", "reviewer_1_reply", "reviewer_2_reply",
)
REVIEW_EVIDENCE_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->")
_MULTILINE_MARKER_RE = re.compile(r"<!--\s*AIMBA_REVIEW_EVIDENCE:\s*(\{.*?\})\s*-->", re.S)
_HEX_PREFIX_RE, _GIT_VERSION_RE = re.compile(r"^[0-9a-fA-F]{12,39}$"), re.compile(r"\bgit\s+version\s+(\d+)\.(\d+)(?:\.(\d+))?")

class UnsupportedGitVersionError(RuntimeError):
    """Raised Fail-Closed when git < 2.40 cannot run merge-tree --merge-base=."""

def normalize_timestamp_field(value: Any) -> str:
    return str(value or "").strip()
def _parse_utc_timestamp(raw: str) -> datetime:
    cleaned = str(raw or "").strip()
    if not cleaned:
        raise ValueError("empty timestamp")
    dt = datetime.fromisoformat(cleaned[:-1] + "+00:00" if cleaned.endswith(("Z", "z")) else cleaned)
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError("timezone offset is required")
    return dt.astimezone(timezone.utc)

def get_schema_version_cutoffs(rule_cutoffs: Optional[Mapping[int, str]] = None) -> Dict[int, datetime]:
    raw_map = rule_cutoffs if rule_cutoffs is not None else {EVIDENCE_SCHEMA_V2: os.environ.get(SCHEMA_CUTOFF_ENV_VAR, "").strip() or DEFAULT_SCHEMA_V2_CUTOFF_UTC}
    parsed: Dict[int, datetime] = {}
    for ver, raw_ts in raw_map.items():
        if isinstance(ver, bool) or not isinstance(ver, int) or not (EVIDENCE_SCHEMA_V2 <= ver <= LATEST_EVIDENCE_SCHEMA_VERSION):
            raise ValueError(f"unsupported cutoff schema version {ver!r}")
        parsed[ver] = _parse_utc_timestamp(raw_ts)
    return parsed

def resolve_required_schema_version(
    *, commit_timestamp: Optional[str] = None, min_schema_version: Optional[int] = None,
    rule_cutoffs: Optional[Mapping[int, str]] = None,
) -> Tuple[Optional[int], Optional[str]]:
    floor_ver, cutoff_ver = EVIDENCE_SCHEMA_V1, EVIDENCE_SCHEMA_V1
    if min_schema_version is not None:
        if isinstance(min_schema_version, bool) or not isinstance(min_schema_version, int) or not (EVIDENCE_SCHEMA_V1 <= min_schema_version <= LATEST_EVIDENCE_SCHEMA_VERSION):
            return None, f"invalid min_schema_version {min_schema_version!r}"
        floor_ver = min_schema_version
    if commit_timestamp is not None:
        if not isinstance(commit_timestamp, str) or not commit_timestamp.strip():
            return None, f"invalid commit_timestamp {commit_timestamp!r}"
        try:
            commit_dt = _parse_utc_timestamp(commit_timestamp)
        except ValueError as exc:
            return None, f"invalid commit_timestamp {commit_timestamp!r}: {exc}"
        try:
            cutoffs = get_schema_version_cutoffs(rule_cutoffs)
        except ValueError as exc:
            return None, f"invalid schema cutoff configuration: {exc}"
        for ver, cutoff_dt in sorted(cutoffs.items()):
            if commit_dt >= cutoff_dt:
                cutoff_ver = ver
    return max(floor_ver, cutoff_ver), None

def resolve_selection_commit_timestamp(created_at: str, now: Optional[datetime] = None) -> str:
    cleaned = str(created_at or "").strip()
    if not cleaned:
        return ""
    try:
        created_dt = _parse_utc_timestamp(cleaned)
    except ValueError:
        return cleaned
    if now is not None and (now.tzinfo is None or now.utcoffset() is None):
        raise ValueError("now must be timezone-aware")
    now_utc = datetime.now(timezone.utc) if now is None else now.astimezone(timezone.utc)
    return max(created_dt, now_utc).isoformat().replace("+00:00", "Z")

def validate_schema_version_and_v2_fields(obj: Dict[str, Any], head_sha: str, required_ver: int, *, strict_verdict_fn: Any = None) -> Tuple[bool, str]:
    eff_ver = required_ver
    if (decl := obj.get("schema_version")) is not None:
        if isinstance(decl, bool) or not isinstance(decl, int) or not (EVIDENCE_SCHEMA_V1 <= decl <= LATEST_EVIDENCE_SCHEMA_VERSION):
            return False, f"invalid evidence schema_version {decl!r}"
        if decl < required_ver:
            return False, f"evidence schema_version {decl} is below required v{required_ver} (cannot downgrade past cutoff)"
        eff_ver = max(required_ver, decl)
    if eff_ver < EVIDENCE_SCHEMA_V2:
        return True, "ok"
    ev_sha = str(obj.get("head_sha") or "")
    if not HEX40_RE.fullmatch(ev_sha):
        return False, f"schema v2 requires full 40-char hex head_sha, got {ev_sha!r}"
    if ev_sha.lower() != head_sha.strip().lower():
        return False, f"schema v2 head_sha {ev_sha[:12]} does not exactly match {head_sha[:12]}"
    for field in CANONICAL_EVIDENCE_FIELDS:
        if not isinstance(obj.get(field), str) or not obj[field].strip():
            return False, f"schema v2 missing or empty required field {field!r}"
    for key in ("reviewer_1_prompt_sha256", "reviewer_2_prompt_sha256"):
        if not SHA256_HEX_RE.fullmatch(obj[key]):
            return False, f"schema v2 invalid 64-char hex digest for {key}"
    if obj["reviewer_1_reply"].strip() == obj["reviewer_2_reply"].strip():
        return False, "reviewer_1 and reviewer_2 share identical reply (duplicated review output)"
    if strict_verdict_fn is not None:
        for role in ("reviewer_1", "reviewer_2"):
            ok_v, v_err = strict_verdict_fn(obj[f"{role}_reply"])
            if not ok_v:
                return False, f"schema v2 {role}_reply strict verdict check failed: {v_err}"
    return True, "ok"

def is_valid_evidence_sha(raw: Any) -> bool:
    return isinstance(raw, str) and bool(HEX_SHA_RE.fullmatch(raw))
def evidence_sha_matches(head_sha: str, evidence_sha: str, *, case_insensitive: bool = False) -> bool:
    h, e = (head_sha.lower(), evidence_sha.lower()) if case_insensitive else (head_sha, evidence_sha)
    return bool(h and e) and (h.startswith(e) or e == h)
def iter_review_evidence_markers(body: str, *, pattern: re.Pattern[str] = REVIEW_EVIDENCE_RE) -> Iterator[Tuple[str, Dict[str, Any]]]:
    for match in pattern.finditer(body or ""):
        try:
            obj = json.loads(match.group(1))
        except (TypeError, json.JSONDecodeError):
            continue
        if isinstance(obj, dict):
            yield match.group(0), obj
def render_review_evidence_marker(payload: Mapping[str, Any]) -> str:
    encoded = json.dumps(dict(payload), ensure_ascii=False, separators=(",", ":")).replace("-->", "--\\u003e")
    return f"<!-- AIMBA_REVIEW_EVIDENCE: {encoded} -->"
def _ev_str(obj: Mapping[str, Any], key: str, *, strip: bool = True) -> str:
    val = str(obj.get(key) or "")
    return val.strip() if strip else val

def _extract_combine_shas(obj: Mapping[str, Any]) -> List[str]:
    raw_comb = obj.get("combine_with_commits")
    if not isinstance(raw_comb, Sequence) or isinstance(raw_comb, (str, bytes, bytearray)):
        return []
    return [str(x).strip().lower() for x in raw_comb if str(x or "").strip()]

def build_session_verifier_evidence(
    obj: Mapping[str, Any], *, worker: str, rev1: str, rev2: str,
    pr_number: Optional[int], repo: Optional[str], sup_shas: Sequence[str],
    integration_commit_sha: Optional[str],
    combine_shas: Sequence[str] = (),
) -> Dict[str, Any]:
    ev: Dict[str, Any] = {
        "worker_session": worker, "reviewer_1": rev1, "reviewer_2": rev2,
        "reviewer_1_reply_sha256": _ev_str(obj, "reviewer_1_reply_sha256"),
        "reviewer_2_reply_sha256": _ev_str(obj, "reviewer_2_reply_sha256"),
        "reviewer_1_prompt_sha256": _ev_str(obj, "reviewer_1_prompt_sha256"),
        "reviewer_2_prompt_sha256": _ev_str(obj, "reviewer_2_prompt_sha256"),
        "reviewer_1_reply": _ev_str(obj, "reviewer_1_reply", strip=False),
        "reviewer_2_reply": _ev_str(obj, "reviewer_2_reply", strip=False),
        "pr_number": str(pr_number) if pr_number is not None else "",
        "repo": repo or "", "supersedes_commits": list(sup_shas or ()),
        "combine_with_commits": list(combine_shas or ()),
        "integration_commit_sha": (integration_commit_sha or "").strip(),
    }
    for key in ("head_sha", "verdict", "review_provider", "reviewer_1_provider", "reviewer_2_provider"):
        if key in obj and obj.get(key) is not None:
            ev[key] = _ev_str(obj, key)
    return ev

def make_sqlite_session_verifier(db_path: Path, *, repo: Optional[str] = None) -> Callable[[Dict[str, str], str], Tuple[bool, str]]:
    return lambda evidence, head_sha: verify_review_sessions_with_providers(evidence, head_sha, db_path=db_path, repo=repo)
def _set_marker(out: Optional[Dict[str, Any]], data: Mapping[str, Any]) -> None:
    if out is not None:
        out.clear()
        out.update(data)

def verify_review_evidence(
    comments: Sequence[str], head_sha: str, *, session_verifier: Optional[Callable[[Dict[str, str], str], Tuple[bool, str]]] = None,
    pr_number: Optional[int] = None, repo: Optional[str] = None, integration_commit_sha: Optional[str] = None,
    commit_timestamp: Optional[str] = None, min_schema_version: Optional[int] = None, rule_cutoffs: Optional[Mapping[int, str]] = None,
    repo_root: Optional[Path | str] = None, base_sha: Optional[str] = None, timeout: Optional[float] = None, verified_marker_out: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    required_ver, ver_err = resolve_required_schema_version(commit_timestamp=commit_timestamp, min_schema_version=min_schema_version, rule_cutoffs=rule_cutoffs)
    if ver_err is not None or required_ver is None:
        return False, ver_err or "failed to resolve required evidence schema version"
    first_failure = unknown_failure = None
    deadline = (time.monotonic() + float(timeout)) if timeout is not None else None
    norm_base, can_inherit = str(base_sha or "").strip().lower(), repo_root is not None and bool(str(base_sha or "").strip())
    def _eval_marker(obj: Mapping[str, Any]) -> Tuple[str, Optional[str]]:
        ev_sha, verdict = _ev_str(obj, "head_sha", strip=False), _ev_str(obj, "verdict").upper()
        worker, rev1, rev2 = (_ev_str(obj, k) for k in ("worker_session", "reviewer_1", "reviewer_2"))
        if not is_valid_evidence_sha(ev_sha):
            return "fail", f"invalid or too-short evidence head_sha {ev_sha!r} (minimum 12 hex chars required)"
        if evidence_sha_matches(head_sha, ev_sha):
            verify_sha = head_sha
        else:
            if not can_inherit:
                return "skip", None
            inh_kw: Dict[str, Any] = {}
            if deadline is not None:
                if (rem := deadline - time.monotonic()) <= 0.0:
                    return "unknown", "git_fingerprint_unknown: timeout budget exhausted before evidence inheritance check"
                inh_kw["timeout"] = rem
            inh_state, inh_reason = check_pr_evidence_inheritance(repo_root, base_sha=norm_base, head_sha=head_sha, evidence_head=ev_sha, pr_number=pr_number, **inh_kw)
            if inh_state == "unknown":
                return "unknown", f"git_fingerprint_unknown: {inh_reason}"
            if inh_state != "matched":
                return "skip", None
            verify_sha = ev_sha
        if verdict != "APPROVE_2X":
            return "fail", f"review verdict is {verdict!r}, expected APPROVE_2X"
        if not all((worker, rev1, rev2)):
            return "fail", "missing worker_session, reviewer_1, or reviewer_2"
        if len({_common.canonicalize_session_id(worker), _common.canonicalize_session_id(rev1), _common.canonicalize_session_id(rev2)}) != 3:
            return "fail", "worker_session, reviewer_1, and reviewer_2 must all be distinct"
        norm_p, prov1, prov2, prov_err = resolve_reviewer_providers(obj.get("review_provider"), obj.get("reviewer_1_provider"), obj.get("reviewer_2_provider"))
        if norm_p is None:
            return "fail", prov_err
        eff_ver = required_ver
        if is_gemini_review_provider(prov1) or is_gemini_review_provider(prov2):
            ok_ids, id_err, _ = validate_session_ids(worker, rev1, rev2, review_provider=norm_p, reviewer_1_provider=prov1, reviewer_2_provider=prov2)
            if not ok_ids:
                return "fail", id_err
            eff_ver = max(required_ver, EVIDENCE_SCHEMA_V2)
        ok_schema, schema_err = validate_schema_version_and_v2_fields(obj, verify_sha, eff_ver, strict_verdict_fn=parse_strict_final_verdict)
        if not ok_schema:
            return "fail", schema_err
        if session_verifier is not None:
            ev_payload = build_session_verifier_evidence(
                obj, worker=worker, rev1=rev1, rev2=rev2, pr_number=pr_number,
                repo=repo, sup_shas=(), integration_commit_sha=integration_commit_sha,
                combine_shas=_extract_combine_shas(obj),
            )
            ok_s, s_reason = session_verifier(ev_payload, verify_sha)
            if not ok_s:
                return "fail", f"provenance failed: {s_reason}"
        return "ok", None
    for body in reversed(comments or []):
        for _, obj in iter_review_evidence_markers(body or "", pattern=REVIEW_EVIDENCE_RE):
            kind, msg = _eval_marker(obj)
            if kind == "ok":
                _set_marker(verified_marker_out, obj)
                return True, "ok"
            if kind == "unknown" and unknown_failure is None:
                unknown_failure = msg
            elif kind == "fail" and first_failure is None:
                first_failure = msg
    return (False, unknown_failure) if unknown_failure is not None else (False, first_failure or f"missing valid AIMBA_REVIEW_EVIDENCE for head {head_sha[:12]}")

def _git(repo_dir: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *args], cwd=repo_dir, capture_output=True, text=True, check=False, timeout=60)
def _git_hex40(repo_dir: str, *args: str) -> str | None:
    res = _git(repo_dir, *args)
    val = res.stdout.strip().lower() if res.returncode == 0 else ""
    return val if HEX40_RE.fullmatch(val) else None
def ensure_git_supports_merge_tree_base(repo_dir: str) -> tuple[int, int]:
    ver_proc = _git(repo_dir, "--version")
    raw, req = (ver_proc.stdout or ver_proc.stderr or "").strip(), f"{MIN_GIT_VERSION_FOR_MERGE_TREE[0]}.{MIN_GIT_VERSION_FOR_MERGE_TREE[1]}"
    if ver_proc.returncode != 0:
        raise UnsupportedGitVersionError(f"Fail-Closed environment error: unable to inspect git version (requires git >= {req} for git merge-tree --merge-base=): {raw or f'rc={ver_proc.returncode}'}")
    if not (m := _GIT_VERSION_RE.search(raw)):
        raise UnsupportedGitVersionError(f"Fail-Closed environment error: unparseable git version output (requires git >= {req}): {raw!r}")
    parsed = (int(m.group(1)), int(m.group(2)))
    if parsed < MIN_GIT_VERSION_FOR_MERGE_TREE:
        raise UnsupportedGitVersionError(f"Fail-Closed environment error: git >= {req} is required for git merge-tree --merge-base=, found {parsed[0]}.{parsed[1]} ({raw})")
    return parsed

def _ensure_commit(sha: str, repo_dir: str, fetch_commit: Callable[[str], Any] | None) -> str | None:
    if not isinstance(sha, str) or not HEX40_RE.fullmatch(sha):
        return None
    if val := _git_hex40(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}"):
        return val
    if fetch_commit is not None:
        try:
            fetch_commit(sha)
        except Exception:
            return None
        return _git_hex40(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}")
    return _git_hex40(repo_dir, "rev-parse", "--verify", f"{sha}^{{commit}}") if _git(repo_dir, "fetch", "--no-tags", "origin", "--", sha).returncode == 0 else None
def _single_parent(sha: str, repo_dir: str) -> str | None:
    res = _git(repo_dir, "rev-list", "--parents", "-n", "1", sha)
    fields = res.stdout.split() if res.returncode == 0 else []
    return fields[1].lower() if len(fields) == 2 and all(HEX40_RE.fullmatch(f) for f in fields) else None
def compute_commit_patch_id(sha: str, repo_dir: str) -> str | None:
    diff = _git(repo_dir, "diff-tree", "-p", "--binary", "--no-commit-id", sha)
    if diff.returncode != 0 or not diff.stdout:
        return None
    patch = subprocess.run(["git", "patch-id", "--verbatim"], cwd=repo_dir, input=diff.stdout, capture_output=True, text=True, check=False, timeout=60)
    fields = patch.stdout.split() if patch.returncode == 0 else []
    return fields[0].lower() if fields and HEX40_RE.fullmatch(fields[0]) else None
_patch_id = compute_commit_patch_id

def verify_replay_patch_id(commit_sha: str, merge_sha: str, pr_state: str, *, repo_dir: str, fetch_commit: Callable[[str], Any] | None = None) -> tuple[bool, str]:
    if str(pr_state or "").upper() != "MERGED":
        return False, "replay patch verification requires a merged PR and merge SHA"
    if not isinstance(commit_sha, str) or not isinstance(merge_sha, str) or not HEX40_RE.fullmatch(commit_sha) or not HEX40_RE.fullmatch(merge_sha):
        return False, "commit SHA or merge SHA is invalid"
    try:
        commit, merge = _ensure_commit(commit_sha, repo_dir, fetch_commit), _ensure_commit(merge_sha, repo_dir, fetch_commit)
        if not commit or not merge:
            return False, "commit object unavailable or invalid"
        if commit_sha.lower() == merge_sha.lower():
            return True, "verified_via=identical_commit"
        if not _single_parent(commit, repo_dir) or not _single_parent(merge, repo_dir):
            return False, "root or merge commits are not eligible for patch replay"
        left, right = compute_commit_patch_id(commit, repo_dir), compute_commit_patch_id(merge, repo_dir)
        return (True, "verified_via=replay_patch_id") if (left and right and left == right) else (False, "stable patch IDs are missing or unequal")
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        return False, f"replay patch verification error: {exc}"

def _invoke_review_verifier(
    review_verifier: Callable[..., tuple[bool, str]], comments: Sequence[str], sha: str, *,
    session_verifier: Any, pr_number: int, repo: str, integration_commit_sha: str,
    commit_timestamp: str | None = None, verified_marker_out: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    kw: dict[str, Any] = {"session_verifier": session_verifier, "pr_number": pr_number, "repo": repo, "integration_commit_sha": integration_commit_sha}
    try:
        params = inspect.signature(review_verifier).parameters
        has_kw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
    except (TypeError, ValueError):
        params, has_kw = {}, False
    if commit_timestamp is not None and ("commit_timestamp" in params or has_kw):
        kw["commit_timestamp"] = commit_timestamp
    if verified_marker_out is not None and ("verified_marker_out" in params or has_kw):
        kw["verified_marker_out"] = verified_marker_out
    return review_verifier(comments, sha, **kw)

def _resolve_evidence_sha(raw_sha: str, repo_dir: str) -> str | None:
    return raw_sha.lower() if HEX40_RE.fullmatch(raw_sha) else (_git_hex40(repo_dir, "rev-parse", "--verify", f"{raw_sha}^{{commit}}") if _HEX_PREFIX_RE.fullmatch(raw_sha) else None)
def _verify_rebased_candidate(
    marker: str, raw_sha: str, c_sha: str, rv: Callable[..., tuple[bool, str]], sv: Any,
    pr_num: int, repo: str, rdir: str, fc: Any, commit_timestamp: str | None,
    verified_marker_out: dict[str, Any] | None,
) -> tuple[bool, str]:
    ev_sha = _resolve_evidence_sha(raw_sha, rdir)
    if not ev_sha:
        return False, f"review evidence commit {raw_sha[:12]} is unavailable or ambiguous"
    local_marker: dict[str, Any] = {}
    try:
        valid, rr = _invoke_review_verifier(
            rv, [marker], ev_sha, session_verifier=sv, pr_number=pr_num, repo=repo,
            integration_commit_sha=c_sha, commit_timestamp=commit_timestamp, verified_marker_out=local_marker,
        )
    except Exception as exc:
        return False, f"review verification error: {exc}"
    if not valid:
        return False, rr
    try:
        rev, itg = _ensure_commit(ev_sha, rdir, fc), _ensure_commit(c_sha, rdir, fc)
        if not rev or not itg:
            return False, "reviewed or integrated commit object is unavailable"
        rp = _git(rdir, "rev-list", "--parents", "-n", "1", rev)
        if rp.returncode != 0 or len(rp.stdout.split()) < 2 or not all(HEX40_RE.fullmatch(f) for f in rp.stdout.split()):
            return False, "reviewed evidence commit has no parent commit"
        if not (parent := _single_parent(itg, rdir)):
            return False, "integrated commit is not a single-parent commit"
        if not _ensure_commit(parent, rdir, fc):
            return False, "integrated commit parent object is unavailable"
        br = _git(rdir, "merge-base", parent, rev)
        if br.returncode != 0:
            detail = (br.stderr or br.stdout).strip()
            return False, f"reviewed and integrated histories have no merge base{': ' + detail if detail else ''}"
        if not HEX40_RE.fullmatch(base := br.stdout.strip().lower()):
            return False, "git merge-base returned an invalid base SHA"
        ensure_git_supports_merge_tree_base(rdir)
        mt = _git(rdir, "merge-tree", "--write-tree", f"--merge-base={base}", parent, rev)
        if mt.returncode != 0:
            detail = (mt.stderr or mt.stdout).strip()
            return False, f"rebase tree verification failed: merge-tree reported a conflict{': ' + detail if detail else ''}"
        if not (tl := mt.stdout.splitlines()):
            return False, "rebase tree verification failed: merge-tree returned no tree SHA"
        if not (target_tree := _git_hex40(rdir, "rev-parse", "--verify", f"{itg}^{{tree}}")):
            return False, "integrated commit tree object is unavailable"
        if HEX40_RE.fullmatch(tl[0].strip().lower()) and tl[0].strip().lower() == target_tree:
            if verified_marker_out is not None and not local_marker:
                for _, parsed in iter_review_evidence_markers(marker, pattern=_MULTILINE_MARKER_RE):
                    local_marker.update(parsed)
                    break
            _set_marker(verified_marker_out, local_marker)
            return True, "verified_via=rebase_tree_equivalence"
        return False, "rebase tree mismatch: reviewed changes do not reproduce the integrated commit tree"
    except (OSError, subprocess.SubprocessError, ValueError):
        return False, "rebase tree verification failed due to a git execution error"

def verify_rebased_review_evidence(
    comments: Sequence[Any], head_sha: str, commit_sha: str, *, review_verifier: Callable[..., tuple[bool, str]],
    session_verifier: Callable[..., Any] | None, pr_number: int, repo: str, repo_dir: str,
    fetch_commit: Callable[[str], Any] | None = None, commit_timestamp: str | None = None, verified_marker_out: dict[str, Any] | None = None,
) -> tuple[bool, str, str]:
    local_marker: dict[str, Any] = {}
    try:
        ok, reason = _invoke_review_verifier(
            review_verifier, [_comment_body(item) for item in (comments or [])], head_sha,
            session_verifier=session_verifier, pr_number=pr_number, repo=repo,
            integration_commit_sha=commit_sha, commit_timestamp=commit_timestamp, verified_marker_out=local_marker,
        )
        if ok:
            rev, itg = _ensure_commit(head_sha, repo_dir, fetch_commit), _ensure_commit(commit_sha, repo_dir, fetch_commit)
            if not rev or not itg:
                return False, "reviewed head or integrated commit object is unavailable", ""
            rt_s, it_s = _git_hex40(repo_dir, "rev-parse", "--verify", f"{rev}^{{tree}}"), _git_hex40(repo_dir, "rev-parse", "--verify", f"{itg}^{{tree}}")
            if not rt_s or not it_s:
                return False, "reviewed head or integrated commit tree is unavailable", ""
            if rt_s == it_s:
                _set_marker(verified_marker_out, local_marker)
                return True, str(reason), "head_sha"
            reason = "integrated commit tree does not match reviewed head tree"
    except Exception as exc:
        reason = f"head evidence verification error: {exc}"
    cands: list[tuple[str, str]] = []
    def _ts_key(p: tuple[int, Any]) -> tuple[str, int]:
        ts = next((str(p[1].get(k)) for k in ("createdAt", "created_at", "submittedAt", "updatedAt") if isinstance(p[1], Mapping) and p[1].get(k)), "")
        return (ts, p[0])
    ordered = sorted(enumerate(comments or []), key=_ts_key, reverse=True)
    for _, comment in ordered:
        for raw, marker in iter_review_evidence_markers(_comment_body(comment), pattern=_MULTILINE_MARKER_RE):
            raw_sha, seen = str(marker.get("head_sha") or ""), set()
            if is_valid_evidence_sha(raw_sha):
                cands.append((raw, raw_sha))
                seen.add(raw_sha.lower())
            for k in ("tree_identical_rebase_from", "tree_identical_merge_from"):
                if isinstance(p := marker.get(k), str) and HEX40_RE.fullmatch(p) and p.lower() not in seen:
                    cands.append((render_review_evidence_marker({**marker, "head_sha": p.lower()}), p.lower()))
                    seen.add(p.lower())
    head_failure = str(reason or "") if any(evidence_sha_matches(str(head_sha or ""), s, case_insensitive=True) for _, s in cands) else ""
    for marker, raw_sha in cands:
        rebased_marker: dict[str, Any] = {}
        ok_r, r_reason = _verify_rebased_candidate(marker, raw_sha, commit_sha, review_verifier, session_verifier, pr_number, repo, repo_dir, fetch_commit, commit_timestamp, rebased_marker)
        if ok_r:
            _set_marker(verified_marker_out, rebased_marker)
            return True, r_reason, "rebase_tree_equivalence"
        reason = r_reason
    final_reason = str(reason or "no valid review evidence")
    return False, (f"head_sha review failed: {head_failure}; fallback failed: {final_reason}" if head_failure and head_failure not in final_reason else final_reason), ""

def _pf() -> Any:
    return sys.modules.get("scripts.ci.release_train_preflight") or sys.modules.get("release_train_preflight") or __import__(f"{__package__}.release_train_preflight" if __package__ else "release_train_preflight", fromlist=["load_evidence_cli_config"])

def _check_prompts_bindings(prompts: Sequence[Tuple[str, str, str]], clean_sha: str, pr_number: int, clean_repo: str, combine_shas: Sequence[str], errors: list[str], *, integration_sha: Optional[str] = None) -> None:
    for role, sid, text in prompts:
        if not isinstance(text, str) or not text.strip():
            errors.append(f"{role} prompt is empty"); continue
        low = text.lower()
        if clean_sha not in low and (not integration_sha or integration_sha not in low):
            errors.append(f"{role} {sid} prompt is not bound to head {clean_sha[:12]}")
        ok_b, b_err = validate_reviewer_prompt_bindings(text, role=role, sid=sid, pr_number=pr_number, repo=clean_repo)
        if not ok_b: errors.append(b_err)
        ok_c, c_err = _ledger.validate_combine_prompt_bindings(text, combine_shas, role=role, sid=sid)
        if not ok_c: errors.append(c_err)

def run_evidence_prompt_check(
    *, repo: str, pr_number: int, head_sha: Optional[str] = None, repo_dir: str = ".",
    pr_body_text: Optional[str] = None, commit_message_file: Optional[str] = None, prompts: Sequence[str] = (),
    worker_session: Optional[str] = None, reviewer_1: Optional[str] = None, reviewer_2: Optional[str] = None,
    review_provider: Optional[str] = None, reviewer_1_provider: Optional[str] = None, reviewer_2_provider: Optional[str] = None,
) -> Dict[str, Any]:
    pf, cfg = _pf(), _pf().load_evidence_cli_config()
    clean_repo = validate_repo_slug(repo)
    if not clean_repo or isinstance(pr_number, bool) or pr_number <= 0:
        raise pf.EvidenceCliError(f"invalid repo={repo!r} or pr_number={pr_number!r}")
    pr_snap = pf.fetch_pr_snapshot_via_gh(clean_repo, pr_number, cfg=cfg) if pr_body_text is None else None
    pr_body = pr_body_text if pr_body_text is not None else str((pr_snap or {}).get("body") or "")
    clean_sha = pf.resolve_cli_head_sha(head_sha, repo_dir, pr_snap, float(cfg["subprocess_timeout_s"]))
    cm_text, cm_src = pf.read_optional_commit_message(repo_dir, clean_sha, commit_message_file, timeout=float(cfg["subprocess_timeout_s"]))
    pr_comb, pr_att, errors = pf.validate_pr_body_and_commit_trailers(pr_body, cm_text, pr_title=str((pr_snap or {}).get("title") or ""), repo_dir=repo_dir, cfg=cfg)
    prompt_items, warnings = [(f"prompt_{i + 1}", f"slot-{i + 1}", p) for i, p in enumerate(prompts)], []
    _check_prompts_bindings(prompt_items, clean_sha, pr_number, clean_repo, pr_comb, errors)
    if worker_session is not None:
        norm_p, p1, p2, p_err = resolve_reviewer_providers(review_provider, reviewer_1_provider, reviewer_2_provider)
        if norm_p is None: errors.append(p_err)
        else:
            ok_w, w_err = validate_canonical_worker_session(worker_session, allow_chatgpt_uuid=True)
            if not ok_w: errors.append(w_err)
            elif UUID_SESSION_RE.fullmatch(worker_session.strip()): warnings.append("pure UUID worker_session is only valid for a ChatGPT worker with a succeeded session.send record in so-mcp")
            if reviewer_1 is not None and reviewer_2 is not None:
                ok_ids, id_err, _ = validate_session_ids(worker_session, reviewer_1, reviewer_2, review_provider=norm_p, reviewer_1_provider=p1, reviewer_2_provider=p2)
                if not ok_ids: errors.append(id_err)
    return {"ok": not errors, "repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "commit_message_source": cm_src, "combine_with_commits": list(pr_comb), "attests_commits": list(pr_att), "verified_pr_body_sha256": sha256_text(pr_body), "prompts_checked": len(prompts), "warnings": warnings, "errors": errors}

def _find_existing_valid_evidence_url(comments: Sequence[Any], head_sha: str, pr_number: int, repo: str, expected_payload: Mapping[str, Any]) -> Optional[str]:
    fp_fn = _pf().evidence_payload_fingerprint
    target_fp, int_sha = fp_fn(expected_payload), (str(expected_payload.get("integration_commit_sha") or "").strip() or None)
    for item in reversed(comments or ()):
        body, matched = _comment_body(item), {}
        if body and verify_review_evidence([body], head_sha, pr_number=pr_number, repo=repo, integration_commit_sha=int_sha, min_schema_version=LATEST_EVIDENCE_SCHEMA_VERSION, verified_marker_out=matched)[0] and fp_fn(matched) == target_fp:
            return str(item.get("url") or "existing_comment") if isinstance(item, Mapping) else "existing_comment"
    return None

def _validate_submit_identities(
    pf: Any, *, repo: str, pr_number: int, worker_session: str, reviewer_1: str, reviewer_2: str,
    reviewer_1_account: str, reviewer_2_account: str, review_provider: Optional[str],
    reviewer_1_provider: Optional[str], reviewer_2_provider: Optional[str],
) -> Tuple[str, str, str, str, str, str, bool, bool, bool]:
    clean_repo = validate_repo_slug(repo)
    if not clean_repo or isinstance(pr_number, bool) or pr_number <= 0:
        raise pf.EvidenceCliError(f"invalid repo={repo!r} or pr_number={pr_number!r}")
    acc1, acc2 = (reviewer_1_account or "").strip(), (reviewer_2_account or "").strip()
    if not acc1 or not acc2 or acc1.casefold() == acc2.casefold():
        raise pf.EvidenceCliError("reviewer_1_account and reviewer_2_account must be non-empty and distinct")
    norm_p, p1, p2, p_err = resolve_reviewer_providers(review_provider, reviewer_1_provider, reviewer_2_provider)
    if norm_p is None or p1 is None or p2 is None:
        raise pf.EvidenceCliError(f"invalid review_provider: {p_err}")
    g1, g2 = is_gemini_review_provider(p1), is_gemini_review_provider(p2)
    ok_w, w_err = validate_canonical_worker_session(worker_session, allow_chatgpt_uuid=True)
    if not ok_w: raise pf.EvidenceCliError(w_err)
    ok_ids, id_err, worker_is_uuid = validate_session_ids(worker_session, reviewer_1, reviewer_2, review_provider=norm_p, reviewer_1_provider=p1, reviewer_2_provider=p2)
    if not ok_ids: raise pf.EvidenceCliError(id_err)
    return clean_repo, acc1, acc2, norm_p, p1, p2, g1, g2, worker_is_uuid

def _validate_submit_slots(
    pf: Any, *, slots: Sequence[Tuple[str, str, str, str, str]], clean_sha: str, clean_int: Optional[str],
    pr_number: int, clean_repo: str, all_comb: Sequence[str], body_errs: list[str],
) -> None:
    _check_prompts_bindings([(r, s, prm) for r, s, _, prm, _ in slots], clean_sha, pr_number, clean_repo, all_comb, body_errs, integration_sha=clean_int)
    for role, _, _, _, rep in slots:
        ok_v, v_err = parse_strict_final_verdict(rep)
        if not ok_v: body_errs.append(f"{role} strict verdict check failed: {v_err}")
    if sha256_text(slots[0][4]) == sha256_text(slots[1][4]):
        body_errs.append("reviewer_1 and reviewer_2 share identical reply_sha256")
    if body_errs: raise pf.EvidenceCliError("; ".join(body_errs))

def run_evidence_submit(
    *, repo: str, pr_number: int, head_sha: Optional[str], repo_dir: str, worker_session: str, reviewer_1: str, reviewer_2: str,
    reviewer_1_account: str, reviewer_2_account: str, reviewer_1_prompt: Optional[str], reviewer_1_reply: Optional[str],
    reviewer_2_prompt: Optional[str], reviewer_2_reply: Optional[str], review_provider: Optional[str], reviewer_1_provider: Optional[str],
    reviewer_2_provider: Optional[str], pr_body_text: Optional[str], commit_message_file: Optional[str], combine_with_commits: Sequence[str],
    integration_commit_sha: Optional[str], db_path: Path, apply: bool = False, add_ready_label: bool = False,
    skip_record_receipt: bool = False, force_repost: bool = False,
) -> Dict[str, Any]:
    pf, cfg = _pf(), _pf().load_evidence_cli_config()
    clean_repo, acc1, acc2, norm_p, p1, p2, g1, g2, worker_is_uuid = _validate_submit_identities(
        pf, repo=repo, pr_number=pr_number, worker_session=worker_session, reviewer_1=reviewer_1, reviewer_2=reviewer_2,
        reviewer_1_account=reviewer_1_account, reviewer_2_account=reviewer_2_account, review_provider=review_provider,
        reviewer_1_provider=reviewer_1_provider, reviewer_2_provider=reviewer_2_provider,
    )
    pr_snap = pf.fetch_pr_snapshot_via_gh(clean_repo, pr_number, cfg=cfg) if (pr_body_text is None or apply) else None
    pr_body = pf.verify_pr_body_matches_remote(pr_body_text, pr_snap, apply=apply, sha256_fn=sha256_text)
    clean_sha = pf.resolve_cli_head_sha(head_sha, repo_dir, pr_snap, float(cfg["subprocess_timeout_s"]))
    clean_int = pf.resolve_cli_head_sha(integration_commit_sha, repo_dir, None, float(cfg["subprocess_timeout_s"]), field_name="integration_commit_sha") if (integration_commit_sha and integration_commit_sha.strip()) else None
    cm_text, _ = pf.read_optional_commit_message(repo_dir, clean_sha, commit_message_file, timeout=float(cfg["subprocess_timeout_s"]))
    pr_comb, _, body_errs = pf.validate_pr_body_and_commit_trailers(pr_body, cm_text, pr_title=str((pr_snap or {}).get("title") or ""), repo_dir=repo_dir, cfg=cfg)
    all_comb = pf.merge_and_validate_combine_commits(pr_comb, combine_with_commits)
    slots = pf.build_validated_submit_slots(reviewer_1, p1, reviewer_1_prompt, reviewer_1_reply, reviewer_2, p2, reviewer_2_prompt, reviewer_2_reply)
    _validate_submit_slots(pf, slots=slots, clean_sha=clean_sha, clean_int=clean_int, pr_number=pr_number, clean_repo=clean_repo, all_comb=all_comb, body_errs=body_errs)
    pf.check_gemini_receipt_head_sha_protocol(slots, head_sha=clean_sha, integration_sha=clean_int, apply=apply, skip_record=skip_record_receipt, is_gemini_fn=is_gemini_review_provider)
    payload = pf.build_submit_payload(
        schema_version=LATEST_EVIDENCE_SCHEMA_VERSION, head_sha=clean_sha, worker_session=worker_session, reviewer_1=reviewer_1, reviewer_2=reviewer_2,
        acc1=acc1, acc2=acc2, pr_body=pr_body, p1_text=slots[0][3], r1_text=slots[0][4], p2_text=slots[1][3], r2_text=slots[1][4],
        norm_p=norm_p, p1=p1, p2=p2, g1=g1, g2=g2, all_comb=all_comb, integration_commit_sha=clean_int, is_gemini_fn=is_gemini_review_provider, sha256_fn=sha256_text,
    )
    comment_body = pf.render_submit_comment(payload, clean_repo, pr_number, int(cfg["max_comment_bytes"]), render_review_evidence_marker)
    ok_ev, ev_err = verify_review_evidence([comment_body], clean_sha, session_verifier=None, pr_number=pr_number, repo=clean_repo, integration_commit_sha=clean_int, min_schema_version=LATEST_EVIDENCE_SCHEMA_VERSION)
    if not ok_ev: raise pf.EvidenceCliError(f"local verify_review_evidence failed: {ev_err}")
    if cfg["enable_target_preflight"]:
        ok_tb, tb_err = pf.run_target_boarding_preflight_check(repo_dir, payload, timeout=float(cfg["subprocess_timeout_s"]))
        if not ok_tb: raise pf.EvidenceCliError(tb_err)
    needs_sqlite = (not (g1 and g2)) or worker_is_uuid
    if needs_sqlite: pf.ensure_sqlite_db_readable(db_path, worker_session=worker_session if worker_is_uuid else None)
    receipt_state = pf.handle_gemini_receipts(slots=slots, repo=clean_repo, pr_number=pr_number, head_sha=clean_sha, apply=apply, skip_record=skip_record_receipt, cfg=cfg, is_gemini_fn=is_gemini_review_provider, sha256_fn=sha256_text)
    sv = make_sqlite_session_verifier(db_path, repo=clean_repo) if (needs_sqlite and (apply or skip_record_receipt or not (g1 or g2))) else None
    if sv is not None:
        ok_sv, sv_err = verify_review_evidence([comment_body], clean_sha, session_verifier=sv, pr_number=pr_number, repo=clean_repo, integration_commit_sha=clean_int, min_schema_version=LATEST_EVIDENCE_SCHEMA_VERSION)
        if not ok_sv: raise pf.EvidenceCliError(f"local verify_review_evidence failed: {sv_err}")
    comment_url, skipped_idem, label_added = pf.publish_submit_to_github(repo=clean_repo, pr_number=pr_number, head_sha=clean_sha, payload=payload, comment_body=comment_body, pr_snap=pr_snap, force_repost=force_repost, add_ready_label=add_ready_label, cfg=cfg, find_existing_fn=_find_existing_valid_evidence_url) if apply else ("", False, False)
    return {"ok": True, "dry_run": not apply, "published": apply, "comment_skipped_idempotent": skipped_idem, "label_added": label_added, "receipt_state": receipt_state, "repo": clean_repo, "pr_number": pr_number, "head_sha": clean_sha, "comment_url": comment_url, "payload": payload, "comment_body": comment_body}

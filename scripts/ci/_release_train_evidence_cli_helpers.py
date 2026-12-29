"""Stateless and local-verification helpers for `release_train_evidence_cli`."""
from __future__ import annotations

import importlib
import json
import re
import sys
import urllib.error as _ue
import urllib.parse as _up
import urllib.request as _ur
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, Tuple

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

_MOD = sys.modules[__name__]
for _alias in (
    "_release_train_evidence_cli_helpers",
    "scripts.ci._release_train_evidence_cli_helpers",
):
    sys.modules.setdefault(_alias, _MOD)

_HEX_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
_SAFE_RECEIPT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,127}$")
_CANONICAL_GEMINI_REVIEWER_RE = re.compile(r"^gemini-[a-z0-9][a-z0-9._-]{2,63}$", re.I)
DEFAULT_EVIDENCE_CLI_SOMCP_PROVENANCE_URL = "http://127.0.0.1:8791/internal/provenance/worker-exists"
EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV = "AIMBA_SOMCP_PROVENANCE_URL"
EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV = "AIMBA_SOMCP_PROVENANCE_TIMEOUT_S"
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_SOMCP_HTTP_RESPONSE_BYTES = 65536

_PR_BODY_BRACE_PATH_RE = re.compile(
    r"(?:[A-Za-z0-9_.-]+/)*\{[A-Za-z0-9_.-]+(?:,[A-Za-z0-9_.-]+)+\}(?:/[A-Za-z0-9_./-]+)?"
)
_ATTESTS_TRAILER_RE = re.compile(r"(?im)^Aimba-Attests-Commit:\s*([0-9a-fA-F,\s]+?)\s*$")
_ATTESTS_HTML_RE = re.compile(r"<!--\s*aimba-retroactive-attestation\b[^>]*?-->", re.IGNORECASE | re.DOTALL)


def _load_ci(name: str) -> Any:
    return sys.modules.get(f"scripts.ci.{name}") or sys.modules.get(name) or importlib.import_module(name)


class EvidenceCliError(RuntimeError):
    """Fail-Closed CLI error carrying structured error_kind (validation vs transient GitHub)."""

    def __init__(self, message: str, *, error_kind: str = "evidence_validation_error") -> None:
        super().__init__(message)
        self.error_kind = error_kind


def _validate_loopback_http_url(url: str) -> str:
    clean = (url or "").strip()
    p = _up.urlsplit(clean)
    if (
        p.scheme != "http"
        or p.hostname not in _LOOPBACK_HOSTS
        or p.username is not None
        or p.password is not None
        or p.fragment
        or "#" in clean
    ):
        raise EvidenceCliError(
            f"invalid {EVIDENCE_CLI_SOMCP_PROVENANCE_URL_ENV}={clean!r}: "
            "must be loopback http URL without userinfo or fragment"
        )
    return clean


class _NoRedirectHandler(_ur.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise EvidenceCliError(f"so-mcp provenance HTTP redirect rejected (status={code})")


def _check_worker_via_somcp_http(worker_session: str, *, cfg: Mapping[str, Any]) -> bool:
    ev_mod = _load_ci("release_train_evidence")
    sid = worker_session.strip().lower()
    if not ev_mod.UUID_SESSION_RE.fullmatch(sid):
        raise EvidenceCliError(f"worker_session {sid!r} is not a valid ChatGPT UUID")
    url = _validate_loopback_http_url(
        str(cfg.get("somcp_provenance_url") or DEFAULT_EVIDENCE_CLI_SOMCP_PROVENANCE_URL)
    )
    raw_timeout = cfg.get("somcp_provenance_timeout_s")
    try:
        timeout_s = _load_ci("_release_train_turbo_runtime").parse_bounded_float_env(
            EVIDENCE_CLI_SOMCP_PROVENANCE_TIMEOUT_ENV,
            5.0,
            min_value=0.5,
            max_value=30.0,
            strict_min=False,
            explicit=None if raw_timeout in (None, "") else raw_timeout,
            env={},
        )
    except ValueError as exc:
        raise EvidenceCliError(f"invalid evidence CLI env config: {exc}") from exc
    req = _ur.Request(f"{url}{'&' if '?' in url else '?'}{_up.urlencode({'conversation_id': sid})}", method="GET")
    opener = _ur.build_opener(_ur.ProxyHandler({}), _NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            status = int(getattr(resp, "status", resp.getcode()))
            raw = resp.read(_MAX_SOMCP_HTTP_RESPONSE_BYTES + 1)
    except EvidenceCliError:
        raise
    except _ue.HTTPError as exc:
        raise EvidenceCliError(f"so-mcp provenance HTTP error (status={exc.code}) for {url}") from exc
    except (_ue.URLError, TimeoutError, OSError) as exc:
        raise EvidenceCliError(f"so-mcp provenance HTTP request failed for {url}: {exc}") from exc
    if status != 200:
        raise EvidenceCliError(f"so-mcp provenance HTTP returned unexpected status={status} for {url}")
    if len(raw) > _MAX_SOMCP_HTTP_RESPONSE_BYTES:
        raise EvidenceCliError(
            f"so-mcp provenance HTTP response exceeded {_MAX_SOMCP_HTTP_RESPONSE_BYTES} bytes for {url}"
        )
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise EvidenceCliError(f"so-mcp provenance HTTP returned non-JSON: {raw[:200]!r}") from exc
    if not isinstance(parsed, dict) or parsed.get("ok") is not True or not isinstance(parsed.get("exists"), bool):
        raise EvidenceCliError(f"so-mcp provenance HTTP returned invalid payload: {parsed!r}")
    if "conversation_id" in parsed and (
        not isinstance(parsed["conversation_id"], str) or parsed["conversation_id"] != sid
    ):
        raise EvidenceCliError(
            f"so-mcp provenance HTTP conversation_id mismatch: expected {sid!r}, got {parsed['conversation_id']!r}"
        )
    if parsed["exists"] is False:
        raise EvidenceCliError(f"worker_session {sid} has no succeeded execution record in so-mcp")
    return True


def _is_receipt_absent_error(exc: EvidenceCliError) -> bool:
    """Return True only when svc-gemini-receipts verify explicitly reports a missing receipt/table."""
    msg = str(exc).lower()
    return (
        "not found in trusted gemini receipts db" in msg
        or "gemini receipts table missing" in msg
        or "gemini receipts db absent at" in msg
        or "no such table: gemini_pr_review_receipts" in msg
    )


def _norm_sha_list(raw: Any) -> tuple[str, ...]:
    if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes, bytearray)):
        return ()
    return tuple(sorted({str(x).strip().lower() for x in raw if str(x or "").strip()}))


def evidence_payload_fingerprint(obj: Mapping[str, Any]) -> tuple[Any, ...]:
    """Canonical fingerprint across all critical review-evidence fields for strict idempotency."""
    raw_sv = obj.get("schema_version")
    try:
        sv: Any = int(raw_sv) if raw_sv is not None and not isinstance(raw_sv, bool) else raw_sv
    except (TypeError, ValueError):
        sv = str(raw_sv or "").strip()
    return (
        sv,
        str(obj.get("head_sha") or "").strip().lower(),
        str(obj.get("verified_pr_body_sha256") or "").strip().lower(),
        str(obj.get("worker_session") or "").strip(),
        str(obj.get("reviewer_1") or "").strip(),
        str(obj.get("reviewer_2") or "").strip(),
        str(obj.get("reviewer_1_account") or "").strip(),
        str(obj.get("reviewer_2_account") or "").strip(),
        str(obj.get("reviewer_1_prompt_sha256") or "").strip().lower(),
        str(obj.get("reviewer_1_reply_sha256") or "").strip().lower(),
        str(obj.get("reviewer_2_prompt_sha256") or "").strip().lower(),
        str(obj.get("reviewer_2_reply_sha256") or "").strip().lower(),
        str(obj.get("integration_commit_sha") or "").strip().lower(),
        str(obj.get("review_provider") or "").strip().lower(),
        str(obj.get("reviewer_1_provider") or "").strip().lower(),
        str(obj.get("reviewer_2_provider") or "").strip().lower(),
        _norm_sha_list(obj.get("combine_with_commits")),
        _norm_sha_list(obj.get("attests_commits")),
    )


def _validate_cli_reviewer_ids(
    ev_mod: Any, *, reviewer_1: str | None, reviewer_2: str | None, p1: str, p2: str,
) -> list[str]:
    """Fail-closed CLI guard ensuring reviewer IDs satisfy canonical format and svc-gemini-receipts SAFE_ID_RE."""
    nil_uuid = _load_ci("release_train_common").NIL_UUID_SESSION
    errs: list[str] = []
    for role, sid, prov in (("reviewer_1", reviewer_1, p1), ("reviewer_2", reviewer_2, p2)):
        if sid is None:
            continue
        cleaned = str(sid).strip()
        if not cleaned:
            errs.append(f"{role} must not be empty")
            continue
        if "`" in sid:
            errs.append(f"{role} {sid!r} must not contain backticks")
            continue
        if cleaned.lower() == nil_uuid:
            errs.append(f"{role} {sid!r} must not be the nil UUID")
            continue
        if not ev_mod.is_gemini_review_provider(prov):
            if not ev_mod.UUID_SESSION_RE.fullmatch(cleaned):
                errs.append(f"{role} {sid!r} is not a valid UUID")
            continue
        if cleaned.lower().startswith("gemini:"):
            errs.append(
                f"{role} {sid!r} uses colon prefix 'gemini:' rejected by svc-gemini-receipts "
                f"SAFE_ID_RE; use 'gemini-{cleaned[7:]}'"
            )
            continue
        if not (
            ev_mod.UUID_SESSION_RE.fullmatch(cleaned)
            or (_CANONICAL_GEMINI_REVIEWER_RE.fullmatch(cleaned) and _SAFE_RECEIPT_ID_RE.fullmatch(cleaned))
        ):
            errs.append(f"{role} {sid!r} violates canonical Gemini reviewer / svc-gemini-receipts SAFE_ID_RE format")
    return errs


def _check_distinct_identity_subset(
    worker_session: str | None, reviewer_1: str | None, reviewer_2: str | None,
) -> list[str]:
    canon_fn = _load_ci("release_train_common").canonicalize_session_id
    errs: list[str] = []
    seen: dict[str, str] = {}
    for role, sid in (("worker_session", worker_session), ("reviewer_1", reviewer_1), ("reviewer_2", reviewer_2)):
        if sid is None or not str(sid).strip():
            continue
        key = canon_fn(str(sid).strip())
        if key in seen:
            errs.append(f"{seen[key]} and {role} must be distinct (got duplicate {sid!r})")
        else:
            seen[key] = role
    return errs


def _validate_prompt_check_identities(
    ev_mod: Any,
    *,
    worker_session: str | None,
    reviewer_1: str | None,
    reviewer_2: str | None,
    review_provider: str | None,
    reviewer_1_provider: str | None,
    reviewer_2_provider: str | None,
) -> Tuple[list[str], list[str]]:
    """Fail-closed validation of full or partial identity flags in `prompt-check`."""
    if worker_session is None and reviewer_1 is None and reviewer_2 is None:
        return [], []
    norm_p, p1, p2, p_err = ev_mod.resolve_reviewer_providers(
        review_provider, reviewer_1_provider, reviewer_2_provider
    )
    if norm_p is None or p1 is None or p2 is None:
        return [p_err], []
    errors: list[str] = []
    warnings: list[str] = []
    if worker_session is not None:
        ok_w, w_err = ev_mod.validate_canonical_worker_session(worker_session, allow_chatgpt_uuid=True)
        if not ok_w:
            errors.append(w_err)
        elif ev_mod.UUID_SESSION_RE.fullmatch(worker_session.strip()):
            warnings.append(
                "pure UUID worker_session is only valid for a ChatGPT worker with a succeeded session.send record in so-mcp"
            )
    all_three = worker_session is not None and reviewer_1 is not None and reviewer_2 is not None
    if all_three:
        ok_ids, id_err, _ = ev_mod.validate_session_ids(
            worker_session, reviewer_1, reviewer_2,
            review_provider=norm_p, reviewer_1_provider=p1, reviewer_2_provider=p2,
        )
        if not ok_ids:
            errors.append(id_err)
    if reviewer_1 is not None or reviewer_2 is not None:
        errors.extend(_validate_cli_reviewer_ids(ev_mod, reviewer_1=reviewer_1, reviewer_2=reviewer_2, p1=p1, p2=p2))
    if not all_three:
        errors.extend(_check_distinct_identity_subset(worker_session, reviewer_1, reviewer_2))
    return errors, warnings


def _make_local_provider_session_verifier(
    ev_mod: Any, *, expected_providers: Tuple[str, str] | None = None,
) -> Callable[[Mapping[str, Any], str], Tuple[bool, str]]:
    """Provider-aware local session verifier for rendered AIMBA_REVIEW_EVIDENCE markers (no SQLite I/O)."""
    def _verify(evidence: Mapping[str, Any], head_sha: str) -> Tuple[bool, str]:
        worker, rev1, rev2 = (str(evidence.get(k) or "") for k in ("worker_session", "reviewer_1", "reviewer_2"))
        norm_p, prov1, prov2, prov_err = ev_mod.resolve_reviewer_providers(
            evidence.get("review_provider"),
            evidence.get("reviewer_1_provider"),
            evidence.get("reviewer_2_provider"),
        )
        if norm_p is None or prov1 is None or prov2 is None:
            return False, prov_err
        if expected_providers is not None and (prov1, prov2) != expected_providers:
            return False, f"rendered evidence provider mismatch: payload=({prov1}, {prov2}) expected={expected_providers}"
        ok_ids, id_err, _ = ev_mod.validate_session_ids(
            worker, rev1, rev2, review_provider=norm_p, reviewer_1_provider=prov1, reviewer_2_provider=prov2,
        )
        if not ok_ids:
            return False, id_err
        if ev_mod.is_gemini_review_provider(prov1) or ev_mod.is_gemini_review_provider(prov2):
            clean_h = str(head_sha or "").strip().lower()
            decl_h = str(evidence.get("head_sha") or "").strip().lower()
            decl_v = str(evidence.get("verdict") or "").strip().upper()
            if not _HEX_SHA_RE.fullmatch(clean_h) or decl_h != clean_h:
                return False, f"gemini review evidence head_sha {decl_h[:12]!r} does not match {clean_h[:12]!r}"
            if decl_v != "APPROVE_2X":
                return False, f"gemini review verdict is {decl_v!r}, expected APPROVE_2X"
            r1_d = str(evidence.get("reviewer_1_reply_sha256") or "").strip().lower()
            r2_d = str(evidence.get("reviewer_2_reply_sha256") or "").strip().lower()
            if r1_d and r2_d and r1_d == r2_d:
                return False, "reviewer_1 and reviewer_2 share identical reply_sha256"
        return True, "ok"
    return _verify


def check_pr_body_static_hazards(pr_body: str) -> list[str]:
    """Static fail-closed checks on PR body: brace-expansion paths and unclosed HTML comments."""
    common_mod = _load_ci("release_train_common")
    no_fenced = common_mod._FENCED_CODE_RE.sub(" ", pr_body or "")
    errors = [
        f"CLAIM_BRACE_EXPANSION_UNSUPPORTED: expand brace path expression {m.group(0)!r}"
        for m in _PR_BODY_BRACE_PATH_RE.finditer(no_fenced)
        if "/" in m.group(0)
    ]
    no_code, pos = common_mod._INLINE_CODE_RE.sub(" ", no_fenced), 0
    while (open_idx := no_code.find("<!--", pos)) != -1:
        close_idx = no_code.find("-->", open_idx + 4)
        if close_idx == -1:
            errors.append("unclosed HTML comment '<!--' detected in PR body")
            break
        pos = close_idx + 3
    return errors


def parse_attests_commit_refs(text: str) -> frozenset[str]:
    """Extract 40-char lowercase SHAs from Aimba-Attests-Commit trailers or attestation markers."""
    common_mod = _load_ci("release_train_common")
    cleaned = common_mod._INLINE_CODE_RE.sub(" ", common_mod._FENCED_CODE_RE.sub(" ", text or ""))
    found: set[str] = set()
    for grp in _ATTESTS_TRAILER_RE.findall(cleaned):
        found.update(tok.lower() for tok in re.split(r"[,\s]+", grp.strip()) if common_mod.HEX40_RE.fullmatch(tok))
    for block in _ATTESTS_HTML_RE.findall(cleaned):
        found.update(sha.lower() for sha in re.findall(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", block, re.IGNORECASE))
    return frozenset(found)


def _read_opt_utf8(path_str: str | None) -> str | None:
    if not path_str:
        return None
    try:
        return Path(path_str).read_text(encoding="utf-8")
    except OSError as exc:
        raise EvidenceCliError(f"failed to read {path_str!r}: {exc}") from exc

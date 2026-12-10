"""Upfront historical commit review-evidence prescan and structured summary (Issue #63 Part 3)."""
from __future__ import annotations

import json, os, sys, tempfile
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)
sys.modules.setdefault("release_train_prescan", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.release_train_prescan", sys.modules[__name__])

from release_train_evidence import HEX_SHA_RE, REVIEW_EVIDENCE_RE
from release_train_integration import (
    IntegrationAuditBlockedError, _invoke_audit_integrated_commits,
    audit_failure_label, audit_integrated_commits,
)

PRESCAN_SCHEMA_VERSION = 1
DEFAULT_MAX_PRESCAN_COMMITS = 200
PRESCAN_ARTIFACT_ENV_VAR = "AIMBA_PRESCAN_REPORT_PATH"

_FAILURE_RULES = (
    ("oversized_backlog", ("exceeds prescan limit", "oversized")),
    ("api_or_audit_error", ("audit error", "verification error", "db read error", "rate limit", "timed out", "http ")),
    ("missing_evidence", ("aimba_review_evidence", "no valid review evidence", "missing worker_session")),
    ("invalid_verdict", ("verdict", "non-approve", "empty review reply", "global negative")),
    ("sha_mismatch", ("head_sha", "tree mismatch", "reviewed head tree", "commit sha is missing", "squash merge commit", "not bound to head")),
    ("provenance_failed", ("provenance", "so-mcp", "not durably captured", "reply_sha256", "prompt_sha256", "must all be distinct", "cold-start", "supersedes_commits")),
    ("pr_association_failed", ("no (#pr)", "reverse lookup", "no merged pr", "invalid resolved pr", "ambiguous or empty")),
    ("contract_violation", ("not merged", "not recorded as merged", "merge timestamp", "integration branch", "carry-over", "ancestry proof", "does not match")),
    ("metadata_unavailable", ("metadata is unavailable", "headrefoid", "unavailable")),
)
_EMPTY_SNAP = {"has_marker": False, "evidence_head_sha": None, "sha_bound": False, "verdict": None, "distinct_sessions": False}
_SUMMARY_KEYS = (
    "schema_version", "branch", "status", "blocked", "partial_batch", "total_pending_commits",
    "total_commits", "verified_count", "unverified_count", "skipped_bridge_count",
    "failure_categories", "unverified_commits", "scan_error",
)
_UNV_KEYS = ("commit_sha", "pr_number", "head_sha", "verdict", "sha_bound", "failure_category", "reason")
_D = dict[str, Any]
_M = Mapping[str, Any]


def _s(v: Any) -> str:
    return str(v or "").strip()


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _is_seq(v: Any) -> bool:
    return isinstance(v, Sequence) and not isinstance(v, (str, bytes, bytearray))


def _csha(c: Any) -> str:
    return _s(c.get("sha")) if isinstance(c, Mapping) else ""


def _csubj(c: Any) -> str:
    if isinstance(c, str):
        return c.splitlines()[0] if c else ""
    if not isinstance(c, Mapping):
        return ""
    if c.get("subject") is not None:
        return str(c["subject"])
    n = c.get("commit")
    return str(n.get("message") or "").splitlines()[0] if isinstance(n, Mapping) else ""


def classify_evidence_failure(reason: str | None) -> str:
    text = _s(reason).lower()
    if not text:
        return "unknown"
    for cat, needles in _FAILURE_RULES:
        if any(n in text for n in needles):
            return cat
    return "unknown"


def _iter_bodies(comments: Any) -> list[str]:
    if not _is_seq(comments):
        return []
    return [c if isinstance(c, str) else str(c.get("body") or "") for c in comments if isinstance(c, (str, Mapping))]


def _sha_bound(ev_sha: str, head_sha: str) -> bool:
    return bool(len(ev_sha) >= 12 and HEX_SHA_RE.match(ev_sha) and head_sha and (head_sha.startswith(ev_sha) or ev_sha == head_sha))


def _parse_marker(raw: str) -> _D | None:
    try:
        obj = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def _snap_marker(m: _M, head_sha: str) -> _D:
    ev_sha = _s(m.get("head_sha"))
    vals = tuple(_s(m.get(k)) for k in ("worker_session", "reviewer_1", "reviewer_2"))
    return {"has_marker": True, "evidence_head_sha": ev_sha or None, "sha_bound": _sha_bound(ev_sha, head_sha), "verdict": _s(m.get("verdict")).upper() or None, "distinct_sessions": all(vals) and len(set(vals)) == 3}


def extract_evidence_snapshot(comments: Any, head_sha: str) -> _D:
    fb: _D | None = None
    for body in reversed(_iter_bodies(comments)):
        for match in REVIEW_EVIDENCE_RE.finditer(body):
            marker = _parse_marker(match.group(1))
            if marker is None:
                continue
            snap = _snap_marker(marker, head_sha)
            if snap["sha_bound"]:
                return snap
            fb = fb or snap
    return dict(fb or _EMPTY_SNAP)


def _build_entry(rec: _M, *, verified: bool) -> _D:
    mm = rec["pr_meta"] if isinstance(rec.get("pr_meta"), Mapping) else {}
    head_sha = _s(mm.get("headRefOid")) or None
    pr = rec.get("pr_number")
    entry: _D = {
        "commit_sha": _csha(rec.get("commit")), "subject": _csubj(rec.get("commit")),
        "pr_number": pr if _is_int(pr) and pr > 0 else None, "head_sha": head_sha,
        "status": "verified" if verified else "unverified", "evidence_complete": bool(verified),
        **extract_evidence_snapshot(mm.get("comments"), head_sha or ""),
    }
    if verified:
        entry.update(verified_via=_s(rec.get("verified_via")) or "head_sha", failure_category=None, reason=None)
    else:
        reason = str(rec.get("reason") or "evidence rejected")
        entry.update(verified_via=None, failure_category=classify_evidence_failure(reason), reason=reason)
    return entry


def _merge_ordered(commits: Sequence[Any], verified: Sequence[_M], unverified: Sequence[_M]) -> tuple[list[_D], list[_D]]:
    order = {sha: i for i, c in enumerate(commits) if (sha := _csha(c))}
    rows: list[tuple[int, int, _D, _M | None]] = []
    seq = 0
    for ok, bucket in ((True, verified), (False, unverified)):
        for rec in bucket:
            e = _build_entry(rec, verified=ok)
            rows.append((order.get(e["commit_sha"], len(commits) + seq), seq, e, None if ok else rec))
            seq += 1
    rows.sort(key=lambda r: (r[0], r[1]))
    unv = [{**{k: e[k] for k in _UNV_KEYS}, "label": audit_failure_label(raw)} for _, _, e, raw in rows if raw is not None]
    return [r[2] for r in rows], unv


def _make_report(branch: str, status: str, blocked: bool, total: int, *, total_pending: int | None = None, partial_batch: bool = False, v_cnt: int = 0, u_cnt: int = 0, skipped: int = 0, cats: _D | None = None, entries: list[_D] | None = None, unv: list[_D] | None = None, scan_error: str | None = None) -> _D:
    return {"schema_version": PRESCAN_SCHEMA_VERSION, "branch": branch, "status": status, "blocked": blocked, "partial_batch": bool(partial_batch), "total_pending_commits": total if total_pending is None else int(total_pending), "total_commits": total, "verified_count": v_cnt, "unverified_count": u_cnt, "skipped_bridge_count": skipped, "failure_categories": cats or {}, "commits": entries or [], "unverified_commits": unv or [], "scan_error": scan_error}


def _blocked_report(branch: str, total: int, cat: str, err: str) -> _D:
    syn = {"commit_sha": "", "pr_number": None, "head_sha": None, "verdict": None, "sha_bound": False, "failure_category": cat, "reason": err, "label": f"(prescan) (-): {err}"}
    return _make_report(branch, "blocked", True, total, cats={cat: 1}, unv=[syn], scan_error=err)


def build_prescan_report(commits: Sequence[Any], verified: Sequence[_M], unverified: Sequence[_M], *, integration_branch: str, total_pending: int | None = None, partial_batch: bool = False) -> _D:
    total = len(commits)
    entries, unv = _merge_ordered(commits, verified, unverified)
    v_cnt = sum(1 for e in entries if e["status"] == "verified")
    cats: dict[str, int] = {}
    for item in unv:
        c = str(item.get("failure_category") or "unknown")
        cats[c] = cats.get(c, 0) + 1
    blocked = bool(unv)
    st = "blocked" if blocked else ("empty" if total == 0 else "clean")
    return _make_report(str(integration_branch or ""), st, blocked, total, total_pending=total_pending, partial_batch=partial_batch, v_cnt=v_cnt, u_cnt=len(unv), skipped=max(0, total - v_cnt - len(unv)), cats=dict(sorted(cats.items())), entries=entries, unv=unv)


def _validate_inputs(commits: Any, branch: str, limit: int) -> tuple[list[Any] | None, _D | None]:
    if not branch:
        return None, _blocked_report("", 0, "api_or_audit_error", "integration_branch must be non-empty")
    if not _is_seq(commits):
        return None, _blocked_report(branch, 0, "api_or_audit_error", "commits must be a sequence")
    if not _is_int(limit) or limit < 0:
        return None, _blocked_report(branch, len(commits), "api_or_audit_error", f"invalid max_scan_commits: {limit!r}")
    items = list(commits)
    if limit > 0 and len(items) > limit:
        return None, _blocked_report(branch, len(items), "oversized_backlog", f"backlog ({len(items)}) exceeds prescan limit ({limit})")
    return items, None


def prescan_historical_commits(commits: Any, fetch_pr_meta: Callable[[int], Any], verify_evidence: Callable[[Any], Any], *, integration_branch: str, audit_integrated_commits_fn: Callable[..., Any] = audit_integrated_commits, invoke_audit_fn: Callable[..., Any] = _invoke_audit_integrated_commits, max_scan_commits: int = DEFAULT_MAX_PRESCAN_COMMITS, **audit_kwargs: Any) -> _D:
    branch = _s(integration_branch)
    items, err_rep = _validate_inputs(commits, branch, max_scan_commits)
    if err_rep is not None or items is None:
        return err_rep  # type: ignore[return-value]
    if not items:
        return build_prescan_report([], [], [], integration_branch=branch)
    try:
        out = invoke_audit_fn(audit_integrated_commits_fn, items, fetch_pr_meta, verify_evidence, {"integration_branch": branch, **audit_kwargs})
    except Exception as exc:
        if type(exc).__name__ == "UnsupportedGitVersionError":
            raise
        return _blocked_report(branch, len(items), "api_or_audit_error", f"prescan audit error: {type(exc).__name__}: {exc}")
    if not (isinstance(out, tuple) and len(out) == 2 and _is_seq(out[0]) and _is_seq(out[1]) and all(isinstance(r, Mapping) for r in out[0]) and all(isinstance(r, Mapping) for r in out[1])):
        return _blocked_report(branch, len(items), "api_or_audit_error", "prescan audit verifier returned an invalid result tuple")
    return build_prescan_report(items, out[0], out[1], integration_branch=branch)


def build_prescan_summary_for_status(report: _M) -> _D:
    return {k: report.get(k) for k in _SUMMARY_KEYS}


def _write_atomic(path: Path, payload: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as h:
            h.write(payload)
        os.replace(tmp, path)
    except Exception:
        Path(tmp).unlink(missing_ok=True)
        raise


def emit_prescan_report(report: _M, *, stream: Any = None, artifact_path: Path | None = None) -> _D:
    summary = build_prescan_summary_for_status(report)
    out = sys.stderr if stream is None else stream
    print(f"[release-train] history evidence prescan: {json.dumps(summary, ensure_ascii=False, sort_keys=True)}", file=out)
    env_p = _s(os.environ.get(PRESCAN_ARTIFACT_ENV_VAR))
    target = artifact_path or (Path(env_p) if env_p else None)
    if target is not None:
        try:
            _write_atomic(target, json.dumps(dict(report), ensure_ascii=False, indent=2, sort_keys=True) + "\n")
        except OSError as exc:
            print(f"[release-train] WARNING: failed to write prescan artifact {target}: {exc}", file=out)
    return summary


def finalize_integration_prescan(commits: Sequence[Any], verified: Sequence[_M], unverified: Sequence[_M], *, integration_branch: str, total_pending: int | None = None, partial_batch: bool = False, prescan_out: _D | None = None, fail_closed: bool = False) -> _D:
    report = build_prescan_report(commits, verified, unverified, integration_branch=integration_branch, total_pending=total_pending, partial_batch=partial_batch)
    summary = emit_prescan_report(report)
    if prescan_out is not None:
        prescan_out.update(summary)
    if fail_closed and unverified:
        raise build_prescan_blocked_error(report, unverified)
    return report


def build_prescan_blocked_error(report: _M, unverified: Sequence[_M] | None = None) -> IntegrationAuditBlockedError:
    recs: list[_M] = list(unverified) if unverified else [
        {"commit": {"sha": i.get("commit_sha") or ""}, "pr_number": i.get("pr_number"), "reason": i.get("reason") or report.get("scan_error") or "prescan blocked"}
        for i in (report.get("unverified_commits") or ())
    ] or [{"commit": {"sha": ""}, "pr_number": None, "reason": str(report.get("scan_error") or "prescan blocked")}]
    err = IntegrationAuditBlockedError(recs)
    err.prescan_report = build_prescan_summary_for_status(report)  # type: ignore[attr-defined]
    return err


def enforce_prescan_fail_closed(report: _M) -> None:
    if report.get("blocked"):
        raise build_prescan_blocked_error(report)

"""Markdown stripping, AIMBA_RELEASE_APPROVAL block parsing, and multi-owner approval verification."""
from __future__ import annotations

import re
import sys
import unicodedata
from dataclasses import dataclass
from typing import Sequence

try:
    from scripts.ci.release_train_owner_rejection import parse_rejection_scope
except ImportError:
    from release_train_owner_rejection import parse_rejection_scope  # type: ignore[no-redef]

_mod = sys.modules.setdefault("release_approval_parser", sys.modules[__name__])
try:
    import scripts.ci as _scripts_ci_pkg
except ModuleNotFoundError as _exc:
    if _exc.name not in ("scripts", "scripts.ci"):
        raise
else:
    if sys.modules.get("scripts.ci.release_approval_parser") in (None, sys.modules[__name__]):
        sys.modules["scripts.ci.release_approval_parser"] = _mod
    if not hasattr(_scripts_ci_pkg, "release_approval_parser"):
        _scripts_ci_pkg.release_approval_parser = sys.modules["scripts.ci.release_approval_parser"]

APPROVAL_BLOCK_RE = re.compile(
    r"AIMBA_RELEASE_APPROVAL\s*:\s*(?P<body>(?:(?!\s*AIMBA_RELEASE_APPROVAL\s*:)[^\n]*\n?){1,12})",
    re.IGNORECASE,
)
KV_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*?)\s*$")
_ALLOWED_APPROVAL_KEYS = frozenset({"owner", "release_sha", "session_id", "verdict", "rejected_prs", "summary"})
PR_NUM_RE = re.compile(r"#?(\d+)")
_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_TRAILING_FENCED_APPROVAL_RE = re.compile(
    r"(?:^|\n)[ \t]*(`{3,}|~{3,})[a-zA-Z0-9_-]*[ \t]*\n"
    r"(?P<inner>[ \t]*AIMBA_RELEASE_APPROVAL[ \t]*:.*?)\n"
    r"[ \t]*\1[ \t]*\s*\Z",
    re.IGNORECASE | re.DOTALL,
)
_HTML_PRE_CODE_CLOSED_RE = re.compile(r"<(pre|code)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
_HTML_PRE_CODE_UNCLOSED_RE = re.compile(r"<(pre|code)\b[^>]*>.*$", re.IGNORECASE | re.DOTALL)
_HTML_COMMENT_CLOSED_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_HTML_COMMENT_UNCLOSED_RE = re.compile(r"<!--.*$", re.DOTALL)
_OWNER_BODY_CONFLICT_RE = re.compile(
    r"(?:^\s*(?:[#>*_\-\s]*)(?:final[\s_-]+verdict|verdict|decision|status|conclusion|最终裁决|裁决|结论)[*_\s]*[:：][*_\s]*(?:REJECT|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|BLOCK|FAIL)\b"
    r"|\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|accept_with_changes|changes_requested)\b"
    r"|不予批准|不能批准|不予通过|拒绝合入|驳回发布)",
    re.IGNORECASE | re.MULTILINE,
)
_HTML_PRE_CODE_OPEN_RE = re.compile(r"<(pre|code)\b[^>]*>", re.IGNORECASE)
_HTML_PRE_CLOSE_RE = re.compile(r"</pre\s*>", re.IGNORECASE)
_HTML_CODE_CLOSE_RE = re.compile(r"</code\s*>", re.IGNORECASE)
_BOILERPLATE_SUMMARIES = frozenset({
    "ok", "lgtm", "looks good", "looks good to me", "approved", "approve",
    "pass", "passed", "good", "fine", "yes", "ship it", "none", "na",
})


@dataclass(frozen=True)
class OwnerApproval:
    owner: str
    release_sha: str
    session_id: str
    verdict: str  # APPROVE or REJECT
    rejected_prs: tuple[int, ...] = ()
    summary: str = ""
    batch_block: bool = False


@dataclass(frozen=True)
class ApprovalGateDecision:
    approved: bool
    reason: str
    missing_owners: tuple[str, ...] = ()
    rejected_owners: tuple[str, ...] = ()
    rejected_prs: tuple[int, ...] = ()
    approvals: tuple[OwnerApproval, ...] = ()
    batch_block: bool = False


def _find_closing_backticks(text: str, start: int, ticks: int) -> int:
    n = len(text)
    close_pat = "`" * ticks
    k = start
    while True:
        pos = text.find(close_pat, k)
        if pos == -1:
            return -1
        before_ok = pos == 0 or text[pos - 1] != "`"
        after_ok = (pos + ticks) >= n or text[pos + ticks] != "`"
        if before_ok and after_ok:
            return pos
        k = pos + 1


def _advance_inline_code_span(text: str, i: int) -> int:
    n = len(text)
    j = i
    while j < n and text[j] == "`":
        j += 1
    ticks = j - i
    found = _find_closing_backticks(text, j, ticks)
    return n if found == -1 else (found + ticks)


def _strip_inline_code_spans(text: str) -> str:
    """Strip single- and multi-line backtick inline code spans (Fail-Closed on unclosed backticks)."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "`":
            i = _advance_inline_code_span(text, i)
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _skip_blockquote(s: str, line_end: int) -> int:
    n = len(s)
    pos = line_end + 1 if line_end < n else n
    while pos < n:
        next_end = s.find("\n", pos)
        next_end = n if next_end == -1 else next_end
        cur_line = s[pos:next_end]
        cur_stripped = cur_line.lstrip()
        if (
            not cur_stripped
            or _FENCE_LINE_RE.match(cur_line)
            or cur_stripped.startswith("<!--")
            or _HTML_PRE_CODE_OPEN_RE.match(cur_stripped)
            or cur_stripped.startswith("#")
        ):
            break
        pos = next_end + 1 if next_end < n else n
    return pos


def _skip_fenced_block(s: str, line_end: int, fence: str) -> int:
    n = len(s)
    fchar, flen = fence[0], len(fence)
    pos = line_end + 1 if line_end < n else n
    while pos < n:
        next_end = s.find("\n", pos)
        next_end = n if next_end == -1 else next_end
        cm = _FENCE_LINE_RE.match(s[pos:next_end])
        pos = next_end + 1 if next_end < n else n
        if cm and cm.group(1)[0] == fchar and len(cm.group(1)) >= flen and not cm.group(2).strip():
            return pos
    return n


def _skip_line_start_construct(s: str, i: int) -> int:
    n = len(s)
    line_end = s.find("\n", i)
    line_end = n if line_end == -1 else line_end
    line = s[i:line_end]
    if line.lstrip().startswith(">"):
        return _skip_blockquote(s, line_end)
    fm = _FENCE_LINE_RE.match(line)
    if fm:
        return _skip_fenced_block(s, line_end, fm.group(1))
    return -1


def _strip_non_authoritative_text(text: str) -> str:
    """Single-pass left-to-right scanner stripping blockquotes, fences, HTML comments, <pre>/<code>, and inline backticks."""
    s = text or ""
    n = len(s)
    out: list[str] = []
    i = 0
    while i < n:
        if i == 0 or s[i - 1] == "\n":
            skipped = _skip_line_start_construct(s, i)
            if skipped != -1:
                i = skipped
                continue
        if s.startswith("<!--", i):
            end = s.find("-->", i + 4)
            i = n if end == -1 else (end + 3)
            continue
        pm = _HTML_PRE_CODE_OPEN_RE.match(s, i)
        if pm:
            close_re = _HTML_PRE_CLOSE_RE if pm.group(1).lower() == "pre" else _HTML_CODE_CLOSE_RE
            cm = close_re.search(s, pm.end())
            i = n if cm is None else cm.end()
            continue
        if s[i] == "`":
            i = _advance_inline_code_span(s, i)
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


def strip_non_authoritative_markdown(text: str) -> str:
    """Strip non-authoritative Markdown/HTML constructs so quoted/example text can never forge verdicts."""
    return _strip_non_authoritative_text(text)


def _extract_approval_fields(body: str, expected_owner: str) -> tuple[dict[str, str] | None, list[str], str]:
    fields: dict[str, str] = {}
    extra_lines: list[str] = []
    seen_non_kv_after_fields = False
    for line in body.splitlines():
        if not line.strip():
            continue
        m = KV_RE.match(line)
        if not m:
            extra_lines.append(line)
            seen_non_kv_after_fields = seen_non_kv_after_fields or bool(fields)
            continue
        key = m.group(1).strip().lower()
        if key not in _ALLOWED_APPROVAL_KEYS:
            return None, extra_lines, f"Owner {expected_owner}: unknown field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        if key in fields:
            return None, extra_lines, f"Owner {expected_owner}: duplicate field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        if seen_non_kv_after_fields:
            extra_lines.append(line)
            continue
        fields[key] = m.group(2).strip().strip("`")
    missing_keys = sorted(_ALLOWED_APPROVAL_KEYS - set(fields.keys()))
    if missing_keys:
        return None, extra_lines, (
            f"Owner {expected_owner}: missing required field(s) {', '.join(missing_keys)} "
            "in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        )
    return fields, extra_lines, ""


def _resolve_session_id(
    raw_session_id: str, expected_owner: str, expected_session_id: str | None, require_expected_session_id: bool
) -> tuple[str | None, str]:
    trusted_session_id = (expected_session_id or "").strip()
    if require_expected_session_id and not trusted_session_id:
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)"
    placeholder = raw_session_id.strip().lower() in {"not_available", "n/a", "auto"}
    if trusted_session_id:
        if placeholder:
            return trusted_session_id, ""
        if raw_session_id != trusted_session_id:
            return None, f"Owner {expected_owner}: session_id mismatch ({raw_session_id!r} != dispatcher {trusted_session_id!r})"
        return raw_session_id, ""
    if not raw_session_id or raw_session_id.startswith("<") or placeholder:
        return None, f"Owner {expected_owner}: missing valid session_id"
    return raw_session_id, ""


def _validate_approve_consistency(
    expected_owner: str, summary: str, extra_lines: Sequence[str]
) -> str:
    normalized_summary = " ".join(
        "".join(ch for ch in summary.lower() if not unicodedata.category(ch).startswith("P")).split()
    )
    if normalized_summary in _BOILERPLATE_SUMMARIES or len(re.sub(r"\s", "", summary)) < 12:
        return f"Owner {expected_owner}: summary must cite concrete review rationale (boilerplate/too short)"
    if extra_lines and _OWNER_BODY_CONFLICT_RE.search("\n".join(extra_lines)):
        return f"Owner {expected_owner}: conflicting rejection phrase in approval block (Fail-Closed)"
    if _OWNER_BODY_CONFLICT_RE.search(summary):
        return f"Owner {expected_owner}: conflicting rejection phrase in summary (Fail-Closed)"
    return ""


def _parse_single_approval_block(
    body: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str]:
    fields, extra_lines, err = _extract_approval_fields(body, expected_owner)
    if fields is None:
        return None, err
    owner = fields["owner"].upper()
    sha = fields["release_sha"]
    verdict = fields["verdict"].upper()
    summary = fields["summary"].strip()
    if owner != expected_owner.upper():
        return None, f"Owner mismatch: expected {expected_owner}, got {owner!r}"
    if sha != expected_sha:
        return None, f"Owner {expected_owner}: release_sha mismatch ({sha!r} != {expected_sha!r})"
    session_id, sid_err = _resolve_session_id(
        fields["session_id"], expected_owner, expected_session_id, require_expected_session_id
    )
    if session_id is None:
        return None, sid_err
    if verdict not in ("APPROVE", "REJECT"):
        return None, f"Owner {expected_owner}: invalid verdict {verdict!r}"
    if not summary:
        return None, f"Owner {expected_owner}: empty summary in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"

    if verdict == "APPROVE":
        approve_err = _validate_approve_consistency(expected_owner, summary, extra_lines)
        if approve_err:
            return None, approve_err

    raw_rejected = fields["rejected_prs"].strip()
    parsed_rejected, is_batch_block, scope_reason = parse_rejection_scope(
        raw_rejected,
        verdict=verdict,
        expected_owner=expected_owner,
    )
    if parsed_rejected is None:
        return None, scope_reason

    return OwnerApproval(
        owner=owner, release_sha=sha, session_id=session_id,
        verdict=verdict, rejected_prs=parsed_rejected, summary=summary,
        batch_block=is_batch_block,
    ), "OK"


def _find_approval_matches(text: str, auth_text: str, require_expected_session_id: bool) -> tuple[list[re.Match[str]], bool]:
    matches = list(APPROVAL_BLOCK_RE.finditer(auth_text))
    if matches or not require_expected_session_id:
        return matches, False
    tf_match = _TRAILING_FENCED_APPROVAL_RE.search(text)
    if tf_match is None:
        return [], False
    inner = tf_match.group("inner")
    if any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
        return [], False
    found = list(APPROVAL_BLOCK_RE.finditer(inner))
    return found, bool(found)


def parse_owner_approval(
    text: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str]:
    """Strictly parse authoritative `AIMBA_RELEASE_APPROVAL` block(s); Fail-Closed on code/quote spoofing, malformed blocks, or conflict."""
    if require_expected_session_id and not (expected_session_id and expected_session_id.strip()):
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)"
    auth_text = strip_non_authoritative_markdown(text or "")
    matches, used_trailing_fence = _find_approval_matches(text or "", auth_text, require_expected_session_id)
    if not matches:
        return None, f"Owner {expected_owner}: missing authoritative AIMBA_RELEASE_APPROVAL block"

    parsed_blocks: list[OwnerApproval] = []
    for m in matches:
        item, reason = _parse_single_approval_block(
            m.group("body"), expected_owner=expected_owner, expected_sha=expected_sha,
            expected_session_id=expected_session_id, require_expected_session_id=require_expected_session_id,
        )
        if item is None:
            if "summary must cite concrete review rationale" in reason:
                return None, reason
            return None, f"Owner {expected_owner}: malformed/conflicting AIMBA_RELEASE_APPROVAL block ({reason})"
        parsed_blocks.append(item)

    verdicts = {b.verdict for b in parsed_blocks}
    if len(verdicts) > 1:
        return None, f"Owner {expected_owner}: conflicting AIMBA_RELEASE_APPROVAL blocks ({sorted(verdicts)})"
    chosen = parsed_blocks[-1]
    if chosen.verdict == "APPROVE":
        outside_text = auth_text if used_trailing_fence else APPROVAL_BLOCK_RE.sub("", auth_text)
        if _OWNER_BODY_CONFLICT_RE.search(outside_text):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body"
    return chosen, "OK"


def _group_approvals_by_owner(
    approvals: Sequence[OwnerApproval], expected_sha: str
) -> tuple[dict[str, list[OwnerApproval]], dict[str, OwnerApproval], list[str], set[int]]:
    all_by_owner: dict[str, list[OwnerApproval]] = {}
    for item in approvals:
        if item.release_sha == expected_sha:
            all_by_owner.setdefault(item.owner.upper(), []).append(item)
    conflict_owners: list[str] = []
    conflict_rejected_prs: set[int] = set()
    by_owner: dict[str, OwnerApproval] = {}
    for owner, items in all_by_owner.items():
        if len({it.verdict for it in items}) <= 1:
            by_owner[owner] = items[-1]
            continue
        conflict_owners.append(owner)
        non_approvals = [it for it in items if it.verdict != "APPROVE"]
        for it in non_approvals:
            conflict_rejected_prs.update(it.rejected_prs)
            by_owner[owner] = it
    return all_by_owner, by_owner, conflict_owners, conflict_rejected_prs


def _check_owner_session_collision(
    owner: str,
    item: OwnerApproval,
    owner_items: Sequence[OwnerApproval],
    forbidden: set[str],
    used_sessions: set[str],
    by_owner: dict[str, OwnerApproval],
) -> ApprovalGateDecision | None:
    for it in owner_items:
        if it.session_id in forbidden:
            return ApprovalGateDecision(
                approved=False,
                reason=f"Owner {owner} session {it.session_id!r} collides with PR worker session",
                rejected_owners=(owner,),
                approvals=tuple(by_owner.values()),
            )
    if item.session_id in used_sessions:
        return ApprovalGateDecision(
            approved=False,
            reason=f"Owner {owner} reused approval session {item.session_id!r}",
            rejected_owners=(owner,),
            approvals=tuple(by_owner.values()),
        )
    return None


def _build_rejected_gate_decision(
    required_all: Sequence[str],
    rejected_owners: Sequence[str],
    conflict_owners: Sequence[str],
    rejected_prs: set[int],
    batch_block: bool,
    all_by_owner: dict[str, list[OwnerApproval]],
    by_owner: dict[str, OwnerApproval],
) -> ApprovalGateDecision:
    rejected_approvals: list[OwnerApproval] = []
    for owner in required_all:
        if owner in rejected_owners and owner in all_by_owner:
            rejected_approvals.extend(all_by_owner[owner])
        elif owner in by_owner:
            rejected_approvals.append(by_owner[owner])
    decision_approvals = tuple(rejected_approvals) if rejected_approvals else tuple(by_owner.values())
    if conflict_owners:
        return ApprovalGateDecision(
            approved=False,
            reason=f"Conflicting approvals across comments/sessions for owner(s): {', '.join(sorted(set(conflict_owners)))} (Fail-Closed)",
            rejected_owners=tuple(rejected_owners),
            rejected_prs=tuple(sorted(rejected_prs)),
            approvals=decision_approvals,
            batch_block=True,
        )
    if not rejected_prs and not batch_block:
        return ApprovalGateDecision(
            approved=False,
            reason=f"Release rejected by owner(s): {', '.join(rejected_owners)} without rejected_prs or batch_block (Fail-Closed)",
            rejected_owners=tuple(rejected_owners),
            rejected_prs=(),
            approvals=decision_approvals,
            batch_block=False,
        )
    return ApprovalGateDecision(
        approved=False,
        reason=f"Release rejected by owner(s): {', '.join(rejected_owners)}",
        rejected_owners=tuple(rejected_owners),
        rejected_prs=tuple(sorted(rejected_prs)),
        approvals=decision_approvals,
        batch_block=batch_block,
    )


def _record_non_approve_owner(
    owner: str,
    owner_items: Sequence[OwnerApproval],
    rejected_owners: list[str],
    rejected_prs: set[int],
) -> bool:
    rejected_owners.append(owner)
    rejected_prs.update(pr for it in owner_items for pr in it.rejected_prs)
    return any(getattr(it, "batch_block", False) for it in owner_items)


def verify_all_owner_approvals(
    required_module_owners: Sequence[str],
    chief_owner: str,
    approvals: Sequence[OwnerApproval],
    *,
    expected_sha: str,
    forbidden_sessions: Sequence[str] = (),
) -> ApprovalGateDecision:
    """Verify every required B-I owner + Chief Owner A approved with distinct sessions (Fail-Closed on conflicts)."""
    required_all = [o.upper() for o in required_module_owners] + [chief_owner.upper()]
    all_by_owner, by_owner, conflict_owners, conflict_rejected_prs = _group_approvals_by_owner(approvals, expected_sha)
    missing = [o for o in required_all if o not in by_owner]
    rejected_owners: list[str] = []
    rejected_prs: set[int] = set()
    batch_block = False
    used_sessions: set[str] = set()
    forbidden = {s.strip() for s in forbidden_sessions if s and s.strip()}

    for owner in required_all:
        if owner in conflict_owners:
            rejected_owners.append(owner)
            rejected_prs.update(conflict_rejected_prs)
            batch_block = batch_block or any(getattr(it, "batch_block", False) for it in all_by_owner.get(owner, []))
            continue
        item = by_owner.get(owner)
        if item is None:
            continue
        owner_items = all_by_owner.get(owner, [item])
        if item.verdict != "APPROVE":
            batch_block = _record_non_approve_owner(owner, owner_items, rejected_owners, rejected_prs) or batch_block
            continue
        collision = _check_owner_session_collision(owner, item, owner_items, forbidden, used_sessions, by_owner)
        if collision is not None:
            return collision
        used_sessions.add(item.session_id)

    if rejected_owners:
        return _build_rejected_gate_decision(
            required_all, rejected_owners, conflict_owners, rejected_prs, batch_block, all_by_owner, by_owner,
        )
    if missing:
        return ApprovalGateDecision(
            approved=False, reason=f"Missing required release approval(s): {', '.join(missing)}",
            missing_owners=tuple(missing), approvals=tuple(by_owner.values()),
        )
    return ApprovalGateDecision(
        approved=True, reason=f"All required owners approved ({', '.join(required_all)})",
        approvals=tuple(by_owner[o] for o in required_all),
    )

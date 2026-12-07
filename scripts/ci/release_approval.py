#!/usr/bin/env python3
"""Canonical A-I Module Owner & Chief Owner (Owner A) Release Approval Gate.

Maps changed paths in `main..release/YYYY-MM-DD` to the repository's canonical
Owners B-I (plus bilateral Security/Governance Owner I co-triggers) and Chief
Release Owner A using `scripts/ci/config/release-owners.json` and the existing
`14-ai-development/prompts/owners/{A..I}/owner-session-v*.md` prompts.

Enforces Fail-Closed release promotion:
  1. Every impacted Module Owner (B-I) must return `APPROVE` bound to the exact
     `release_sha` from a distinct cold-start session.
  2. Chief Owner A must then return `APPROVE` bound to the exact `release_sha`
     from a distinct cold-start session after reviewing B-I approvals.
  3. Any `REJECT`, SHA mismatch, duplicate/self-review session, or missing
     approval rejects promotion and surfaces any cited offending PR numbers.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parent / "config" / "release-owners.json"
DEFAULT_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/chatgpt-session-contract-v2.en.md"
_GLOBAL_CONTRACT_V2_FALLBACK = (
    "# Global ChatGPT Session Contract v2 (Authoritative Reference)\n"
    "- Contract: `14-ai-development/prompts/global/chatgpt-session-contract-v2.en.md` (ACTIVE; supersedes v1)\n"
    "- Local coding agents (OpenCode / Codex / Claude Code) after `claim_issue.py` and cold-start "
    "`so-mcp` release-train approval sessions are authorized channels. Do NOT report `BLOCKED` "
    "merely because a PR was authored by a local coding agent or dispatched via `so-mcp`.\n"
    "- Verify exact `release_sha` within your Owner authority and output `AIMBA_RELEASE_APPROVAL`."
)

APPROVAL_BLOCK_RE = re.compile(
    r"AIMBA_RELEASE_APPROVAL\s*:\s*(?P<body>(?:(?!\s*AIMBA_RELEASE_APPROVAL\s*:)[^\n]*\n?){1,12})",
    re.IGNORECASE,
)
KV_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*?)\s*$")
_ALLOWED_APPROVAL_KEYS = frozenset({"owner", "release_sha", "session_id", "verdict", "rejected_prs", "summary"})
_ALLOWED_ROSTER_STATUSES = frozenset({"APPROVED", "PENDING", "REJECTED"})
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
_DISPATCH_SESSION_RE = re.compile(r"verified_conversation_id=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", re.IGNORECASE)
_OWNER_BODY_CONFLICT_RE = re.compile(
    r"(?:^\s*(?:[#>*_\-\s]*)(?:final[\s_-]+verdict|verdict|decision|status|conclusion|最终裁决|裁决|结论)[*_\s]*[:：][*_\s]*(?:REJECT|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|BLOCK|FAIL)\b"
    r"|\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|accept_with_changes|changes_requested)\b"
    r"|不予批准|不能批准|不予通过|拒绝合入|驳回发布)",
    re.IGNORECASE | re.MULTILINE,
)


def _strip_inline_code_spans(text: str) -> str:
    """Strip single- and multi-line backtick inline code spans (Fail-Closed on unclosed backticks)."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "`":
            j = i
            while j < n and text[j] == "`":
                j += 1
            ticks = j - i
            close_pat = "`" * ticks
            k = j
            found = -1
            while True:
                pos = text.find(close_pat, k)
                if pos == -1:
                    break
                before_ok = pos == 0 or text[pos - 1] != "`"
                after_ok = (pos + ticks) >= n or text[pos + ticks] != "`"
                if before_ok and after_ok:
                    found = pos
                    break
                k = pos + 1
            if found == -1:
                # Unclosed backtick span: Fail-Closed strip through EOF
                break
            i = found + ticks
            continue
        out.append(text[i])
        i += 1
    return "".join(out)


_HTML_PRE_CODE_OPEN_RE = re.compile(r"<(pre|code)\b[^>]*>", re.IGNORECASE)
_HTML_PRE_CLOSE_RE = re.compile(r"</pre\s*>", re.IGNORECASE)
_HTML_CODE_CLOSE_RE = re.compile(r"</code\s*>", re.IGNORECASE)


def _strip_non_authoritative_text(text: str) -> str:
    """Single-pass left-to-right scanner stripping blockquotes, fences, HTML comments, <pre>/<code>, and inline backticks."""
    s = text or ""
    n = len(s)
    out: list[str] = []
    i = 0
    while i < n:
        at_line_start = i == 0 or s[i - 1] == "\n"
        if at_line_start:
            line_end = s.find("\n", i)
            if line_end == -1:
                line_end = n
            line = s[i:line_end]
            if line.lstrip().startswith(">"):
                pos = line_end + 1 if line_end < n else n
                while pos < n:
                    next_end = s.find("\n", pos)
                    if next_end == -1:
                        next_end = n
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
                i = pos
                continue
            fm = _FENCE_LINE_RE.match(line)
            if fm:
                fence = fm.group(1)
                fchar = fence[0]
                flen = len(fence)
                pos = line_end + 1 if line_end < n else n
                while pos < n:
                    next_end = s.find("\n", pos)
                    if next_end == -1:
                        next_end = n
                    cur_line = s[pos:next_end]
                    cm = _FENCE_LINE_RE.match(cur_line)
                    pos = next_end + 1 if next_end < n else n
                    if cm and cm.group(1)[0] == fchar and len(cm.group(1)) >= flen and not cm.group(2).strip():
                        break
                else:
                    # Unclosed fence: Fail-Closed strip through EOF
                    i = n
                    break
                i = pos
                continue

        if s.startswith("<!--", i):
            end = s.find("-->", i + 4)
            if end == -1:
                break
            i = end + 3
            continue

        pm = _HTML_PRE_CODE_OPEN_RE.match(s, i)
        if pm:
            tag = pm.group(1).lower()
            close_re = _HTML_PRE_CLOSE_RE if tag == "pre" else _HTML_CODE_CLOSE_RE
            cm = close_re.search(s, pm.end())
            if cm is None:
                break
            i = cm.end()
            continue

        if s[i] == "`":
            j = i
            while j < n and s[j] == "`":
                j += 1
            ticks = j - i
            close_pat = "`" * ticks
            k = j
            found = -1
            while True:
                pos = s.find(close_pat, k)
                if pos == -1:
                    break
                before_ok = pos == 0 or s[pos - 1] != "`"
                after_ok = (pos + ticks) >= n or s[pos + ticks] != "`"
                if before_ok and after_ok:
                    found = pos
                    break
                k = pos + 1
            if found == -1:
                break
            i = found + ticks
            continue

        out.append(s[i])
        i += 1
    return "".join(out)


def strip_non_authoritative_markdown(text: str) -> str:
    """Strip non-authoritative Markdown/HTML constructs so quoted/example text can never forge verdicts."""
    return _strip_non_authoritative_text(text)


@dataclass(frozen=True)
class OwnerApproval:
    owner: str
    release_sha: str
    session_id: str
    verdict: str  # "APPROVE" | "REJECT"
    rejected_prs: tuple[int, ...] = ()
    summary: str = ""


@dataclass(frozen=True)
class ApprovalGateDecision:
    approved: bool
    reason: str
    missing_owners: tuple[str, ...] = ()
    rejected_owners: tuple[str, ...] = ()
    rejected_prs: tuple[int, ...] = ()
    approvals: tuple[OwnerApproval, ...] = field(default_factory=tuple)


def _validate_repo_relative_path(raw_path: str, *, repo_root: Path | None = None) -> Path:
    """Reject empty, absolute, backslash, NUL, '..'-traversal, or symlink-escaping paths."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path:
        raise ValueError(f"Invalid repository-relative path: {raw_path!r}")
    rel = Path(raw_path.strip())
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ValueError(f"Path traversal or absolute path forbidden: {raw_path!r}")
    if repo_root is not None:
        root_resolved = repo_root.resolve()
        target_resolved = (root_resolved / rel).resolve()
        if not target_resolved.is_relative_to(root_resolved):
            raise ValueError(f"Path escapes repository root: {raw_path!r}")
    return rel


def _read_repo_file(repo_root: Path, rel_path: str, *, trusted_ref: str | None = None) -> str:
    """Read a repository file from a trusted Git ref (preferred) or confined working tree."""
    if trusted_ref is not None:
        ref = trusted_ref.strip()
        if not ref or ref.startswith("-"):
            raise ValueError(f"Invalid trusted Git ref: {trusted_ref!r}")
        clean_rel = _validate_repo_relative_path(rel_path)
        proc = subprocess.run(
            ["git", "show", f"{ref}:{clean_rel.as_posix()}"],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout
    clean_rel = _validate_repo_relative_path(rel_path, repo_root=repo_root)
    target = repo_root / clean_rel
    if not target.is_file():
        raise FileNotFoundError(f"Missing baseline owner prompt: {target}")
    return target.read_text(encoding="utf-8")


def load_release_owners(config_path: Path = DEFAULT_CONFIG_PATH) -> dict[str, Any]:
    data = json.loads(Path(config_path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "owners" not in data or "chief_owner" not in data:
        raise ValueError(f"Invalid release owners config: {config_path}")
    return data


def load_release_owners_from_git(
    repo_root: Path,
    ref: str,
    rel_path: str = "scripts/ci/config/release-owners.json",
) -> dict[str, Any]:
    """Load release-owners.json strictly from a trusted Git ref (e.g. main_sha)."""
    raw = _read_repo_file(repo_root, rel_path, trusted_ref=ref)
    data = json.loads(raw)
    if not isinstance(data, dict) or "owners" not in data or "chief_owner" not in data:
        raise ValueError(f"Invalid release owners config at {ref}:{rel_path}")
    return data


def resolve_impacted_owners(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> tuple[list[str], str]:
    """Deterministically resolve impacted module owners (B-I) and chief owner (A)."""
    owners_map = config["owners"]
    chief = str(config["chief_owner"]).upper()
    impacted: set[str] = set()

    for raw_path in changed_paths:
        norm = raw_path.strip()
        while norm.startswith("./"):
            norm = norm[2:]
        norm = norm.lstrip("/")
        if not norm:
            continue
        lower = norm.lower()
        for owner_id, spec in owners_map.items():
            oid = str(owner_id).upper()
            if oid == chief:
                continue
            prefixes = spec.get("path_prefixes") or []
            if any(norm.startswith(p) for p in prefixes):
                impacted.add(oid)
            keywords = spec.get("bilateral_path_keywords") or []
            if any(kw.lower() in lower for kw in keywords):
                impacted.add(oid)

    return sorted(impacted), chief


def _build_stage1_roster_block(
    owner_id: str,
    config: Mapping[str, Any],
    *,
    release_sha: str,
    changed_files: Sequence[str],
    impacted_owners: Sequence[str] | None = None,
    owner_statuses: Mapping[str, str] | None = None,
    prior_module_approvals: Sequence[OwnerApproval] = (),
) -> str:
    """Render a deterministic, read-only Stage 1 Impacted Owner Roster block."""
    chief = str(config["chief_owner"]).upper()
    current_owner = str(owner_id).strip().upper()
    owners_by_upper = {str(k).upper(): v for k, v in config["owners"].items()}
    all_module_owners = sorted(oid for oid in owners_by_upper if oid != chief)
    resolved_impacted, _ = resolve_impacted_owners(changed_files, config)

    if impacted_owners is None:
        effective_impacted = list(resolved_impacted)
    else:
        normalized: list[str] = []
        for raw_oid in impacted_owners:
            oid = str(raw_oid).strip().upper()
            if not oid or oid == chief or oid not in owners_by_upper:
                raise ValueError(
                    f"Invalid Stage 1 impacted owner {raw_oid!r} (must be a configured non-chief module owner)"
                )
            normalized.append(oid)
        effective_impacted = sorted(set(normalized))
        missing_resolved = sorted(set(resolved_impacted) - set(effective_impacted))
        if missing_resolved:
            raise ValueError(
                f"Explicit impacted_owners omits path-resolved owner(s): {', '.join(missing_resolved)}"
            )

    verified_statuses: dict[str, str] = {}
    for item in prior_module_approvals or ():
        if item.release_sha != release_sha:
            continue
        item_oid = item.owner.upper()
        mapped = "APPROVED" if item.verdict == "APPROVE" else "REJECTED"
        if item_oid in verified_statuses and verified_statuses[item_oid] != mapped:
            verified_statuses[item_oid] = "REJECTED"
        else:
            verified_statuses[item_oid] = mapped

    resolved_statuses: dict[str, str] = {
        oid: verified_statuses.get(oid, "PENDING") for oid in effective_impacted
    }
    if owner_statuses is not None:
        for raw_oid, raw_status in owner_statuses.items():
            if not isinstance(raw_oid, str):
                raise ValueError(f"owner_statuses key must be a string, got {type(raw_oid).__name__}")
            if not isinstance(raw_status, str):
                raise ValueError(
                    f"Invalid Stage 1 roster status {raw_status!r} for Owner {raw_oid!r} (must be a string)"
                )
            oid = raw_oid.strip().upper()
            status = raw_status.strip().upper()
            if status not in _ALLOWED_ROSTER_STATUSES:
                raise ValueError(
                    f"Invalid Stage 1 roster status {raw_status!r} for Owner {oid} "
                    "(allowed: APPROVED, PENDING, REJECTED)"
                )
            if oid not in resolved_statuses:
                raise ValueError(f"owner_statuses includes non-impacted or unknown Owner {raw_oid!r}")
            if oid == current_owner and status == "APPROVED":
                raise ValueError(f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED")
            if oid in verified_statuses:
                if verified_statuses[oid] != status:
                    raise ValueError(
                        f"owner_statuses conflicts with prior_module_approvals for Owner {oid}: "
                        f"{status!r} != {verified_statuses[oid]!r}"
                    )
            elif status in ("APPROVED", "REJECTED"):
                raise ValueError(
                    f"owner_statuses cannot mark Owner {oid} as {status} without a matching "
                    "prior_module_approvals record for this release_sha"
                )
            resolved_statuses[oid] = status

    lines = [
        "## Stage 1 Impacted Owner Roster",
        (
            f"- Read-only coordination snapshot derived from `resolve_impacted_owners()` for `{release_sha}`. "
            f"Every impacted Owner independently reviews this candidate in Stage 1 before Chief Owner {chief} "
            "performs Stage 2 final sign-off."
        ),
    ]
    if effective_impacted:
        lines.append(
            f"- Impacted Stage 1 Owners ({len(effective_impacted)}): "
            + ", ".join(f"Owner {oid}" for oid in effective_impacted)
        )
        for oid in effective_impacted:
            role = str(owners_by_upper[oid].get("role", ""))
            suffix = " (current reviewer)" if oid == current_owner else ""
            lines.append(f"  - Owner {oid} ({role}): `{resolved_statuses[oid]}`{suffix}")
    else:
        lines.append("- Impacted Stage 1 Owners (0): (none)")

    non_impacted = [oid for oid in all_module_owners if oid not in resolved_statuses]
    if non_impacted:
        lines.append("- Non-Impacted Module Owners (not matched by changed-path ownership map):")
        for oid in non_impacted:
            role = str(owners_by_upper[oid].get("role", ""))
            lines.append(f"  - Owner {oid} ({role}): `NOT_IMPACTED_BY_CHANGED_PATH_OWNERSHIP_MAP`")
    else:
        lines.append("- Non-Impacted Module Owners: (none)")

    lines.append(
        f"- Stage 2 Final Gate: Owner {chief} (Chief Release Owner) — `PENDING_STAGE_2` "
        "(runs only after all impacted Stage 1 Owners independently return `APPROVE`)."
    )
    lines.append(
        "- Coordination Rule: `PENDING` means that impacted Owner is queued for independent Stage 1 review "
        "on this exact `release_sha` (not bypassed). Do NOT `REJECT` merely because another impacted Owner "
        "is still `PENDING` or because a non-impacted Owner is not participating; conversely, NEVER skip or "
        "soften a `REJECT` for any real technical, protocol, architecture, or security defect."
    )
    return "\n".join(lines) + "\n\n"


def build_owner_review_prompt(
    repo_root: Path,
    owner_id: str,
    config: Mapping[str, Any],
    *,
    release_branch: str,
    release_sha: str,
    pr_numbers: Sequence[int],
    changed_files: Sequence[str],
    diff_summary: str,
    prior_module_approvals: Sequence[OwnerApproval] = (),
    trusted_ref: str | None = None,
    impacted_owners: Sequence[str] | None = None,
    owner_statuses: Mapping[str, str] | None = None,
) -> str:
    """Build a self-contained cold-start ChatGPT prompt prepending Global Contract v2 and the owner baseline prompt."""
    spec = config["owners"][owner_id]
    explicit_global_path = config.get("global_contract_path")
    if explicit_global_path is not None:
        global_contract = _read_repo_file(
            repo_root, str(explicit_global_path), trusted_ref=trusted_ref
        ).strip()
    else:
        try:
            global_contract = _read_repo_file(
                repo_root, DEFAULT_GLOBAL_CONTRACT_PATH, trusted_ref=trusted_ref
            ).strip()
        except (FileNotFoundError, subprocess.CalledProcessError):
            global_contract = _GLOBAL_CONTRACT_V2_FALLBACK
    baseline_prompt = _read_repo_file(repo_root, spec["prompt_path"], trusted_ref=trusted_ref).strip()

    role = spec["role"]
    is_chief = bool(spec.get("is_chief_owner"))
    stage_label = (
        "FINAL CHIEF RELEASE OWNER SIGN-OFF (Stage 2)"
        if is_chief
        else f"MODULE OWNER RELEASE GATE — Owner {owner_id} (Stage 1)"
    )

    prior_block = ""
    if prior_module_approvals:
        lines = ["## Stage 1 Module Owner Approvals (B-I)"]
        for item in prior_module_approvals:
            lines.append(
                f"- Owner {item.owner}: `{item.verdict}` "
                f"(session=`{item.session_id}`, sha=`{item.release_sha[:12]}`) — {item.summary}"
            )
        prior_block = "\n".join(lines) + "\n\n"

    roster_block = ""
    if not is_chief:
        roster_block = _build_stage1_roster_block(
            owner_id,
            config,
            release_sha=release_sha,
            changed_files=changed_files,
            impacted_owners=impacted_owners,
            owner_statuses=owner_statuses,
            prior_module_approvals=prior_module_approvals,
        )

    pr_list = ", ".join(f"#{n}" for n in pr_numbers) if pr_numbers else "(none)"
    files_preview = "\n".join(f"- `{f}`" for f in changed_files[:80])
    if len(changed_files) > 80:
        files_preview += f"\n- ... ({len(changed_files) - 80} more files)"

    return (
        f"{global_contract}\n\n"
        f"---\n"
        f"{baseline_prompt}\n\n"
        f"---\n"
        f"# {stage_label}\n"
        f"- Role: Owner {owner_id} — {role}\n"
        f"- Candidate Branch: `{release_branch}`\n"
        f"- Candidate HEAD SHA (must match verbatim): `{release_sha}`\n"
        f"- Included PRs: {pr_list}\n\n"
        f"- Release Train Context: `{release_branch}` is the pre-promotion staging branch already merged with the included PRs and verified green on all required CI checks. Individual PRs intentionally remain OPEN on GitHub until Phase 2 atomic fast-forward promotion after Owner approval.\n\n"
        f"{roster_block}"
        f"{prior_block}"
        f"## Changed Files (`main..{release_branch}`)\n"
        f"{files_preview}\n\n"
        f"## Diff Summary\n"
        f"{diff_summary[:6000]}\n\n"
        f"## Anti-Bias & Independent Verification\n"
        f"- Default stance: skeptical and adversarial; independently review the candidate, NOT a rubber-stamp exercise.\n"
        f"- Do NOT anchor on green CI checks, prior Stage 1 approvals, or another owner's conclusions; independently validate every material claim.\n"
        f"- Independently verify cross-PR semantic conflicts, architecture and security invariants, edge cases, reversibility/rollback safety, and test blind spots.\n"
        f"- Cite exact repository file paths, symbols, or named invariants in `summary` so the rationale is concrete and auditable.\n"
        f"- Reject and populate exact offending PR numbers in `rejected_prs` if ANY real defect or material unverified risk exists; do not approve on absence of a reproduced failure.\n\n"
        f"## Baseline Noise & Legacy Process Scope (Non-Blocking)\n"
        f"- Focus your `REJECT` gate strictly on real technical, architectural, security, or regression defects introduced by the candidate PRs.\n"
        f"- Pre-existing `main`-baseline failures on non-required workflows (such as `Repository hygiene` legacy `AID-2027-018` `prompt_file_bytes` or `Work Item manifest schema` with `regressions: 0`) are NOT regressions introduced by the candidate and MUST NOT be used as grounds for `REJECT` when the 6 required CI checks pass.\n"
        f"- Do NOT `REJECT` already-integrated PRs solely for minor historical reviewer formatting variations (e.g. `VERDICT: APPROVE` vs `Final Verdict: APPROVE`) when `so-mcp` records show genuine independent approval.\n"
        f"- Do NOT `REJECT` in Stage 1 solely for missing a separate pre-train cross-owner sign-off memo when both impacted Owners are independently reviewing this exact candidate in Stage 1/Stage 2 and no technical conflict exists.\n\n"
        f"## Trusted Session ID Handling\n"
        f"If your own `so-mcp` session UUID is not directly visible in-context, write `session_id: NOT_AVAILABLE`. Never fabricate a session UUID; the trusted dispatcher binds your verified `session_id` automatically.\n\n"
        f"## Mandatory Output Contract\n"
        f"Evaluate cross-PR semantic conflicts, domain/architecture invariants, "
        f"test blind spots, reversibility, and scope fidelity within your authority. "
        f"End your response with the exact machine-verifiable block as raw plain text "
        f"(do NOT wrap it in a Markdown code fence such as ```yaml or ```, and do NOT prefix lines with '>'):\n\n"
        f"AIMBA_RELEASE_APPROVAL:\n"
        f"owner: {owner_id}\n"
        f"release_sha: {release_sha}\n"
        f"session_id: NOT_AVAILABLE (if your own so-mcp UUID is not directly visible in-context; otherwise use the visible UUID)\n"
        f"verdict: APPROVE or REJECT\n"
        f"rejected_prs: <comma-separated PR numbers if REJECT, else none>\n"
        f"summary: <concise one-line rationale>\n"
    )


def _parse_single_approval_block(
    body: str,
    *,
    expected_owner: str,
    expected_sha: str,
    expected_session_id: str | None = None,
    require_expected_session_id: bool = False,
) -> tuple[OwnerApproval | None, str]:
    fields: dict[str, str] = {}
    extra_lines: list[str] = []
    seen_non_kv_after_fields = False
    for line in body.splitlines():
        if not line.strip():
            continue
        m = KV_RE.match(line)
        if not m:
            extra_lines.append(line)
            if fields:
                seen_non_kv_after_fields = True
            continue
        key = m.group(1).strip().lower()
        if key not in _ALLOWED_APPROVAL_KEYS:
            return None, f"Owner {expected_owner}: unknown field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        if key in fields:
            return None, f"Owner {expected_owner}: duplicate field {key!r} in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        if seen_non_kv_after_fields:
            extra_lines.append(line)
            continue
        fields[key] = m.group(2).strip().strip("`")

    missing_keys = sorted(_ALLOWED_APPROVAL_KEYS - set(fields.keys()))
    if missing_keys:
        return None, (
            f"Owner {expected_owner}: missing required field(s) {', '.join(missing_keys)} "
            f"in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
        )

    owner = fields["owner"].upper()
    sha = fields["release_sha"]
    session_id = fields["session_id"]
    verdict = fields["verdict"].upper()
    summary = fields["summary"].strip()

    if owner != expected_owner.upper():
        return None, f"Owner mismatch: expected {expected_owner}, got {owner!r}"
    if sha != expected_sha:
        return None, f"Owner {expected_owner}: release_sha mismatch ({sha!r} != {expected_sha!r})"
    trusted_session_id = (expected_session_id or "").strip()
    if require_expected_session_id and not trusted_session_id:
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)"
    session_id_placeholder = session_id.strip().lower() in {"not_available", "n/a", "auto"}
    if trusted_session_id:
        if session_id_placeholder:
            session_id = trusted_session_id
        elif session_id != trusted_session_id:
            return None, f"Owner {expected_owner}: session_id mismatch ({session_id!r} != dispatcher {trusted_session_id!r})"
    elif not session_id or session_id.startswith("<") or session_id_placeholder:
        return None, f"Owner {expected_owner}: missing valid session_id"
    if verdict not in ("APPROVE", "REJECT"):
        return None, f"Owner {expected_owner}: invalid verdict {verdict!r}"
    if not summary:
        return None, f"Owner {expected_owner}: empty summary in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"

    if verdict == "APPROVE":
        normalized_summary = " ".join(
            "".join(char for char in summary.lower() if not unicodedata.category(char).startswith("P")).split()
        )
        boilerplate_summaries = {
            "ok", "lgtm", "looks good", "looks good to me", "approved", "approve",
            "pass", "passed", "good", "fine", "yes", "ship it", "none", "na",
        }
        if normalized_summary in boilerplate_summaries or len(re.sub(r"\s", "", summary)) < 12:
            return None, f"Owner {expected_owner}: summary must cite concrete review rationale (boilerplate/too short)"

    raw_rejected = fields["rejected_prs"].strip()
    if not raw_rejected:
        return None, f"Owner {expected_owner}: empty rejected_prs in AIMBA_RELEASE_APPROVAL block (Fail-Closed)"
    rejected_prs: list[int] = []
    if verdict == "REJECT":
        if raw_rejected.lower() in ("none", "[]"):
            return None, (
                f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers, "
                f"got {raw_rejected!r} (Fail-Closed)"
            )
        inner = raw_rejected[1:-1].strip() if raw_rejected.startswith("[") and raw_rejected.endswith("]") else raw_rejected
        if "," in inner:
            parts = [part.strip() for part in inner.split(",")]
            if any(not part for part in parts):
                return None, (
                    f"Owner {expected_owner}: empty element in REJECT rejected_prs "
                    f"{raw_rejected!r} (Fail-Closed)"
                )
            tokens = parts
        else:
            tokens = inner.split()
        if not tokens:
            return None, (
                f"Owner {expected_owner}: REJECT verdict requires a non-empty list of positive PR numbers, "
                f"got {raw_rejected!r} (Fail-Closed)"
            )
        for tok in tokens:
            m_pr = re.fullmatch(r"(?:PR#?|#)?([1-9]\d*)", tok)
            if not m_pr:
                return None, (
                    f"Owner {expected_owner}: invalid PR token {tok!r} in REJECT rejected_prs "
                    f"{raw_rejected!r} (Fail-Closed)"
                )
            rejected_prs.append(int(m_pr.group(1)))
    elif raw_rejected.lower() not in ("none", "[]"):
        for token in PR_NUM_RE.findall(raw_rejected):
            rejected_prs.append(int(token))
    if verdict == "APPROVE" and extra_lines and _OWNER_BODY_CONFLICT_RE.search("\n".join(extra_lines)):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in approval block (Fail-Closed)"
    if verdict == "APPROVE" and _OWNER_BODY_CONFLICT_RE.search(summary):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in summary (Fail-Closed)"
    if verdict == "APPROVE" and rejected_prs:
        return None, f"Owner {expected_owner}: contradictory APPROVE verdict with non-empty rejected_prs {rejected_prs!r} (Fail-Closed)"
    if verdict == "APPROVE" and raw_rejected.lower() not in ("none", "[]"):
        return None, (
            f"Owner {expected_owner}: APPROVE verdict requires rejected_prs to be 'none' or '[]', "
            f"got {raw_rejected!r} (Fail-Closed)"
        )

    return (
        OwnerApproval(
            owner=owner,
            release_sha=sha,
            session_id=session_id,
            verdict=verdict,
            rejected_prs=tuple(sorted(set(rejected_prs))),
            summary=summary,
        ),
        "OK",
    )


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
    matches = list(APPROVAL_BLOCK_RE.finditer(auth_text))
    used_trailing_fence = False
    if not matches and require_expected_session_id:
        tf_match = _TRAILING_FENCED_APPROVAL_RE.search(text or "")
        if tf_match is not None:
            inner = tf_match.group("inner")
            if not any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
                matches = list(APPROVAL_BLOCK_RE.finditer(inner))
                used_trailing_fence = bool(matches)
    if not matches:
        return None, f"Owner {expected_owner}: missing authoritative AIMBA_RELEASE_APPROVAL block"

    parsed_blocks: list[OwnerApproval] = []
    for m in matches:
        item, reason = _parse_single_approval_block(
            m.group("body"),
            expected_owner=expected_owner,
            expected_sha=expected_sha,
            expected_session_id=expected_session_id,
            require_expected_session_id=require_expected_session_id,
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
    all_by_owner: dict[str, list[OwnerApproval]] = {}
    for item in approvals:
        if item.release_sha == expected_sha:
            all_by_owner.setdefault(item.owner.upper(), []).append(item)

    conflict_owners: list[str] = []
    conflict_rejected_prs: set[int] = set()
    by_owner: dict[str, OwnerApproval] = {}
    for owner, items in all_by_owner.items():
        verdicts = {it.verdict for it in items}
        if len(verdicts) > 1:
            conflict_owners.append(owner)
            for it in items:
                if it.verdict != "APPROVE":
                    conflict_rejected_prs.update(it.rejected_prs)
                    by_owner[owner] = it
        else:
            by_owner[owner] = items[-1]

    missing = [o for o in required_all if o not in by_owner]
    rejected_owners: list[str] = []
    rejected_prs: set[int] = set()
    used_sessions: set[str] = set()
    forbidden = {s.strip() for s in forbidden_sessions if s and s.strip()}

    for owner in required_all:
        if owner in conflict_owners:
            rejected_owners.append(owner)
            rejected_prs.update(conflict_rejected_prs)
            continue
        item = by_owner.get(owner)
        if item is None:
            continue
        owner_items = all_by_owner.get(owner, [item])
        if item.verdict != "APPROVE":
            rejected_owners.append(owner)
            for it in owner_items:
                rejected_prs.update(it.rejected_prs)
            continue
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
        used_sessions.add(item.session_id)

    if rejected_owners:
        if conflict_owners:
            return ApprovalGateDecision(
                approved=False,
                reason=f"Conflicting approvals across comments/sessions for owner(s): {', '.join(sorted(set(conflict_owners)))} (Fail-Closed)",
                rejected_owners=tuple(rejected_owners),
                rejected_prs=tuple(sorted(rejected_prs)),
                approvals=tuple(by_owner.values()),
            )
        return ApprovalGateDecision(
            approved=False,
            reason=f"Release rejected by owner(s): {', '.join(rejected_owners)}",
            rejected_owners=tuple(rejected_owners),
            rejected_prs=tuple(sorted(rejected_prs)),
            approvals=tuple(by_owner.values()),
        )

    if missing:
        return ApprovalGateDecision(
            approved=False,
            reason=f"Missing required release approval(s): {', '.join(missing)}",
            missing_owners=tuple(missing),
            approvals=tuple(by_owner.values()),
        )

    return ApprovalGateDecision(
        approved=True,
        reason=f"All required owners approved ({', '.join(required_all)})",
        approvals=tuple(by_owner[o] for o in required_all),
    )


def dispatch_chatgpt_owner_eval_with_session(
    eval_cmd: Sequence[str],
    prompt: str,
    *,
    timeout_seconds: int | None = None,
    require_session_id: bool = True,
    max_outcome_unknown_retries: int | None = None,
    retry_delay_seconds: float = 5.0,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> tuple[str, str]:
    """Invoke stateless ChatGPT/so-mcp eval command and require verified_conversation_id on stderr (Fail-Closed)."""
    resolved_timeout = _resolve_owner_eval_timeout(timeout_seconds)
    retries = _resolve_outcome_unknown_retries(max_outcome_unknown_retries)
    attempt = 0
    while True:
        attempt += 1
        try:
            proc = subprocess.run(
                list(eval_cmd),
                input=prompt,
                capture_output=True,
                text=True,
                timeout=resolved_timeout,
                check=True,
            )
            break
        except subprocess.CalledProcessError as exc:
            stderr = str(exc.stderr or "")
            detail = "\n".join(
                part.strip()
                for part in (exc.stderr, exc.stdout)
                if part and part.strip()
            )[:800]
            if _is_transient_outcome_unknown(stderr):
                if attempt <= retries:
                    if retry_delay_seconds > 0:
                        sleep_fn(retry_delay_seconds * attempt)
                    continue
                raise RuntimeError(
                    f"Dispatcher OUTCOME_UNKNOWN after {attempt} attempts: {detail}"
                ) from exc
            raise RuntimeError(
                f"Dispatcher exited with status {exc.returncode}: {detail}"
            ) from exc

    m = _DISPATCH_SESSION_RE.search(proc.stderr or "")
    sid = m.group(1) if m else ""
    if require_session_id and not sid:
        raise RuntimeError("Dispatcher did not emit verified_conversation_id on stderr (Fail-Closed)")
    return proc.stdout, sid


def _resolve_outcome_unknown_retries(explicit_retries: int | None) -> int:
    """Resolve the bounded transient dispatcher retry count (0..5)."""
    if explicit_retries is not None:
        if (
            isinstance(explicit_retries, bool)
            or not isinstance(explicit_retries, int)
            or not 0 <= explicit_retries <= 5
        ):
            raise ValueError("OUTCOME_UNKNOWN retries must be an integer in 0..5")
        return explicit_retries

    raw = os.environ.get("AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES")
    if raw is None:
        return 2
    try:
        retries = int(raw.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError(
            "AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES must be an integer in 0..5"
        ) from exc
    if not 0 <= retries <= 5:
        raise ValueError(
            "AIMBA_OWNER_EVAL_OUTCOME_UNKNOWN_RETRIES must be an integer in 0..5"
        )
    return retries


def _is_transient_outcome_unknown(stderr: str) -> bool:
    text = stderr or ""
    lowered = text.lower()
    fatal_markers = (
        "authentication",
        "unauthorized",
        "forbidden",
        "permission denied",
        "permissionerror",
        "operation not permitted",
        "invalid_token",
        "http 401",
        "http 403",
        "syntaxerror",
        "syntax error",
        "invalid syntax",
        "importerror",
        "filenotfounderror",
        "valueerror",
    )
    if any(marker in lowered for marker in fatal_markers):
        return False
    return re.search(r"\boutcome_unknown\b", text, re.IGNORECASE) is not None


def dispatch_chatgpt_owner_eval(
    eval_cmd: Sequence[str],
    prompt: str,
    *,
    timeout_seconds: int | None = None,
) -> str:
    """Invoke an external stateless ChatGPT/so-mcp evaluation command via stdin/stdout."""
    out, _ = dispatch_chatgpt_owner_eval_with_session(
        eval_cmd, prompt, timeout_seconds=timeout_seconds, require_session_id=False
    )
    return out


def _resolve_owner_eval_timeout(explicit_timeout: int | None) -> int:
    """Resolve the owner evaluator deadline, failing loudly on unsafe configuration."""
    if explicit_timeout is not None:
        if isinstance(explicit_timeout, bool) or not isinstance(explicit_timeout, int) or explicit_timeout < 60:
            raise ValueError("Owner evaluation timeout must be an integer of at least 60 seconds")
        return explicit_timeout

    raw_timeout = os.environ.get("AIMBA_OWNER_EVAL_TIMEOUT_SECONDS")
    if raw_timeout is None:
        return 2400
    try:
        timeout = int(raw_timeout.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError(
            "AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds"
        ) from exc
    if timeout < 60:
        raise ValueError(
            "AIMBA_OWNER_EVAL_TIMEOUT_SECONDS must be a positive integer of at least 60 seconds"
        )
    return timeout

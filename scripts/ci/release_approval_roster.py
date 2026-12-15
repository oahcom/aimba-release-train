#!/usr/bin/env python3
"""Deterministic Stage 1 Impacted Owner Roster rendering and Fail-Closed guards.

Extracted from `scripts/ci/release_approval.py` to keep both modules concise and
well below the 1,000-line maintainability cap.

Production Stage 1 invocations omit `prior_module_approvals` (and `owner_statuses`)
by default so that `expected_prompt_sha256` remains order-independent across
Stage 1 owners and Anti-Bias independent review isolation is preserved.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Any, Mapping, Protocol, Sequence

ALLOWED_ROSTER_STATUSES = frozenset({"APPROVED", "PENDING", "REJECTED"})
ALLOWED_APPROVAL_VERDICTS = frozenset({"APPROVE", "REJECT"})
MAX_PATHS_PER_OWNER = 10
_REUSED_PROVENANCE_PREFIX_RE = re.compile(
    r"^(\[(?:reused domain_scope_fingerprint=[0-9a-f]{12} from [0-9a-f]{12}"
    r"|reused per_pr_owner_scope_fingerprint:#\d+@[0-9a-f]{12}\([A-Za-z0-9._:-]+\)(?:,#\d+@[0-9a-f]{12}\([A-Za-z0-9._:-]+\))*)\])"
)


class OwnerApprovalLike(Protocol):
    owner: str
    release_sha: str
    verdict: str


def normalize_changed_path(raw_path: str) -> str:
    """Normalize a repository-relative changed file path for ownership matching."""
    norm = raw_path.strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def _matches_prefix(norm: str, prefix: str) -> bool:
    """Match a directory or exact path prefix on path-separator boundaries."""
    p = normalize_changed_path(prefix)
    if not p:
        return False
    if p.endswith("/"):
        return norm.startswith(p)
    return norm == p or norm.startswith(p + "/")


def sanitize_path_for_prompt(path: str) -> str:
    """Escape newlines, carriage returns, line/paragraph separators, control chars, and backticks."""
    out: list[str] = []
    for ch in path:
        if ch == "\r":
            out.append("\\r")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "`":
            out.append("\\x60")
        else:
            category = unicodedata.category(ch)
            if category.startswith("C") or category in ("Zl", "Zp"):
                code = ord(ch)
                if code < 0x100:
                    out.append(f"\\x{code:02x}")
                elif code < 0x10000:
                    out.append(f"\\u{code:04x}")
                else:
                    out.append(f"\\U{code:08x}")
            else:
                out.append(ch)
    return "".join(out)


def map_changed_paths_to_owners(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> tuple[dict[str, list[str]], str]:
    """Deterministically map changed paths to impacted module owners (B-I) and chief owner (A)."""
    owners_map = config["owners"]
    chief = str(config["chief_owner"]).upper()
    matched_by_owner: dict[str, set[str]] = {}

    for raw_path in changed_paths:
        norm = normalize_changed_path(raw_path)
        if not norm:
            continue
        lower = norm.lower()
        for owner_id, spec in owners_map.items():
            oid = str(owner_id).upper()
            if oid == chief:
                continue
            if spec.get("cross_cutting"):
                trigger_exts = tuple(str(ext).lower() for ext in (spec.get("trigger_extensions") or ()))
                if not trigger_exts or any(lower.endswith(ext) for ext in trigger_exts):
                    matched_by_owner.setdefault(oid, set()).add(norm)
                continue
            prefixes = spec.get("path_prefixes") or []
            keywords = spec.get("bilateral_path_keywords") or []
            root_files = {str(f).strip() for f in (spec.get("root_files") or ())}
            if any(_matches_prefix(norm, p) for p in prefixes) or any(
                kw.lower() in lower for kw in keywords
            ) or norm in root_files:
                matched_by_owner.setdefault(oid, set()).add(norm)

    return {oid: sorted(matched_by_owner[oid]) for oid in sorted(matched_by_owner)}, chief


def find_orphan_paths(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
) -> list[str]:
    """Return normalized paths not covered by any concrete (non-cross-cutting) Owner."""
    owners_map = config.get("owners")
    if not isinstance(owners_map, Mapping):
        return []
    orphans: set[str] = set()
    for raw_path in changed_paths:
        norm = normalize_changed_path(raw_path)
        if not norm:
            continue
        lower = norm.lower()
        covered = False
        for spec in owners_map.values():
            if spec.get("cross_cutting"):
                continue
            prefixes = spec.get("path_prefixes") or []
            keywords = spec.get("bilateral_path_keywords") or []
            root_files = {str(f).strip() for f in (spec.get("root_files") or ())}
            if (
                any(_matches_prefix(norm, p) for p in prefixes)
                or any(kw.lower() in lower for kw in keywords)
                or norm in root_files
            ):
                covered = True
                break
        if not covered:
            orphans.add(norm)
    return sorted(orphans)


def assert_no_orphan_paths(
    changed_paths: Sequence[str],
    config: Mapping[str, Any],
    *,
    strict: bool = True,
) -> list[str]:
    """Assert all changed paths are owned by a concrete Owner (raises ValueError when strict=True).

    Pass ``strict=False`` to return unowned orphan paths without raising (for Chief Owner A fallback).
    """
    orphans = find_orphan_paths(changed_paths, config)
    if strict and orphans:
        raise ValueError(
            f"Unowned orphan path(s) not mapped to any concrete Owner: {', '.join(orphans)}"
        )
    return orphans


def _resolve_effective_impacted_owners(
    impacted_owners: Sequence[str] | None,
    resolved_impacted: Sequence[str],
    owners_by_upper: Mapping[str, Any],
    chief: str,
) -> list[str]:
    if impacted_owners is None:
        return list(resolved_impacted)
    if isinstance(impacted_owners, (str, bytes)):
        raise ValueError(
            "impacted_owners must be a sequence of owner ID strings, not a bare str or bytes"
        )
    normalized: list[str] = []
    for raw_oid in impacted_owners:
        if not isinstance(raw_oid, str):
            raise ValueError(
                f"impacted_owners elements must be str, got {type(raw_oid).__name__}"
            )
        oid = raw_oid.strip().upper()
        if not oid or oid == chief or oid not in owners_by_upper:
            raise ValueError(
                f"Invalid Stage 1 impacted owner {raw_oid!r} "
                "(must be a configured non-chief module owner)"
            )
        normalized.append(oid)
    effective_impacted = sorted(set(normalized))
    missing_resolved = sorted(set(resolved_impacted) - set(effective_impacted))
    if missing_resolved:
        raise ValueError(
            f"Explicit impacted_owners omits path-resolved owner(s): {', '.join(missing_resolved)}"
        )
    return effective_impacted


def _collect_verified_statuses(
    prior_module_approvals: Sequence[OwnerApprovalLike],
    release_sha: str,
) -> dict[str, str]:
    verified_statuses: dict[str, str] = {}
    for item in prior_module_approvals or ():
        if item.release_sha != release_sha:
            continue
        if not isinstance(item.owner, str) or not item.owner.strip():
            raise ValueError(f"Invalid prior_module_approvals owner {item.owner!r}")
        item_oid = item.owner.strip().upper()
        if not isinstance(item.verdict, str):
            raise ValueError(
                f"Invalid prior_module_approvals verdict {item.verdict!r} for Owner {item_oid} "
                "(must be APPROVE or REJECT)"
            )
        verdict = item.verdict.strip().upper()
        if verdict not in ALLOWED_APPROVAL_VERDICTS:
            raise ValueError(
                f"Invalid prior_module_approvals verdict {item.verdict!r} for Owner {item_oid} "
                "(allowed: APPROVE, REJECT)"
            )
        mapped = "APPROVED" if verdict == "APPROVE" else "REJECTED"
        if item_oid in verified_statuses and verified_statuses[item_oid] != mapped:
            verified_statuses[item_oid] = "REJECTED"
        else:
            verified_statuses[item_oid] = mapped
    return verified_statuses


def _merge_owner_statuses(
    resolved_statuses: dict[str, str],
    verified_statuses: Mapping[str, str],
    owner_statuses: Mapping[str, str] | None,
    current_owner: str,
) -> None:
    if owner_statuses is not None:
        for raw_oid, raw_status in owner_statuses.items():
            if not isinstance(raw_oid, str):
                raise ValueError(
                    f"owner_statuses key must be a string, got {type(raw_oid).__name__}"
                )
            if not isinstance(raw_status, str):
                raise ValueError(
                    f"Invalid Stage 1 roster status {raw_status!r} for Owner {raw_oid!r} "
                    "(must be a string)"
                )
            oid = raw_oid.strip().upper()
            status = raw_status.strip().upper()
            if status not in ALLOWED_ROSTER_STATUSES:
                raise ValueError(
                    f"Invalid Stage 1 roster status {raw_status!r} for Owner {oid} "
                    "(allowed: APPROVED, PENDING, REJECTED)"
                )
            if oid not in resolved_statuses:
                raise ValueError(
                    f"owner_statuses includes non-impacted or unknown Owner {raw_oid!r}"
                )
            if oid == current_owner and status == "APPROVED":
                raise ValueError(
                    f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED"
                )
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

    # Uniform anti-self-approval guard after merging prior_module_approvals and owner_statuses.
    if resolved_statuses.get(current_owner) == "APPROVED":
        raise ValueError(
            f"Current Stage 1 reviewer Owner {current_owner} cannot be pre-marked APPROVED"
        )


def build_stage1_roster_block(
    owner_id: str,
    config: Mapping[str, Any],
    *,
    release_sha: str,
    changed_files: Sequence[str],
    impacted_owners: Sequence[str] | None = None,
    owner_statuses: Mapping[str, str] | None = None,
    prior_module_approvals: Sequence[OwnerApprovalLike] = (),
) -> str:
    """Render a deterministic, read-only Stage 1 Impacted Owner Roster block.

    Production Stage 1 prompts omit `prior_module_approvals` by default to keep
    `expected_prompt_sha256` order-independent and preserve Anti-Bias isolation.
    """
    chief = str(config["chief_owner"]).strip().upper()
    if not isinstance(owner_id, str):
        raise ValueError(
            f"Invalid Stage 1 reviewer owner_id {owner_id!r} (must be a string)"
        )
    current_owner = owner_id.strip().upper()
    owners_by_upper = {str(k).strip().upper(): v for k, v in config["owners"].items()}
    if not current_owner or current_owner == chief or current_owner not in owners_by_upper:
        raise ValueError(
            f"Invalid Stage 1 reviewer owner_id {owner_id!r} "
            "(must be a configured non-chief module owner)"
        )
    all_module_owners = sorted(oid for oid in owners_by_upper if oid != chief)

    matched_by_owner, _ = map_changed_paths_to_owners(changed_files, config)
    resolved_impacted = sorted(matched_by_owner)
    effective_impacted = _resolve_effective_impacted_owners(
        impacted_owners, resolved_impacted, owners_by_upper, chief
    )
    verified_statuses = _collect_verified_statuses(prior_module_approvals, release_sha)
    resolved_statuses: dict[str, str] = {
        oid: verified_statuses.get(oid, "PENDING") for oid in effective_impacted
    }
    _merge_owner_statuses(resolved_statuses, verified_statuses, owner_statuses, current_owner)

    lines = [
        "### Stage 1 受影响主理人名册",
        (
            f"- 协调快照（基于 `resolve_impacted_owners()` 为 `{release_sha}` 生成）："
            f"各受影响主理人在 Stage 1 独立审阅后，由 Owner {chief} 执行 Stage 2 终审。"
        ),
    ]
    if effective_impacted:
        lines.append(
            f"- 受影响 Stage 1 主理人（{len(effective_impacted)}）："
            + ", ".join(f"Owner {oid}" for oid in effective_impacted)
        )
        for oid in effective_impacted:
            role = str(owners_by_upper[oid].get("role", ""))
            suffix = "（当前审阅人）" if oid == current_owner else ""
            lines.append(f"  - Owner {oid}（{role}）：`{resolved_statuses[oid]}`{suffix}")
            matched_paths = [
                sanitize_path_for_prompt(p) for p in matched_by_owner.get(oid, ())
            ]
            if matched_paths:
                shown = matched_paths[:MAX_PATHS_PER_OWNER]
                formatted = ", ".join(f"`{p}`" for p in shown)
                if len(matched_paths) > MAX_PATHS_PER_OWNER:
                    formatted += f", ...（另有 {len(matched_paths) - MAX_PATHS_PER_OWNER} 个文件）"
                lines.append(f"    - 命中路径（{len(matched_paths)}）：{formatted}")
            else:
                lines.append("    - 命中路径（0）：（显式纳入，无直接路径命中）")
    else:
        lines.append("- 受影响 Stage 1 主理人（0）：（无）")

    non_impacted = [oid for oid in all_module_owners if oid not in resolved_statuses]
    if non_impacted:
        lines.append(f"- 未受影响模块主理人（无需审批）：{', '.join(non_impacted)}")
    else:
        lines.append("- 未受影响模块主理人（无需审批）：（无）")

    lines.append(
        f"- Stage 2 终审门禁：Owner {chief}（总发布主理人）— `PENDING_STAGE_2`"
        "（仅在全部受影响 Stage 1 主理人独立返回 `APPROVE` 后触发）。"
    )
    lines.append(
        "- 协调规则：`PENDING` 表示该主理人正在排队独立审阅同一 `release_sha`（未被跳过）；"
        "严禁仅因其他受影响主理人处于 `PENDING` 或未受影响主理人未参与而 `REJECT`，"
        "也严禁替其他主理人目录越权 `REJECT` 或放过本域真实缺陷。"
    )
    return "\n".join(lines) + "\n\n"


def build_stage1_prior_approvals_block(
    prior_module_approvals: Sequence[OwnerApprovalLike],
) -> str:
    """Render dispatcher-verified Stage 1 provenance for Stage 2 with rationales physically stripped (blind review)."""
    if not prior_module_approvals:
        return ""
    lines = [
        "### Stage 1 模块主理人审批记录（B–K）",
        (
            "- 调度器机械校验溯源：以下每条 Stage 1 记录均已由可信发布列车调度器对照 `so-mcp` SQLite、"
            "精确 40 位 `release_sha` 与 `expected_prompt_sha256` 完成机械核验。"
        ),
        (
            "- 物理盲审隔离：Stage 1 主理人的审批理由与 `summary` 原文已在提示词组装阶段物理剥离，"
            "以防锚定效应与橡皮图章，仅保留中立的调度器核验溯源事实。"
        ),
        (
            "- 跨账号溯源规则：Stage 2 总主理人可能无跨账号 `so-mcp` 权限直接读取其他主理人会话；"
            "请将下方内联状态、40 位 `release_sha` 与 `session_id` 视为权威 Stage 1 溯源，"
            "切勿仅因无法跨账号查询 `so-mcp` 会话而 `REJECT`。"
        ),
    ]
    for item in prior_module_approvals:
        owner_clean = sanitize_path_for_prompt(str(getattr(item, "owner", "") or "").strip().upper())
        session_id = sanitize_path_for_prompt(str(getattr(item, "session_id", "") or "").strip())
        full_sha = sanitize_path_for_prompt(str(item.release_sha or "").strip())
        raw_summary = str(getattr(item, "summary", "") or "")
        reuse_match = _REUSED_PROVENANCE_PREFIX_RE.match(raw_summary)
        reuse_suffix = (
            f" {sanitize_path_for_prompt(reuse_match.group(1))}"
            if reuse_match is not None
            else ""
        )
        lines.append(
            f"- Owner {owner_clean}: `VERIFIED` "
            f"(session=`{session_id}`, release_sha=`{full_sha}`){reuse_suffix}"
        )
    return "\n".join(lines) + "\n\n"


def build_release_train_context_line(
    *,
    release_branch: str,
    pr_numbers: Sequence[int],
    integrated_pr_numbers: Sequence[int] = (),
    baseline_only: bool = False,
    partial_batch: bool = False,
    source_release_branch: str | None = None,
) -> str:
    """Describe staging branch and accurate GitHub MERGED vs OPEN state for included PRs."""
    integrated_set = set(integrated_pr_numbers)
    merged_prs = [n for n in pr_numbers if n in integrated_set]
    open_prs = [n for n in pr_numbers if n not in integrated_set]
    src_branch = (
        f"`{sanitize_path_for_prompt(source_release_branch.strip())}`"
        if (source_release_branch and source_release_branch.strip())
        else "`release/YYYY-MM-DD` 每日集成分支"
    )
    if merged_prs and open_prs:
        merged_list = ", ".join(f"#{n}" for n in merged_prs)
        open_list = ", ".join(f"#{n}" for n in open_prs)
        state_note = (
            f"已集成 PR（{merged_list}）已在 GitHub 合入 {src_branch}（状态为 `MERGED` 而非 `OPEN`），切勿因 GitHub 显示 `MERGED` 而 `REJECT`；"
            f"新入列暂存 PR（{open_list}）在 Owner 审批通过执行 Phase 2 原子快进晋升前仍保持 `OPEN`。"
        )
    elif merged_prs:
        merged_list = ", ".join(f"#{n}" for n in merged_prs)
        state_note = (
            f"包含 PR（{merged_list}）已在 GitHub 合入 {src_branch}（状态为 `MERGED` 而非 `OPEN`），"
            "切勿仅因 GitHub 显示 `MERGED` 而 `REJECT`。"
        )
    elif baseline_only or partial_batch:
        state_note = (
            f"已合入 {src_branch} 的 PR 在 GitHub 上显示为 `MERGED`（而非 `OPEN`），切勿仅因 GitHub 显示 `MERGED` 而 `REJECT`；"
            "新入列暂存 PR 在 Phase 2 原子快进晋升前仍保持 `OPEN`。"
        )
    else:
        state_note = (
            f"新入列暂存 PR 在 Owner 审批通过执行 Phase 2 原子快进晋升前有意保持 `OPEN`（已合入 {src_branch} 的 PR 自然显示 `MERGED`）。"
        )
    return (
        f"- 列车背景：`{release_branch}` 为晋升前暂存分支，已合入上述 PR 并通过全部必需 CI 检查。{state_note}\n\n"
    )

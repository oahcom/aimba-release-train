#!/usr/bin/env python3
"""Prompt fallback constants and config/path validators for release_approval.py."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

_GLOBAL_CONTRACT_V2_FALLBACK = (
    "# Global ChatGPT Session Contract v2 (Authoritative Reference)\n"
    "- Contract: `14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md` (ACTIVE; supersedes v1)\n"
    "- Local coding agents (OpenCode / Codex / Claude Code) after `claim_issue.py` and cold-start "
    "`so-mcp` release-train approval sessions are authorized channels. Do NOT report `BLOCKED` "
    "merely because a PR was authored by a local coding agent or dispatched via `so-mcp`.\n"
    "- Full approval roster is Owner A–K (module owners B–I, cross-cutting quality/architecture owners J/K, "
    "and chief release owner A under `release-owners.json` v2); verify exact `release_sha` within your Owner "
    "authority and output `AIMBA_RELEASE_APPROVAL`."
)

_RELEASE_APPROVAL_BAN_RE = re.compile(
    r"(?:"
    r"非审批型横切专家角色"
    r"|non-approving\s+cross-cutting\s+specialist\s+role"
    r"|(?:严禁自赋或输出|严禁输出|must\s+not\s+self-issue|never\s+emit)[\s\S]{0,60}?AIMBA_RELEASE_APPROVAL"
    r")",
    re.IGNORECASE,
)
_STALE_AI_APPROVAL_RE = re.compile(r"A[–-]I\s*主理人审批")
_OWNER_AI_REF_RE = re.compile(r"\bOwners?\s+(?:A|B)[–-]I\b", re.IGNORECASE)
_OWNER_AK_REF_RE = re.compile(r"\bOwners?\s+A[–-]K\b", re.IGNORECASE)


def _contains_release_approval_ban(text: str) -> bool:
    """Return True if a prompt contains legacy non-approving or AIMBA_RELEASE_APPROVAL ban clauses."""
    return bool(_RELEASE_APPROVAL_BAN_RE.search(text))


def _is_stale_ai_only_global_contract(text: str) -> bool:
    """Return True if a global contract still restricts release approval to legacy Owners A-I."""
    if _STALE_AI_APPROVAL_RE.search(text):
        return True
    if _OWNER_AI_REF_RE.search(text) and not _OWNER_AK_REF_RE.search(text):
        return True
    return False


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


def _validate_release_owners_config(data: Any, source: str) -> dict[str, Any]:
    """Fail-closed schema validation for release-owners.json (v1 & v2)."""
    if not isinstance(data, dict):
        raise ValueError(f"Invalid release owners config ({source}): expected JSON object")
    owners = data.get("owners")
    chief = data.get("chief_owner")
    if not isinstance(owners, dict) or not owners or not isinstance(chief, str) or not chief.strip():
        raise ValueError(f"Invalid release owners config ({source}): missing owners or chief_owner")
    schema_version = data.get("schema_version", 1)
    if schema_version not in (1, 2) or isinstance(schema_version, bool):
        raise ValueError(f"Unsupported release owners schema_version ({source}): {schema_version!r}")
    for oid, spec in owners.items():
        if not isinstance(spec, dict):
            raise ValueError(f"Invalid owner entry {oid!r} ({source}): expected object")
        for list_key in ("path_prefixes", "root_files", "bilateral_path_keywords", "trigger_extensions"):
            if list_key in spec:
                val = spec[list_key]
                if not isinstance(val, list) or not all(isinstance(x, str) and x.strip() for x in val):
                    raise ValueError(f"Invalid {list_key} for owner {oid!r} ({source})")
    if schema_version == 2:
        upper_keys = {str(k).upper(): v for k, v in owners.items()}
        if chief.strip().upper() not in upper_keys:
            raise ValueError(f"Invalid v2 release owners config ({source}): chief_owner {chief!r} not in owners")
        if "J" not in upper_keys or "K" not in upper_keys:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner J and Owner K are required")
        if upper_keys["K"].get("cross_cutting") is not True:
            raise ValueError(f"Invalid v2 release owners config ({source}): Owner K must set cross_cutting=true")
    return data


def build_v4_mission_block(*, owner_id: str, role: str, is_chief: bool) -> str:
    """Build the U-shaped first-screen `<mission>` block for Stage 1 (B-K) or Stage 2 (Owner A).

    Intentionally excludes per-batch variables (`release_sha`, `base_sha`, `pr_numbers`) so
    Stage 1 `prompt_core_spec_sha256` remains identical between preflight and release-train runs,
    and never emits `owner:` or `AIMBA_RELEASE_APPROVAL:` lines that could collide with parsers.
    """
    oid = str(owner_id).strip().upper()
    clean_role = str(role or "").strip()
    if is_chief:
        return (
            "<mission>\n"
            f"你是 Owner {oid}（{clean_role}，Stage 2 总架构师兼总发布主理人）。你在物理盲态（不含 Stage 1 各主理人的审批理由与摘要）下对本次候选发布执行独立终审，"
            "守住单模块视角之外的全局系统性防线：穿透识别多 PR 同车叠加引发的跨模块语义冲突、状态机耦合、架构熵增与无损回滚隐患，"
            "基于可证伪的一手架构实证作出 `APPROVE` / `REJECT` / `UNKNOWN` 三态裁决，杜绝橡皮图章。\n"
            "</mission>"
        )
    return (
        "<mission>\n"
        f"你是 Owner {oid}（{clean_role}，Stage 1 模块领域主理人，Owner B–K 均独立签发本域审批块），对本域架构完整性、上下游契约与生产稳定性负最终责任。"
        "你的唯一任务是基于下方精确候选范围的一手代码、契约与测试证据，独立判定本域变更是否具备安全合入资格："
        "拦截真实工程缺陷（`REJECT`），放行无实质风险变更（`APPROVE`），在关键证据缺失或不可读时显式拒猜（`UNKNOWN`，Fail-Closed）。\n"
        "</mission>"
    )


def build_v4_review_protocol_block(*, is_chief: bool) -> str:
    """Build the v4 Context-Before-Diff, Early-Stop, and Tri-State Rubric protocol block."""
    if is_chief:
        return (
            "## Stage 2 Cross-Module Blind Review Protocol (v4)\n"
            "1. Context-Before-Diff（先全貌后抽检）：先研读整车 PR 列表、跨模块文件分布与业务拓扑，梳理跨模块调用链、共享状态与契约边界，再按需查阅核心全局不变量文档，以架构全貌指导定向抽检。\n"
            "2. Physical Blind Anti-Anchoring & Minority Veto（物理盲审反锚定与少数派否决）：Stage 1 主理人审批理由已在组装阶段物理剥离；将 CI 全绿视为基础卫生门槛而非系统安全背书，默认先尝试证伪跨模块系统风险，一旦实证坐实任一阻断级全局缺陷即行使少数派否决权裁定 `REJECT`。\n"
            "3. Cross-Module Negative Defect Checklist（跨模块负向缺陷检查清单）：\n"
            "   - 跨模块语义冲突：多 PR 同车叠加后在接口契约、数据语义、事件时序或并发锁粒度上产生隐式分歧。\n"
            "   - 状态机耦合与忙态重启脏状态：跨模块状态转换出现非法组合、半提交态，或忙态重启后残留无法自愈的脏状态。\n"
            "   - 架构熵增与双轨补丁：绕过既有约束引入平行逻辑、双轨补丁或职责越界，侵蚀全局不变量。\n"
            "   - 灾难与无损回滚失效：引入不可逆持久化/Schema/协议变更，或缺少单步无损回退路径。\n"
            "4. High-Risk Focus & Early-Stop（高风险聚焦抽检与早停退出）：聚焦高风险 PR 与跨模块边界文件，优先合并单次只读命令核查核心 diff 与不变量文档；每项 `REJECT` 须锚定精确 `file:line` 与完整跨模块故障链（触发条件 → 跨模块传播 → 脏状态或回滚失效后果）。"
            "一旦坐实阻断缺陷或高风险假设全部证伪，立即早停并输出裁决；若关键 diff/不变量证据缺失或工具受限致无法取证，显式输出 `verdict: UNKNOWN`、`rejected_prs: none`（Fail-Closed）。\n\n"
        )
    return (
        "## Stage 1 Review Protocol (v4 — Context-Before-Diff & Early-Stop)\n"
        "1. Context-Before-Diff（先全貌后 Diff）：先阅读本域命中文件清单、PR 范围与关联架构契约，建立端到端业务流与设计意图认知后再审视 diff；若内联信息不足以确认深层契约或关联 Issue 边界，按第 2 条按需取证后再定性。\n"
        "2. On-Demand Read-Only Evidence & Batching（按需只读取证与合并查询）：优先直接消费已内联的文件清单与 diff 摘要；仅在需要核实深层契约、关联 Issue 或被截断的 diff 时，将只读查询合并为单条复合命令或一次并行只读调用。\n"
        "3. Early-Stop Exit（早停退出防超时）：一旦一手证据足以确认 `APPROVE`、锁定确凿 `REJECT` 缺陷（含 `file:line` 与故障触发机制）、或单次补充取证后仍缺关键上下文，立即停止探索并输出裁决，防止无效深挖导致超时。\n"
        "4. Tri-State Defect Rubric（三态裁决标准）：\n"
        "   - `REJECT`（阻断缺陷）：破坏架构边界或上下游契约；引入并发竞态、死锁或状态损坏；存在静默降级、数据丢失或不可回滚风险；涉及进程、信号或真实状态迁移的核心改动仅以纯 mock 自证而缺乏真实行为验证。须在 `summary` 中给出 `file:line` 与具体故障触发机制，并在 `rejected_prs` 列出精确 PR 编号。\n"
        "   - `APPROVE`（非阻断放行）：本域内无上述阻断缺陷；非本域变更、代码风格偏好及仓库 CI 门禁已覆盖的常规检查保持放行。\n"
        "   - `UNKNOWN`（证据缺口 Fail-Closed）：关键 diff、架构契约或 Issue 证据不可达、被截断或只读工具受限导致无法闭环验证时，显式输出 `verdict: UNKNOWN`、`rejected_prs: none`，并在 `summary` 中指明缺失证据，绝不硬猜 `APPROVE` 或误杀 `REJECT`。\n\n"
    )

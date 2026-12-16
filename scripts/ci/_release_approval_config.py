#!/usr/bin/env python3
"""Prompt fallback constants and config/path validators for release_approval.py."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

_GLOBAL_CONTRACT_V2_FALLBACK = (
    "# 全局 ChatGPT 会话契约 v2（权威基线）\n"
    "- 契约路径：`14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md`（现行有效，替代 v1）\n"
    "- 授权渠道：`claim_issue.py` 之后启动的本地编码代理（OpenCode / Codex / Claude Code）及冷启动 "
    "`so-mcp` 发布列车审批会话均为合规授权渠道，严禁仅因 PR 由本地编码代理提交或通过 `so-mcp` 派发而判 `BLOCKED` / `REJECT`。\n"
    "- 审批花名册：涵盖 Owner A–K（模块主理人 B–I、横切质量/架构主理人 J/K 及 `release-owners.json` v2 下的总发布主理人 Owner A）；"
    "各主理人须在自身职责范围内核验精确 `release_sha` 并输出 `AIMBA_RELEASE_APPROVAL`。"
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
    """Build the U-shaped first-screen mission paragraph for Stage 1 (B-K) or Stage 2 (Owner A).

    Intentionally excludes per-batch variables (`release_sha`, `base_sha`, `pr_numbers`) so
    Stage 1 `prompt_core_spec_sha256` remains identical between preflight and release-train runs,
    and never emits `owner:` or `AIMBA_RELEASE_APPROVAL:` lines that could collide with parsers.
    """
    oid = str(owner_id).strip().upper()
    clean_role = str(role or "").strip()
    if is_chief:
        return (
            f"你是 Owner {oid}（{clean_role}，Stage 2 总架构师兼总发布主理人）。你在物理盲态（不含 Stage 1 各主理人的审批理由与摘要）下对本次候选发布执行独立终审，"
            "守住单模块视角之外的全局系统性防线：穿透识别多 PR 同车叠加引发的跨模块语义冲突、状态机耦合、架构熵增与无损回滚隐患，"
            "基于可证伪的一手架构实证作出 `APPROVE` / `REJECT` / `UNKNOWN` 三态裁决，杜绝橡皮图章。"
        )
    return (
        f"你是 Owner {oid}（{clean_role}，Stage 1 模块领域主理人，Owner B–K 均独立签发本域审批块），对本域架构完整性、上下游契约与生产稳定性负最终责任。"
        "你的唯一任务是基于下方精确候选范围的一手代码、契约与测试证据，独立判定本域变更是否具备安全合入资格："
        "拦截真实工程缺陷（`REJECT`），放行无实质风险变更（`APPROVE`），在关键证据缺失或不可读时显式拒猜（`UNKNOWN`，Fail-Closed）。"
    )


CORE_TWELVE_QUESTIONS: tuple[str, ...] = (
    "新增逻辑是否全直击根因且具明确具体价值？",
    "解决了什么问题？",
    "真实解决率是多少？",
    "是否明确了旧逻辑的设计原因？",
    "是否复用既有抽象而非重复造轮子，旧逻辑与死代码是否清干净？",
    "引入了多少复杂度？",
    "复杂度如何降解，有无隐藏 Bug？",
    "实战与测试是否已真实进行？",
    "测试有无作弊（改弱断言、过度 Mock、跳边界或同源盲区）？",
    "有无破坏上下游契约、数据兼容性、并发安全或核心不变量？",
    "最坏情况能否显式安全失败且无损回滚，无静默吞错与脏状态扩散？",
    "评审是否直击问题根因解决落地、真实日志与独立复现，而非轻信上游代理总结？",
)

_CORE_TWELVE_QUESTIONS_BLOCK = (
    "\n\n### 核心 12 问审阅清单\n"
    "审阅时必须逐项穿透以下 12 问，命中任一实质缺陷即在 `summary` 中附精确 `file:line` 与故障触发机制并裁定 `REJECT`，无需在输出中逐条机械填空：\n"
    + "\n".join(f"{idx}. {question}" for idx, question in enumerate(CORE_TWELVE_QUESTIONS, 1))
)


def build_v4_review_protocol_block(*, is_chief: bool) -> str:
    """Build the unified Chinese `## 审查与裁决协议` block for Stage 1 (B-K) or Stage 2 (Owner A)."""
    if is_chief:
        body = (
            "1. 先建全貌（Context-Before-Diff）：先研读整车 PR 列表、跨模块文件分布与业务拓扑，"
            "梳理跨模块调用链、共享状态与契约边界，再按需查阅全局不变量文档，以架构全貌指导高风险定向抽检。\n"
            "2. 按需合并取证与早停退出（On-Demand Read-Only & Early-Stop）：优先直接消费内联文件清单与 diff 摘要；"
            "仅在需核实深层契约、关联 Issue 或被截断的 diff 时，将 Rmc 只读查询合并为单条复合命令或一次并行调用。"
            "一旦坐实阻断缺陷（须锚定精确 `file:line` 与跨模块故障链：触发条件 → 跨模块传播 → 脏状态或回滚失效后果）"
            "或高风险假设全部证伪，立即早停并输出裁决。\n"
            "3. 物理盲审反锚定与系统风险排查：Stage 1 主理人审批理由与摘要已在组装阶段物理剥离；"
            "将 CI 全绿视为基础卫生门槛而非系统安全背书，默认先尝试证伪跨模块系统风险，坐实任一阻断级全局缺陷即行使少数派否决权裁定 `REJECT`。"
            "同时重点排查四类跨模块系统风险与 P1 结构复杂度：\n"
            "   - 跨模块语义冲突：多 PR 同车叠加后在接口契约、数据语义、事件时序或并发锁粒度上产生隐式分歧。\n"
            "   - 状态机耦合与忙态重启脏状态：跨模块状态转换出现非法组合、半提交态，或忙态重启后残留无法自愈的脏状态。\n"
            "   - 架构熵增与双轨补丁：绕过既有约束引入平行逻辑、双轨补丁或职责越界，侵蚀全局不变量。\n"
            "   - 灾难与无损回滚失效：引入不可逆持久化/Schema/协议变更，或缺少单步无损回退路径。\n"
            "   - P1 结构复杂度门禁：结合下方核心 12 问，仅拦截 P1 结构复杂度（补丁叠补丁、应在 `so-mcp` 实现的重复重试/切号逻辑等），不因代码风格或排版 NIT 拦截。\n"
            "4. 三态裁决标准（Tri-State Rubric）：\n"
            "   - `REJECT`：存在上述阻断级跨模块缺陷、P1 结构复杂度或命中下方核心 12 问任一实质缺陷；须在 `summary` 写明精确 `file:line`、符号/不变量名与完整故障链，并在 `rejected_prs` 列出精确 PR 编号（不可归因时填 `batch_block`，严禁 `REJECT` 配 `none`）。\n"
            "   - `APPROVE`：逐项穿透核心 12 问且无上述阻断缺陷，关键路径证据完整。\n"
            "   - `UNKNOWN`（Fail-Closed）：关键 diff、不变量证据缺失或只读工具受限致无法闭环验证时，显式输出 `verdict: UNKNOWN`、`rejected_prs: none` 并在 `summary` 指明缺失证据，绝不硬猜。\n"
            "5. 非阻断基线噪音与硬底线：\n"
            "   - Fail-Closed Hard Floor：凡本批次 diff（`base..release_sha`）新引入或触及的安全、契约、门禁/CI、不变量或 P1 结构复杂度缺陷，绝不允许以“历史遗留”或“pre-existing”豁免，必须严格 `REJECT`。\n"
            "   - 仅当完全无关本批次 diff 时，以下历史基线噪音非阻断：非必需工作流的既有 `main` 基线失败（如 `Repository hygiene` 遗留 `AID-2027-018` `prompt_file_bytes` 或 `Work Item manifest schema` 且 `regressions: 0`，且所有必需仓库 CI 检查均已按分支保护要求通过）、历史已合入 PR 评审格式差异（`VERDICT: APPROVE` vs `Final Verdict: APPROVE`）、合法的非 ChatGPT `worker_session` 标识（`gemini-*` / `opencode-*`，匹配 `^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$`）、以及 `release_sha` 快照之后远端 `release/*` 分支 HEAD 推进/漂移或历史踢出/重试评论。`verify_review_evidence` 已在进入本门禁前完成机械取证校验。"
        )
    else:
        body = (
            "1. 先建全貌（Context-Before-Diff）：先阅读本域命中文件清单、PR 范围与领域契约，建立端到端业务流与设计意图认知后再审视 diff；"
            "路径前缀仅作触发信号而非视野边界，须全仓核查本业务域的跨模块调用链、契约与测试。\n"
            "2. 按需合并取证与早停退出（On-Demand Read-Only & Early-Stop）：优先直接消费内联文件清单与 diff 摘要；"
            "仅在需核实深层契约、关联 Issue 或被截断的 diff 时，将 Rmc 只读查询合并为单条复合命令或一次并行调用。"
            "一旦一手证据足以确认 `APPROVE`、锁定确凿 `REJECT` 缺陷（含 `file:line` 与故障触发机制）、或单次补充取证后仍缺关键上下文，立即停止探索并输出裁决，防止无效深挖超时。\n"
            "3. 独立对抗性反锚定与 P1 结构复杂度门禁：保持独立对抗性审视立场，不锚定 CI 全绿或其他主理人进度；"
            "结合下方核心 12 问执行 P1 结构复杂度门禁，仅拦截 P1 结构复杂度（补丁叠补丁、应在 `so-mcp` 实现的重复重试/切号逻辑等），不因代码风格或排版 NIT 拦截。\n"
            "4. 三态裁决标准（Tri-State Rubric）：\n"
            "   - `REJECT`（阻断缺陷）：命中下方核心 12 问任一实质缺陷（如破坏架构边界或上下游契约、测试失真、安全失败与回滚缺失或引入 P1 结构复杂度）。"
            "须在 `summary` 中给出精确 `file:line`、符号/不变量名与具体故障触发机制，并在 `rejected_prs` 列出精确 PR 编号（严禁 `REJECT` 配 `none`）。\n"
            "   - `APPROVE`（非阻断放行）：逐项穿透核心 12 问后本域内无阻断缺陷，且关键路径证据完整；非本域变更及仓库 CI 已覆盖的常规检查保持放行。\n"
            "   - `UNKNOWN`（证据缺口 Fail-Closed）：关键 diff、架构契约或 Issue 证据不可达、被截断或只读工具受限导致无法闭环验证时，"
            "显式输出 `verdict: UNKNOWN`、`rejected_prs: none`，并在 `summary` 中指明缺失证据，绝不硬猜 `APPROVE` 或误杀 `REJECT`。\n"
            "5. 非阻断基线噪音与硬底线：\n"
            "   - Fail-Closed Hard Floor：凡本批次 diff（`base..release_sha`）新引入或触及的安全、契约、门禁/CI、不变量或 P1 结构复杂度缺陷，绝不允许以“历史遗留”或“pre-existing”豁免，必须严格 `REJECT`。\n"
            "   - 仅当完全无关本批次 diff 时，以下历史基线噪音非阻断：非必需工作流的既有 `main` 基线失败（如 `Repository hygiene` 遗留 `AID-2027-018` `prompt_file_bytes` 或 `Work Item manifest schema` 且 `regressions: 0`，且所有必需仓库 CI 检查均已按分支保护要求通过）、历史已合入 PR 评审格式差异（`VERDICT: APPROVE` vs `Final Verdict: APPROVE`）、Stage 1 独立并审时缺少单独的跨主理人预签备忘录、合法的非 ChatGPT `worker_session` 标识（`gemini-*` / `opencode-*`，匹配 `^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{2,63}$`）、以及 `release_sha` 快照之后远端 `release/*` 分支 HEAD 推进/漂移或历史踢出/重试评论。`verify_review_evidence` 已在进入本门禁前完成机械取证校验。"
        )
    return f"## 审查与裁决协议\n{body}{_CORE_TWELVE_QUESTIONS_BLOCK}"

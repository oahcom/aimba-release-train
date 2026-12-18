#!/usr/bin/env python3
"""Owner review prompt contract fallbacks, V4 mission/protocol blocks, and prompt builders."""
from __future__ import annotations

import re
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("_owner_verdict_prompts", sys.modules[__name__])
sys.modules.setdefault("scripts.ci._owner_verdict_prompts", sys.modules[__name__])

from owner_scope_roster import (
    _CONTROL_PLANE_ROOT,
    _read_repo_file,
    build_release_train_context_line as _build_release_train_context_line,
    build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
    build_stage1_roster_block as _build_stage1_roster_block,
    compute_owner_domain_scope_fingerprint,
    normalize_repo_id,
    sanitize_path_for_prompt,
)
from release_train_drift_gate import log_domain_prompt_scope, scope_owner_review_context
from release_train_eleven_questions import (
    extract_zh_owner_prompt,
    strip_leading_yaml_frontmatter,
)
from release_train_prompt_budget import enforce_owner_prompt_byte_budget

if TYPE_CHECKING:
    from owner_verdict import OwnerApproval

DEFAULT_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md"

# --- Prompt Contract Fallbacks & V4 Mission/Protocol Blocks ---

_GLOBAL_CONTRACT_V2_FALLBACK = (
    "# 全局 ChatGPT 会话契约 v2（权威基线）\n"
    "- 契约路径：`14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md`（现行有效，替代 v1）\n"
    "- 授权渠道：`claim_issue.py` 之后启动的本地编码代理（OpenCode / Codex / Claude Code）及冷启动 "
    "`so-mcp` 发布列车审批会话均为合规授权渠道，严禁仅因 PR 由本地编码代理提交或通过 `so-mcp` 派发而判 `BLOCKED` / `REJECT`。\n"
    "- 审批花名册：涵盖 Owner A–K（模块主理人 B–I、横切质量/架构主理人 J/K 及 `release-owners.json` v2 下的总发布主理人 Owner A）；"
    "各主理人须在自身职责范围内核验精确 `release_sha` 并输出 `AIMBA_RELEASE_APPROVAL`。"
)
_RELEASE_APPROVAL_BAN_RE = re.compile(
    r"(?:非审批型横切专家角色|non-approving\s+cross-cutting\s+specialist\s+role"
    r"|(?:严禁自赋或输出|严禁输出|must\s+not\s+self-issue|never\s+emit)[\s\S]{0,60}?AIMBA_RELEASE_APPROVAL)", re.IGNORECASE,
)
_STALE_AI_APPROVAL_RE = re.compile(r"A[–-]I\s*主理人审批")
_OWNER_AI_REF_RE = re.compile(r"\bOwners?\s+(?:A|B)[–-]I\b", re.IGNORECASE)
_OWNER_AK_REF_RE = re.compile(r"\bOwners?\s+A[–-]K\b", re.IGNORECASE)

CORE_TWELVE_QUESTIONS: tuple[str, ...] = (
    "新增逻辑是否全直击根因且具明确具体价值？", "解决了什么问题？", "真实解决率是多少？", "是否明确了旧逻辑的设计原因？", "是否复用既有抽象而非重复造轮子，旧逻辑与死代码是否清干净？",
    "引入了多少复杂度？", "复杂度如何降解，有无隐藏 Bug？", "实战与测试是否已真实进行？", "测试有无作弊（改弱断言、过度 Mock、跳边界或同源盲区）？",
    "有无破坏上下游契约、数据兼容性、并发安全或核心不变量？", "最坏情况能否显式安全失败且无损回滚，无静默吞错与脏状态扩散？", "评审是否直击问题根因解决落地、真实日志与独立复现，而非轻信上游代理总结？",
)
_CORE_TWELVE_QUESTIONS_BLOCK = (
    "\n\n### 核心 12 问审阅清单\n"
    "审阅时必须逐项穿透以下 12 问，命中任一实质缺陷即在 `summary` 中附精确 `file:line` 与故障触发机制并裁定 `REJECT`，无需在输出中逐条机械填空：\n"
    + "\n".join(f"{i}. {q}" for i, q in enumerate(CORE_TWELVE_QUESTIONS, 1))
)

def _contains_release_approval_ban(text: str) -> bool:
    return bool(_RELEASE_APPROVAL_BAN_RE.search(text))

def _is_stale_ai_only_global_contract(text: str) -> bool:
    return bool(_STALE_AI_APPROVAL_RE.search(text) or (_OWNER_AI_REF_RE.search(text) and not _OWNER_AK_REF_RE.search(text)))

def build_v4_mission_block(*, owner_id: str, role: str, is_chief: bool) -> str:
    oid, clean_role = str(owner_id).strip().upper(), str(role or "").strip()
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

def build_v4_review_protocol_block(*, is_chief: bool) -> str:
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

# --- Owner & PR Review Prompt Builders ---

def build_owner_review_prompt(
    repo_root: Path, owner_id: str, config: Mapping[str, Any], *,
    release_branch: str, release_sha: str, pr_numbers: Sequence[int], changed_files: Sequence[str], diff_summary: str,
    prior_module_approvals: Sequence[OwnerApproval] = (), trusted_ref: str | None = None,
    impacted_owners: Sequence[str] | None = None, owner_statuses: Mapping[str, str] | None = None,
    baseline_only: bool = False, partial_batch: bool = False, source_release_branch: str | None = None,
    integrated_pr_numbers: Sequence[int] = (), domain_scoped: bool = False, base_sha: str | None = None,
    slim_prompt: bool = False, domain_scope_fingerprint: str | None = None, repo: str | None = None,
    deadline_monotonic: float | None = None, clock_fn: Callable[[], float] = time.monotonic, pr_candidate_mode: bool = False,
) -> str:
    if partial_batch and not (source_release_branch and source_release_branch.strip()):
        raise ValueError("source_release_branch is required when partial_batch=True")
    norm_repo = None
    if repo is not None:
        norm_repo = normalize_repo_id(repo)
        if norm_repo is None:
            raise ValueError(f"Invalid repository identifier: {repo!r}")
    spec = config["owners"][owner_id]
    exp_gp = config.get("global_contract_path")
    eff_gp = str(exp_gp) if exp_gp is not None else DEFAULT_GLOBAL_CONTRACT_PATH
    if exp_gp is not None:
        gc = _read_repo_file(repo_root, eff_gp, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn).strip()
    else:
        try:
            gc = _read_repo_file(repo_root, DEFAULT_GLOBAL_CONTRACT_PATH, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn).strip()
        except (FileNotFoundError, subprocess.CalledProcessError):
            gc = _GLOBAL_CONTRACT_V2_FALLBACK
    gc = strip_leading_yaml_frontmatter(gc).strip()
    if config.get("schema_version", 1) >= 2 and _is_stale_ai_only_global_contract(gc):
        try:
            fbg = strip_leading_yaml_frontmatter(_read_repo_file(_CONTROL_PLANE_ROOT, eff_gp)).strip()
        except (FileNotFoundError, OSError, ValueError):
            fbg = _GLOBAL_CONTRACT_V2_FALLBACK
        gc = _GLOBAL_CONTRACT_V2_FALLBACK if _is_stale_ai_only_global_contract(fbg) else fbg
    pp = spec["prompt_path"]
    raw_op = _read_repo_file(repo_root, pp, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn).strip()
    if _contains_release_approval_ban(raw_op):
        try:
            raw_op = _read_repo_file(_CONTROL_PLANE_ROOT, pp).strip()
        except (FileNotFoundError, OSError):
            pass
    bp = extract_zh_owner_prompt(raw_op)
    if _contains_release_approval_ban(bp):
        raise ValueError(f"Owner {owner_id} baseline prompt contains legacy non-approving / AIMBA_RELEASE_APPROVAL ban clause even after control-plane fallback ({pp})")

    role, is_chief = spec["role"], bool(spec.get("is_chief_owner"))
    prior_block = _build_stage1_prior_approvals_block(prior_module_approvals)
    roster_block = "" if is_chief else _build_stage1_roster_block(owner_id, config, release_sha=release_sha, changed_files=changed_files, impacted_owners=impacted_owners, owner_statuses=owner_statuses, prior_module_approvals=prior_module_approvals)
    pr_list = ", ".join(f"#{n}" for n in pr_numbers) if pr_numbers else "（无）"
    sr = scope_owner_review_context(owner_id, config, changed_files=changed_files, diff_summary=diff_summary) if domain_scoped else None
    ef = sr.scoped_changed_files if sr is not None else changed_files
    ed = sr.scoped_diff_summary if sr is not None else diff_summary
    fp_prev = "\n".join(f"- `{sanitize_path_for_prompt(f)}`" for f in ef[:80])
    if len(ef) > 80:
        fp_prev += f"\n- ...（另有 {len(ef) - 80} 个文件）"
    if sr is not None and sr.cross_module_overview:
        fp_prev = f"{sr.cross_module_overview}\n{fp_prev}"
    bo_blk = (
        "### 仅基线复审模式（0 个新增候选 PR）\n- 所有新入列候选 PR 已剔除，当前 `release_sha` 仅等于已集成基线；仍按同等 Owner 审查标准执行。\n"
        "- 若已集成基线无真实缺陷或未核实高风险，输出 `verdict: APPROVE`、`rejected_prs: none`；若存在真实缺陷，输出 `verdict: REJECT` 并在 `rejected_prs` 列出精确正向 PR 编号（严禁 `REJECT` 配 `none` 或 `[]`）。\n\n"
    ) if (baseline_only and not partial_batch) else ""
    pb_blk = ""
    if partial_batch:
        sb = sanitize_path_for_prompt(str(source_release_branch).strip())
        pb_blk = (
            f"### 前缀小批增量晋升模式\n- 本次为授权前缀小批增量晋升（`--max-commits` / `AIMBA_MAX_COMMITS_PER_BATCH`）：`{release_branch}`（`{release_sha}`）为 `{sb}` 的严格前缀切片。\n"
            f"- 审阅范围严格限定于 `main..{release_sha}` 及上方包含 PR；切勿仅因 `{sb}` 包含后续提交或 `{release_branch}` 滞后于 `{sb}` 顶端而 `REJECT`。\n"
            "- 技术、架构、安全、CI 与契约门禁仍严格执行；若批次内 PR 存在真实缺陷，输出 `verdict: REJECT` 并在 `rejected_prs` 列出精确正向 PR 编号（严禁 `REJECT` 配 `none` 或 `[]`）。\n\n"
        )
    eff_fp = domain_scope_fingerprint
    if not is_chief and eff_fp is None and base_sha:
        eff_fp = compute_owner_domain_scope_fingerprint(repo_root, owner_id, config, base_sha=base_sha, release_sha=release_sha, changed_files=changed_files, repo=norm_repo)
    repo_ln = f"- 目标仓库：`{norm_repo}`\n" if norm_repo else ""
    diff_ln = f"- 精确 Diff 范围（`base..head`）：`{base_sha}..{release_sha}`\n" if base_sha else ""
    fp_ln = f"- 领域范围指纹（`base..head`）：`{eff_fp}`\n" if (not is_chief and eff_fp) else ""
    if pr_candidate_mode:
        dref = f"`{base_sha}..{release_sha}`" if base_sha else f"PR HEAD `{release_sha}`"
        hdr = (
            f"## 候选范围与变更\n- 审阅模式：单 PR 合入前预审\n{repo_ln}- 目标基准分支：`{release_branch}`\n"
            f"- PR 候选 HEAD SHA（将 `release_sha` 原样绑定至此未合入 PR 提交，切勿因 `{release_branch}` 已向前推进而拒收）：`{release_sha}`\n"
            f"{diff_ln}{fp_ln}- 包含 PR：{pr_list}\n\n"
            f"- 列车背景：单 PR 合入前预审 — PR {pr_list} 为面向基准分支 `{release_branch}` 的未合入 `OPEN` 候选 PR。"
            f"请严格审阅该 PR diff（{dref}）并将 `release_sha` 原样绑定至 `{release_sha}`；"
            f"切勿期待 `{release_branch}` 指向 `{release_sha}`，也切勿因 `{release_branch}` 已向前推进而 `REJECT`。\n\n"
        )
    else:
        hdr = (
            f"## 候选范围与变更\n{repo_ln}- 候选分支：`{release_branch}`\n- 候选 HEAD SHA（必须原样匹配）：`{release_sha}`\n"
            f"{diff_ln}{fp_ln}- 包含 PR：{pr_list}\n\n"
            f"{_build_release_train_context_line(release_branch=release_branch, pr_numbers=pr_numbers, integrated_pr_numbers=integrated_pr_numbers, baseline_only=baseline_only, partial_batch=partial_batch, source_release_branch=source_release_branch)}"
        )
    rmc_repo, rmc_base = norm_repo or "oahcom/AiMemoryBrainArchitecture", base_sha or trusted_ref or "main"
    rmc_blk = (
        f"### Rmc 仓库只读核查入口（按需取证）\n- 设备与仓库：`vm-43-ubuntu` / `{rmc_repo}`\n"
        f"- 只读入口：内联信息不足时，按需通过 Rmc 只读工具（`exec_command`、`read`、`search`）执行 "
        f"`gh api repos/{rmc_repo}/compare/{rmc_base}...{release_sha}`、`gh pr view`、`gh issue view` "
        f"或工作区 `git diff {rmc_base}..{release_sha}` 核查原始代码与 CI 日志；若内联证据已充分，无需额外探索。\n\n"
    )
    out_blk = (
        "## 输出格式\n在回复末尾直接以纯文本顶格输出以下唯一裁决块（每行 `key: value` 必须位于第 0 列，严禁包裹在 Markdown 代码块或 `>` 引用块中；"
        "完全省略 `session_id` 字段，切勿编造 UUID，可信调度器会自动绑定你的已校验 `session_id`）：\n\n"
        f"AIMBA_RELEASE_APPROVAL:\nowner: {owner_id}\nrelease_sha: {release_sha}\nverdict: APPROVE | REJECT | UNKNOWN\n"
        "rejected_prs: <REJECT 时填逗号分隔的精确 PR 编号，不可归因整批阻断填 batch_block，其余情况填 none>\n"
        "summary: <2–4 句紧凑中文说明：先写业务意图，再给出具体 file:line 与证据依据（UNKNOWN 时指明缺失证据）>\n"
    )
    ed_body = ed[:(2000 if (slim_prompt or base_sha) else 6000)]
    if base_sha and not ed_body.strip():
        ed_body = f"（精简提示词：按需直接核查精确 git 范围 `{base_sha}..{release_sha}` 及包含 PR {pr_list}，原始 diff 已省略。）"
    f_hdr = f"### 变更文件（`{base_sha}..{release_sha}`）\n" if (pr_candidate_mode and base_sha) else f"### 变更文件（`main..{release_branch}`）\n"
    br = enforce_owner_prompt_byte_budget(
        mission_block=build_v4_mission_block(owner_id=owner_id, role=role, is_chief=is_chief),
        global_contract=gc, baseline_prompt=bp, header_block=hdr, roster_block=roster_block, prior_block=prior_block,
        files_header=f_hdr, files_body=fp_prev, diff_header="### Diff 摘要\n", diff_body=ed_body,
        core_footer_block=f"{build_v4_review_protocol_block(is_chief=is_chief)}\n\n{out_blk}",
        scope_tail_block=f"{rmc_blk}{bo_blk}{pb_blk}", wrap_rules_tag=True,
    )
    if sr is not None:
        log_domain_prompt_scope(sr, br.prompt_text, budget_result=br)
    return br.prompt_text

def build_pr_review_prompt(
    *, repo: str, pr_number: int, base_sha: str, head_sha: str,
    changed_files: Sequence[str], pr_title: str = "", impacted_owners: Sequence[str] = (),
) -> str:
    fl = "\n".join(f"- `{sanitize_path_for_prompt(f)}`" for f in changed_files[:80])
    if len(changed_files) > 80:
        fl += f"\n- ... (+{len(changed_files) - 80} more files)"
    fl = fl or "- (none)"
    ol = ", ".join(f"Owner {o}" for o in impacted_owners) if impacted_owners else "(none)"
    tl = f"- Title: {sanitize_path_for_prompt(pr_title)}\n" if pr_title else ""
    return (
        f"# Layer 1 Independent PR Review — {repo} PR #{pr_number}\n{tl}"
        f"- Exact Diff Range (`base..head`): `{base_sha}..{head_sha}`\n"
        f"- Candidate HEAD SHA (must match verbatim): `{head_sha}`\n"
        f"- Impacted Stage 1 Owners: {ol}\n\n## Changed Files ({len(changed_files)})\n{fl}\n\n"
        "## Review Rules (Slim Prompt — Inspect Exact `base..head` Range)\n"
        "- Inspect the exact commit range above directly; raw diffs are intentionally omitted to keep signal high.\n"
        "- Cross-Repo Business-Domain Responsibility: verify invariants, callers, tests, and contracts across the full repo.\n"
        "- Anti-Over-Engineering & Anti-Scaffolding Gate: flag ONLY P1 structural complexity, unnecessary scaffolding, "
        "dead abstractions, patch-on-patch workarounds, or duplicated retry/account-switching logic (retries stay in `so-mcp`); do NOT block on style NITs.\n"
        "- Cite exact file paths, symbols, or line invariants for any finding.\n"
        "- Output clear `VERDICT: APPROVE` or `VERDICT: REQUEST_CHANGES` bound to `head_sha`.\n"
    )


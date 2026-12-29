#!/usr/bin/env python3
"""Stage-isolated Owner approval tag constants and Fail-Closed resolution helpers."""
from __future__ import annotations

import functools
import re
from typing import Any, Mapping, Optional, Sequence

PR_CANDIDATE_APPROVAL_TAG = "AIMBA_RELEASE_APPROVAL"
MAIN_PROMOTION_APPROVAL_TAG = "AIMBA_MAIN_PROMOTION_APPROVAL"
VALID_APPROVAL_TAGS = frozenset({PR_CANDIDATE_APPROVAL_TAG, MAIN_PROMOTION_APPROVAL_TAG})

_OUTPUT_SECTION_ANCHORS = ("## 输出格式", "## Mandatory Output Contract")
_MAIN_LINE_RE = re.compile(rf"^[ \t]*{MAIN_PROMOTION_APPROVAL_TAG}[ \t]*:", re.MULTILINE)
_PR_LINE_RE = re.compile(rf"^[ \t]*{PR_CANDIDATE_APPROVAL_TAG}[ \t]*:", re.MULTILINE)
_LAYER1_PR_REVIEW_HEADER_RE = re.compile(r"^[ \t]*#[ \t]+Layer 1 Independent PR Review\b", re.MULTILINE)

OWNER_ID_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,15}$")
RESERVED_OWNER_IDS = frozenset(
    {
        "APPROVE", "APPROVED", "APPROVAL", "REJECT", "REJECTED", "UNKNOWN",
        "BLOCKED", "PENDING", "VERIFIED", "ALL", "NONE", "NULL", "TRUE", "FALSE",
        "NOTE", "MUST", "REVIEW", "SUMMARY", "STATUS", "DECISION", "VERDICT",
        "COMMENT", "SHOULD", "WILL", "CAN", "CANNOT", "NOT", "YES", "NO",
        "OK", "PASS", "FAIL", "TODO", "INFO", "WARN", "ERROR", "SKIP", "HOLD",
        "WAIT", "NEED", "NEEDS", "CHECK", "RESULT", "FINAL", "GATE",
    }
)
_RESERVED_OWNER_ALT = "|".join(sorted(RESERVED_OWNER_IDS))
OWNER_ID_INLINE_PATTERN = rf"(?!(?:{_RESERVED_OWNER_ALT})\b)(?:(?-i:[A-Z][A-Z0-9_]{{0,15}})|[a-k])"
DEFAULT_MULTI_REPO_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/session-contract-multi-repo-v1.zh-CN.md"
_STRICT_TARGET_REPO_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*$")
_TARGET_REPO_MENTION_RE = re.compile(r"(?im)^\s*[-*]?\s*(?:target\s+repository|目标仓库)\b")
_TARGET_REPO_RE = re.compile(r"^-\s*(?:Target Repository:|目标仓库：)\s*`([^`\n]+)`$", re.MULTILINE)


def is_valid_owner_id(raw: Any) -> bool:
    """Return True for valid AMBA/v3 Owner IDs (excluding reserved verdict keywords)."""
    if not isinstance(raw, str):
        return False
    norm = raw.strip().upper()
    return bool(OWNER_ID_RE.fullmatch(norm) and norm not in RESERVED_OWNER_IDS)


def normalize_target_repo(raw: Any) -> Optional[str]:
    """Return canonical lowercase owner/repo or None (Fail-Closed on .., .git, control chars)."""
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if not s or ".." in s or s.endswith(".git") or not _STRICT_TARGET_REPO_RE.fullmatch(s):
        return None
    return s


def extract_prompt_target_repo(prompt_text: str) -> tuple[Optional[str], bool]:
    """Extract canonical target repo from prompt headers; returns (repo_or_none, ok)."""
    text = prompt_text or ""
    mention_count = len(_TARGET_REPO_MENTION_RE.findall(text))
    if mention_count == 0:
        return None, True
    matches = _TARGET_REPO_RE.findall(text)
    if mention_count != len(matches) or len(matches) != 1:
        return None, False
    norm = normalize_target_repo(matches[0])
    return (norm, True) if norm is not None else (None, False)


def owner_stage_labels_from_config(config: Mapping[str, Any] | Any) -> tuple[str, str]:
    """Return (roster_label, stage1_label); preserves ('A–K', 'B–K') for legacy v1/v2 AMBA configs."""
    if not isinstance(config, Mapping) or int(config.get("schema_version", 1) or 1) < 3:
        return "A–K", "B–K"
    owners = config.get("owners") or {}
    chief = str(config.get("chief_owner") or "").strip().upper()
    all_ids = [str(k).strip().upper() for k in owners.keys()]
    stage1_ids = [oid for oid in all_ids if oid != chief and not bool((owners.get(oid) or {}).get("is_chief_owner"))]
    roster_lbl = " / ".join(all_ids) if all_ids else chief
    stage1_lbl = " / ".join(stage1_ids) if stage1_ids else "（无 Stage 1 模块主理人）"
    return roster_lbl, stage1_lbl


def resolve_prompt_contract_and_labels(
    config: Mapping[str, Any] | Any,
    *,
    pr_candidate_mode: bool,
    default_legacy_contract_path: str,
) -> tuple[int, str, str, str, str, Optional[str]]:
    """Return (schema_version, eff_contract_path, fallback_gc, roster_label, stage1_label, baseline_noise_note)."""
    sv = int((config.get("schema_version", 1) if isinstance(config, Mapping) else 1) or 1)
    exp_gp = config.get("global_contract_path") if isinstance(config, Mapping) else None
    rlbl, s1lbl = owner_stage_labels_from_config(config)
    eff_gp = str(exp_gp) if exp_gp is not None else (DEFAULT_MULTI_REPO_GLOBAL_CONTRACT_PATH if sv >= 3 else default_legacy_contract_path)
    fallback_gc = _global_contract_v2_fallback(
        pr_candidate_mode=pr_candidate_mode,
        schema_version=sv,
        global_contract_path=str(exp_gp) if exp_gp else None,
        roster_label=rlbl,
    )
    noise_note = "" if sv >= 3 else None
    return sv, eff_gp, fallback_gc, rlbl, s1lbl, noise_note


def load_global_contract_with_fallback(
    repo_root: Any, eff_gp: str, *, control_plane_root: Any, read_fn: Any,
    trusted_ref: Optional[str], deadline_monotonic: Optional[float], clock_fn: Any,
    fallback_gc: str, explicit: bool, not_found_errors: tuple[type[BaseException], ...],
    allow_control_plane_fallback: bool = True,
) -> str:
    """Read global contract from target repo; if implicit and missing, fall back to control-plane root (v3) before stub."""
    if explicit:
        return str(read_fn(repo_root, eff_gp, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)).strip()
    try:
        return str(read_fn(repo_root, eff_gp, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn)).strip()
    except not_found_errors:
        pass
    if not allow_control_plane_fallback:
        return fallback_gc
    try:
        return str(read_fn(control_plane_root, eff_gp)).strip()
    except (*not_found_errors, OSError, ValueError):
        return fallback_gc


def normalize_approval_tag(tag: Optional[str], *, default: str = MAIN_PROMOTION_APPROVAL_TAG) -> str:
    """Validate and return a canonical approval tag (Fail-Closed on unknown tags)."""
    raw = default if tag is None else str(tag).strip().rstrip(":").upper()
    if raw not in VALID_APPROVAL_TAGS:
        raise ValueError(f"Unsupported owner approval tag: {tag!r}")
    return raw


def approval_tag_for_mode(*, pr_candidate_mode: bool = False) -> str:
    """Return the stage-bound approval tag for PR->release vs release->main."""
    return PR_CANDIDATE_APPROVAL_TAG if pr_candidate_mode else MAIN_PROMOTION_APPROVAL_TAG


def _detect_tag_in_slice(text: str) -> tuple[bool, bool]:
    has_main_line = bool(_MAIN_LINE_RE.search(text))
    has_pr_line = bool(_PR_LINE_RE.search(text))
    if has_main_line or has_pr_line:
        return has_main_line, has_pr_line
    return (f"{MAIN_PROMOTION_APPROVAL_TAG}:" in text), (f"{PR_CANDIDATE_APPROVAL_TAG}:" in text)


def _select_unique_tag(has_main: bool, has_pr: bool) -> Optional[str]:
    if has_main and not has_pr:
        return MAIN_PROMOTION_APPROVAL_TAG
    if has_pr and not has_main:
        return PR_CANDIDATE_APPROVAL_TAG
    return None


def infer_approval_tag_from_prompt(
    prompt: Optional[str],
    *,
    default: Optional[str] = MAIN_PROMOTION_APPROVAL_TAG,
) -> Optional[str]:
    """Infer the stage-bound approval tag declared in a prompt's output contract.

    Inspects the output-contract tail when present; falls back to full-prompt
    tag presence. Returns ``None`` if both tags appear in the inspected slice
    (ambiguous, Fail-Closed).
    """
    text = prompt or ""
    if not text:
        return default
    best_idx = max((text.rfind(anchor) for anchor in _OUTPUT_SECTION_ANCHORS), default=-1)
    tail = text[best_idx:] if best_idx >= 0 else text
    has_main, has_pr = _detect_tag_in_slice(tail)
    if has_main or has_pr:
        return _select_unique_tag(has_main, has_pr)
    if tail is not text:
        has_main_all, has_pr_all = _detect_tag_in_slice(text)
        if has_main_all or has_pr_all:
            return _select_unique_tag(has_main_all, has_pr_all)
    return default


def resolve_expected_approval_tag(
    *,
    expected_approval_tag: Optional[str] = None,
    prompt: Optional[str] = None,
    pr_candidate_mode: Optional[bool] = None,
    default: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> str:
    """Resolve expected approval tag: explicit > pr_candidate_mode > prompt > default."""
    if expected_approval_tag is not None:
        return normalize_approval_tag(expected_approval_tag, default=default)
    if pr_candidate_mode is not None:
        return approval_tag_for_mode(pr_candidate_mode=pr_candidate_mode)
    inferred = infer_approval_tag_from_prompt(prompt, default=default)
    if inferred is None:
        raise ValueError("Ambiguous owner prompt declares both main-promotion and PR-candidate approval tags")
    return inferred


def resolve_bridge_approval_tag(
    prompt: Optional[str],
    expected_approval_tag: Optional[str] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Resolve stage tag for Gemini bridge reply guards; returns (tag, error)."""
    if expected_approval_tag is not None:
        return normalize_approval_tag(expected_approval_tag), None
    p = prompt or ""
    if _LAYER1_PR_REVIEW_HEADER_RE.search(p):
        return None, None
    if not (_MAIN_LINE_RE.search(p) or _PR_LINE_RE.search(p)):
        return None, None
    tag = infer_approval_tag_from_prompt(p, default=None)
    if tag is None:
        return None, "Gemini bridge prompt has ambiguous approval tag (Fail-Closed)"
    return tag, None


@functools.lru_cache(maxsize=8)
def approval_block_re_for_tag(tag: str) -> re.Pattern[str]:
    norm = normalize_approval_tag(tag)
    esc = re.escape(norm)
    return re.compile(
        rf"{esc}\s*:\s*(?P<body>(?:(?!\s*{esc}\s*:)[^\n]*\n?){{1,12}})",
        re.IGNORECASE,
    )


@functools.lru_cache(maxsize=8)
def inner_approval_header_re_for_tag(tag: str) -> re.Pattern[str]:
    norm = normalize_approval_tag(tag)
    esc = re.escape(norm)
    return re.compile(rf"^[ \t]*{esc}[ \t]*:", re.IGNORECASE)


@functools.lru_cache(maxsize=8)
def approval_header_re_for_tag(tag: str) -> re.Pattern[str]:
    norm = normalize_approval_tag(tag)
    esc = re.escape(norm)
    return re.compile(rf"{esc}\s*:", re.IGNORECASE)


# --- Prompt Contract Fallbacks & V4 Mission/Protocol Blocks ---

def _global_contract_v2_fallback(
    *,
    pr_candidate_mode: bool = False,
    schema_version: int = 2,
    global_contract_path: Optional[str] = None,
    roster_label: str = "A–K",
) -> str:
    approval_tag = approval_tag_for_mode(pr_candidate_mode=pr_candidate_mode)
    if int(schema_version or 2) >= 3:
        eff_path = global_contract_path or DEFAULT_MULTI_REPO_GLOBAL_CONTRACT_PATH
        return (
            "# 全局多仓库发布列车会话契约 v1（权威基线）\n"
            f"- 契约路径：`{eff_path}`（现行有效）\n"
            "- 授权渠道：受控本地编码代理与冷启动发布列车审批会话均为合规授权渠道，严禁仅因调用渠道拒收。\n"
            f"- 审批花名册：涵盖本仓配置的全部主理人（{roster_label}）；"
            f"各主理人须在自身职责范围内核验精确 `release_sha` 与目标仓库并按阶段输出 `{approval_tag}`。"
        )
    return (
        "# 全局 ChatGPT 会话契约 v2（权威基线）\n"
        "- 契约路径：`14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md`（现行有效，替代 v1）\n"
        "- 授权渠道：`claim_issue.py` 之后启动的本地编码代理（OpenCode / Codex / Claude Code）及冷启动 "
        "`so-mcp` 发布列车审批会话均为合规授权渠道，严禁仅因 PR 由本地编码代理提交或通过 `so-mcp` 派发而判 `BLOCKED` / `REJECT`。\n"
        "- 审批花名册：涵盖 Owner A–K（模块主理人 B–I、横切质量/架构主理人 J/K 及 `release-owners.json` v2 下的总发布主理人 Owner A）；"
        f"各主理人须在自身职责范围内核验精确 `release_sha` 并按阶段输出 `{approval_tag}`。"
    )


_GLOBAL_CONTRACT_V2_FALLBACK = _global_contract_v2_fallback(pr_candidate_mode=False)
_RELEASE_APPROVAL_BAN_RE = re.compile(
    r"(?:非审批型横切专家角色|non-approving\s+cross-cutting\s+specialist\s+role"
    r"|(?:严禁自赋或输出|严禁输出|must\s+not\s+self-issue|never\s+emit)[\s\S]{0,60}?(?:AIMBA_RELEASE_APPROVAL|AIMBA_MAIN_PROMOTION_APPROVAL))", re.IGNORECASE,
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

def build_v4_mission_block(
    *, owner_id: str, role: str, is_chief: bool, stage1_label: str = "B–K",
) -> str:
    oid, clean_role = str(owner_id).strip().upper(), str(role or "").strip()
    if is_chief:
        return (
            f"你是 Owner {oid}（{clean_role}，Stage 2 总架构师兼总发布主理人）。你在物理盲态（不含 Stage 1 各主理人的审批理由与摘要）下对本次候选发布执行独立终审，"
            "守住单模块视角之外的全局系统性防线：穿透识别多 PR 同车叠加引发的跨模块语义冲突、状态机耦合、架构熵增与无损回滚隐患，"
            "基于可证伪的一手架构实证作出 `APPROVE` / `REJECT` / `UNKNOWN` 三态裁决，杜绝橡皮图章。"
        )
    return (
        f"你是 Owner {oid}（{clean_role}，Stage 1 模块领域主理人，Owner {stage1_label} 均独立签发本域审批块），对本域架构完整性、上下游契约与生产稳定性负最终责任。"
        "你的唯一任务是基于下方精确候选范围的一手代码、契约与测试证据，独立判定本域变更是否具备安全合入资格："
        "拦截真实工程缺陷（`REJECT`），放行无实质风险变更（`APPROVE`），在关键证据缺失或不可读时显式拒猜（`UNKNOWN`，Fail-Closed）。"
    )

def build_v4_review_protocol_block(*, is_chief: bool, baseline_noise_note: Optional[str] = None) -> str:
    default_noise = (
        "非必需工作流的既有 `main` 基线失败（如 `Repository hygiene` 遗留 `AID-2027-018` `prompt_file_bytes` 或 `Work Item manifest schema` 且 `regressions: 0`，且所有必需仓库 CI 检查均已按分支保护要求通过）、"
        if baseline_noise_note is None
        else (f"{baseline_noise_note.strip()}、" if baseline_noise_note.strip() else "")
    )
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
            f"   - 仅当完全无关本批次 diff 时，以下历史基线噪音非阻断：{default_noise}历史已合入 PR 评审格式差异（`VERDICT: APPROVE` vs `Final Verdict: APPROVE`）、合法的非 ChatGPT `worker_session` 标识（`gemini-*` / `opencode-*`，匹配 `^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{{2,63}}$`）、以及 `release_sha` 快照之后远端 `release/*` 分支 HEAD 推进/漂移或历史踢出/重试评论。`verify_review_evidence` 已在进入本门禁前完成机械取证校验。"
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
            f"   - 仅当完全无关本批次 diff 时，以下历史基线噪音非阻断：{default_noise}历史已合入 PR 评审格式差异（`VERDICT: APPROVE` vs `Final Verdict: APPROVE`）、Stage 1 独立并审时缺少单独的跨主理人预签备忘录、合法的非 ChatGPT `worker_session` 标识（`gemini-*` / `opencode-*`，匹配 `^(?:gemini|opencode)-[a-z0-9][a-z0-9._-]{{2,63}}$`）、以及 `release_sha` 快照之后远端 `release/*` 分支 HEAD 推进/漂移或历史踢出/重试评论。`verify_review_evidence` 已在进入本门禁前完成机械取证校验。"
        )
    return f"## 审查与裁决协议\n{body}{_CORE_TWELVE_QUESTIONS_BLOCK}"


def _approval_session_ids(item: Any) -> tuple[str, ...]:
    sids = getattr(item, "all_session_ids", None)
    if sids is not None:
        return tuple(sids)
    seen: list[str] = []
    for raw in (getattr(item, "session_id", ""), *(getattr(item, "reused_session_ids", ()) or ())):
        sid = str(raw or "").strip()
        if sid and sid not in seen:
            seen.append(sid)
    return tuple(seen)


def _validate_owner_item_bindings(
    ow: str,
    o_items: Sequence[Any],
    *,
    expected_tag: str,
    forbidden: set[str],
    used_sids: set[str],
) -> tuple[str, str] | None:
    for it in o_items:
        item_tag = str(getattr(it, "approval_tag", MAIN_PROMOTION_APPROVAL_TAG) or MAIN_PROMOTION_APPROVAL_TAG).strip().upper()
        if item_tag != expected_tag:
            return f"Owner {ow} approval tag mismatch ({item_tag!r} != {expected_tag!r})", it.session_id
        sids = _approval_session_ids(it)
        if not sids:
            return f"Owner {ow} missing non-empty session_id (Fail-Closed)", ""
        for sid in sids:
            sl = sid.lower()
            if sl in forbidden:
                return f"Owner {ow} session {sid!r} collides with PR worker session", sid
            if sl in used_sids:
                return f"Owner {ow} reused approval session {sid!r}", sid
    return None

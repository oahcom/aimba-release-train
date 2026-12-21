#!/usr/bin/env python3
"""Tri-state release approval verdict model, conflict/fence/HTML scanner, and owner prompt builders."""
from __future__ import annotations

import html
import re
import subprocess
import sys
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

sys.modules.setdefault("owner_verdict", sys.modules[__name__])
sys.modules.setdefault("scripts.ci.owner_verdict", sys.modules[__name__])

from owner_rejection import parse_rejection_scope
from _owner_approval_stage import (
    MAIN_PROMOTION_APPROVAL_TAG,
    PR_CANDIDATE_APPROVAL_TAG,
    approval_block_re_for_tag,
    approval_tag_for_mode,
    infer_approval_tag_from_prompt,
    inner_approval_header_re_for_tag,
    normalize_approval_tag,
    resolve_expected_approval_tag,
)
from owner_scope_roster import (
    _CONTROL_PLANE_ROOT, _read_repo_file,
    build_release_train_context_line as _build_release_train_context_line,
    build_stage1_prior_approvals_block as _build_stage1_prior_approvals_block,
    build_stage1_roster_block as _build_stage1_roster_block, compute_owner_domain_scope_fingerprint,
    normalize_repo_id, sanitize_path_for_prompt,
)
from release_train_drift_gate import log_domain_prompt_scope, scope_owner_review_context
from release_train_eleven_questions import (
    _ASCII_NON_LF_RE, _AUTH_LT_SECOND_CHARS, _FENCE_LINE_RE, _LINE_BREAK_CHARS, _LINE_BREAK_RE,
    _NEXT_INTERESTING_NO_HTML_RE, _NEXT_INTERESTING_RE, _find_closing_backticks, _find_html_comment_end,
    _find_html_tag_end, _has_auth_html_marker, _has_html_for_scan, _next_interesting_bt_only,
    _next_line_span, _scan_closed_fence, _skip_auth_html_block, _skip_blockquote_lines, _strip_non_authoritative_text,
    _try_skip_inline_html_tag, extract_zh_owner_prompt, mask_inline_backticks_preserving_offsets,
    strip_code_for_conflict_scan, strip_leading_yaml_frontmatter, strip_non_authoritative_block_markdown,
    strip_non_authoritative_both_with_meta, validate_eleven_questions_reply,
)
from release_train_prompt_budget import enforce_owner_prompt_byte_budget

DEFAULT_GLOBAL_CONTRACT_PATH = "14-ai-development/prompts/global/chatgpt-session-contract-v2.zh-CN.md"

VERDICT_APPROVE = "APPROVE"
VERDICT_REJECT = "REJECT"
VERDICT_UNKNOWN = "UNKNOWN"
VERDICT_CLASSIFICATION_APPROVED = "approved"
VERDICT_CLASSIFICATION_BUSINESS_REJECT = "business_reject"
VERDICT_CLASSIFICATION_BUG = "bug"

BUG_CODE_MISSING_APPROVAL_BLOCK = "missing_approval_block"
BUG_CODE_INVALID_VERDICT_TOKEN = "invalid_verdict_token"
BUG_CODE_EXPLICIT_UNKNOWN_VERDICT = "explicit_unknown_verdict"
BUG_CODE_BINDING_PROTOCOL_ERROR = "binding_protocol_error"
BUG_CODE_MALFORMED_APPROVAL_BLOCK = "malformed_approval_block"
BUG_CODE_CONFLICTING_VERDICT = "conflicting_verdict_declaration"
BUG_CODE_ELEVEN_QUESTIONS = "eleven_questions_protocol_error"
BUG_CODE_DISPATCH_PROTOCOL = "dispatch_protocol_error"
BUG_CODE_UNKNOWN = "unknown_protocol_bug"
KNOWN_UNKNOWN_BUG_CODES = frozenset({
    BUG_CODE_MISSING_APPROVAL_BLOCK, BUG_CODE_INVALID_VERDICT_TOKEN, BUG_CODE_EXPLICIT_UNKNOWN_VERDICT,
    BUG_CODE_BINDING_PROTOCOL_ERROR, BUG_CODE_MALFORMED_APPROVAL_BLOCK, BUG_CODE_CONFLICTING_VERDICT,
    BUG_CODE_ELEVEN_QUESTIONS, BUG_CODE_DISPATCH_PROTOCOL, BUG_CODE_UNKNOWN,
})

# --- Prompt Contract Fallbacks & V4 Mission/Protocol Blocks ---

def _global_contract_v2_fallback(*, pr_candidate_mode: bool = False) -> str:
    approval_tag = approval_tag_for_mode(pr_candidate_mode=pr_candidate_mode)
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

# --- Fence Scanner & Wrapper Stripping ---

_BLOCK_OWNER_KEY_RE = re.compile(r"^\s*owner\s*:\s*(.*)$", re.IGNORECASE)
_BLOCK_SHA_KEY_RE = re.compile(r"^\s*release_sha\s*:\s*(.*)$", re.IGNORECASE)
_BLOCK_OWNER_VAL_RE = re.compile(r"^`?([A-Za-z0-9_-]+)`?$")
_BLOCK_SHA_VAL_RE = re.compile(r"^`?([0-9a-fA-F]{40})`?$")
_CLOSE_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[ \t]*$")
_OPEN_FENCE_LINE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})[a-zA-Z0-9_-]*[ \t]*$")
_INNER_APPROVAL_HEADER_RE = inner_approval_header_re_for_tag(MAIN_PROMOTION_APPROVAL_TAG)
APPROVAL_BLOCK_RE = approval_block_re_for_tag(MAIN_PROMOTION_APPROVAL_TAG)
KV_RE = re.compile(r"^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*?)\s*$")
_ALLOWED_APPROVAL_KEYS = frozenset({"owner", "release_sha", "session_id", "verdict", "rejected_prs", "summary"})
_DECORATIVE_APPROVAL_WRAPPER_TAG_RE = re.compile(
    r"</?(?:escape|box|badge)(?:(?=[ \t/>])(?:[^\"'<>\r\n]|\"[^\"\r\n]*\"|\'[^\'\r\n]*\')*)?>", re.IGNORECASE,
)

def strip_non_authoritative_markdown(text: str) -> str:
    return _strip_non_authoritative_text(text)

def strip_approval_wrapper_tags(text: str, *, preserve_inline_backticks: bool = False, mask_fn: Any = None) -> str:
    if not text or "<" not in text:
        return text
    if not preserve_inline_backticks or "`" not in text:
        return _DECORATIVE_APPROVAL_WRAPPER_TAG_RE.sub("", text)
    masked = (mask_fn or mask_inline_backticks_preserving_offsets)(text)
    if "<" not in masked:
        return text
    out, last = [], 0
    for m in _DECORATIVE_APPROVAL_WRAPPER_TAG_RE.finditer(masked):
        out.append(text[last:m.start()])
        last = m.end()
    return text if last == 0 else "".join((*out, text[last:]))

@dataclass(frozen=True)
class _TrailingFenceMatch:
    start_pos: int
    inner: str

    def start(self) -> int:
        return self.start_pos

    def group(self, name: str) -> str:
        if name == "inner":
            return self.inner
        raise IndexError(name)

@dataclass(frozen=True)
class _FencedApprovalScan:
    trailing: _TrailingFenceMatch | None = None
    closed_inners: tuple[str, ...] = ()

def _ends_with_closing_fence_line(trimmed: str) -> bool:
    k = len(trimmed) - 1
    while k >= 0 and trimmed[k] not in _LINE_BREAK_CHARS:
        k -= 1
    return k >= 0 and _CLOSE_FENCE_LINE_RE.match(trimmed[k + 1:]) is not None

def _extract_trailing_fence_inner(trimmed: str, next_start: int, close_start: int) -> str:
    ie = close_start
    if ie >= next_start + 2 and trimmed[ie - 2:ie] == "\r\n":
        ie -= 2
    elif ie > next_start and trimmed[ie - 1] in _LINE_BREAK_CHARS:
        ie -= 1
    return trimmed[next_start:ie]

def _extract_fenced_approval_inner(
    trimmed: str, open_line: str, next_start: int, close_start: int, close_end: int,
    *, expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> str | None:
    if not _OPEN_FENCE_LINE_RE.match(open_line) or not _CLOSE_FENCE_LINE_RE.match(trimmed[close_start:close_end]):
        return None
    raw_in = _extract_trailing_fence_inner(trimmed, next_start, close_start)
    inner = strip_approval_wrapper_tags(raw_in, preserve_inline_backticks=True)
    if inner != raw_in:
        inner = inner.lstrip("\r\n")
    return inner if inner_approval_header_re_for_tag(expected_approval_tag).match(inner) else None

def _skip_html_at(
    trimmed: str,
    i: int,
    next_gt: int,
    has_auth_html: bool,
    tag_memo: list[Any],
    cdata_cursor: list[Any],
) -> tuple[int, int]:
    nxt = trimmed[i + 1:i + 2]
    if has_auth_html:
        if nxt == "!" and trimmed.startswith("--", i + 2):
            nxt_i = _find_html_comment_end(trimmed, i)
            return (-1 if nxt_i == -1 else nxt_i), next_gt
        if nxt in _AUTH_LT_SECOND_CHARS:
            nxt_i, next_gt = _skip_auth_html_block(trimmed, i, next_gt)
            if nxt_i != -2:
                return nxt_i, next_gt
    if nxt and (nxt.isalpha() or nxt in "/!?"):
        te, next_gt = _try_skip_inline_html_tag(trimmed, i, next_gt, tag_memo, cdata_cursor)
        if te != -1:
            return te + 1, next_gt
    return -2, next_gt

def _skip_inline_backticks_at(trimmed: str, i: int, n: int) -> int:
    j = i
    while j < n and trimmed[j] == "`":
        j += 1
    ticks = j - i
    if ticks == 1:
        cand = trimmed.find("`", j)
        if cand != -1 and (cand + 1 >= n or trimmed[cand + 1] != "`"):
            return cand + 1
        found = -1 if cand == -1 else _find_closing_backticks(trimmed, cand, 1)
    else:
        found = _find_closing_backticks(trimmed, j, ticks)
    return -1 if found == -1 else found + ticks

def scan_authoritative_fenced_approvals(
    text: str, *, expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> _FencedApprovalScan:
    tag = normalize_approval_tag(expected_approval_tag)
    trimmed = (text or "").rstrip()
    if not trimmed or ("`" not in trimmed and "~" not in trimmed) or tag.lower() not in trimmed.lower():
        return _FencedApprovalScan()
    n, i, next_gt = len(trimmed), 0, -2
    has_auth_html = _has_auth_html_marker(trimmed)
    has_html = _has_html_for_scan(trimmed, has_auth_html)
    bt_only = (not has_html) and (">" not in trimmed) and ("~" not in trimmed)
    lf_only = trimmed.isascii() and _ASCII_NON_LF_RE.search(trimmed) is None
    next_re = _NEXT_INTERESTING_RE if has_html else _NEXT_INTERESTING_NO_HTML_RE
    tag_memo: list[Any] = [-2, -2, set()]
    cdata_cursor: list[Any] = [-2]
    closed_inners: list[str] = []
    while i < n:
        if (i == 0 or trimmed[i - 1] in _LINE_BREAK_CHARS) and (trimmed[i] in ">`~" or trimmed[i].isspace()):
            line_end, next_start = _next_line_span(trimmed, i)
            line = trimmed[i:line_end]
            if line.lstrip().startswith(">"):
                i = _skip_blockquote_lines(trimmed, next_start)
                continue
            fm = _FENCE_LINE_RE.match(line)
            if fm:
                fence = fm.group(1)
                closed = _scan_closed_fence(trimmed, next_start, fence[0], len(fence), lf_only)
                if closed is None:
                    return _FencedApprovalScan(closed_inners=tuple(closed_inners))
                cs, ce, after_close = closed
                inner = _extract_fenced_approval_inner(
                    trimmed, line, next_start, cs, ce, expected_approval_tag=tag,
                )
                if inner is not None:
                    closed_inners.append(inner)
                if after_close >= n:
                    trailing = _TrailingFenceMatch(i, inner) if inner is not None else None
                    return _FencedApprovalScan(trailing=trailing, closed_inners=tuple(closed_inners))
                i = after_close
                continue
        if has_html and trimmed[i] == "<":
            nxt_i, next_gt = _skip_html_at(trimmed, i, next_gt, has_auth_html, tag_memo, cdata_cursor)
            if nxt_i == -1:
                return _FencedApprovalScan(closed_inners=tuple(closed_inners))
            if nxt_i != -2:
                i = nxt_i
                continue
        if trimmed[i] == "`":
            nxt_i = _skip_inline_backticks_at(trimmed, i, n)
            if nxt_i == -1:
                return _FencedApprovalScan(closed_inners=tuple(closed_inners))
            i = nxt_i
            continue
        if trimmed[i] in _LINE_BREAK_CHARS:
            i += 2 if trimmed[i] == "\r" and i + 1 < n and trimmed[i + 1] == "\n" else 1
            continue
        if bt_only:
            i = _next_interesting_bt_only(trimmed, i)
            continue
        sm = next_re.search(trimmed, i + 1)
        if sm is None:
            break
        i = sm.end() if sm.group(0)[0] in _LINE_BREAK_CHARS else sm.start()
    return _FencedApprovalScan(closed_inners=tuple(closed_inners))

def find_trailing_fenced_approval(
    text: str, *, expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> _TrailingFenceMatch | None:
    trimmed = (text or "").rstrip()
    if not trimmed or not _ends_with_closing_fence_line(trimmed):
        return None
    return scan_authoritative_fenced_approvals(trimmed, expected_approval_tag=expected_approval_tag).trailing

class _TrailingFencedApprovalMatcher:
    def search(self, text: str, *, expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG) -> _TrailingFenceMatch | None:
        return find_trailing_fenced_approval(text, expected_approval_tag=expected_approval_tag)

_TRAILING_FENCED_APPROVAL_RE = _TrailingFencedApprovalMatcher()

def block_targets_owner_sha(block_body: str, *, expected_owner: str, expected_sha: str) -> bool:
    owners, shas, bad_o, bad_s = [], [], False, False
    for line in (block_body or "").splitlines():
        om = _BLOCK_OWNER_KEY_RE.match(line)
        if om is not None:
            vm = _BLOCK_OWNER_VAL_RE.match(om.group(1).strip())
            owners.append(vm.group(1).upper()) if vm is not None else (bad_o := True)
            continue
        sm = _BLOCK_SHA_KEY_RE.match(line)
        if sm is not None:
            vm = _BLOCK_SHA_VAL_RE.match(sm.group(1).strip())
            shas.append(vm.group(1).lower()) if vm is not None else (bad_s := True)
    if not (owners or shas or bad_o or bad_s):
        return False
    return (bad_o or not owners or expected_owner.upper() in owners) and (bad_s or not shas or expected_sha.lower() in shas)

def filter_target_approval_matches(matches: Sequence[re.Match[str]], *, expected_owner: str, expected_sha: str) -> list[re.Match[str]]:
    return [m for m in matches if block_targets_owner_sha(m.group("body"), expected_owner=expected_owner, expected_sha=expected_sha)]

def _approval_match_kv_end(m: re.Match[str]) -> int:
    pos = end = m.start("body")
    for line in m.group("body").splitlines(keepends=True):
        s = line.strip()
        kv = KV_RE.match(s) if s else None
        if kv and kv.group(1).strip().lower() in _ALLOWED_APPROVAL_KEYS:
            end = pos + len(line)
        elif s and end > m.start("body"):
            break
        pos += len(line)
    return end

def _extract_eleven_questions_prefix(
    raw_text: str, *, tf_match: re.Match[str] | None, used_trailing_fence: bool,
    ignore_other_target_blocks: bool, expected_owner: str, expected_sha: str, mask_fn: Any = None,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> str:
    block_re = approval_block_re_for_tag(expected_approval_tag)
    _mask = mask_fn or mask_inline_backticks_preserving_offsets
    if used_trailing_fence and tf_match is not None:
        inner = tf_match.group("inner")
        all_in = list(block_re.finditer(inner))
        tgt_in = filter_target_approval_matches(all_in, expected_owner=expected_owner, expected_sha=expected_sha) if ignore_other_target_blocks else all_in
        in_start = tgt_in[-1].start() if tgt_in else 0
        prev_end = max((_approval_match_kv_end(m) for m in all_in if m.start() < in_start), default=None)
        if prev_end is not None:
            return inner[prev_end:in_start]
        pre_clean = strip_non_authoritative_block_markdown(raw_text[:tf_match.start()])
        pre_blocks = list(block_re.finditer(_mask(pre_clean)))
        return pre_clean[_approval_match_kv_end(pre_blocks[-1]):] if pre_blocks else pre_clean
    bc = strip_approval_wrapper_tags(strip_non_authoritative_block_markdown(raw_text), preserve_inline_backticks=True, mask_fn=_mask)
    all_m = list(block_re.finditer(_mask(bc)))
    bm = filter_target_approval_matches(all_m, expected_owner=expected_owner, expected_sha=expected_sha) if ignore_other_target_blocks else all_m
    bs = bm[-1].start() if bm else 0
    return bc[max((_approval_match_kv_end(m) for m in all_m if m.start() < bs), default=0):bs]

# --- HTML / Unicode Normalization & Backtick Unwrapping ---

_RE_IGNORECASE_FOLD = str.maketrans({"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"})
_EXTRA_INVISIBLE_CHARS = frozenset("\u115f\u1160\u2800\u3164\uffa0")
_ASCII_NON_LF_LB_RE = re.compile(r"[\r\x0b\x0c\x1c-\x1f]")
_HTML_CELL_TAGS = frozenset({"td", "th"})
_HTML_BLOCK_TAGS = frozenset({
    "br", "p", "div", "li", "h1", "h2", "h3", "h4", "h5", "h6", "tr", "table", "ul", "ol",
    "blockquote", "pre", "section", "article", "hr", "thead", "tbody", "tfoot", "dl", "dt", "dd",
    "header", "footer", "main", "nav", "aside", "figure", "figcaption",
})
_HTML_INLINE_TAGS = frozenset({
    "b", "strong", "em", "i", "u", "s", "strike", "del", "ins", "span", "font", "mark",
    "small", "big", "sub", "sup", "kbd", "samp", "var", "cite", "q", "abbr", "a", "wbr",
})
_KNOWN_HTML_TAGS = _HTML_INLINE_TAGS | _HTML_BLOCK_TAGS | _HTML_CELL_TAGS
_SAFE_HTML_INLINE_TAG_START_RE = re.compile(
    r"</?(b|strong|em|i|u|s|strike|del|ins|span|font|mark|small|big|sub|sup|kbd|samp|var|cite|q|abbr|a"
    r"|td|th|br|wbr|p|div|li|h[1-6]|tr|table|ul|ol|blockquote|pre|section|article"
    r"|hr|thead|tbody|tfoot|dl|dt|dd|header|footer|main|nav|aside|figure|figcaption)(?=[\s/>])", re.IGNORECASE,
)
_ANY_HTML_TAG_START_RE = re.compile(r"</?([a-zA-Z][a-zA-Z0-9._-]*(?::[a-zA-Z_][a-zA-Z0-9._-]*)?)(?=[\s/>])")
_HOMOGLYPH_TRANS = str.maketrans({
    "\u0410": "A", "\u0412": "B", "\u0421": "C", "\u0415": "E", "\u041d": "H", "\u0406": "I", "\u0408": "J",
    "\u041a": "K", "\u041c": "M", "\u041e": "O", "\u0420": "P", "\u0405": "S", "\u0422": "T", "\u0425": "X", "\u0423": "Y",
    "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u0455": "s", "\u0456": "i", "\u0458": "j",
    "\u043a": "k", "\u043c": "m", "\u043e": "o", "\u0440": "p", "\u051b": "q", "\u0442": "t", "\u0443": "y", "\u0445": "x",
    "\u051d": "w", "\u04bb": "h", "\u04cf": "l", "\u0404": "E", "\u0454": "e", "\u0407": "I", "\u0457": "i",
    "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03a1": "P", "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
    "\u017f": "s", "\u0130": "I", "\u0131": "i", "\u212a": "K",
    "\u0589": ":", "\u02d0": ":", "\u2236": ":", "\ufe55": ":", "\ua789": ":",
    "\u2010": "-", "\u2011": "-", "\u2012": "-", "\u2013": "-", "\u2014": "-", "\u2212": "-",
    "\u201c": '"', "\u201d": '"', "\u2018": "'", "\u2019": "'", "\u00ab": '"', "\u00bb": '"',
})
_FAST_PREFIX_RUN_RE = re.compile(r"(?:[ \t#>+~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7-]+|\[[ xX]\][ \t]*|[\(\（]\d+[\)\）][ \t]*|\d+[.)][ \t]+)+")
_FAST_Q_PREFIX_RUN_RE = re.compile(r"(?:Q\d{1,2}(?:[ \t]*[:：.)][ \t]*|[ \t]+))+", re.IGNORECASE)
_WRAPPED_LABEL_PREFIX_RE = re.compile(r"[\(\（\[【]([^\)\）\]】]{1,40})[\)\）\]】]([ \t]*[:：])")
_EMPHASIS_RUN_RE = re.compile(r"[_*~]+")
_BRACKET_PAIRS = (("(", ")"), ("（", "）"), ("[", "]"), ("【", "】"), ('"', '"'), ("'", "'"), ("“", "”"), ("‘", "’"))
_LEADING_BRACKETS = "(\uFF08[\u3010\"'“‘"
_TRAILING_BRACKETS = ")\uFF09]\u3011\"'”’"
_TAIL_SEP_RE = re.compile(r"[:：,，;；.。!！?？—–\n]")
_VERDICT_LABEL_RE = (
    r"(?:(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+)?"
    r"(?:verdict|decision|conclusion|outcome|recommendation)"
    r"|(?:overall|final|release|review|approval|my|owner|official|preliminary|current|gate)[ \t_-]+status"
    r"|owner[ \t]+[a-k]|最终裁决|最终结论|总体裁决|总体结论|整体裁决|整体结论|当前裁决|当前结论"
    r"|本人裁决|本人结论|审批裁决|审批结论|审批意见|审批决定|评审结论|(?:最终|总体|整体|当前|审批|评审|门禁)状态|裁决|结论"
)
_VERDICT_LABEL_OR_STATUS_RE = re.compile(rf"^(?:{_VERDICT_LABEL_RE}|status|状态)$", re.IGNORECASE)

def _has_unknown_html_tag(text: str) -> bool:
    return "<" in text and any(m.group(1).lower() not in _KNOWN_HTML_TAGS for m in _ANY_HTML_TAG_START_RE.finditer(text))

def _strip_html_tags_core(
    text: str, *, block_replacement: str = "\n", strip_unknown: bool = False,
    unknown_replacement: str = "", attr_conflict_fn: Callable[[str], bool] | None = None, check_unknown: bool = False,
) -> tuple[str, bool, bool]:
    tag_re = _ANY_HTML_TAG_START_RE if strip_unknown else _SAFE_HTML_INLINE_TAG_START_RE
    out: list[str] = []
    pos = last = 0
    next_gt = next_dq = next_sq = -2
    memo: list[Any] = [-2, -2, set(), -2, -2, -2]
    find, saw_block = text.find, False
    while (m := tag_re.search(text, pos)) is not None:
        m_end = m.end()
        if next_gt < m_end:
            next_gt = find(">", m_end)
            if next_gt == -1:
                break
        if next_dq != -1 and next_dq < m_end:
            next_dq = find('"', m_end)
        if next_sq != -1 and next_sq < m_end:
            next_sq = find("'", m_end)
        if (next_dq == -1 or next_dq >= next_gt) and (next_sq == -1 or next_sq >= next_gt):
            if memo[4] != -1 and memo[4] < m_end:
                memo[4] = find("\n", m_end)
            if memo[4] != -1 and memo[4] < next_gt:
                pos = memo[4] + 1
                continue
            if memo[3] != -1 and memo[3] < m_end:
                memo[3] = find("</", m_end)
            if memo[3] != -1 and memo[3] < next_gt:
                pos = m_end
                continue
            if memo[5] != -1 and memo[5] < m_end:
                memo[5] = find("<", m_end)
            if memo[5] != -1 and memo[5] < next_gt:
                pos = m_end
                continue
            tag_end = next_gt
        else:
            memo[0], memo[1] = next_dq, next_sq
            tag_end, next_gt = _find_html_tag_end(text, m_end, next_gt, memo=memo)
            next_dq, next_sq = memo[0], memo[1]
        if tag_end == -1:
            if next_gt == -1:
                break
            if memo[4] != -1 and memo[4] < m_end:
                memo[4] = find("\n", m_end)
            nl = memo[4] if memo[4] != -1 and memo[4] < next_gt else -1
            pos = nl + 1 if nl != -1 else m_end
            continue
        if attr_conflict_fn is not None and tag_end > m_end + 1 and attr_conflict_fn(text[m_end:tag_end]):
            pos = m_end
            continue
        out.append(text[last:m.start()])
        tag = m.group(1).lower()
        if tag in _HTML_BLOCK_TAGS:
            saw_block = True
            out.append(block_replacement)
        elif tag in _HTML_CELL_TAGS:
            out.append(" ")
        elif strip_unknown and tag not in _HTML_INLINE_TAGS and unknown_replacement:
            out.append(unknown_replacement)
        last = pos = tag_end + 1
    result = text if last == 0 else "".join((*out, text[last:]))
    return result, saw_block, (False if (strip_unknown or not check_unknown) else _has_unknown_html_tag(result))

def _strip_safe_html_inline_tags(
    text: str, *, block_replacement: str = "\n", strip_unknown: bool = False,
    unknown_replacement: str = "", attr_conflict_fn: Callable[[str], bool] | None = None,
) -> str:
    return _strip_html_tags_core(text, block_replacement=block_replacement, strip_unknown=strip_unknown, unknown_replacement=unknown_replacement, attr_conflict_fn=attr_conflict_fn)[0]

def _normalize_unicode_chars(text: str) -> str:
    if text.isascii():
        return text
    return "".join(ch for ch in unicodedata.normalize("NFKD", text) if ch not in _EXTRA_INVISIBLE_CHARS and unicodedata.category(ch) not in ("Mn", "Me", "Mc", "Cf")).translate(_HOMOGLYPH_TRANS)

def _normalize_pre_html(text: str) -> str:
    if "&" in text:
        text = html.unescape(text)
    if text.isascii():
        return _LINE_BREAK_RE.sub("\n", text) if _ASCII_NON_LF_LB_RE.search(text) is not None else text
    return _normalize_unicode_chars(_LINE_BREAK_RE.sub("\n", text))

def _iter_html_normalized_variants(text: str, *, include_spaced_unknown: bool = False, attr_conflict_fn: Callable[[str], bool] | None = None):
    norm_pre = _normalize_pre_html(text)
    if "<" not in norm_pre:
        yield norm_pre
        return
    norm, saw_block, saw_unknown = _strip_html_tags_core(norm_pre, attr_conflict_fn=attr_conflict_fn, check_unknown=True)
    yield norm
    if saw_block or saw_unknown:
        ni = _strip_safe_html_inline_tags(norm_pre, block_replacement=" ", strip_unknown=True, attr_conflict_fn=attr_conflict_fn)
        if ni != norm:
            yield ni
        if include_spaced_unknown and saw_unknown:
            ns = _strip_safe_html_inline_tags(norm_pre, block_replacement=" ", strip_unknown=True, unknown_replacement=" ", attr_conflict_fn=attr_conflict_fn)
            if ns != ni and ns != norm:
                yield ns

def _strip_markdown_emphasis(text: str) -> str:
    if "*" not in text and "_" not in text and "~" not in text:
        return text

    def _repl(m: re.Match[str]) -> str:
        tok = m.group(0)
        if "*" not in tok and "~" not in tok:
            s, e = m.span()
            if s > 0 and e < len(text) and text[s - 1].isascii() and text[s - 1].isalnum() and text[e].isascii() and text[e].isalnum():
                return tok
        return ""

    return _EMPHASIS_RUN_RE.sub(_repl, text)

def _strip_outer_brackets(text: str) -> str:
    s = text.strip(" \t")
    if not s or (s[0] not in _LEADING_BRACKETS and s[-1] not in _TRAILING_BRACKETS):
        return s
    unwraps = 0
    while s:
        prev, lo, hi = s, 0, len(s)
        while hi - lo >= 2 and (s[lo], s[hi - 1]) in _BRACKET_PAIRS:
            lo += 1
            hi -= 1
            while lo < hi and s[lo] in " \t":
                lo += 1
            while lo < hi and s[hi - 1] in " \t":
                hi -= 1
        if lo > 0 or hi < len(s):
            s = s[lo:hi]
            continue
        if unwraps < 4 and (mw := _WRAPPED_LABEL_PREFIX_RE.match(s)) is not None:
            unwraps += 1
            s = f"{mw.group(1)}{mw.group(2)}{s[mw.end():]}".strip(" \t")
            continue
        if s == prev:
            break
    return s

def _strip_outside_line_prefix_with_meta(line: str, *, strip_emphasis: bool = True) -> tuple[str, bool]:
    s = _strip_markdown_emphasis(line) if strip_emphasis else line
    pos, end = 0, len(s)
    while pos < end and s[pos] in " \t":
        pos += 1
    while end > pos and s[end - 1] in " \t":
        end -= 1
    has_q, unwraps = False, 0
    while pos < end:
        pp, pe = pos, end
        if (mf := _FAST_PREFIX_RUN_RE.match(s, pos, end)) is not None:
            pos = mf.end()
        if pos >= end:
            break
        if (mq := _FAST_Q_PREFIX_RUN_RE.match(s, pos, end)) is not None:
            has_q, pos = True, mq.end()
            continue
        while end - pos >= 2 and (s[pos], s[end - 1]) in _BRACKET_PAIRS:
            pos += 1
            end -= 1
            while pos < end and s[pos] in " \t":
                pos += 1
            while end > pos and s[end - 1] in " \t":
                end -= 1
        if pos != pp or end != pe:
            continue
        if unwraps < 4 and s[pos] in _LEADING_BRACKETS and (mw := _WRAPPED_LABEL_PREFIX_RE.match(s, pos, end)) is not None:
            unwraps += 1
            s = f"{mw.group(1)}{mw.group(2)}{s[mw.end():end]}".strip(" \t")
            pos, end = 0, len(s)
            continue
        break
    while pos < end and s[pos] in " \t":
        pos += 1
    while end > pos and s[end - 1] in " \t":
        end -= 1
    return s[pos:end], has_q

def _normalize_clause(seg: str) -> str:
    s = _strip_outer_brackets(seg.lstrip(" \t#>-+"))
    if s and s[0] in _LEADING_BRACKETS:
        s = s.lstrip(_LEADING_BRACKETS + " \t")
    if s and s[-1] in _TRAILING_BRACKETS:
        s = s.rstrip(_TRAILING_BRACKETS + " \t")
    return _strip_outer_brackets(s)

def _preceded_by_verdict_label_colon(out: list[str]) -> bool:
    chunks, rem = [], 96
    for part in reversed(out):
        if not part:
            continue
        if len(part) >= rem:
            chunks.append(part[-rem:])
            break
        chunks.append(part)
        rem -= len(part)
    tail = "".join(reversed(chunks)).rstrip(" \t\"'“‘(\uFF08[\u3010")
    if not tail or tail[-1] not in (":", "："):
        return False
    parts = _TAIL_SEP_RE.split(tail[:-1])
    label, _ = _strip_outside_line_prefix_with_meta(parts[-1] if parts else tail[:-1], strip_emphasis=True)
    label = _normalize_clause(label)
    return bool(label and _VERDICT_LABEL_OR_STATUS_RE.match(label) is not None)

def _unwrap_non_colon_backtick_spans(line: str) -> str:
    n, runs, i = len(line), [], 0
    while i < n:
        if line[i] == "`":
            j = i + 1
            while j < n and line[j] == "`":
                j += 1
            runs.append((i, j - i))
            i = j
        else:
            i += 1
    if not runs:
        return line
    by_len: dict[int, list[int]] = {}
    for idx, (_, ln) in enumerate(runs):
        by_len.setdefault(ln, []).append(idx)
    cursors = {ln: 0 for ln in by_len}
    out: list[str] = []
    pos = r_idx = 0
    while r_idx < len(runs):
        st, ln = runs[r_idx]
        if st < pos:
            r_idx += 1
            continue
        out.append(line[pos:st])
        idxs, cur = by_len[ln], cursors[ln]
        while cur < len(idxs) and idxs[cur] <= r_idx:
            cur += 1
        cursors[ln] = cur
        if cur < len(idxs):
            c_idx = idxs[cur]
            c_st, c_ln = runs[c_idx]
            inner, after = line[st + ln:c_st], c_st + c_ln
            si = inner.strip()
            mid = (st > 0 and line[st - 1].isalnum()) or (after < n and line[after].isalnum())
            if not mid and len(si) >= 3 and (":" in si[1:-1] or "：" in si[1:-1]) and not _preceded_by_verdict_label_colon(out):
                out.append(" ")
            else:
                out.append(inner.replace("`", ""))
            pos, r_idx = after, c_idx + 1
        else:
            pos, r_idx = st + ln, r_idx + 1
    if pos < n:
        out.append(line[pos:])
    return "".join(out)

# --- Outside-Body & Summary Rejection Conflict Scanner ---

_HWS = r"[^\S\r\n\x0b\x0c\x1c-\x1f\x85\u2028\u2029]"
_CONFLICT_TOKENS_PAT = r"(?:REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO_NOT_MERGE|NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?)"
_OWNER_VERDICT_LINE_PAT = (
    rf"^(?>{_HWS}|[#>*_+\-`~\u2022\u25e6\u25aa\u25ab\u25cf\u25cb\u2023\u2043\u25b8\u25b9\u25c6\u25c7])*"
    rf"(?:\d+[.)](?>{_HWS}|[*_`~])*)?(?:\[[ xX]\](?>{_HWS}|[*_`~])*)?"
    rf"(?:final(?>{_HWS}|[_\-*`~])+verdict|verdict|decision|status|conclusion|outcome|recommendation|最终裁决|裁决|结论)"
    rf"(?>{_HWS}|[*_`~])*[:：](?>{_HWS}|[*_`~])*{_CONFLICT_TOKENS_PAT}\b"
)
_UNANCHORED_VERDICT_CONFLICT_RE = re.compile(
    rf"(?:final(?>{_HWS}|[_\-*`~])+verdict|verdict|decision|status|conclusion|outcome|recommendation|最终裁决|裁决|结论)"
    rf"(?>{_HWS}|[*_`~])*[:：](?>{_HWS}|[*_`~])*{_CONFLICT_TOKENS_PAT}\b", re.IGNORECASE,
)
_OWNER_JSON_CONFLICT_PAT = (
    rf"""(?:["'](?:final[\s_-]*verdict|verdict|decision|status|conclusion|outcome|result|recommendation)["']\s*:\s*["']{_CONFLICT_TOKENS_PAT}["']"""
    r"""|["'](?:approved|lgtm|merge|passed)["']\s*:\s*(?:false\b|["']false["'])"""
    r"""|["'](?:blocked|rejected)["']\s*:\s*(?:true\b|["']true["']))"""
)
_UNCLOSED_TAG_JSON_CONFLICT_RE = re.compile(
    rf"""["'](?:final[\s_-]*verdict|verdict|decision|status|conclusion|outcome|result|recommendation)["']\s*:\s*["']?{_CONFLICT_TOKENS_PAT}\b"""
    r"""|["'](?:approved|lgtm|merge|passed)["']\s*:\s*["']?false\b"""
    r"""|["'](?:blocked|rejected)["']\s*:\s*["']?true\b""",
    re.IGNORECASE,
)
_OWNER_VERDICT_LINE_CONFLICT_RE = re.compile(_OWNER_VERDICT_LINE_PAT, re.IGNORECASE | re.MULTILINE)
_OWNER_JSON_CONFLICT_RE = re.compile(_OWNER_JSON_CONFLICT_PAT, re.IGNORECASE)
_OWNER_PHRASE_HINT_RE = re.compile(
    r"(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve"
    r"|accept_with_changes|changes[ \t\n_-]+requested|request(?:ing|ed|s)?[ \t\n_-]+changes|do[ \t\n_-]+not[ \t\n_-]+merge"
    r"|不\s*予\s*批\s*准|不\s*能\s*批\s*准|不\s*予\s*通\s*过|无\s*法\s*批\s*准|无\s*法\s*通\s*过|无\s*法\s*合\s*入"
    r"|拒\s*绝\s*合\s*入|拒\s*绝\s*批\s*准|驳\s*回\s*发\s*布|驳[ \t]+回)", re.IGNORECASE,
)
_OWNER_BODY_CONFLICT_RAW_RE = re.compile(
    rf"(?:{_OWNER_VERDICT_LINE_PAT}|{_OWNER_JSON_CONFLICT_PAT}"
    r"|\b(?:cannot\s+approve|do\s+not\s+approve|don't\s+approve|not\s+approved|unable\s+to\s+approve|accept_with_changes|changes_requested|request_changes|do_not_merge)\b"
    r"|不\s*予\s*批\s*准|不\s*能\s*批\s*准|不\s*予\s*通\s*过|无\s*法\s*批\s*准|无\s*法\s*通\s*过|无\s*法\s*合\s*入"
    r"|拒\s*绝\s*合\s*入|拒\s*绝\s*批\s*准|驳\s*回\s*发\s*布|驳[ \t]+回)", re.IGNORECASE | re.MULTILINE,
)
_VERDICT_LINE_KEYWORDS_LOWER = ("reject", "accept_with_changes", "changes_requested", "request_changes", "do_not_merge", "nack", "hold", "block", "fail", "deny", "denied", "veto", "decline", "abort", "false")
_PHRASE_HINT_KEYWORDS_LOWER = ("approve", "changes", "do_not_merge", "merge", "批", "通", "合", "驳", "拒")
_EMPHASIS_CHARS_RE = re.compile(r"[_*~]")
_JSON_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_CONFLICT_PREFILTER_KEYWORDS_LOWER = ("reject", "changes", "do_not_merge", "merge", "nack", "hold", "block", "fail", "deny", "denied", "declin", "abort", "approv", "veto", "批", "通", "合", "驳", "拒", "暂")
_MULTILINE_HINT_KEYWORDS_LOWER = (":", "：", "approv", "changes", "merge", "批", "通", "合", "驳", "拒", "暂")
_REJECT_VERDICT_TOKENS_RE = r"REJECT(?:ED)?|ACCEPT_WITH_CHANGES|CHANGES_REQUESTED|REQUEST_CHANGES|DO_NOT_MERGE"
_REJECT_STATUS_EXTENDED_TOKENS_RE = rf"{_REJECT_VERDICT_TOKENS_RE}|NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?"
_EN_MODAL_AUX_RE = r"(?:do|did|does|will|shall|can|would|should|could|must)"
_EN_MODAL_CONTR_RE = r"(?:don|didn|doesn|won|shan|wouldn|shouldn|couldn|mustn)['’]t"
_EN_DENY_APPROVAL_PHRASES_RE = rf"(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}|unable[ \t]+to)[ \t]+approve|not[ \t]+approved"
_HTML_ATTR_DENY_PHRASE_RE = re.compile(
    rf"(?:\b(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t\n]+not|{_EN_MODAL_CONTR_RE}|unable[ \t\n]+to)[ \t\n]+approve\b|不[ \t\n]*[予能]?[ \t\n]*批[ \t\n]*准)",
    re.IGNORECASE,
)
_ZH_HARD_REJECT_TOKENS_RE = r"不[ \t]*予[ \t]*批[ \t]*准|不[ \t]*能[ \t]*批[ \t]*准|不[ \t]*予[ \t]*通[ \t]*过|无[ \t]*法[ \t]*批[ \t]*准|无[ \t]*法[ \t]*通[ \t]*过|无[ \t]*法[ \t]*合[ \t]*入|拒[ \t]*绝[ \t]*合[ \t]*入|拒[ \t]*绝[ \t]*批[ \t]*准|驳[ \t]*回[ \t]*发[ \t]*布"
_ZH_SOFT_DENY_TOKENS_RE = r"暂[ \t]*不[ \t]*(?:批[ \t]*准|通[ \t]*过|同[ \t]*意|放[ \t]*行|合[ \t]*入)|不[ \t]*(?:批[ \t]*准|通[ \t]*过)"
_ZH_EXPLICIT_REJECT_TOKENS_RE = rf"{_ZH_HARD_REJECT_TOKENS_RE}|{_ZH_SOFT_DENY_TOKENS_RE}|驳[ \t]*回"
_ZH_LABEL_REJECT_TOKENS_RE = rf"{_ZH_EXPLICIT_REJECT_TOKENS_RE}|拒绝"
_ZH_ADVERB_NO_LEAD_WS_RE = r"(?:(?:目前|当前|暂时|明确|正式|坚决|决定|特此|无法|暂|仍|依然|实在)[ \t]*){0,2}"
_ZH_LINE_LEAD_IN_RE = rf"(?:(?:(?:本轮|本次|此次)(?:审查|复核|核查|评估|检查)?|(?:经过|经|通过)?(?:全面|仔细|详细)?(?:审查|复核|核查|评估|检查))后?[ \t]*)?(?:(?:本人|我们|我)(?:认为|觉得|决定|表示|确认)?[ \t]*)?(?:(?:因此|所以|故|因而|综上)[ \t]*)?{_ZH_ADVERB_NO_LEAD_WS_RE}"
_NON_COLON_CLAUSE_SPLIT_RE = re.compile(r"[,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t])")
_NON_COLON_CLAUSE_CAP_RE = re.compile(r"([,，;；.。!！?？—–]|(?<=[ \t])-(?=[ \t]))")
_COMMA_SEP_RE = re.compile(r"^[,，]$")
_COLON_SPLIT_RE = re.compile(r"[:：]")
_QUOTE_OR_BRACKET_OPEN_RE = r"[\"'“‘(\（\[【]?[ \t]*"
_LABEL_REJECT_VALUE_RE = rf"(?:(?:{_REJECT_STATUS_EXTENDED_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_LABEL_REJECT_TOKENS_RE}))"
_BARE_STATUS_REJECT_VALUE_RE = rf"(?:(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b|(?:NACK|HOLD|BLOCK(?:ED)?|FAIL(?:ED)?|DENY|DENIED|VETO(?:ED)?|DECLINED?|ABORT(?:ED)?)\b(?=[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】(\（\[【\"'”’]))|{_ZH_ADVERB_NO_LEAD_WS_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}))"
_LINE_LABEL_REJECT_RE = re.compile(rf"^(?:{_VERDICT_LABEL_RE})[ \t]*[:：][ \t]*{_QUOTE_OR_BRACKET_OPEN_RE}{_LABEL_REJECT_VALUE_RE}", re.IGNORECASE)
_LINE_BARE_STATUS_REJECT_RE = re.compile(rf"^(?:status|状态)[ \t]*[:：][ \t]*{_QUOTE_OR_BRACKET_OPEN_RE}{_BARE_STATUS_REJECT_VALUE_RE}", re.IGNORECASE)
_EN_EXPLICIT_REJECT_TAIL_RE = r"(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])|[ \t]+(?:(?:(?:on|of)[ \t]+)?(?:(?:(?:this|the)[ \t]+)?(?:pr\b|pull[ \t]+request\b|release\b|change\b|patch\b|commit\b|merge\b)|(?:these|those)[ \t]+(?:prs\b|pull[ \t]+requests\b|releases\b|changes\b|patches\b|commits\b|merges\b)|it\b|#\d+\b)|without\b|as[- \t]+is\b|now\b|yet\b|due[ \t]+to\b|because\b|for[ \t]+(?:this|the|these|those|now)\b))"
_ZH_EXPLICIT_REJECT_TAIL_RE = r"(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])|[ \t]*(?:(?:此|该|本|此次|本次|当前)[ \t]*(?:pr(?:[ \t]*#?\d+)?\b|pull[ \t]+request(?:[ \t]*#?\d+)?\b|发布|变更|合入|版本)?)|[ \t]+(?:pr(?:[ \t]*#?\d+)?\b|pull[ \t]+request(?:[ \t]*#?\d+)?\b|#\d+\b))"
_EN_FP_ADVERB_RE = r"(?:(?:still|currently|hereby|formally|explicitly|unfortunately|regretfully)[ \t]+)?"
_EN_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(
    rf"\b(?:I|We)(?:[ \t]+{_EN_FP_ADVERB_RE}(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}"
    r"|refuse[ \t]+to|decline[ \t]+to|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?unable[ \t]+to)[ \t]+(?:explicitly[ \t]+)?approve"
    r"|(?:am|are)[ \t]+(?:(?:still|currently)[ \t]+)?not[ \t]+approving|(?:(?:will|must|hereby|formally|explicitly)[ \t]+)?(?:reject|veto|block|request[ \t]+changes)"
    r"|(?:am|are)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?(?:rejecting|vetoing|blocking|requesting[ \t]+changes))"
    r"|['’](?:m|re)[ \t]+(?:(?:still|currently|hereby|formally|explicitly)[ \t]+)?(?:unable[ \t]+to[ \t]+(?:explicitly[ \t]+)?approve|not[ \t]+approving|rejecting|vetoing|blocking|requesting[ \t]+changes))\b",
    re.IGNORECASE,
)
_EN_META_EXEMPT_WE_SYSTEM_VERB_RE = re.compile(r"^we(?:[ \t]+(?:(?:still|currently|hereby|formally|explicitly|unfortunately|regretfully)[ \t]+)?(?:(?:will|must)[ \t]+)?(?:reject|block)|(?:[ \t]+are|['’]re)[ \t]+(?:(?:still|currently)[ \t]+)?(?:rejecting|blocking))$", re.IGNORECASE)
_EN_META_EXEMPT_WE_STALE_APPROVE_RE = re.compile(r"^we[ \t]+cannot[ \t]+approve$", re.IGNORECASE)
_EN_META_SAFE_STALE_SHA_RE = re.compile(r"[ \t]+stale[ \t]+(?:head[ \t]+)?shas?\b", re.IGNORECASE)
_EN_META_SAFE_TECH_OBJECT_RE = re.compile(r"[ \t]+(?:stale[ \t]+(?:head[ \t]+)?shas?\b|(?:invalid|malformed|bad|unauthenticated|unsigned|corrupt(?:ed)?)[ \t]+(?:inputs?|payloads?|requests?|tokens?|signatures?|artifacts?|shas?|headers?|fields?|blocks?)\b)", re.IGNORECASE)
_EN_META_REPORTING_VERB_RE = re.compile(r"(?:^|\b)(?:checked|verified|confirmed|noted|observed|ensured|documented|tested|audited|recorded|reported|described|explained|stated|showed|demonstrated|proves?|shows?|verifies|confirms)\b", re.IGNORECASE)
_EN_META_THAT_COND_RE = re.compile(r"\bthat[ \t]+(?:if|when|whenever)\b", re.IGNORECASE)
_EN_META_LABEL_LEAD_RE = re.compile(r"^(?:checked|verified|confirmed|noted|observed|ensured|documented|tested|audited|recorded|reported|described|explained|stated)\b", re.IGNORECASE)
_EN_COORDINATE_CONJ_RE = re.compile(r"\b(?:and|but|so|yet|however|therefore|nonetheless|nevertheless)\b|[()（）/、]", re.IGNORECASE)
_EN_FIRST_PERSON_COND_SUFFIX_RE = re.compile(r"\b(?:if|when|whenever|whether|suppose|assuming)$", re.IGNORECASE)
_EN_EVEN_CONCESSIVE_SUFFIX_RE = re.compile(r"\beven[ \t]+(?:if|when|whenever|whether|suppose|assuming)$", re.IGNORECASE)
_EN_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(r"\b(?:for[ \t]+example|hypothetical|simulated)\b", re.IGNORECASE)
_EN_PRECEDING_CONDITIONAL_RE = re.compile(r"^(?:(?:(?:checked|verified|confirmed|noted|observed|ensured|assuming)[ \t]+)?(?:that[ \t]+)?)(?:if|when|whenever)\b", re.IGNORECASE)
_EN_MULTILINE_DENY_CORE_RE = rf"(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t\n]+not|{_EN_MODAL_CONTR_RE}|unable[ \t\n]+to)[ \t]*\n[ \t]*approve|{_EN_MODAL_AUX_RE}[ \t]*\n[ \t]*not[ \t\n]+approve|unable[ \t]*\n[ \t]*to[ \t\n]+approve|not[ \t]*\n[ \t]*approved|changes[ \t]*\n[ \t]*requested|request[ \t]*\n[ \t]*changes|do[ \t\n]+not[ \t]*\n[ \t]*merge|do[ \t]*\n[ \t]*not[ \t\n]+merge)"
_MULTILINE_VERDICT_LABEL_CORE_RE = rf"(?:\b(?:final[ \t_\-*`~]+verdict|verdict|decision|status|conclusion|outcome|recommendation)|最终裁决|裁决|结论)[ \t]*[:：][ \t]*\n[ \t]*{_CONFLICT_TOKENS_PAT}\b"
_MULTILINE_DENY_PHRASE_RE = re.compile(
    rf"(?:^[ \t#>*+\-]*(?:(?:i|we|owner[ \t]+[a-k])[ \t]+)?(?:{_EN_MULTILINE_DENY_CORE_RE}|no[ \t]*\n[ \t]*approve)\b{_EN_EXPLICIT_REJECT_TAIL_RE}"
    rf"|^[ \t#>*+\-]*(?:\d+[.)][ \t]*)?(?:\[[ xX]\][ \t]*)?{_MULTILINE_VERDICT_LABEL_CORE_RE}"
    rf"|^[ \t#>*+\-]*(?:(?:owner[ \t]+[a-k]|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}|{_ZH_LINE_LEAD_IN_RE})不(?=[ \t]*\n|[ \t]*[批通][ \t]*\n)[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|^[ \t#>*+\-]*(?:(?:owner[ \t]+[a-k]|本[ \t]*owner)[ \t]*|{_ZH_LINE_LEAD_IN_RE})暂(?=[ \t]*\n|[ \t]*不[ \t]*\n|[ \t]*不[ \t]*[批通同放合][ \t]*\n)[ \t\n]*不[ \t\n]*(?:批[ \t\n]*准|通[ \t\n]*过|同[ \t\n]*意|放[ \t\n]*行|合[ \t\n]*入){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|不(?=[ \t]*\n|[ \t]*[予能][ \t]*\n|[ \t]*[予能][ \t]*[批通][ \t]*\n)(?:[ \t\n]*予[ \t\n]*批[ \t\n]*准|[ \t\n]*能[ \t\n]*批[ \t\n]*准|[ \t\n]*予[ \t\n]*通[ \t\n]*过)"
    rf"|无(?=[ \t]*\n|[ \t]*法[ \t]*\n|[ \t]*法[ \t]*[批通合][ \t]*\n)[ \t\n]*法(?:[ \t\n]*批[ \t\n]*准|[ \t\n]*通[ \t\n]*过|[ \t\n]*合[ \t\n]*入)"
    rf"|拒(?=[ \t]*\n|[ \t]*绝[ \t]*\n|[ \t]*绝[ \t]*[合批][ \t]*\n)[ \t\n]*绝(?:[ \t\n]*合[ \t\n]*入|[ \t\n]*批[ \t\n]*准)"
    rf"|驳(?=[ \t]*\n|[ \t]*回[ \t]*\n|[ \t]*回[ \t]*发[ \t]*\n)[ \t\n]*回(?:[ \t\n]*发[ \t\n]*布)?)",
    re.IGNORECASE | re.MULTILINE,
)
_HTML_ATTR_MULTILINE_CONFLICT_RE = re.compile(
    rf"(?:{_MULTILINE_VERDICT_LABEL_CORE_RE}|\b{_EN_MULTILINE_DENY_CORE_RE}\b|不(?=[ \t]*\n|[ \t]*[予能批][ \t]*\n|[ \t]*[予能][ \t]*[批通][ \t]*\n)(?:[ \t\n]*[予能]?[ \t\n]*批[ \t\n]*准|[ \t\n]*予[ \t\n]*通[ \t\n]*过))",
    re.IGNORECASE,
)
_EN_SUBJECT_REJECT_RE = re.compile(r"^(?:(?:(?:this|the)[ \t]+)?(?:(?:pr|pull[ \t]+request)(?:[ \t]*#?\d+)?|release|change|patch|commit))\b[ \t]+(?:is[ \t]+(?:not[ \t]+approved|rejected|blocked)|(?:cannot|can['’]t|(?:must|should|will|shall|can|would|could)[ \t]+not|(?:mustn|shouldn|won|shan|wouldn|couldn)['’]t)[ \t]+be[ \t]+approved)\b", re.IGNORECASE)
_EN_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:when|if|without|whenever|automatically(?:[ \t]+(?:on|when|if))?|verified[ \t]+in)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_REJECT_SEARCH_RE = re.compile(rf"(?:(?<!自)(?:本人|我们|我)|本[ \t]*owner)[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}|拒绝[ \t]*(?:(?:此|该|本|此次|本次|当前)|pr\b|pull[ \t]+request\b|发布))", re.IGNORECASE)
_ZH_COORDINATE_CONJ_RE = re.compile(r"但是|但|不过|然而|因此|所以|故|[()（）/、]|\b(?:however|therefore|nonetheless|nevertheless)\b", re.IGNORECASE)
_ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE = re.compile(r"如果|倘若|假设|假如|例如|比如|举例|模拟")
_ZH_SUBJECT_REJECT_RE = re.compile(
    rf"^(?:(?:此|该|本|此次|本次|当前)[ \t]*(?:pr(?:[ \t]*#?\d+)?|pull[ \t]+request(?:[ \t]*#?\d+)?|变更|提交|发布|拉取请求|版本|合入)|(?:此次|本次)|pr[ \t]*#?\d+|pull[ \t]+request[ \t]*#?\d+)"
    rf"[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:不予批准|不能批准|不予通过|不能通过|无法批准|无法通过|无法合入|{_ZH_SOFT_DENY_TOKENS_RE}|未被批准|未获批准|拒绝合入|拒绝批准|驳回发布|被拒绝|被驳回|(?:拒绝|驳回)(?:[ \t]*(?:$|[.!?;,。！？；，:：—–-]|[\)\）\]】])))",
    re.IGNORECASE,
)
_ZH_SUBJECT_CONDITIONAL_GUARD_RE = re.compile(r"^[ \t]*(?:的条件|的场景|的情况|的规则|的机制|时|触发|机制|规则)")
_OWNER_SUBJECT_REJECT_RE = re.compile(
    rf"^owner[ \t]+[a-k]\b(?:[ \t]*{_ZH_ADVERB_NO_LEAD_WS_RE}(?:无法批准|无法通过|无法合入|{_ZH_EXPLICIT_REJECT_TOKENS_RE}){_ZH_EXPLICIT_REJECT_TAIL_RE}"
    rf"|[ \t]+(?:(?:cannot|can['’]t|{_EN_MODAL_AUX_RE}[ \t]+not|{_EN_MODAL_CONTR_RE}|refuses?[ \t]+to|declines?[ \t]+to|is[ \t]+unable[ \t]+to)[ \t]+approve|(?:rejects?|requests?[ \t]+changes))\b{_EN_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)
_LINE_EXPLICIT_REJECT_RE = re.compile(
    rf"^(?:(?:{_REJECT_VERDICT_TOKENS_RE}|{_EN_DENY_APPROVAL_PHRASES_RE})\b{_EN_EXPLICIT_REJECT_TAIL_RE}|{_ZH_LINE_LEAD_IN_RE}(?:{_ZH_EXPLICIT_REJECT_TOKENS_RE}){_ZH_EXPLICIT_REJECT_TAIL_RE})",
    re.IGNORECASE,
)

def _fold_lower(text: str) -> str:
    return text.lower() if text.isascii() else text.translate(_RE_IGNORECASE_FOLD).lower()

def _decode_json_unicode_escapes(text: str) -> str:
    if "\\u" not in text:
        return text
    return _normalize_unicode_chars(_JSON_UNICODE_ESCAPE_RE.sub(lambda m: m.group(0) if 0xD800 <= int(m.group(1), 16) <= 0xDFFF else chr(int(m.group(1), 16)), text))

def _has_conflict_prefilter_hit(text: str) -> bool:
    return bool(text) and any(k in _fold_lower(text) for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER)

def _has_multiline_conflict_hint(text: str) -> bool:
    return bool(text) and any(k in _fold_lower(text) for k in _MULTILINE_HINT_KEYWORDS_LOWER)

class _OwnerBodyConflictMatcher:
    def search(self, text: str) -> re.Match[str] | None:
        if not text:
            return None
        low = _fold_lower(text)
        if (":" in text or "：" in text) and any(k in low for k in _VERDICT_LINE_KEYWORDS_LOWER):
            if (m := _OWNER_VERDICT_LINE_CONFLICT_RE.search(text)) is not None:
                return m
            if (m := _OWNER_JSON_CONFLICT_RE.search(text)) is not None:
                return m
        if not any(k in low for k in _PHRASE_HINT_KEYWORDS_LOWER) or _OWNER_PHRASE_HINT_RE.search(text) is None:
            return None
        return _OWNER_BODY_CONFLICT_RAW_RE.search(text)

_OWNER_BODY_CONFLICT_RE = _OwnerBodyConflictMatcher()

def _html_attr_span_has_conflict(span: str) -> bool:
    if ":" in span or "：" in span:
        dec = _decode_json_unicode_escapes(span) if "\\u" in span else span
        if _UNANCHORED_VERDICT_CONFLICT_RE.search(dec) is not None or _UNCLOSED_TAG_JSON_CONFLICT_RE.search(dec) is not None:
            return True
    return _OWNER_PHRASE_HINT_RE.search(span) is not None or _HTML_ATTR_DENY_PHRASE_RE.search(span) is not None

def _has_unclosed_html_tag_conflict(norm: str, *, line_only: bool) -> bool:
    scan = _decode_json_unicode_escapes(norm) if "\\u" in norm else norm
    low = _fold_lower(scan)
    cv = (":" in scan or "：" in scan) and any(k in low for k in _VERDICT_LINE_KEYWORDS_LOWER)
    cp = not line_only and any(k in low for k in _PHRASE_HINT_KEYWORDS_LOWER)
    if not cv and not cp:
        return False
    for line in scan.splitlines():
        if "<" in line and (m := _ANY_HTML_TAG_START_RE.search(line)) is not None:
            if (cv and (_UNANCHORED_VERDICT_CONFLICT_RE.search(line, m.end()) is not None or _UNCLOSED_TAG_JSON_CONFLICT_RE.search(line, m.end()) is not None)) or (
                cp and (_OWNER_PHRASE_HINT_RE.search(line, m.end()) is not None or _HTML_ATTR_DENY_PHRASE_RE.search(line, m.end()) is not None)
            ):
                return True
    return False

def _need_html_attr_check(text: str) -> bool:
    if "<" not in text:
        return False
    low = _fold_lower(text)
    return any(k in low for k in _CONFLICT_PREFILTER_KEYWORDS_LOWER) or "false" in low or "true" in low or "\\u" in text or "&" in text or not text.isascii()

def _has_owner_body_conflict(text: str, *, line_only: bool = False) -> bool:
    if not text:
        return False
    norm = next(_iter_html_normalized_variants(text, attr_conflict_fn=_html_attr_span_has_conflict if _need_html_attr_check(text) else None))
    if (_OWNER_VERDICT_LINE_CONFLICT_RE if line_only else _OWNER_BODY_CONFLICT_RE).search(norm):
        return True
    if not line_only and "\\u" in norm and (":" in norm or "：" in norm) and _OWNER_JSON_CONFLICT_RE.search(_decode_json_unicode_escapes(norm)) is not None:
        return True
    return "<" in norm and _has_unclosed_html_tag_conflict(norm, line_only=line_only)

def _summary_has_body_conflict(summary: str) -> bool:
    if _has_outside_backtick_verdict_line_conflict(summary):
        return True
    stripped = strip_code_for_conflict_scan(summary, strip_block_markdown=False)
    if _has_owner_body_conflict(stripped) or has_outside_body_rejection_conflict(stripped):
        return True
    if any(not ch.isspace() and not unicodedata.category(ch).startswith(("P", "S")) for ch in stripped):
        return False
    unwrapped = summary.replace("`", "")
    return _has_owner_body_conflict(unwrapped) or has_outside_body_rejection_conflict(unwrapped)

def _has_html_attr_multiline_conflict(text: str) -> bool:
    if "<" not in text or "=" not in text or "\n" not in text:
        return False
    n, pos = len(text), 0
    while pos < n and (m := _ANY_HTML_TAG_START_RE.search(text, pos)) is not None:
        i = m.end()
        while i < n:
            ch = text[i]
            if ch == ">":
                i += 1
                break
            if ch == "<":
                break
            if ch == "=":
                i += 1
                while i < n and text[i] in " \t\n":
                    i += 1
                if i < n and text[i] in ('"', "'"):
                    q, vs = text[i], i + 1
                    cq = text.find(q, vs)
                    val = text[vs:(n if cq == -1 else cq)]
                    if "\n" in val and _HTML_ATTR_MULTILINE_CONFLICT_RE.search(val) is not None:
                        return True
                    i = n if cq == -1 else cq + 1
                    continue
                while i < n and text[i] not in " \t\r\n\x0c>":
                    i += 1
                continue
            i += 1
        pos = i
    return False

def _has_en_meta_reporting_prefix(clause: str, sent_start: int, start: int, meta_verb_end: int) -> bool:
    te = start
    while te > sent_start and clause[te - 1] in " \t":
        te -= 1
    if te <= sent_start or meta_verb_end < 0:
        return False
    lc = clause[te - 1]
    if lc in (":", "："):
        return meta_verb_end <= te - 1
    if te - sent_start >= 4 and clause[te - 4:te].lower() == "that":
        ts = te - 4
        if ts == sent_start or not (clause[ts - 1].isalnum() or clause[ts - 1] == "_"):
            return meta_verb_end <= ts
    if lc == ",":
        pc = clause.rfind(",", sent_start, te - 1)
        if (mc := _EN_META_THAT_COND_RE.search(clause, pc + 1 if pc != -1 else sent_start, te - 1)) is not None:
            return meta_verb_end <= mc.start()
    return False

def _is_en_fp_meta_exempt(clause: str, sent_start: int, start: int, end: int, meta_verb_end: int, *, has_meta_prefix: bool = False) -> bool:
    if not (has_meta_prefix or _has_en_meta_reporting_prefix(clause, sent_start, start, meta_verb_end)):
        return False
    matched = clause[start:end]
    if _EN_META_EXEMPT_WE_SYSTEM_VERB_RE.match(matched) is not None:
        return _EN_META_SAFE_TECH_OBJECT_RE.match(clause, end) is not None
    if _EN_META_EXEMPT_WE_STALE_APPROVE_RE.match(matched) is not None:
        return _EN_META_SAFE_STALE_SHA_RE.match(clause, end) is not None
    return False

def _clause_has_subject_rejection(clause: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False) -> bool:
    en_prev = en_sent = 0
    en_excl, en_mv = False, -1
    en_has_sep = any(c in clause for c in ".!?;\n")
    for m in _EN_FIRST_PERSON_REJECT_SEARCH_RE.finditer(clause):
        st, ed = m.start(), m.end()
        delta = clause[en_prev:st]
        lc = None
        for mc in _EN_COORDINATE_CONJ_RE.finditer(delta):
            lc = mc
        if lc is not None:
            tp = delta[lc.end():]
            en_excl = _EN_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(tp) is not None
        else:
            tp = delta
            if not en_excl:
                en_excl = _EN_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta) is not None
        sep = max(clause.rfind(ch, en_prev, st) for ch in ".!?;\n") if en_has_sep else -1
        if sep != -1:
            en_sent = sep + 1
            mv = _EN_META_REPORTING_VERB_RE.search(clause, en_sent, st)
            en_mv = mv.end() if mv is not None else -1
        elif en_mv == -1 and (mv := _EN_META_REPORTING_VERB_RE.search(clause, en_prev, st)) is not None:
            en_mv = mv.end()
        en_prev = ed
        if _is_en_fp_meta_exempt(clause, en_sent, st, ed, en_mv, has_meta_prefix=has_meta_prefix):
            continue
        if st == 0:
            return True
        tt = tp.rstrip(" \t")
        if not (en_excl or (_EN_FIRST_PERSON_COND_SUFFIX_RE.search(tt) is not None and _EN_EVEN_CONCESSIVE_SUFFIX_RE.search(tt) is None)):
            return True
    if _OWNER_SUBJECT_REJECT_RE.match(clause):
        return True
    zh_prev, zh_excl = 0, False
    for m in _ZH_FIRST_PERSON_REJECT_SEARCH_RE.finditer(clause):
        st, ed = m.start(), m.end()
        delta = clause[zh_prev:st]
        lc = None
        for mc in _ZH_COORDINATE_CONJ_RE.finditer(delta):
            lc = mc
        if lc is not None:
            zh_excl = _ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta[lc.end():]) is not None
        elif not zh_excl:
            zh_excl = _ZH_FIRST_PERSON_PREFIX_EXCLUDE_RE.search(delta) is not None
        zh_prev = ed
        if st == 0 or not zh_excl:
            return True
    if allow_subj_reject:
        if (me := _EN_SUBJECT_REJECT_RE.match(clause)) is not None and _EN_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[me.end():]) is None:
            return True
        if (mz := _ZH_SUBJECT_REJECT_RE.match(clause)) is not None and _ZH_SUBJECT_CONDITIONAL_GUARD_RE.match(clause[mz.end():]) is None:
            return True
    return False

def _segment_has_rejection_conflict(seg: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False) -> bool:
    return len(seg) >= 2 and bool(
        _LINE_LABEL_REJECT_RE.match(seg) or _LINE_BARE_STATUS_REJECT_RE.match(seg) or _LINE_EXPLICIT_REJECT_RE.match(seg)
        or _clause_has_subject_rejection(seg, allow_subj_reject=allow_subj_reject, has_meta_prefix=has_meta_prefix)
    )

def _has_colon_pair_or_sub_conflict(clause: str, *, allow_subj_reject: bool = True, has_meta_prefix: bool = False) -> bool:
    parts = _COLON_SPLIT_RE.split(clause)
    for i in range(1, len(parts)):
        if not parts[i].strip(" \t"):
            continue
        val, label = _normalize_clause(parts[i]), _normalize_clause(parts[i - 1])
        cm = has_meta_prefix or bool(label and _EN_META_LABEL_LEAD_RE.match(label))
        if val and _segment_has_rejection_conflict(val, allow_subj_reject=allow_subj_reject, has_meta_prefix=cm):
            return True
        if label and (_LINE_LABEL_REJECT_RE.match(f"{label}: {val}") or _LINE_BARE_STATUS_REJECT_RE.match(f"{label}: {val}")):
            return True
    return False

def _line_has_verdict_label_conflict(s: str) -> bool:
    if _LINE_LABEL_REJECT_RE.match(s) or _LINE_BARE_STATUS_REJECT_RE.match(s):
        return True
    for seg in _NON_COLON_CLAUSE_SPLIT_RE.split(s):
        clause = _normalize_clause(seg)
        if not clause or (":" not in clause and "：" not in clause):
            continue
        parts = _COLON_SPLIT_RE.split(clause)
        for i in range(1, len(parts)):
            val = _normalize_clause(parts[i])
            if not val:
                continue
            if _LINE_LABEL_REJECT_RE.match(val) or _LINE_BARE_STATUS_REJECT_RE.match(val):
                return True
            label = _normalize_clause(parts[i - 1])
            if label and (_LINE_LABEL_REJECT_RE.match(f"{label}: {val}") or _LINE_BARE_STATUS_REJECT_RE.match(f"{label}: {val}")):
                return True
    return False

def _line_has_backtick_verdict_conflict(plain_line: str) -> bool:
    s_raw, _ = _strip_outside_line_prefix_with_meta(plain_line, strip_emphasis=False)
    if s_raw:
        bare = s_raw.rstrip(" \t.!?;。！？；")
        if len(bare) >= 2 and bare[0] == "`" and bare[-1] == "`" and not _unwrap_non_colon_backtick_spans(bare).strip():
            inner_s, _ = _strip_outside_line_prefix_with_meta(_strip_markdown_emphasis(bare.replace("`", "")).strip(" \t"), strip_emphasis=False)
            if inner_s and _line_has_verdict_label_conflict(inner_s):
                return True
    unwrapped = _unwrap_non_colon_backtick_spans(plain_line)
    if ":" not in unwrapped and "：" not in unwrapped:
        return False
    pbt = _strip_markdown_emphasis(unwrapped)
    if not _has_conflict_prefilter_hit(pbt):
        return False
    s_bt, _ = _strip_outside_line_prefix_with_meta(pbt, strip_emphasis=False)
    return bool(s_bt and _line_has_verdict_label_conflict(s_bt))

def _line_has_outside_rejection_conflict(line: str, *, already_stripped: bool = False) -> bool:
    if not line:
        return False
    plain = line if already_stripped else _strip_markdown_emphasis(line)
    if "`" in plain and (":" in plain or "：" in plain) and _line_has_backtick_verdict_conflict(plain):
        return True
    if not _has_conflict_prefilter_hit(plain):
        return False
    s, has_q = _strip_outside_line_prefix_with_meta(plain, strip_emphasis=False)
    if not s:
        return False
    if _segment_has_rejection_conflict(s):
        return True
    tokens = _NON_COLON_CLAUSE_CAP_RE.split(s) if has_q else _NON_COLON_CLAUSE_SPLIT_RE.split(s)
    step = 2 if has_q else 1
    for idx in range(0, len(tokens), step):
        clause = _normalize_clause(tokens[idx])
        if not clause:
            continue
        q_cond = has_q and idx >= 2 and bool(_COMMA_SEP_RE.match(tokens[idx - 1])) and bool(_EN_PRECEDING_CONDITIONAL_RE.match(_normalize_clause(tokens[idx - 2])))
        meta = q_cond and bool(_EN_META_LABEL_LEAD_RE.match(_normalize_clause(tokens[idx - 2])))
        if (idx > 0 or clause != s) and _segment_has_rejection_conflict(clause, allow_subj_reject=not q_cond, has_meta_prefix=meta):
            return True
        if (":" in clause or "：" in clause) and _has_colon_pair_or_sub_conflict(clause, allow_subj_reject=not q_cond, has_meta_prefix=meta):
            return True
    return False

def has_outside_body_rejection_conflict(outside_text: str) -> bool:
    if not outside_text:
        return False
    attr_fn = _html_attr_span_has_conflict if _need_html_attr_check(outside_text) else None
    for idx, norm in enumerate(_iter_html_normalized_variants(outside_text, include_spaced_unknown=True, attr_conflict_fn=attr_fn)):
        if idx == 0 and "<" in norm and _has_unclosed_html_tag_conflict(norm, line_only=False):
            return True
        if (":" in norm or "：" in norm) and _OWNER_JSON_CONFLICT_RE.search(_decode_json_unicode_escapes(norm) if "\\u" in norm else norm) is not None:
            return True
        if "\n" not in norm:
            if _line_has_outside_rejection_conflict(norm):
                return True
            continue
        pf = _strip_markdown_emphasis(norm) if _EMPHASIS_CHARS_RE.search(norm) is not None else norm
        has_kw = _has_conflict_prefilter_hit(pf)
        if not has_kw and not ("`" in pf and (":" in pf or "：" in pf)):
            continue
        if has_kw and _has_multiline_conflict_hint(pf) and (_MULTILINE_DENY_PHRASE_RE.search(pf) is not None or ("<" in pf and _has_html_attr_multiline_conflict(pf))):
            return True
        seen: set[str] = set()
        for line in pf.splitlines():
            if line and line not in seen:
                seen.add(line)
                if _line_has_outside_rejection_conflict(line, already_stripped=True):
                    return True
    return False

def _has_outside_backtick_verdict_line_conflict(outside_text: str) -> bool:
    if not outside_text or "`" not in outside_text:
        return False
    seen: set[str] = set()
    for norm in _iter_html_normalized_variants(outside_text, include_spaced_unknown=True):
        for line in norm.splitlines():
            if line and line not in seen:
                seen.add(line)
                if "`" in line and (":" in line or "：" in line) and _line_has_backtick_verdict_conflict(_strip_markdown_emphasis(line)):
                    return True
    return False

# --- Tri-State Verdict Model & Verification ---

def classify_verdict(verdict: str | None) -> tuple[str, str, bool]:
    norm = str(verdict or "").strip().upper()
    if norm == VERDICT_APPROVE:
        return VERDICT_APPROVE, VERDICT_CLASSIFICATION_APPROVED, False
    if norm == VERDICT_REJECT:
        return VERDICT_REJECT, VERDICT_CLASSIFICATION_BUSINESS_REJECT, False
    return VERDICT_UNKNOWN, VERDICT_CLASSIFICATION_BUG, True

def classify_unknown_bug_code(reason: str = "", *, structured_code: str | None = None) -> str:
    nc = str(structured_code or "").strip().lower()
    if nc in KNOWN_UNKNOWN_BUG_CODES:
        return nc
    low = str(reason or "").strip().lower()
    if not low:
        return BUG_CODE_UNKNOWN
    if any(t in low for t in ("missing authoritative aimba_release_approval", "missing aimba_release_approval", "missing authoritative aimba_main_promotion_approval", "missing aimba_main_promotion_approval")):
        return BUG_CODE_MISSING_APPROVAL_BLOCK
    if "explicit unknown verdict" in low:
        return BUG_CODE_EXPLICIT_UNKNOWN_VERDICT
    if "invalid verdict" in low:
        return BUG_CODE_INVALID_VERDICT_TOKEN
    if any(t in low for t in ("session_id", "owner mismatch", "release_sha mismatch", "reused approval session", "collides with pr worker session", "approval tag mismatch")):
        return BUG_CODE_BINDING_PROTOCOL_ERROR
    if any(t in low for t in ("unknown field", "duplicate field", "missing required field", "empty summary", "boilerplate", "rejected_prs", "batch_block")):
        return BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if any(t in low for t in ("conflicting aimba_release_approval blocks", "conflicting aimba_main_promotion_approval blocks", "conflicting rejection phrase", "conflicting approvals")):
        return BUG_CODE_CONFLICTING_VERDICT
    if any(t in low for t in ("eleven", "11", "q1", "question")):
        return BUG_CODE_ELEVEN_QUESTIONS
    if any(t in low for t in ("exited with status", "verified_conversation_id", "empty dispatch", "dispatch failed", "eval_cmd")):
        return BUG_CODE_DISPATCH_PROTOCOL
    if "malformed" in low:
        return BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if "missing required release approval" in low:
        return BUG_CODE_MISSING_APPROVAL_BLOCK
    return BUG_CODE_UNKNOWN

def build_unknown_bug_diagnostic(
    *, owner: str, reason: str, pr_number: int | None = None, session_id: str | None = None,
    release_sha: str = "", phase: str = "parse", bug_code: str | None = None,
) -> dict[str, Any]:
    return {
        "verdict": VERDICT_UNKNOWN, "verdict_classification": VERDICT_CLASSIFICATION_BUG, "is_bug": True,
        "bug_code": classify_unknown_bug_code(reason, structured_code=bug_code),
        "owner": str(owner or "").strip().upper(), "pr_number": pr_number,
        "session_id": str(session_id or "").strip() or None, "release_sha": str(release_sha or "").strip(),
        "phase": str(phase or "parse").strip(), "reason": str(reason or "").strip(),
    }

@dataclass(frozen=True)
class OwnerApproval:
    owner: str
    release_sha: str
    session_id: str
    verdict: str
    rejected_prs: tuple[int, ...] = ()
    summary: str = ""
    batch_block: bool = False
    verdict_classification: str = ""
    bug_code: str = ""
    reused_session_ids: tuple[str, ...] = ()
    approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG

    def __post_init__(self) -> None:
        nv, dc, _ = classify_verdict(self.verdict)
        if not self.verdict_classification:
            object.__setattr__(self, "verdict_classification", dc)
        if nv == VERDICT_UNKNOWN and not self.bug_code:
            object.__setattr__(self, "bug_code", classify_unknown_bug_code(self.summary))

    @property
    def is_bug(self) -> bool:
        return str(self.verdict or "").strip().upper() not in (VERDICT_APPROVE, VERDICT_REJECT) or self.verdict_classification == VERDICT_CLASSIFICATION_BUG

    @property
    def all_session_ids(self) -> tuple[str, ...]:
        seen: list[str] = []
        for raw in (self.session_id, *(self.reused_session_ids or ())):
            sid = str(raw or "").strip()
            if sid and sid not in seen:
                seen.append(sid)
        return tuple(seen)

def _approval_session_ids(item: OwnerApproval) -> tuple[str, ...]:
    sids = getattr(item, "all_session_ids", None)
    if sids is not None:
        return tuple(sids)
    seen: list[str] = []
    for raw in (getattr(item, "session_id", ""), *(getattr(item, "reused_session_ids", ()) or ())):
        sid = str(raw or "").strip()
        if sid and sid not in seen:
            seen.append(sid)
    return tuple(seen)

@dataclass(frozen=True)
class ApprovalGateDecision:
    approved: bool
    reason: str
    missing_owners: tuple[str, ...] = ()
    rejected_owners: tuple[str, ...] = ()
    rejected_prs: tuple[int, ...] = ()
    approvals: tuple[OwnerApproval, ...] = field(default_factory=tuple)
    batch_block: bool = False
    unknown_owners: tuple[str, ...] = ()
    verdict: str = ""
    verdict_classification: str = ""
    bug_diagnostics: tuple[dict[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if not self.verdict:
            if self.approved:
                dv = VERDICT_APPROVE
            elif self.unknown_owners or self.bug_diagnostics:
                dv = VERDICT_UNKNOWN
            elif (self.rejected_owners or self.rejected_prs) and not self.missing_owners:
                dv = VERDICT_REJECT
            else:
                dv = VERDICT_UNKNOWN
            object.__setattr__(self, "verdict", dv)
        if not self.verdict_classification:
            object.__setattr__(self, "verdict_classification", classify_verdict(self.verdict)[1])

    @property
    def is_bug(self) -> bool:
        return self.verdict == VERDICT_UNKNOWN or self.verdict_classification == VERDICT_CLASSIFICATION_BUG or bool(self.unknown_owners) or bool(self.bug_diagnostics)

def _validate_owner_item_bindings(
    ow: str,
    o_items: Sequence[OwnerApproval],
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

def verify_all_owner_approvals(
    required_module_owners: Sequence[str], chief_owner: str, approvals: Sequence[OwnerApproval],
    *, expected_sha: str, forbidden_sessions: Sequence[str] = (),
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> ApprovalGateDecision:
    expected_tag = normalize_approval_tag(expected_approval_tag)
    req_all = [o.upper() for o in required_module_owners] + [chief_owner.upper()]
    req_set = frozenset(req_all)
    all_by: dict[str, list[OwnerApproval]] = {}
    for item in approvals:
        if item.release_sha == expected_sha:
            all_by.setdefault(item.owner.upper(), []).append(item)
    conflicts: list[str] = []
    conflict_prs: set[int] = set()
    by_owner: dict[str, OwnerApproval] = {}
    for ow, items in all_by.items():
        if len({classify_verdict(it.verdict)[0] for it in items}) > 1:
            in_sc = ow in req_set
            if in_sc:
                conflicts.append(ow)
            for it in items:
                if classify_verdict(it.verdict)[0] != VERDICT_APPROVE:
                    if in_sc:
                        conflict_prs.update(it.rejected_prs)
                    by_owner[ow] = it
        else:
            by_owner[ow] = items[-1]

    missing = [o for o in req_all if o not in by_owner]
    rej_owners: list[str] = []
    unk_owners: list[str] = []
    diags: list[dict[str, Any]] = []
    rej_prs: set[int] = set()
    batch_block = False
    used_sids: set[str] = set()
    forbidden = {s.strip().lower() for s in forbidden_sessions if s and s.strip()}

    def _binding_bug(ow: str, reason: str, sid: str) -> ApprovalGateDecision:
        return ApprovalGateDecision(
            approved=False, reason=reason, unknown_owners=(ow,), approvals=tuple(by_owner[o] for o in req_all if o in by_owner),
            verdict=VERDICT_UNKNOWN, verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=(build_unknown_bug_diagnostic(owner=ow, reason=reason, session_id=sid, release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_BINDING_PROTOCOL_ERROR),),
        )

    for ow in req_all:
        o_items = all_by.get(ow, [])
        unk_items = [it for it in o_items if it.is_bug or classify_verdict(it.verdict)[0] == VERDICT_UNKNOWN]
        if unk_items:
            unk_owners.append(ow)
            for it in unk_items:
                diags.append(build_unknown_bug_diagnostic(owner=ow, reason=it.summary or f"Owner {ow} returned UNKNOWN verdict", session_id=it.session_id, release_sha=expected_sha, phase="gate_verify", bug_code=it.bug_code or None))
            continue
        if ow in conflicts:
            unk_owners.append(ow)
            rej_prs.update(conflict_prs)
            batch_block = True
            diags.append(build_unknown_bug_diagnostic(owner=ow, reason=f"Conflicting approvals across comments/sessions for owner {ow}", session_id=by_owner[ow].session_id if ow in by_owner else None, release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_CONFLICTING_VERDICT))
            continue
        item = by_owner.get(ow)
        if item is None:
            continue
        o_items = o_items or [item]
        binding_err = _validate_owner_item_bindings(
            ow, o_items, expected_tag=expected_tag, forbidden=forbidden, used_sids=used_sids,
        )
        if binding_err is not None:
            return _binding_bug(ow, binding_err[0], binding_err[1])
        used_sids.update(sid.lower() for it in o_items for sid in _approval_session_ids(it))
        if classify_verdict(item.verdict)[0] == VERDICT_REJECT:
            o_prs: set[int] = set()
            o_bb = False
            empty_it: OwnerApproval | None = None
            for it in o_items:
                ib = bool(getattr(it, "batch_block", False))
                if not it.rejected_prs and not ib:
                    empty_it = empty_it or it
                o_prs.update(it.rejected_prs)
                if ib:
                    o_bb = True
            if empty_it is not None or (not o_prs and not o_bb):
                unk_owners.append(ow)
                diags.append(build_unknown_bug_diagnostic(owner=ow, reason=f"Release rejected by owner {ow} without rejected_prs or batch_block (Fail-Closed)", session_id=(empty_it or item).session_id, release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_MALFORMED_APPROVAL_BLOCK))
                continue
            rej_owners.append(ow)
            rej_prs.update(o_prs)
            batch_block = batch_block or o_bb

    if unk_owners:
        dal = [it for o in req_all if o in all_by for it in all_by[o]]
        reason = (f"Conflicting approvals across comments/sessions for owner(s): {', '.join(sorted(set(conflicts)))} (Fail-Closed)" if conflicts and set(unk_owners) <= set(conflicts) else f"System/protocol BUG (verdict=UNKNOWN) from owner(s): {', '.join(unk_owners)} (Fail-Closed)")
        if rej_owners:
            reason += f"; business REJECT from owner(s): {', '.join(rej_owners)}"
        return ApprovalGateDecision(
            approved=False, reason=reason, missing_owners=tuple(missing), rejected_owners=tuple(rej_owners),
            rejected_prs=tuple(sorted(rej_prs)), approvals=tuple(dal) if dal else tuple(by_owner[o] for o in req_all if o in by_owner),
            batch_block=batch_block, unknown_owners=tuple(unk_owners), verdict=VERDICT_UNKNOWN,
            verdict_classification=VERDICT_CLASSIFICATION_BUG, bug_diagnostics=tuple(diags),
        )

    if missing and not (bool(rej_owners) and set(missing) == {chief_owner.upper()}):
        dal = [it for o in req_all if o in all_by for it in all_by[o]]
        reason = f"Missing required release approval(s): {', '.join(missing)}" + (f"; business REJECT from owner(s): {', '.join(rej_owners)}" if rej_owners else "")
        return ApprovalGateDecision(
            approved=False, reason=reason, missing_owners=tuple(missing), rejected_owners=tuple(rej_owners),
            rejected_prs=tuple(sorted(rej_prs)), approvals=tuple(dal) if dal else tuple(by_owner[o] for o in req_all if o in by_owner),
            batch_block=batch_block, verdict=VERDICT_UNKNOWN, verdict_classification=VERDICT_CLASSIFICATION_BUG,
            bug_diagnostics=tuple(build_unknown_bug_diagnostic(owner=o, reason=f"Owner {o}: missing required release approval", release_sha=expected_sha, phase="gate_verify", bug_code=BUG_CODE_MISSING_APPROVAL_BLOCK) for o in missing),
        )

    if rej_owners:
        rej_apps: list[OwnerApproval] = []
        for o in req_all:
            if o in rej_owners and o in all_by:
                rej_apps.extend(all_by[o])
            elif o in by_owner:
                rej_apps.append(by_owner[o])
        return ApprovalGateDecision(
            approved=False, reason=f"Release rejected by owner(s): {', '.join(rej_owners)}",
            rejected_owners=tuple(rej_owners), rejected_prs=tuple(sorted(rej_prs)),
            approvals=tuple(rej_apps) if rej_apps else tuple(by_owner[o] for o in req_all if o in by_owner),
            batch_block=batch_block, verdict=VERDICT_REJECT, verdict_classification=VERDICT_CLASSIFICATION_BUSINESS_REJECT,
        )

    return ApprovalGateDecision(
        approved=True, reason=f"All required owners approved ({', '.join(req_all)})",
        approvals=tuple(by_owner[o] for o in req_all), verdict=VERDICT_APPROVE, verdict_classification=VERDICT_CLASSIFICATION_APPROVED,
    )

def format_approval_blocking_reason(approval_decision: Any) -> str:
    raw = str(getattr(approval_decision, "reason", "") or "owner approval denied")
    if getattr(approval_decision, "is_bug", False) and "PROTOCOL_BUG" not in raw and "verdict=UNKNOWN" not in raw:
        return f"[PROTOCOL_BUG verdict=UNKNOWN] {raw}"
    return raw

def approval_decision_result_fields(approval_decision: Any) -> dict[str, Any]:
    if approval_decision is None:
        return {"approval_status": "no_changes", "approval_verdict": None, "approval_verdict_classification": None, "approval_is_bug": False, "approval_bug_diagnostics": []}
    return {
        "approval_status": approval_decision.reason,
        "approval_verdict": getattr(approval_decision, "verdict", None),
        "approval_verdict_classification": getattr(approval_decision, "verdict_classification", None),
        "approval_is_bug": bool(getattr(approval_decision, "is_bug", False)),
        "approval_bug_diagnostics": list(getattr(approval_decision, "bug_diagnostics", ()) or ()),
    }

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
    fallback_gc = _global_contract_v2_fallback(pr_candidate_mode=pr_candidate_mode)
    if exp_gp is not None:
        gc = _read_repo_file(repo_root, eff_gp, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn).strip()
    else:
        try:
            gc = _read_repo_file(repo_root, DEFAULT_GLOBAL_CONTRACT_PATH, trusted_ref=trusted_ref, deadline_monotonic=deadline_monotonic, clock_fn=clock_fn).strip()
        except (FileNotFoundError, subprocess.CalledProcessError):
            gc = fallback_gc
    gc = strip_leading_yaml_frontmatter(gc).strip()
    if config.get("schema_version", 1) >= 2 and _is_stale_ai_only_global_contract(gc):
        try:
            fbg = strip_leading_yaml_frontmatter(_read_repo_file(_CONTROL_PLANE_ROOT, eff_gp)).strip()
        except (FileNotFoundError, OSError, ValueError):
            fbg = fallback_gc
        gc = fallback_gc if _is_stale_ai_only_global_contract(fbg) else fbg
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
    approval_tag = approval_tag_for_mode(pr_candidate_mode=pr_candidate_mode)
    out_blk = (
        "## 输出格式\n在回复末尾直接以纯文本顶格输出以下唯一裁决块（每行 `key: value` 必须位于第 0 列，严禁包裹在 Markdown 代码块或 `>` 引用块中；"
        "完全省略 `session_id` 字段，切勿编造 UUID，可信调度器会自动绑定你的已校验 `session_id`）：\n\n"
        f"{approval_tag}:\nowner: {owner_id}\nrelease_sha: {release_sha}\nverdict: APPROVE | REJECT | UNKNOWN\n"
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

# --- Approval Block Parsers ---

_BOILERPLATE_SUMMARIES = frozenset({"ok", "lgtm", "looks good", "looks good to me", "approved", "approve", "pass", "passed", "good", "fine", "yes", "ship it", "none", "na"})
_SESSION_PLACEHOLDERS = frozenset({"not_available", "n/a", "auto"})

def _parse_single_approval_block_with_code(
    body: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> tuple[OwnerApproval | None, str, str]:
    tag = normalize_approval_tag(expected_approval_tag)
    fields: dict[str, str] = {}
    extra: list[str] = []
    seen_non_kv = False
    for line in body.splitlines():
        if not line.strip():
            continue
        m = KV_RE.match(line)
        if not m:
            extra.append(line)
            if fields:
                seen_non_kv = True
            continue
        k = m.group(1).strip().lower()
        if k not in _ALLOWED_APPROVAL_KEYS:
            return None, f"Owner {expected_owner}: unknown field {k!r} in {tag} block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
        if k in fields:
            return None, f"Owner {expected_owner}: duplicate field {k!r} in {tag} block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
        if seen_non_kv:
            extra.append(line)
            continue
        fields[k] = m.group(2).strip() if k == "summary" else m.group(2).strip().strip("`")

    tsid = (expected_session_id or "").strip()
    if require_expected_session_id and not tsid:
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)", BUG_CODE_BINDING_PROTOCOL_ERROR
    req_keys = (_ALLOWED_APPROVAL_KEYS - {"session_id"}) if tsid else _ALLOWED_APPROVAL_KEYS
    missing_k = sorted(req_keys - set(fields))
    if missing_k:
        return None, f"Owner {expected_owner}: missing required field(s) {', '.join(missing_k)} in {tag} block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK

    owner, sha, verdict, summary = fields["owner"].upper(), fields["release_sha"], fields["verdict"].upper(), fields["summary"].strip()
    sid_omit, sid = "session_id" not in fields, fields.get("session_id", "")
    if owner != expected_owner.upper():
        return None, f"Owner mismatch: expected {expected_owner}, got {owner!r}", BUG_CODE_BINDING_PROTOCOL_ERROR
    if sha != expected_sha:
        return None, f"Owner {expected_owner}: release_sha mismatch ({sha!r} != {expected_sha!r})", BUG_CODE_BINDING_PROTOCOL_ERROR
    sid_ph = sid.strip().lower() in _SESSION_PLACEHOLDERS
    if tsid:
        if sid_omit or sid_ph:
            sid = tsid
        elif sid != tsid:
            return None, f"Owner {expected_owner}: session_id mismatch ({sid!r} != dispatcher {tsid!r})", BUG_CODE_BINDING_PROTOCOL_ERROR
    elif not sid or sid.startswith("<") or sid_ph:
        return None, f"Owner {expected_owner}: missing valid session_id", BUG_CODE_BINDING_PROTOCOL_ERROR
    if verdict == VERDICT_UNKNOWN:
        if not summary:
            return None, f"Owner {expected_owner}: explicit UNKNOWN verdict missing evidence-gap summary (Fail-Closed)", BUG_CODE_EXPLICIT_UNKNOWN_VERDICT
        return None, f"Owner {expected_owner}: explicit UNKNOWN verdict (Fail-Closed): {summary}", BUG_CODE_EXPLICIT_UNKNOWN_VERDICT
    if verdict not in (VERDICT_APPROVE, VERDICT_REJECT):
        return None, f"Owner {expected_owner}: invalid verdict {verdict!r}", BUG_CODE_INVALID_VERDICT_TOKEN
    if not summary:
        return None, f"Owner {expected_owner}: empty summary in {tag} block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if verdict == VERDICT_APPROVE:
        ns = " ".join("".join(c for c in summary.lower() if not unicodedata.category(c).startswith(("P", "S"))).split())
        if ns in _BOILERPLATE_SUMMARIES or len(re.sub(r"\s", "", summary.replace("`", ""))) < 12:
            return None, f"Owner {expected_owner}: summary must cite concrete review rationale (boilerplate/too short)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
    parsed_rej, is_bb, sc_reason = parse_rejection_scope(fields["rejected_prs"].strip(), verdict=verdict, expected_owner=expected_owner, expected_approval_tag=tag)
    if parsed_rej is None:
        return None, sc_reason, BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if verdict == VERDICT_APPROVE and extra:
        et = "\n".join(extra)
        se = strip_code_for_conflict_scan(et, strip_block_markdown=False)
        if _has_owner_body_conflict(se) or has_outside_body_rejection_conflict(se) or _has_outside_backtick_verdict_line_conflict(et):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in approval block (Fail-Closed)", BUG_CODE_CONFLICTING_VERDICT
    if verdict == VERDICT_APPROVE and _summary_has_body_conflict(summary):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in summary (Fail-Closed)", BUG_CODE_CONFLICTING_VERDICT
    return OwnerApproval(owner=owner, release_sha=sha, session_id=sid, verdict=verdict, rejected_prs=parsed_rej, summary=summary, batch_block=is_bb, approval_tag=tag), "OK", ""

def _collect_approval_candidates(
    auth_text: str,
    block_auth_text: str,
    tf_match: Any | None,
    closed_fenced_inners: Sequence[str] = (),
    *,
    expected_owner: str,
    expected_sha: str,
    ignore_other_target_blocks: bool,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> tuple[list[str], list[str], bool]:
    """Collect all authoritative unfenced and fenced approval block bodies into one unified list."""
    block_re = approval_block_re_for_tag(expected_approval_tag)
    def _select(src: str) -> list[re.Match[str]]:
        found = list(block_re.finditer(src))
        if ignore_other_target_blocks:
            return filter_target_approval_matches(found, expected_owner=expected_owner, expected_sha=expected_sha)
        return found

    body_matches = _select(auth_text)
    bc_matches = _select(mask_inline_backticks_preserving_offsets(block_auth_text)) if body_matches else []
    use_bc = len(bc_matches) == len(body_matches)
    candidate_bodies = [
        block_auth_text[bc_matches[i].start("body"):bc_matches[i].end("body")] if use_bc else m.group("body")
        for i, m in enumerate(body_matches)
    ]
    fenced_inners: list[str] = []
    used_tf = False
    fenced_sources = closed_fenced_inners if (tf_match is not None or body_matches) else ()
    last_idx = len(fenced_sources) - 1
    for idx, inner in enumerate(fenced_sources):
        if any(_FENCE_LINE_RE.match(ln) for ln in inner.splitlines()):
            continue
        fenced_matches = _select(inner)
        if not fenced_matches:
            continue
        candidate_bodies.extend(m.group("body") for m in fenced_matches)
        fenced_inners.append(inner)
        if tf_match is not None and idx == last_idx:
            used_tf = True
    return candidate_bodies, fenced_inners, used_tf

def _has_outside_approval_conflict(
    auth_text: str,
    block_auth_text: str,
    fenced_inners: Sequence[str],
    *,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> bool:
    """Uniformly scan all authoritative prose outside approval blocks for conflicting rejection signals."""
    block_re = approval_block_re_for_tag(expected_approval_tag)
    out_t = block_re.sub("", auth_text)
    bout = out_t if block_auth_text is auth_text else block_re.sub("", block_auth_text)
    iout = "\n".join(block_re.sub("", src) for src in fenced_inners)
    bcs = strip_code_for_conflict_scan(bout, strip_block_markdown=False)
    return (
        has_outside_body_rejection_conflict(out_t)
        or (bool(iout) and has_outside_body_rejection_conflict(iout))
        or _has_outside_backtick_verdict_line_conflict(bout)
        or _has_outside_backtick_verdict_line_conflict(iout)
        or (bcs != out_t and has_outside_body_rejection_conflict(bcs))
    )

def _parse_owner_approval_with_code(
    text: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False,
    require_eleven_questions: bool = False, ignore_other_target_blocks: bool = False,
    allow_trailing_fenced_approval: bool | None = None,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> tuple[OwnerApproval | None, str, str]:
    tag = normalize_approval_tag(expected_approval_tag)
    if require_expected_session_id and not (expected_session_id and expected_session_id.strip()):
        return None, f"Owner {expected_owner}: missing required dispatcher expected_session_id (Fail-Closed)", BUG_CODE_BINDING_PROTOCOL_ERROR
    raw = text or ""
    allow_tf = bool(require_expected_session_id) if allow_trailing_fenced_approval is None else bool(allow_trailing_fenced_approval)
    fenced_scan = scan_authoritative_fenced_approvals(raw, expected_approval_tag=tag)
    pre_tf = fenced_scan.trailing if allow_tf else None
    auth, block_auth, aborted = strip_non_authoritative_both_with_meta(raw[:pre_tf.start()] if pre_tf is not None else raw)
    auth = strip_approval_wrapper_tags(auth)
    block_auth = strip_approval_wrapper_tags(block_auth, preserve_inline_backticks=True, mask_fn=mask_inline_backticks_preserving_offsets)
    tf_match = pre_tf if (allow_tf and not aborted) else None
    closed_fenced_inners = fenced_scan.closed_inners
    candidate_bodies, fenced_inners, used_tf = _collect_approval_candidates(
        auth, block_auth, tf_match, closed_fenced_inners,
        expected_owner=expected_owner, expected_sha=expected_sha,
        ignore_other_target_blocks=ignore_other_target_blocks,
        expected_approval_tag=tag,
    )
    if not candidate_bodies:
        if _has_owner_body_conflict(strip_code_for_conflict_scan(block_auth, strip_block_markdown=False)):
            return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
        return None, f"Owner {expected_owner}: missing authoritative {tag} block", BUG_CODE_MISSING_APPROVAL_BLOCK

    parsed_blocks: list[OwnerApproval] = []
    for bslice in candidate_bodies:
        item, reason, code = _parse_single_approval_block_with_code(bslice, expected_owner=expected_owner, expected_sha=expected_sha, expected_session_id=expected_session_id, require_expected_session_id=require_expected_session_id, expected_approval_tag=tag)
        if item is None:
            if "summary must cite concrete review rationale" in reason or code == BUG_CODE_EXPLICIT_UNKNOWN_VERDICT:
                return None, reason, code
            return None, f"Owner {expected_owner}: malformed/conflicting {tag} block ({reason})", code
        parsed_blocks.append(item)

    verdicts = {b.verdict for b in parsed_blocks}
    if len(verdicts) > 1:
        return None, f"Owner {expected_owner}: conflicting {tag} blocks ({sorted(verdicts)})", BUG_CODE_CONFLICTING_VERDICT
    chosen = parsed_blocks[-1]
    if chosen.verdict == VERDICT_APPROVE and _has_outside_approval_conflict(auth, block_auth, fenced_inners, expected_approval_tag=tag):
        return None, f"Owner {expected_owner}: conflicting rejection phrase in authoritative body", BUG_CODE_CONFLICTING_VERDICT
    if aborted:
        return None, f"Owner {expected_owner}: truncated response with unclosed non-authoritative fence or HTML block (Fail-Closed)", BUG_CODE_MALFORMED_APPROVAL_BLOCK
    if require_eleven_questions:
        eq_p = _extract_eleven_questions_prefix(raw, tf_match=tf_match, used_trailing_fence=used_tf, ignore_other_target_blocks=ignore_other_target_blocks, expected_owner=expected_owner, expected_sha=expected_sha, mask_fn=mask_inline_backticks_preserving_offsets, expected_approval_tag=tag)
        ok_q, q_r = validate_eleven_questions_reply(eq_p, expected_owner=expected_owner, pre_sliced=True, expected_approval_tag=tag)
        if not ok_q:
            return None, q_r, BUG_CODE_ELEVEN_QUESTIONS
    return chosen, "OK", ""

def parse_owner_approval(
    text: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False, require_eleven_questions: bool = False,
    allow_trailing_fenced_approval: bool | None = None,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> tuple[OwnerApproval | None, str]:
    parsed, reason, _ = _parse_owner_approval_with_code(text, expected_owner=expected_owner, expected_sha=expected_sha, expected_session_id=expected_session_id, require_expected_session_id=require_expected_session_id, require_eleven_questions=require_eleven_questions, allow_trailing_fenced_approval=allow_trailing_fenced_approval, expected_approval_tag=expected_approval_tag)
    return parsed, reason

_ORIGINAL_PARSE_OWNER_APPROVAL = parse_owner_approval

def parse_owner_approval_tristate(
    text: str, *, expected_owner: str, expected_sha: str,
    expected_session_id: str | None = None, require_expected_session_id: bool = False,
    require_eleven_questions: bool = False, ignore_other_target_blocks: bool = False,
    allow_trailing_fenced_approval: bool | None = None,
    expected_approval_tag: str = MAIN_PROMOTION_APPROVAL_TAG,
) -> tuple[OwnerApproval, str]:
    if parse_owner_approval is _ORIGINAL_PARSE_OWNER_APPROVAL:
        parsed, reason, code = _parse_owner_approval_with_code(text, expected_owner=expected_owner, expected_sha=expected_sha, expected_session_id=expected_session_id, require_expected_session_id=require_expected_session_id, require_eleven_questions=require_eleven_questions, ignore_other_target_blocks=ignore_other_target_blocks, allow_trailing_fenced_approval=allow_trailing_fenced_approval, expected_approval_tag=expected_approval_tag)
    else:
        kw: dict[str, Any] = {
            "expected_owner": expected_owner,
            "expected_sha": expected_sha,
            "expected_session_id": expected_session_id,
            "require_expected_session_id": require_expected_session_id,
            "require_eleven_questions": require_eleven_questions,
        }
        if allow_trailing_fenced_approval is not None:
            kw["allow_trailing_fenced_approval"] = allow_trailing_fenced_approval
        if expected_approval_tag != MAIN_PROMOTION_APPROVAL_TAG:
            kw["expected_approval_tag"] = expected_approval_tag
        parsed, reason = parse_owner_approval(text, **kw)
        code = ""
    if parsed is not None:
        return parsed, reason
    return OwnerApproval(
        owner=str(expected_owner or "").strip().upper(), release_sha=str(expected_sha or "").strip(),
        session_id=str(expected_session_id or "").strip(), verdict=VERDICT_UNKNOWN, rejected_prs=(),
        summary=reason, batch_block=False, verdict_classification=VERDICT_CLASSIFICATION_BUG,
        bug_code=classify_unknown_bug_code(reason, structured_code=code),
        approval_tag=normalize_approval_tag(expected_approval_tag),
    ), reason

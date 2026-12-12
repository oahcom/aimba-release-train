#!/usr/bin/env python3
"""Mandatory 11-Question Adversarial Release Audit contract & Fail-Closed validator."""
from __future__ import annotations

import re
import subprocess
import unicodedata
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple

ELEVEN_QUESTIONS_MARKER = "AIMBA_ELEVEN_QUESTIONS_AUDIT"

ELEVEN_QUESTIONS: Tuple[Tuple[str, str], ...] = (
    ("Q1", "新增逻辑是否全直击根因且具明确具体价值？"),
    ("Q2", "解决了什么问题？真实解决率是多少？"),
    ("Q3", "是否明确了旧逻辑的设计原因？"),
    ("Q4", "是否复用既有抽象而非重复造轮子，旧逻辑与死代码是否清干净？"),
    ("Q5", "引入了多少复杂度？"),
    ("Q6", "复杂度如何降解，有无隐藏 Bug？"),
    ("Q7", "实战与测试是否已真实进行？"),
    ("Q8", "测试有无作弊（改弱断言、过度 Mock、跳边界或同源盲区）？"),
    ("Q9", "有无破坏上下游契约、数据兼容性、并发安全或核心不变量？"),
    ("Q10", "最坏情况能否显式安全失败且无损回滚，无静默吞错与脏状态扩散？"),
    ("Q11", "评审是否直击原始 Diff、真实日志与独立复现，而非轻信上游代理总结？"),
)

_ELEVEN_QUESTIONS_MAP: Dict[str, str] = dict(ELEVEN_QUESTIONS)
DEFAULT_RMC_DEVICE = "vm-43-ubuntu"
DEFAULT_TARGET_REPO = "oahcom/AiMemoryBrainArchitecture"
DEFAULT_INLINE_DIFF_MAX_CHARS = 16_000
DEFAULT_INLINE_COMMITS_MAX_LINES = 40

ELEVEN_QUESTIONS_PROMPT_BLOCK = (
    f"## 强制十一问发布审计（{ELEVEN_QUESTIONS_MARKER}）\n"
    "在输出 `AIMBA_RELEASE_APPROVAL:` 之前，必须独立核查包含的 PR、其关联 Issue、原始 diff（工具核查或本提示词内联权威 diff）和真实测试/CI 证据，"
    "并逐条用具体、可验证的发现回答以下全部 11 个问题"
    "（每题一行，使用 `Q1:` 至 `Q11:`；空白或敷衍回答将触发 Fail-Closed 拒收）：\n"
    + "".join(f"- {qid}: {qtext}\n" for qid, qtext in ELEVEN_QUESTIONS)
    + "\n"
)

_EN_BEFORE_ZH_SECTION_RE = re.compile(
    r"(?m)^##\s+English\s*$.*?(?=^##\s+中文\s*$)",
    re.DOTALL,
)


def extract_zh_owner_prompt(text: str) -> str:
    """Strip the duplicate `## English` section when an owner prompt contains both `## English` and `## 中文`."""
    if not text:
        return text
    return _EN_BEFORE_ZH_SECTION_RE.sub("", text, count=1).strip()


def collect_inline_git_evidence(
    repo_root: Path,
    *,
    trusted_ref: Optional[str],
    release_sha: str,
    scoped_files: Optional[Sequence[str]] = None,
    all_files_count: Optional[int] = None,
    max_diff_chars: int = DEFAULT_INLINE_DIFF_MAX_CHARS,
) -> str:
    """Collect deterministic runner-supplied commit list and inline unified diff for stateless sessions."""
    base_ref = (trusted_ref or "").strip()
    sha_ref = (release_sha or "").strip()
    if not base_ref or not sha_ref or base_ref.startswith("-") or sha_ref.startswith("-"):
        return ""
    if not (repo_root / ".git").exists():
        return ""

    rev_range = f"{base_ref}..{sha_ref}"
    sections: list[str] = []

    log_proc = subprocess.run(
        ["git", "-c", "core.quotePath=false", "log", "--no-decorate", "--oneline", rev_range],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if log_proc.returncode == 0 and log_proc.stdout.strip():
        commit_lines = log_proc.stdout.strip().splitlines()
        preview = commit_lines[:DEFAULT_INLINE_COMMITS_MAX_LINES]
        if len(commit_lines) > DEFAULT_INLINE_COMMITS_MAX_LINES:
            preview.append(f"... ({len(commit_lines) - DEFAULT_INLINE_COMMITS_MAX_LINES} more commits)")
        sections.append(f"### Included Commits (`{rev_range}`)\n" + "\n".join(preview))

    diff_cmd = ["git", "-c", "core.quotePath=false", "diff", "--no-color", "-U2", rev_range]
    if (
        scoped_files is not None
        and all_files_count is not None
        and 0 < len(scoped_files) < all_files_count
    ):
        diff_cmd.append("--")
        diff_cmd.extend(scoped_files)

    diff_proc = subprocess.run(
        diff_cmd,
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if diff_proc.returncode == 0 and diff_proc.stdout.strip():
        raw_diff = diff_proc.stdout.strip()
        if len(raw_diff) > max_diff_chars:
            raw_diff = raw_diff[:max_diff_chars].rstrip() + "\n... [inline diff clipped; see budget marker if truncated]"
        sections.append(f"### Inline Unified Diff (`{rev_range}`)\n```diff\n{raw_diff}\n```")

    return "\n\n".join(sections)


def build_eleven_questions_prompt_block(
    *,
    release_sha: str = "",
    trusted_ref: Optional[str] = None,
    rmc_device: Optional[str] = None,
    repo: Optional[str] = None,
) -> str:
    """Build the deterministic Chinese 11-question audit block with explicit Rmc inspection coordinates."""
    device = (rmc_device or DEFAULT_RMC_DEVICE).strip()
    target_repo = (repo or DEFAULT_TARGET_REPO).strip()
    base_ref = (trusted_ref or "main").strip()
    sha_ref = (release_sha or "HEAD").strip()
    lines = [
        "## 核查依据与通过 Rmc 直接核查仓库（回答 Q1–Q11 前强制执行）",
        f"- Rmc 设备：`{device}`",
        f"- 目标仓库：`{target_repo}`",
        f"- Diff 范围：`{base_ref}..{sha_ref}`",
        (
            f"- 工具可用时：若当前会话具备 `{device}` 上的 Rmc 工具（`exec_command`、`read`、`search`）或 GitHub 工具，"
            f"通过 `gh api repos/{target_repo}/compare/{base_ref}...{sha_ref}`、`gh pr view`、`gh issue view` "
            f"或用户可读工作区中的 `git diff {base_ref}..{sha_ref}` 直接核查包含的 PR、其关联 Issue、原始 diff、修改的源码文件以及真实测试/CI 日志。"
        ),
        (
            "- 无工具无状态会话（如 Gemini Bridge 或未挂载 Rmc/GitHub MCP 的 `chatgpt.com` 会话）："
            "严禁仅因当前会话未挂载 Rmc 或 GitHub 工具而直接 Fail-Closed `REJECT`。"
            "本提示词中由可信 release-train runner 采集并内联的 `## Changed Files`、`## Diff Summary`（含 `### Included Commits` 与 `### Inline Unified Diff`）、"
            "Stage 1 Owner 审批记录（若本次变更触发模块主理人）及 `Pre-Gate Machine Evidence Verification`（含必需 CI 门禁与审阅证据校验）即为本次审计的权威证据包；"
            "请直接基于这些内联 diff 与证据逐条严格回答 Q1–Q11。若内联 diff 暴露真实技术/安全/契约缺陷，或内联 diff/关键证据缺失导致实质风险无法核验，仍必须 Fail-Closed `REJECT`。"
        ),
        "",
    ]
    return "\n".join(lines) + "\n" + ELEVEN_QUESTIONS_PROMPT_BLOCK


_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_HTML_PRE_CODE_OPEN_RE = re.compile(r"<(pre|code)\b[^>]*>", re.IGNORECASE)
_HTML_PRE_CLOSE_RE = re.compile(r"</pre\s*>", re.IGNORECASE)
_HTML_CODE_CLOSE_RE = re.compile(r"</code\s*>", re.IGNORECASE)


def _find_closing_backticks(s: str, start: int, ticks: int) -> int:
    n = len(s)
    close_pat = "`" * ticks
    k = start
    while True:
        pos = s.find(close_pat, k)
        if pos == -1:
            return -1
        before_ok = pos == 0 or s[pos - 1] != "`"
        after_ok = (pos + ticks) >= n or s[pos + ticks] != "`"
        if before_ok and after_ok:
            return pos
        k = pos + 1


def _strip_non_authoritative_text(text: str, *, strip_inline_backticks: bool = True) -> str:
    """Single-pass left-to-right scanner stripping blockquotes, fences, HTML comments, <pre>/<code>, and optionally inline backticks."""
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
            found = _find_closing_backticks(s, j, ticks)
            if found == -1:
                if strip_inline_backticks:
                    break
                out.append(s[i:j])
                i = j
                continue
            if not strip_inline_backticks:
                out.append(s[i : found + ticks])
            i = found + ticks
            continue

        out.append(s[i])
        i += 1
    return "".join(out)


def strip_non_authoritative_block_markdown(text: str) -> str:
    """Strip fenced code blocks, blockquotes, HTML comments, and <pre>/<code> while preserving inline backticks."""
    return _strip_non_authoritative_text(text, strip_inline_backticks=False)


def mask_inline_backticks_preserving_offsets(text: str) -> str:
    """Replace inline backtick spans with spaces (preserving newlines and exact character offsets)."""
    s = text or ""
    n = len(s)
    out: list[str] = []
    i = 0
    while i < n:
        if s[i] == "`":
            j = i
            while j < n and s[j] == "`":
                j += 1
            ticks = j - i
            found = _find_closing_backticks(s, j, ticks)
            end = n if found == -1 else found + ticks
            out.extend("\n" if ch == "\n" else " " for ch in s[i:end])
            i = end
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


_Q_LINE_RE = re.compile(
    r"^\s*(?:(?:#{1,6}\s+)|(?:[-*+]|\d+[.)])\s+)?(?:[*_`]{1,3})?\s*"
    r"(Q(?:10|11|[1-9]))\s*(?:[*_`]{1,3})?\s*(?:[:：.)）]|(?=\s*$))\s*(?:[*_`]{1,3})?\s*(.*?)\s*$",
    re.IGNORECASE,
)
_MD_HEADING_RE = re.compile(r"^\s*#{1,6}\s+")
_APPROVAL_HEADER_RE = re.compile(r"AIMBA_RELEASE_APPROVAL\s*:", re.IGNORECASE)
_BOILERPLATE_ANSWERS = frozenset({
    "ok", "lgtm", "yes", "no", "none", "na", "n/a", "pass", "passed", "good", "fine",
    "是", "否", "无", "没有", "通过", "正常", "没问题", "已验证", "已完成", "符合",
})
_MIN_ANSWER_CHARS = 6


def prompt_requires_eleven_questions(prompt: str) -> bool:
    """Return True when the owner evaluation prompt mandates the 11-question audit."""
    return ELEVEN_QUESTIONS_MARKER in (prompt or "")


def _normalize_alnum_text(text: str) -> str:
    return "".join(
        ch for ch in (text or "").lower()
        if not unicodedata.category(ch).startswith("P") and not ch.isspace()
    )


def _is_substantive_answer(raw: str, *, qid: str = "") -> bool:
    cleaned = re.sub(r"[`*_~]+", "", raw or "").strip()
    if not cleaned:
        return False
    normalized = _normalize_alnum_text(cleaned)
    qtext = _ELEVEN_QUESTIONS_MAP.get(qid.upper(), "") if qid else ""
    if qtext:
        norm_q = _normalize_alnum_text(qtext)
        if norm_q and norm_q in normalized:
            normalized = normalized.replace(norm_q, "")
    if len(normalized) < _MIN_ANSWER_CHARS:
        return False
    return normalized not in _BOILERPLATE_ANSWERS


def parse_eleven_questions_answers(body: str, *, pre_sliced: bool = False) -> Dict[str, str]:
    """Extract Q1..Q11 answers appearing before the final AIMBA_RELEASE_APPROVAL block."""
    clean = strip_non_authoritative_block_markdown(body or "")
    if pre_sliced:
        prefix = clean
    else:
        header_matches = list(_APPROVAL_HEADER_RE.finditer(mask_inline_backticks_preserving_offsets(clean)))
        prefix = clean[:header_matches[-1].start()] if header_matches else clean
    chunks: Dict[str, list[str]] = {}
    current_qid: Optional[str] = None
    for line in prefix.splitlines():
        m = _Q_LINE_RE.match(line)
        if m:
            current_qid = m.group(1).upper()
            first = m.group(2).strip()
            chunks[current_qid] = [first] if first else []
        elif current_qid is not None:
            if _MD_HEADING_RE.match(line):
                current_qid = None
            elif line.strip():
                chunks[current_qid].append(line.strip())
    return {qid: "\n".join(parts).strip() for qid, parts in chunks.items()}


def validate_eleven_questions_reply(
    body: str,
    *,
    expected_owner: str = "",
    pre_sliced: bool = False,
) -> Tuple[bool, str]:
    """Fail-Closed check that all Q1..Q11 answers are present and substantive before the approval block."""
    answers = parse_eleven_questions_answers(body, pre_sliced=pre_sliced)
    prefix = f"Owner {expected_owner}: " if expected_owner else ""
    missing = [qid for qid, _ in ELEVEN_QUESTIONS if qid not in answers]
    if missing:
        return False, (
            f"{prefix}missing mandatory 11-question audit items ({', '.join(missing)}) "
            "before AIMBA_RELEASE_APPROVAL (Fail-Closed)"
        )
    weak = [qid for qid, _ in ELEVEN_QUESTIONS if not _is_substantive_answer(answers[qid], qid=qid)]
    if weak:
        return False, (
            f"{prefix}non-substantive/boilerplate 11-question audit answers ({', '.join(weak)}) (Fail-Closed)"
        )
    return True, "OK"

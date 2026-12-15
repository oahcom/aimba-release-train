#!/usr/bin/env python3
"""Mandatory 11-Question Adversarial Release Audit contract & Fail-Closed validator."""
from __future__ import annotations

import functools
import re
import unicodedata
from bisect import bisect_left
from typing import Any, Dict, Optional, Tuple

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

ELEVEN_QUESTIONS_PROMPT_BLOCK = (
    f"## 强制十一问发布审计（{ELEVEN_QUESTIONS_MARKER}）\n"
    "在输出 `AIMBA_RELEASE_APPROVAL:` 之前，必须独立核查包含的 PR、其关联 Issue、原始 diff 和真实测试/CI 日志，"
    "并逐条用具体、可验证的发现回答以下全部 11 个问题"
    "（每题一行，使用 `Q1:` 至 `Q11:`；空白或敷衍回答将触发 Fail-Closed 拒收）：\n"
    + "".join(f"- {qid}: {qtext}\n" for qid, qtext in ELEVEN_QUESTIONS)
    + "\n"
)

_LEADING_YAML_FRONTMATTER_RE = re.compile(
    r"^\ufeff?---[ \t]*\r?\n(?:.*?\r?\n)??---[ \t]*(?:\r?\n|$)",
    re.DOTALL,
)

_EN_BEFORE_ZH_SECTION_RE = re.compile(
    r"(?m)^##\s+English\s*$.*?(?=^##\s+中文\s*$)",
    re.DOTALL,
)


def strip_leading_yaml_frontmatter(text: str) -> str:
    """Strip a leading YAML frontmatter block (`--- ... ---` or empty `---\n---`) at the very start of a prompt document.

    Never touches horizontal rules (`---`) later in the document, and leaves the text
    unchanged when no closing `---` delimiter exists.
    """
    if not text:
        return text
    match = _LEADING_YAML_FRONTMATTER_RE.match(text)
    if not match:
        return text
    return text[match.end():].lstrip("\r\n")


def extract_zh_owner_prompt(text: str) -> str:
    """Strip leading YAML frontmatter and the duplicate `## English` section when an owner prompt contains both `## English` and `## 中文`."""
    if not text:
        return text
    stripped = strip_leading_yaml_frontmatter(text)
    return _EN_BEFORE_ZH_SECTION_RE.sub("", stripped, count=1).strip()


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
        "## 通过 Rmc 直接核查仓库（回答 Q1–Q11 前强制执行）",
        f"- Rmc 设备：`{device}`",
        f"- 目标仓库：`{target_repo}`",
        f"- Diff 范围：`{base_ref}..{sha_ref}`",
        (
            f"- 核查方式：回答 Q1–Q11 之前，必须使用你在 `{device}` 上的 Rmc 工具（`exec_command`、`read`、`search`），"
            f"通过 `gh api repos/{target_repo}/compare/{base_ref}...{sha_ref}`、`gh pr view`、`gh issue view` "
            f"或用户可读工作区中的 `git diff {base_ref}..{sha_ref}` 直接核查包含的 PR、其关联 Issue、原始 diff、修改的源码文件以及真实测试/CI 日志。"
        ),
        "",
    ]
    return "\n".join(lines) + "\n" + ELEVEN_QUESTIONS_PROMPT_BLOCK


_FENCE_LINE_RE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_HTML_PRE_CODE_OPEN_RE = re.compile(r"<(pre|code)\b[^>]*>", re.IGNORECASE)
_HTML_PRE_CODE_TAG_START_RE = re.compile(r"<(pre|code)\b", re.IGNORECASE)
_HTML_PRE_CODE_CLOSE_RE = re.compile(r"</(pre|code)[ \t\r\n\x0c]*>", re.IGNORECASE)
_HTML_RAWTEXT_OPEN_START_RE = re.compile(
    r"<(script|style|textarea|title|xmp|iframe|noembed|noframes|noscript)\b",
    re.IGNORECASE,
)
_HTML_RAWTEXT_CLOSE_RE_MAP = {
    tag: re.compile(rf"</{tag}(?=[ \t\r\n\x0c>/])", re.IGNORECASE)
    for tag in ("script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript")
}
_HTML_ANY_TAG_START_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9:-]*\b")
_HTML_INLINE_OPEN_TAG_RE = re.compile(r"</?[A-Za-z][A-Za-z0-9:-]*(?=[ \t\r\n\x0c/])")
_HTML_INLINE_SCAN_TRIGGER_RE = re.compile(r"<(?:/?[A-Za-z][A-Za-z0-9:-]*[ \t\r\n\x0c/]|[!/?])")
_DOCTYPE_TOK_RE = re.compile(r"""["'\[\]>]|<!--""")
_PI_TOK_RE = re.compile(r"""["'>]""")
_ASCII_NON_LF_RE = re.compile(r"[\r\x0b\x0c\x1c-\x1f]")
_LINE_START_GT_RE = re.compile(r"(?:^|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029])[^\S\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]*>")
_HTML_COMMENT_END_RE = re.compile(r"--!?>")
_LINE_BREAK_CHARS = frozenset("\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029")
_LINE_BREAK_RE = re.compile(r"\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]")
_NEXT_INTERESTING_RE = re.compile(r"[<`]|(?:\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029])(?=[>`~]|\s)")
_NEXT_INTERESTING_NO_HTML_RE = re.compile(r"`|(?:\r\n|[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029])(?=[>`~]|\s)")
_AUTH_LT_SECOND_CHARS = frozenset("pcstinxPCSTINX")


def _has_auth_html_marker(s: str) -> bool:
    return "<" in s and (
        "<!--" in s
        or _HTML_PRE_CODE_TAG_START_RE.search(s) is not None
        or _HTML_RAWTEXT_OPEN_START_RE.search(s) is not None
    )


def _has_html_for_scan(s: str, has_auth_html: bool) -> bool:
    if has_auth_html:
        return True
    return "<" in s and ">" in s and ("`" in s or "~" in s or _LINE_START_GT_RE.search(s) is not None) and _HTML_INLINE_SCAN_TRIGGER_RE.search(s) is not None


@functools.lru_cache(maxsize=64)
def _get_close_fence_re(fchar: str, flen: int, lf_only: bool) -> re.Pattern[str]:
    esc = re.escape(fchar)
    lb = r"[\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]"
    return (
        re.compile(rf"^[ \t]*{esc}{{{flen},}}[ \t]*$", re.MULTILINE)
        if lf_only
        else re.compile(rf"(?:^|(?<={lb}))[^\S\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]*{esc}{{{flen},}}[^\S\n\r\x0b\x0c\x1c\x1d\x1e\x85\u2028\u2029]*(?=$|{lb})")
    )


def _next_interesting_bt_only(s: str, i: int) -> int:
    pos = s.find("`", i + 1)
    if pos == -1:
        return len(s)
    k = pos - 1
    while k >= i and s[k] not in _LINE_BREAK_CHARS and s[k].isspace():
        k -= 1
    return k + 1 if k >= i and s[k] in _LINE_BREAK_CHARS else pos

def _next_line_span(s: str, start: int) -> Tuple[int, int]:
    """Return ``(line_end, next_start)`` aligned with Python ``str.splitlines()`` boundaries."""
    m = _LINE_BREAK_RE.search(s, start)
    if m is None:
        n = len(s)
        return n, n
    return m.start(), m.end()


def _skip_blockquote_lines(s: str, pos: int) -> int:
    """Advance past lazy-continued blockquote lines until a blank line or block boundary."""
    n = len(s)
    while pos < n:
        next_end, next_pos = _next_line_span(s, pos)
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
        pos = next_pos
    return pos


def _find_html_tag_end(
    s: str, start: int, next_gt: int, memo: Optional[list[Any]] = None
) -> Tuple[int, int]:
    """Find the unquoted ``>`` closing an HTML start tag from ``start`` in O(N) amortized time."""
    if next_gt == -1:
        return -1, -1
    if next_gt < start:
        next_gt = s.find(">", start)
        if next_gt == -1:
            return -1, -1
    gt = next_gt
    if gt == start: return gt, gt
    memo_len = len(memo) if memo is not None else 0
    m3 = m4 = -1
    if memo is None:
        dq_in = next_dq = s.find('"', start, gt)
        sq_in = next_sq = s.find("'", start, gt)
    else:
        next_dq, next_sq, failed_quotes = memo[:3]
        if next_dq != -1 and next_dq < start:
            next_dq = memo[0] = s.find('"', start)
        if next_sq != -1 and next_sq < start:
            next_sq = memo[1] = s.find("'", start)
        dq_in = next_dq if next_dq != -1 and next_dq < gt else -1
        sq_in = next_sq if next_sq != -1 and next_sq < gt else -1
        if memo_len > 3:
            m3 = memo[3]
            if m3 != -1 and m3 < start:
                m3 = memo[3] = s.find("</", start)
            if m3 != -1 and m3 < gt:
                return -1, next_gt
            if memo_len > 4:
                m4 = memo[4]
                if m4 != -1 and m4 < start:
                    m4 = memo[4] = s.find("\n", start)
                if m4 != -1 and m4 < gt:
                    return -1, next_gt
    if dq_in == -1 and sq_in == -1:
        if memo_len > 5:
            m5 = memo[5]
            if m5 != -1 and m5 < start:
                m5 = memo[5] = s.find("<", start)
            if m5 != -1 and m5 < gt:
                return -1, next_gt
        return gt, gt
    pos = dq_in if sq_in == -1 or (dq_in != -1 and dq_in < sq_in) else sq_in
    cur_lt = -1
    if memo_len > 5:
        cur_lt = memo[5]
        if cur_lt != -1 and cur_lt < start:
            cur_lt = memo[5] = s.find("<", start)
        if cur_lt != -1 and cur_lt < pos:
            return -1, next_gt
    if memo is not None and pos in failed_quotes:
        return -1, next_gt
    first_pos = pos
    extra_visited: list[int] | None = None
    cur_dq, cur_sq = next_dq, next_sq

    def _mark_fail() -> Tuple[int, int]:
        if memo is not None:
            failed_quotes.update(extra_visited) if extra_visited is not None else failed_quotes.add(first_pos)
            return -1, next_gt
        return -1, gt

    while True:
        if memo is not None:
            if pos in failed_quotes:
                return _mark_fail()
            if pos != first_pos:
                extra_visited = [first_pos, pos] if extra_visited is None else (extra_visited.append(pos) or extra_visited)
        close_q = s.find(s[pos], pos + 1)
        if close_q == -1:
            return _mark_fail()
        p = close_q + 1
        if p > gt:
            gt = s.find(">", p)
            if gt == -1:
                return _mark_fail()
            if memo is None:
                cur_dq = cur_sq = -2
        if m3 != -1:
            if m3 < pos: m3 = memo[3] = s.find("</", pos)  # type: ignore[index]
            if m3 != -1 and m3 < gt: return _mark_fail()
        if m4 != -1:
            if m4 < pos: m4 = memo[4] = s.find("\n", pos)  # type: ignore[index]
            if m4 != -1 and m4 < gt: return _mark_fail()
        if memo_len > 5:
            if cur_lt != -1 and cur_lt < p: cur_lt = s.find("<", p)
            lim = cur_lt if cur_lt != -1 and cur_lt < gt else gt
            if cur_dq != -1 and cur_dq < p: cur_dq = s.find('"', p, lim)
            if cur_sq != -1 and cur_sq < p: cur_sq = s.find("'", p, lim)
            dq_in = cur_dq if cur_dq != -1 and cur_dq < lim else -1
            sq_in = cur_sq if cur_sq != -1 and cur_sq < lim else -1
            if dq_in == -1 and sq_in == -1:
                if cur_lt != -1 and cur_lt < gt: return _mark_fail()
                memo[5] = cur_lt  # type: ignore[index]
                return gt, gt
            pos = dq_in if sq_in == -1 or (dq_in != -1 and dq_in < sq_in) else sq_in
            continue
        if memo is None:
            if cur_dq != -1 and cur_dq < p: cur_dq = s.find('"', p, gt)
            if cur_sq != -1 and cur_sq < p: cur_sq = s.find("'", p, gt)
            dq_in, sq_in = cur_dq, cur_sq
        else:
            if cur_dq != -1 and cur_dq < p: cur_dq = s.find('"', p)
            if cur_sq != -1 and cur_sq < p: cur_sq = s.find("'", p)
            dq_in = cur_dq if cur_dq != -1 and cur_dq < gt else -1
            sq_in = cur_sq if cur_sq != -1 and cur_sq < gt else -1
        if dq_in == -1 and sq_in == -1: return gt, gt
        pos = dq_in if sq_in == -1 or (dq_in != -1 and dq_in < sq_in) else sq_in


def _find_doctype_or_pi_end(
    s: str, start: int, is_pi: bool, next_gt: int, state: list[Any]
) -> Tuple[int, int]:
    """Strict O(N) mode-isolated quote-, subset-, and comment-aware scanner for DOCTYPE/PI."""
    if next_gt == -1 or (next_gt < start and (next_gt := s.find(">", start)) == -1):
        return -1, -1
    if len(state) < 7:
        state.extend([-2, -2, set(), -2, set(), set()])
    if is_pi:
        next_pi = state[1]
        if next_pi != -1 and next_pi < start:
            next_pi = state[1] = s.find("?>", start)
        tok_idx, tok_re, failed_d0, failed_lb = 2, _PI_TOK_RE, state[3], None
    else:
        next_pi, tok_idx, tok_re, failed_d0, failed_lb = -1, 4, _DOCTYPE_TOK_RE, state[5], state[6]
    first_tok = state[tok_idx]
    if first_tok != -1 and first_tok < start:
        m0 = tok_re.search(s, start)
        first_tok = state[tok_idx] = -1 if m0 is None else m0.start()
    if first_tok == -1 or first_tok in failed_d0:
        return -1, next_gt
    pos, depth, first_gt, lb_stack, visited_d0 = first_tok, 0, -1, [], []
    while True:
        ch = s[pos]
        if depth == 0 and ch != ">":
            if pos in failed_d0: break
            visited_d0.append(pos)
        if ch in ('"', "'"):
            if (cq := s.find(ch, pos + 1)) == -1: break
            p = cq + 1
        elif ch == "<":
            if depth > 0:
                if (ce := s.find("-->", pos + 4)) == -1: break
                p = ce + 3
            else:
                p = pos + 4
        elif ch == "[":
            if failed_lb is not None and pos in failed_lb: break
            depth += 1; lb_stack.append(pos); p = pos + 1
        elif ch == "]":
            if depth > 0: depth -= 1; lb_stack.pop()
            p = pos + 1
        elif is_pi:
            if pos > start and s[pos - 1] == "?":
                return pos, (pos if next_gt < pos else next_gt)
            first_gt = pos if first_gt == -1 else first_gt
            if next_pi == -1:
                return first_gt, (first_gt if next_gt < first_gt else next_gt)
            p = pos + 1
        elif depth == 0:
            return pos, (pos if next_gt < pos else next_gt)
        else:
            p = pos + 1
        if (m := tok_re.search(s, p)) is None: break
        pos = m.start()
    if is_pi and first_gt != -1:
        return first_gt, (first_gt if next_gt < first_gt else next_gt)
    failed_d0.update(visited_d0)
    if failed_lb is not None: failed_lb.update(lb_stack)
    return -1, next_gt


def _try_skip_inline_html_tag(
    s: str, i: int, next_gt: int, memo: list[Any], cdata_cursor: Optional[list[Any]] = None
) -> Tuple[int, int]:
    ch1 = s[i + 1 : i + 2]
    if not ch1: return -1, next_gt
    if ch1 == "!":
        if s.startswith("[CDATA[", i + 2):
            cd_end = s.find("]]>", i + 9) if cdata_cursor is None else (
                cdata_cursor[0] if (cdata_cursor[0] == -1 or cdata_cursor[0] >= i + 9) else (cdata_cursor.__setitem__(0, s.find("]]>", i + 9)) or cdata_cursor[0])
            )
            if cd_end != -1:
                end_gt = cd_end + 2
                return end_gt, (end_gt if next_gt != -1 and next_gt < end_gt else next_gt)
        elif s[i + 2 : i + 9].upper() == "DOCTYPE":
            return _find_doctype_or_pi_end(s, i + 9, False, next_gt, cdata_cursor if cdata_cursor is not None else [-2])
        elif s.startswith("--", i + 2):
            return -1, next_gt
        if next_gt == -1 or (next_gt < i + 2 and (next_gt := s.find(">", i + 2)) == -1): return -1, -1
        return next_gt, next_gt
    if ch1 == "?":
        return _find_doctype_or_pi_end(s, i + 2, True, next_gt, cdata_cursor if cdata_cursor is not None else [-2])
    if ch1.isalpha() or (ch1 == "/" and s[i + 2 : i + 3].isalpha()):
        m = _HTML_INLINE_OPEN_TAG_RE.match(s, i)
        return (-1, next_gt) if m is None else _find_html_tag_end(s, m.end(), next_gt, memo=memo)
    if ch1 == "/":
        if next_gt == -1 or (next_gt < i + 2 and (next_gt := s.find(">", i + 2)) == -1): return -1, -1
        return next_gt, next_gt
    return -1, next_gt


def _advance_plain_chunk(
    s: str, i: int, n: int, next_re: re.Pattern[str] = _NEXT_INTERESTING_RE
) -> Tuple[str, int]:
    if s[i] in _LINE_BREAK_CHARS:
        nxt = i + 2 if s[i] == "\r" and i + 1 < n and s[i + 1] == "\n" else i + 1
        return s[i:nxt], nxt
    sm = next_re.search(s, i + 1)
    if sm is None:
        return s[i:n], n
    nxt = sm.end() if sm.group(0)[0] in _LINE_BREAK_CHARS else sm.start()
    return s[i:nxt], nxt


def _skip_fenced_block(s: str, pos: int, fchar: str, flen: int, lf_only: bool = False) -> int:
    m = _get_close_fence_re(fchar, flen, lf_only).search(s, pos)
    if m is None:
        return -1
    end = m.end()
    n = len(s)
    if end < n:
        if s[end] == "\r" and end + 1 < n and s[end + 1] == "\n":
            return end + 2
        if s[end] in _LINE_BREAK_CHARS:
            return end + 1
    return end


def _skip_auth_html_block(s: str, i: int, next_gt: int) -> Tuple[int, int]:
    ch1 = s[i + 1 : i + 2]
    if ch1 == "!":
        return (_find_html_comment_end(s, i), next_gt) if s.startswith("--", i + 2) else (-2, next_gt)
    if ch1 in "pPcC":
        tm = _HTML_PRE_CODE_TAG_START_RE.match(s, i)
        if tm is not None:
            tag_end, next_gt = _find_html_tag_end(s, tm.end(), next_gt)
            if tag_end == -1:
                return -1, next_gt
            after_open = tag_end + 1
            if _is_html_self_closing(s, tm.end(), tag_end):
                return after_open, next_gt
            return _skip_nested_html_tag(s, after_open, tm.group(1).lower()), next_gt
    if ch1 in "sStTxXiInN":
        rm = _HTML_RAWTEXT_OPEN_START_RE.match(s, i)
        if rm is not None:
            return _skip_rawtext_element(s, rm, next_gt)
    return -2, next_gt


def _find_html_comment_end(s: str, lt: int) -> int:
    """Return index immediately after ``-->`` or HTML5 ``--!>`` comment close, or ``-1`` if unclosed."""
    m = _HTML_COMMENT_END_RE.search(s, lt + 4)
    return -1 if m is None else m.end()


_HTML_WS = frozenset(" \t\r\n\x0c")


def _is_html_self_closing(s: str, tag_name_end: int, tag_end: int) -> bool:
    """Return True only if ``/`` immediately before ``>`` is a valid HTML5 self-closing solidus."""
    if tag_end - 1 < tag_name_end or s[tag_end - 1] != "/":
        return False
    # 0=before_attr, 1=attr_name, 2=after_attr_name, 3=before_val, 4=dq, 5=sq, 6=unquoted, 7=after_quoted, 8=self_closing
    state = 0
    for ch in s[tag_name_end:tag_end]:
        if state in (0, 7, 8):
            state = 0 if ch in _HTML_WS else (8 if ch == "/" else 1)
        elif state in (1, 2):
            state = 2 if ch in _HTML_WS else (3 if ch == "=" else (8 if ch == "/" else (1 if state == 2 else state)))
        elif state == 3:
            if ch not in _HTML_WS:
                state = 4 if ch == '"' else (5 if ch == "'" else 6)
        elif state == 4:
            if ch == '"':
                state = 7
        elif state == 5:
            if ch == "'":
                state = 7
        elif state == 6 and ch in _HTML_WS:
            state = 0
    return state == 8


def _skip_rawtext_element(s: str, rm: re.Match[str], next_gt: int) -> Tuple[int, int]:
    """Skip an HTML5 RAWTEXT/RCDATA element using quote-aware tag-end scanning."""
    raw_tag = rm.group(1).lower()
    tag_end, next_gt = _find_html_tag_end(s, rm.end(), next_gt)
    if tag_end == -1:
        return -1, next_gt
    rcm = _HTML_RAWTEXT_CLOSE_RE_MAP[raw_tag].search(s, tag_end + 1)
    if rcm is None:
        return -1, next_gt
    close_gt, next_gt = _find_html_tag_end(s, rcm.end(), next_gt)
    if close_gt == -1:
        return -1, next_gt
    return close_gt + 1, next_gt


def _skip_nested_html_tag(s: str, start: int, tag: str) -> int:
    """Strict O(N) nested ``<pre>``/``<code>`` skipper; returns end offset after outer close or ``-1`` if unclosed."""
    stack: list[str] = [tag.lower()]
    pos = start
    n = len(s)
    next_gt = -2
    while stack:
        lt = s.find("<", pos)
        if lt == -1:
            return -1
        ch1 = s[lt + 1] if lt + 1 < n else ""
        if ch1 == "!" and s.startswith("<!--", lt):
            end = _find_html_comment_end(s, lt)
            if end == -1:
                return -1
            pos = end
            continue
        if ch1 == "/" and (cm := _HTML_PRE_CODE_CLOSE_RE.match(s, lt)) is not None:
            if cm.group(1).lower() != stack[-1]:
                return -1
            stack.pop()
            pos = cm.end()
            continue
        if ch1 in "pPcC" and (om := _HTML_PRE_CODE_TAG_START_RE.match(s, lt)) is not None:
            om_end = om.end()
            if om_end < n and s[om_end] == ">":
                stack.append("code" if ch1 in "cC" else "pre")
                pos = om_end + 1
                continue
            tag_end, next_gt = _find_html_tag_end(s, om_end, next_gt)
            if tag_end == -1:
                return -1
            if s[tag_end - 1] != "/" or not _is_html_self_closing(s, om_end, tag_end):
                stack.append("code" if ch1 in "cC" else "pre")
            pos = tag_end + 1
            continue
        if ch1 in "sStTxXiInN" and (rm := _HTML_RAWTEXT_OPEN_START_RE.match(s, lt)) is not None:
            raw_end, next_gt = _skip_rawtext_element(s, rm, next_gt)
            if raw_end == -1:
                return -1
            pos = raw_end
            continue
        if (am := _HTML_ANY_TAG_START_RE.match(s, lt)) is not None:
            tag_end, next_gt = _find_html_tag_end(s, am.end(), next_gt)
            if tag_end == -1:
                return -1
            pos = tag_end + 1
            continue
        pos = lt + 1
    return pos


def _find_closing_backticks(s: str, start: int, ticks: int, end: Optional[int] = None) -> int:
    n = len(s) if end is None else min(end, len(s))
    if ticks == 1:
        k = start
        while True:
            pos = s.find("`", k, n)
            if pos == -1:
                return -1
            if pos + 1 >= n or s[pos + 1] != "`":
                return pos
            k = pos + 2
            while k < n and s[k] == "`":
                k += 1
    close_pat = "`" * ticks
    k = start
    while True:
        pos = s.find(close_pat, k, n)
        if pos == -1:
            return -1
        run_end = pos + ticks
        while run_end < n and s[run_end] == "`":
            run_end += 1
        if (pos == 0 or s[pos - 1] != "`") and run_end == pos + ticks:
            return pos
        k = run_end


def _find_closing_backticks_cached(
    s: str, j: int, ticks: int, limit: int, bt_runs: Optional[Dict[int, list[int]]]
) -> Tuple[int, Optional[Dict[int, list[int]]]]:
    """O(N)-amortized closing backtick matcher using a lazy per-length run index."""
    if bt_runs is None:
        if ticks == 1:
            cand = s.find("`", j, limit)
            if cand == -1: return -1, None
            if cand + 1 >= limit or s[cand + 1] != "`":
                return cand, None
        bt_runs = {}
        n, k = len(s), j
        while k < n:
            pos = s.find("`", k)
            if pos == -1:
                break
            run_end = pos + 1
            while run_end < n and s[run_end] == "`":
                run_end += 1
            bt_runs.setdefault(run_end - pos, []).append(pos)
            k = run_end
    positions = bt_runs.get(ticks)
    if not positions:
        return -1, bt_runs
    idx = bisect_left(positions, j)
    if idx < len(positions) and positions[idx] < limit:
        return positions[idx], bt_runs
    return -1, bt_runs


def _strip_non_authoritative_text(text: str, *, strip_inline_backticks: bool = True) -> str:
    stripped, _aborted = _strip_non_authoritative_text_with_meta(text, strip_inline_backticks=strip_inline_backticks)
    return stripped


def _strip_non_authoritative_text_with_meta(
    text: str, *, strip_inline_backticks: bool = True
) -> Tuple[str, bool]:
    """Single-pass left-to-right scanner stripping blockquotes, fences, HTML comments, <pre>/<code>, and optionally inline backticks."""
    full, block, aborted = strip_non_authoritative_both_with_meta(text)
    return (full if strip_inline_backticks else block), aborted


def strip_non_authoritative_block_markdown(text: str) -> str:
    """Strip fenced code blocks, blockquotes, HTML comments, and <pre>/<code> while preserving inline backticks."""
    return _strip_non_authoritative_text(text, strip_inline_backticks=False)


def strip_non_authoritative_both(text: str) -> Tuple[str, str]:
    """Single-pass scanner returning ``(strip_all, strip_block_only)`` without scanning ``text`` twice."""
    full, block, _aborted = strip_non_authoritative_both_with_meta(text)
    return full, block


def strip_non_authoritative_both_with_meta(text: str) -> Tuple[str, str, bool]:
    """Single-pass scanner returning ``(strip_all, strip_block_only, aborted_unclosed)``."""
    s = text or ""
    n = len(s)
    has_bt = "`" in s
    out_full: list[str] = []
    out_block: list[str] = []
    full_frozen = False
    diverged = False
    i = 0
    next_gt = -2
    has_auth_html = _has_auth_html_marker(s)
    has_html_for_scan = _has_html_for_scan(s, has_auth_html)
    bt_only = (not has_html_for_scan) and (">" not in s) and ("~" not in s)
    lf_only = s.isascii() and _ASCII_NON_LF_RE.search(s) is None
    next_re = _NEXT_INTERESTING_RE if has_html_for_scan else _NEXT_INTERESTING_NO_HTML_RE
    tag_memo: list[Any] = [-2, -2, set()]
    cdata_cursor: list[Any] = [-2]
    bt_runs: Optional[Dict[int, list[int]]] = None
    aborted_unclosed = False
    while i < n:
        if (i == 0 or s[i - 1] in _LINE_BREAK_CHARS) and (s[i] in ">`~" or s[i].isspace()):
            line_end, next_start = _next_line_span(s, i)
            line = s[i:line_end]
            if line.lstrip().startswith(">"):
                i = _skip_blockquote_lines(s, next_start)
                continue
            fm = _FENCE_LINE_RE.match(line)
            if fm:
                fence = fm.group(1)
                pos = _skip_fenced_block(s, next_start, fence[0], len(fence), lf_only)
                if pos == -1:
                    aborted_unclosed = True
                    break
                i = pos
                continue

        if has_html_for_scan and s[i] == "<":
            nxt = s[i + 1 : i + 2]
            if has_auth_html:
                if nxt == "!" and s.startswith("--", i + 2):
                    nxt_i = _find_html_comment_end(s, i)
                    if nxt_i == -1:
                        aborted_unclosed = True
                        break
                    i = nxt_i
                    continue
                if nxt in _AUTH_LT_SECOND_CHARS:
                    nxt_i, next_gt = _skip_auth_html_block(s, i, next_gt)
                    if nxt_i == -1:
                        aborted_unclosed = True
                        break
                    if nxt_i != -2:
                        i = nxt_i
                        continue
            if nxt and (nxt.isalpha() or nxt in "/!?"):
                tag_end, next_gt = _try_skip_inline_html_tag(s, i, next_gt, tag_memo, cdata_cursor)
                if tag_end != -1:
                    chunk = s[i : tag_end + 1]
                    out_block.append(chunk)
                    if has_bt and not full_frozen:
                        out_full.append(chunk)
                    i = tag_end + 1
                    continue

        if has_bt and s[i] == "`":
            j = i
            while j < n and s[j] == "`":
                j += 1
            ticks = j - i
            found, bt_runs = _find_closing_backticks_cached(s, j, ticks, n, bt_runs)
            if found == -1:
                full_frozen = True
                diverged = True
                out_block.append(s[i:j])
                i = j
                continue
            diverged = True
            out_block.append(s[i : found + ticks])
            i = found + ticks
            continue

        if bt_only:
            nxt_i = _next_interesting_bt_only(s, i)
            chunk, i = s[i:nxt_i], nxt_i
        else:
            chunk, i = _advance_plain_chunk(s, i, n, next_re)
        out_block.append(chunk)
        if has_bt and not full_frozen:
            out_full.append(chunk)
    block_res = "".join(out_block)
    return ("".join(out_full), block_res, aborted_unclosed) if diverged else (block_res, block_res, aborted_unclosed)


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
            span = s[i:end]
            if "\n" not in span:
                out.append(" " * len(span))
            else:
                out.append("".join("\n" if ch == "\n" else " " for ch in span))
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


_ELEVEN_QUESTIONS_HEADER_RE = re.compile(
    rf"^##[ \t]+强制十一问发布审计（{re.escape(ELEVEN_QUESTIONS_MARKER)}）[ \t]*\r?$",
    re.MULTILINE,
)


def prompt_requires_eleven_questions(prompt: str) -> bool:
    """Return True when the owner evaluation prompt mandates the 11-question audit."""
    return bool(_ELEVEN_QUESTIONS_HEADER_RE.search(prompt or ""))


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


def strip_code_for_conflict_scan(text: str, *, strip_block_markdown: bool = True) -> str:
    """Strip optional block-level non-authoritative markdown and single-line paired inline backticks without truncating on unclosed backticks."""
    s = strip_non_authoritative_block_markdown(text or "") if strip_block_markdown else (text or "")
    if "`" not in s: return s
    n = len(s)
    out: list[str] = []
    i = 0
    line_end = -1
    bt_runs: Optional[Dict[int, list[int]]] = None
    while i < n:
        bt = s.find("`", i)
        if bt == -1:
            out.append(s[i:])
            break
        if bt > i:
            out.append(s[i:bt])
        j = bt
        while j < n and s[j] == "`":
            j += 1
        ticks = j - bt
        if line_end < j:
            line_end = s.find("\n", j)
            if line_end == -1: line_end = n
        found, bt_runs = _find_closing_backticks_cached(s, j, ticks, line_end, bt_runs)
        if found != -1:
            out.append(" ")
            i = found + ticks
            continue
        out.append(s[bt:j])
        i = j
    return "".join(out)

#!/usr/bin/env python3
"""Mandatory 11-Question Adversarial Release Audit contract & Fail-Closed validator."""
from __future__ import annotations

import os
import re
import unicodedata
from pathlib import Path
from typing import Dict, Optional, Tuple, Union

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

ELEVEN_QUESTIONS_PROMPT_BLOCK = (
    f"## Mandatory 11-Question Release Audit ({ELEVEN_QUESTIONS_MARKER})\n"
    "Before emitting `AIMBA_RELEASE_APPROVAL:`, you MUST answer ALL 11 questions below "
    "with concrete, verifiable findings grounded in the raw diff, tests, and invariants "
    "(one line per item using `Q1:` through `Q11:`; empty or boilerplate answers are rejected Fail-Closed):\n"
    + "".join(f"- {qid}: {qtext}\n" for qid, qtext in ELEVEN_QUESTIONS)
    + "\n"
)


def build_eleven_questions_prompt_block(
    *,
    repo_root: Optional[Union[str, Path]] = None,
    release_sha: str = "",
    trusted_ref: Optional[str] = None,
    rmc_device: Optional[str] = None,
) -> str:
    """Build the 11-question audit block with explicit Rmc repository inspection coordinates."""
    device = (rmc_device or os.environ.get("AIMBA_RMC_DEVICE") or "vm-43-ubuntu").strip()
    repo_str = str(repo_root).strip() if repo_root is not None else ""
    base_ref = (trusted_ref or "main").strip()
    sha_ref = (release_sha or "HEAD").strip()
    mirror = (os.environ.get("AIMBA_GIT_REFERENCE_REPO") or "").strip()
    lines = [
        "## Direct Repository Inspection via Rmc (Mandatory Before Answering Q1-Q11)",
        f"- Rmc Device: `{device}`",
    ]
    if repo_str:
        lines.append(f"- Local Repository Path: `{repo_str}`")
    if mirror and mirror != repo_str:
        lines.append(f"- Git Mirror Path: `{mirror}`")
    lines.extend([
        f"- Diff Range: `{base_ref}..{sha_ref}`",
        f"- Required Action: Use your Rmc tools (`read`, `search`, `exec_command`) on `{device}` to inspect the raw `git diff {base_ref}..{sha_ref}`, modified source files, and real test/CI logs directly. Do NOT rubber-stamp based on `Diff Summary` alone.",
        "",
    ])
    return "\n".join(lines) + "\n" + ELEVEN_QUESTIONS_PROMPT_BLOCK

_Q_LINE_RE = re.compile(
    r"^\s*(?:[-*+]|\d+[.)])?\s*(?:\*\*|__|`)*\s*(Q(?:10|11|[1-9]))\s*(?:\*\*|__|`)?\s*[:：]\s*(.+?)\s*$",
    re.IGNORECASE,
)
_BOILERPLATE_ANSWERS = frozenset({
    "ok", "lgtm", "yes", "no", "none", "na", "n/a", "pass", "passed", "good", "fine",
    "是", "否", "无", "没有", "通过", "正常", "没问题", "已验证", "已完成", "符合",
})
_MIN_ANSWER_CHARS = 6


def prompt_requires_eleven_questions(prompt: str) -> bool:
    """Return True when the owner evaluation prompt mandates the 11-question audit."""
    return ELEVEN_QUESTIONS_MARKER in (prompt or "")


def _is_substantive_answer(raw: str) -> bool:
    cleaned = re.sub(r"[`*_~]+", "", raw or "").strip()
    if not cleaned:
        return False
    compact = re.sub(r"\s+", "", cleaned)
    if len(compact) < _MIN_ANSWER_CHARS:
        return False
    normalized = "".join(
        ch for ch in cleaned.lower()
        if not unicodedata.category(ch).startswith("P") and not ch.isspace()
    )
    return bool(normalized) and normalized not in _BOILERPLATE_ANSWERS


def parse_eleven_questions_answers(body: str) -> Dict[str, str]:
    """Extract Q1..Q11 answers appearing before the final AIMBA_RELEASE_APPROVAL block."""
    text = body or ""
    idx = text.rfind("AIMBA_RELEASE_APPROVAL:")
    prefix = text[:idx] if idx >= 0 else text
    answers: Dict[str, str] = {}
    for line in prefix.splitlines():
        m = _Q_LINE_RE.match(line)
        if m:
            qid = m.group(1).upper()
            answers[qid] = m.group(2).strip()
    return answers


def validate_eleven_questions_reply(body: str, *, expected_owner: str = "") -> Tuple[bool, str]:
    """Fail-Closed check that all Q1..Q11 answers are present and substantive before the approval block."""
    answers = parse_eleven_questions_answers(body)
    prefix = f"Owner {expected_owner}: " if expected_owner else ""
    missing = [qid for qid, _ in ELEVEN_QUESTIONS if qid not in answers]
    if missing:
        return False, (
            f"{prefix}missing mandatory 11-question audit items ({', '.join(missing)}) "
            "before AIMBA_RELEASE_APPROVAL (Fail-Closed)"
        )
    weak = [qid for qid, _ in ELEVEN_QUESTIONS if not _is_substantive_answer(answers[qid])]
    if weak:
        return False, (
            f"{prefix}non-substantive/boilerplate 11-question audit answers ({', '.join(weak)}) (Fail-Closed)"
        )
    return True, "OK"

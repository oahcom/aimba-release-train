#!/usr/bin/env python3
"""Stage-isolated Owner approval tag constants and Fail-Closed resolution helpers."""
from __future__ import annotations

import functools
import re
from typing import Optional

PR_CANDIDATE_APPROVAL_TAG = "AIMBA_RELEASE_APPROVAL"
MAIN_PROMOTION_APPROVAL_TAG = "AIMBA_MAIN_PROMOTION_APPROVAL"
VALID_APPROVAL_TAGS = frozenset({PR_CANDIDATE_APPROVAL_TAG, MAIN_PROMOTION_APPROVAL_TAG})

_OUTPUT_SECTION_ANCHORS = ("## 输出格式", "## Mandatory Output Contract")
_MAIN_LINE_RE = re.compile(rf"^[ \t]*{MAIN_PROMOTION_APPROVAL_TAG}[ \t]*:", re.MULTILINE)
_PR_LINE_RE = re.compile(rf"^[ \t]*{PR_CANDIDATE_APPROVAL_TAG}[ \t]*:", re.MULTILINE)
_LAYER1_PR_REVIEW_HEADER_RE = re.compile(r"^[ \t]*#[ \t]+Layer 1 Independent PR Review\b", re.MULTILINE)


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

#!/usr/bin/env python3
"""Deterministic <28,000 UTF-8 byte hard budget gate for Owner review prompts.

Ensures every assembled Owner review prompt strictly satisfies
``len(prompt.encode("utf-8")) < 28_000`` (i.e. ``<= 27_999`` bytes) while:
- Leaving prompts already under the limit byte-for-byte untouched (zero hash drift).
- Trimming shrinkable sections in explicit priority order on UTF-8 safe boundaries
  (``diff_summary`` -> ``changed_files`` -> ``prior_approvals`` -> ``roster`` ->
  ``baseline_prompt`` -> ``global_contract``).
- Preserving immutable identity/binding fields (owner, candidate branch, 40-char
  ``release_sha``) and the complete ``## Mandatory Output Contract`` /
  ``AIMBA_RELEASE_APPROVAL:`` verdict block.
- Emitting explicit, deterministic truncation metadata whenever compression occurs.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass

PROMPT_HARD_BYTE_LIMIT = 28_000
MAX_PROMPT_UTF8_BYTES = PROMPT_HARD_BYTE_LIMIT - 1  # Strictly < 28,000 bytes
_OUTPUT_CONTRACT_ANCHOR = "<output_contract>"
_LEGACY_OUTPUT_CONTRACT_ANCHOR = "## Mandatory Output Contract"
_ELEVEN_QUESTIONS_MARKER = "AIMBA_ELEVEN_QUESTIONS_AUDIT"
_HARD_FLOOR_MARKER = "Fail-Closed Hard Floor"


@dataclass(frozen=True)
class PromptBudgetResult:
    prompt_text: str
    raw_bytes: int
    final_bytes: int
    truncated: bool
    truncated_sections: tuple[str, ...] = ()


def utf8_byte_len(text: str) -> int:
    """Return the exact UTF-8 encoded byte length of ``text``."""
    return len(text.encode("utf-8"))


def truncate_utf8_bytes(
    text: str,
    max_bytes: int,
    *,
    prefer_newline: bool = True,
) -> str:
    """Truncate ``text`` to at most ``max_bytes`` UTF-8 bytes without splitting codepoints."""
    if max_bytes <= 0 or not text:
        return ""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    out = raw[:max_bytes].decode("utf-8", errors="ignore")
    if prefer_newline and "\n" in out:
        last_nl = out.rfind("\n")
        if last_nl >= len(out) // 2:
            out = out[:last_nl]
    return out


def _shrink_text_with_marker(
    text: str,
    target_bytes: int,
    *,
    section_name: str,
) -> str:
    """Deterministically shrink ``text`` to at most ``target_bytes`` UTF-8 bytes with a marker."""
    orig_bytes = utf8_byte_len(text)
    if orig_bytes <= target_bytes:
        return text
    if target_bytes <= 0:
        return ""

    orig_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]
    omitted_marker = (
        f"[TRUNCATED: {section_name} omitted "
        f"(orig={orig_bytes}B, sha256={orig_sha}) for <28,000B prompt budget]"
    )
    if utf8_byte_len(omitted_marker) > target_bytes:
        short_marker = f"[TRUNCATED: {section_name}]"
        if utf8_byte_len(short_marker) <= target_bytes:
            return short_marker
        return truncate_utf8_bytes(short_marker, target_bytes, prefer_newline=False)

    # Reserve room for a kept-prefix marker that accurately reflects kept/orig bytes.
    # Compute iteratively (at most 2 passes) because kept byte digit count is bounded.
    marker_template = (
        f"\n... [TRUNCATED: {section_name} kept={{kept}}/{orig_bytes}B, "
        f"sha256={orig_sha} for <28,000B prompt budget]"
    )
    max_marker_bytes = utf8_byte_len(marker_template.format(kept=orig_bytes))
    if target_bytes <= max_marker_bytes:
        return omitted_marker

    prefix_budget = target_bytes - max_marker_bytes
    prefix = truncate_utf8_bytes(text, prefix_budget, prefer_newline=True).rstrip("\n")
    if not prefix:
        return omitted_marker
    kept_bytes = utf8_byte_len(prefix)
    candidate = prefix + marker_template.format(kept=kept_bytes)
    if utf8_byte_len(candidate) <= target_bytes:
        return candidate
    # Fallback if rounding ever exceeded target_bytes by a few bytes.
    overflow = utf8_byte_len(candidate) - target_bytes
    prefix = truncate_utf8_bytes(prefix, max(0, kept_bytes - overflow), prefer_newline=False).rstrip("\n")
    if not prefix:
        return omitted_marker
    return prefix + marker_template.format(kept=utf8_byte_len(prefix))


def _assemble_prompt(
    *,
    mission_block: str = "",
    global_contract: str,
    baseline_prompt: str,
    header_block: str,
    roster_block: str,
    prior_block: str,
    files_header: str,
    files_body: str,
    diff_header: str,
    diff_body: str,
    core_footer_block: str,
    scope_tail_block: str = "",
    wrap_rules_tag: bool = False,
    truncation_notice: str = "",
) -> str:
    mission_prefix = f"{mission_block}\n\n" if mission_block else ""
    rules_body = f"{global_contract}\n\n{baseline_prompt}"
    rules_block = (
        f"<domain_and_architecture_rules>\n{rules_body}\n</domain_and_architecture_rules>\n\n"
        if (wrap_rules_tag or mission_block)
        else f"{rules_body}\n\n"
    )
    return (
        f"{mission_prefix}"
        f"{header_block}"
        f"{truncation_notice}"
        f"{roster_block}"
        f"{prior_block}"
        f"{files_header}"
        f"{files_body}\n\n"
        f"{diff_header}"
        f"{diff_body}\n\n"
        f"{scope_tail_block}"
        f"{rules_block}"
        f"{core_footer_block}"
    )


def _build_truncation_notice(
    *,
    raw_bytes: int,
    max_bytes: int,
    trimmed_sections: list[str],
    raw_sha256: str,
) -> str:
    sections_str = ",".join(trimmed_sections) if trimmed_sections else "none"
    return (
        "### 提示词预算裁剪提示\n"
        f"[PROMPT_BUDGET_TRUNCATED: raw_bytes={raw_bytes} limit_bytes={max_bytes} "
        f"hard_ceiling={PROMPT_HARD_BYTE_LIMIT} trimmed={sections_str} "
        f"raw_sha256={raw_sha256[:16]}]\n\n"
    )


def _extract_hard_floor_block(footer_prefix: str) -> str:
    """Extract the `Fail-Closed Hard Floor` rule line from `footer_prefix` so last-resort caps never drop it."""
    if _HARD_FLOOR_MARKER not in footer_prefix:
        return ""
    for line in footer_prefix.splitlines():
        if _HARD_FLOOR_MARKER in line:
            return f"{line.strip()}\n\n"
    return ""


def _enforce_last_resort_cap(
    *,
    header_block: str,
    core_footer_block: str,
    truncation_notice: str,
    max_bytes: int,
) -> str:
    """Last-resort deterministic cap preserving header identity, notice, Hard Floor, and Output Contract."""
    anchor_idx = core_footer_block.find(_OUTPUT_CONTRACT_ANCHOR)
    if anchor_idx == -1:
        anchor_idx = core_footer_block.find(_LEGACY_OUTPUT_CONTRACT_ANCHOR)
    eq_marker_idx = core_footer_block.find(_ELEVEN_QUESTIONS_MARKER)
    if eq_marker_idx != -1:
        eq_line_start = core_footer_block.rfind("\n", 0, eq_marker_idx)
        eq_start = 0 if eq_line_start == -1 else eq_line_start + 1
        anchor_idx = eq_start if anchor_idx == -1 else min(anchor_idx, eq_start)
    if anchor_idx != -1:
        footer_prefix = core_footer_block[:anchor_idx]
        output_contract = core_footer_block[anchor_idx:]
    else:
        footer_prefix = ""
        output_contract = core_footer_block

    base_tail = f"{truncation_notice}{output_contract}"
    base_tail_bytes = utf8_byte_len(base_tail)
    if base_tail_bytes >= max_bytes:
        raise ValueError(
            f"Prompt byte budget {max_bytes} too small to hold mandatory output contract "
            f"({base_tail_bytes} bytes)"
        )

    # Preserve identity lines at the top of header_block (stage_label, Role, Branch, SHA).
    if utf8_byte_len(header_block) + utf8_byte_len(footer_prefix) <= max_bytes - base_tail_bytes:
        return f"{header_block}{footer_prefix}{base_tail}"

    hard_floor_block = _extract_hard_floor_block(footer_prefix)
    essential_tail = f"{truncation_notice}{hard_floor_block}{output_contract}"
    essential_tail_bytes = utf8_byte_len(essential_tail)
    if essential_tail_bytes >= max_bytes:
        raise ValueError(
            f"Prompt byte budget {max_bytes} too small to hold mandatory output contract "
            f"({essential_tail_bytes} bytes)"
        )

    header_budget = max_bytes - essential_tail_bytes
    trimmed_header = _shrink_text_with_marker(
        header_block,
        header_budget,
        section_name="header_context",
    )
    if trimmed_header and not trimmed_header.endswith("\n"):
        if utf8_byte_len(trimmed_header) + 1 <= header_budget:
            trimmed_header += "\n"
    return f"{trimmed_header}{essential_tail}"


def enforce_owner_prompt_byte_budget(
    *,
    mission_block: str = "",
    global_contract: str,
    baseline_prompt: str,
    header_block: str,
    roster_block: str,
    prior_block: str,
    files_header: str,
    files_body: str,
    diff_header: str,
    diff_body: str,
    core_footer_block: str,
    scope_tail_block: str = "",
    wrap_rules_tag: bool = False,
    max_bytes: int = MAX_PROMPT_UTF8_BYTES,
) -> PromptBudgetResult:
    """Assemble an Owner review prompt and enforce a strict ``<= max_bytes`` UTF-8 byte cap.

    When the raw assembled prompt already fits within ``max_bytes``, it is returned
    byte-for-byte unchanged so existing ``expected_prompt_sha256`` values remain stable.
    """
    if max_bytes <= 0:
        raise ValueError(f"max_bytes must be positive, got {max_bytes}")

    raw_prompt = _assemble_prompt(
        mission_block=mission_block,
        global_contract=global_contract,
        baseline_prompt=baseline_prompt,
        header_block=header_block,
        roster_block=roster_block,
        prior_block=prior_block,
        files_header=files_header,
        files_body=files_body,
        diff_header=diff_header,
        diff_body=diff_body,
        core_footer_block=core_footer_block,
        scope_tail_block=scope_tail_block,
        wrap_rules_tag=wrap_rules_tag,
    )
    raw_bytes = utf8_byte_len(raw_prompt)
    if raw_bytes <= max_bytes:
        return PromptBudgetResult(
            prompt_text=raw_prompt,
            raw_bytes=raw_bytes,
            final_bytes=raw_bytes,
            truncated=False,
            truncated_sections=(),
        )

    raw_sha256 = hashlib.sha256(raw_prompt.encode("utf-8")).hexdigest()
    sections: dict[str, str] = {
        "diff_summary": diff_body,
        "changed_files": files_body,
        "prior_approvals": prior_block,
        "roster": roster_block,
        "baseline_prompt": baseline_prompt,
        "global_contract": global_contract,
    }
    shrink_order = (
        "diff_summary",
        "changed_files",
        "prior_approvals",
        "roster",
        "baseline_prompt",
        "global_contract",
    )
    trimmed_sections: list[str] = []

    def _render(notice_sections: list[str]) -> str:
        notice = _build_truncation_notice(
            raw_bytes=raw_bytes,
            max_bytes=max_bytes,
            trimmed_sections=notice_sections,
            raw_sha256=raw_sha256,
        )
        return _assemble_prompt(
            mission_block=mission_block,
            global_contract=sections["global_contract"],
            baseline_prompt=sections["baseline_prompt"],
            header_block=header_block,
            roster_block=sections["roster"],
            prior_block=sections["prior_approvals"],
            files_header=files_header,
            files_body=sections["changed_files"],
            diff_header=diff_header,
            diff_body=sections["diff_summary"],
            core_footer_block=core_footer_block,
            scope_tail_block=scope_tail_block,
            wrap_rules_tag=wrap_rules_tag,
            truncation_notice=notice,
        )

    for sec_name in shrink_order:
        current_text = sections[sec_name]
        if not current_text:
            continue
        candidate_sections = [*trimmed_sections, sec_name]
        rendered = _render(candidate_sections)
        rendered_bytes = utf8_byte_len(rendered)
        if rendered_bytes <= max_bytes:
            # Already fits if we didn't need to trim this section
            break

        excess = rendered_bytes - max_bytes
        current_sec_bytes = utf8_byte_len(current_text)
        # Preserve trailing double newline for block sections (prior_approvals / roster)
        preserve_trailing_nl = sec_name in ("prior_approvals", "roster") and current_text.endswith("\n\n")
        suffix_nl = "\n\n" if preserve_trailing_nl else ""
        target_sec_bytes = max(0, current_sec_bytes - excess - len(suffix_nl))
        shrunk = _shrink_text_with_marker(
            current_text.rstrip("\n") if preserve_trailing_nl else current_text,
            target_sec_bytes,
            section_name=sec_name,
        )
        if shrunk != current_text:
            sections[sec_name] = (shrunk + suffix_nl) if (shrunk and preserve_trailing_nl) else shrunk
            trimmed_sections.append(sec_name)
        if utf8_byte_len(_render(trimmed_sections)) <= max_bytes:
            break

    final_prompt = _render(trimmed_sections)
    if utf8_byte_len(final_prompt) > max_bytes:
        trimmed_sections.append("last_resort_context")
        notice = _build_truncation_notice(
            raw_bytes=raw_bytes,
            max_bytes=max_bytes,
            trimmed_sections=trimmed_sections,
            raw_sha256=raw_sha256,
        )
        final_prompt = _enforce_last_resort_cap(
            header_block=header_block,
            core_footer_block=core_footer_block,
            truncation_notice=notice,
            max_bytes=max_bytes,
        )

    final_bytes = utf8_byte_len(final_prompt)
    if final_bytes > max_bytes:
        raise ValueError(
            f"Prompt budget enforcement invariant violated: {final_bytes} > {max_bytes}"
        )
    return PromptBudgetResult(
        prompt_text=final_prompt,
        raw_bytes=raw_bytes,
        final_bytes=final_bytes,
        truncated=True,
        truncated_sections=tuple(trimmed_sections),
    )

#!/usr/bin/env python3
"""Unit tests for canonical A-I Owner release approval gate (scripts/ci/release_approval.py)."""

from __future__ import annotations

import os
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import release_approval as ra  # noqa: E402

SHA = "a" * 40


class ConflictScanBacktickMaskingTests(unittest.TestCase):
    def test_approve_ignores_conflict_keywords_inside_paired_backticks_and_fences(self) -> None:
        sid = "s-deadlock2-ok"
        text = (
            "1. Verified `changes_requested` and `accept_with_changes` state transitions.\n"
            "```python\nstatus = 'changes_requested'\nverdict: REJECT\n```\n"
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified `changes_requested` and ``cannot approve`` handling in PR #4187\n"
            "```\n"
        )
        parsed, reason = ra.parse_owner_approval(
            text,
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(parsed, reason)
        assert parsed is not None
        self.assertEqual(parsed.verdict, "APPROVE")
        self.assertIn("`changes_requested`", parsed.summary)

    def test_approve_still_fails_closed_on_unquoted_or_unclosed_backtick_conflict(self) -> None:
        sid = "s-deadlock2-fail"
        text_unclosed = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Broken ` note; cannot approve this PR\n"
            "```\n"
        )
        parsed, reason = ra.parse_owner_approval(
            text_unclosed,
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNone(parsed)
        self.assertIn("conflicting rejection phrase", reason)

        text_outside = (
            "I cannot approve this change as written.\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #4187\n"
        )
        parsed2, reason2 = ra.parse_owner_approval(
            text_outside,
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNone(parsed2)
        self.assertIn("conflicting rejection phrase", reason2)

    def test_summary_leading_and_trailing_backticks_preserve_parity(self) -> None:
        sid = "s-deadlock2-parity"
        # Valid APPROVE when summary starts/ends with inline backticks
        ok_text = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: `changes_requested` handling verified in PR #4187\n"
        )
        parsed, reason = ra.parse_owner_approval(
            ok_text, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNotNone(parsed, reason)

        # Must fail closed when summary starts and ends with backticks around unquoted rejection prose
        bad_text = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: `PR #4187` cannot approve this PR `blocker`\n"
        )
        parsed_bad, reason_bad = ra.parse_owner_approval(
            bad_text, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(parsed_bad)
        self.assertIn("conflicting rejection phrase", reason_bad)

    def test_unclosed_backtick_in_body_and_cross_line_backticks_fail_closed(self) -> None:
        sid = "s-deadlock2-body"
        # Trailing-fence path with unclosed backtick before rejection
        tf_text = (
            "Broken ` note; I cannot approve this PR.\n"
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #4187\n"
            "```\n"
        )
        p1, r1 = ra.parse_owner_approval(
            tf_text, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(p1)
        self.assertIn("conflicting rejection phrase", r1)

        # Unfenced path with unclosed backtick before trailing rejection
        uf_text = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #4187\n\n"
            "Broken ` note; I cannot approve this PR.\n"
        )
        p2, r2 = ra.parse_owner_approval(
            uf_text, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(p2)
        self.assertIn("conflicting rejection phrase", r2)

        # Cross-line stray backticks must not swallow intervening rejection prose
        cross_line_text = (
            "Q1: stray ` tick\n"
            "I cannot approve this PR.\n"
            "Q2: another ` tick\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #4187\n"
        )
        p3, r3 = ra.parse_owner_approval(
            cross_line_text, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(p3)
        self.assertIn("conflicting rejection phrase", r3)

        # Blockquote / unclosed comment in summary must not hide rejection prose
        sum_bq = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: > cannot approve this PR\n"
        )
        p4, r4 = ra.parse_owner_approval(
            sum_bq, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(p4)
        self.assertIn("conflicting rejection phrase", r4)

    def test_unfenced_summary_unclosed_backtick_and_trailing_fence_boilerplate_fail_closed(self) -> None:
        sid = "s-deadlock2-p0"
        # Unfenced summary with >=12 chars before unclosed backtick + conflict phrase
        unfenced_unclosed = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #4187 ` cannot approve this PR\n"
        )
        p1, r1 = ra.parse_owner_approval(
            unfenced_unclosed, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(p1)
        self.assertIn("conflicting rejection phrase", r1)

        # Unfenced summary with unclosed backtick followed by Verdict: REJECT
        unfenced_verdict = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #4187 `\n"
            "Verdict: REJECT\n"
        )
        p2, r2 = ra.parse_owner_approval(
            unfenced_verdict, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(p2)
        self.assertIn("duplicate field 'verdict'", r2)

        # Trailing-fenced boilerplate/short summary wrapped in backticks must fail closed
        for bad_sum in ("`looks good to me`", "`````ok`````", "`I cannot approve this PR due to P0`"):
            tf_bad = (
                "```\n"
                "AIMBA_RELEASE_APPROVAL:\n"
                "owner: K\n"
                f"release_sha: {SHA}\n"
                f"session_id: {sid}\n"
                "verdict: APPROVE\n"
                "rejected_prs: none\n"
                f"summary: {bad_sum}\n"
                "```\n"
            )
            p3, _ = ra.parse_owner_approval(
                tf_bad, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
            )
            self.assertIsNone(p3, f"expected fail-closed for {bad_sum}")

    def test_trailing_fence_backtick_wrapped_with_punctuation_and_unfenced_symbol_symmetry(self) -> None:
        sid = "s-deadlock2-sym"
        # Trailing-fenced backtick-wrapped rejection with trailing period must fail closed
        tf_punct = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: `I cannot approve this PR due to P0`.\n"
            "```\n"
        )
        p_punct, r_punct = ra.parse_owner_approval(
            tf_punct, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNone(p_punct)
        self.assertIn("conflicting rejection phrase", r_punct)

        # Unfenced summary preserves backticked symbol names identically to trailing-fenced summary
        uf_sym = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified `release_approval.py` (`_strip_code_for_conflict_scan`)\n"
        )
        p_sym, r_sym = ra.parse_owner_approval(
            uf_sym, expected_owner="K", expected_sha=SHA, expected_session_id=sid, require_expected_session_id=True,
        )
        self.assertIsNotNone(p_sym, r_sym)
        assert p_sym is not None
        self.assertIn("`release_approval.py`", p_sym.summary)


    def test_safe_html_inline_tags_use_line_anchored_scanner(self) -> None:
        sid = "s-html-line-anchored"
        benign_html_body = (
            "Q1: Checked <b>invariant 1</b>.<br>\n"
            "Q2: Gate behavior:\n"
            "- Not approved PRs cannot enter the release branch.\n"
            "<table><tr><td>Note: not approved entries stay queued.</td></tr></table>\n"
        )
        self.assertFalse(ra.has_outside_body_rejection_conflict(benign_html_body))
        parsed_ok, reason_ok = ra.parse_owner_approval(
            f"{benign_html_body}\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #4187 with inline HTML formatting\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(parsed_ok, reason_ok)
        assert parsed_ok is not None
        self.assertEqual(parsed_ok.verdict, "APPROVE")

        for label, bad_outside in (
            ("split_verdict_tag", "Verdict: <b>RE</b>JECT"),
            ("split_phrase_tag", "I <b>cannot</b> approve this PR."),
            ("intra_word_cannot_tag", "I can<b>not</b> approve this PR."),
            ("br_then_split_verdict", "Q1: Checked.<br>Verdict: <b>RE</b>JECT"),
            ("div_block_boundary", "<div>Checked</div><div>I cannot approve this PR.</div>"),
            ("br_phrase_boundary", "Checked<br>I cannot approve"),
            ("table_cell_verdict", "<tr><td>Verdict:</td><td>REJECT</td></tr>"),
            ("list_item_verdict", "<ul><li>Verdict: REJECT</li></ul>"),
        ):
            with self.subTest(case=label):
                self.assertTrue(
                    ra.has_outside_body_rejection_conflict(bad_outside),
                    f"Expected fail-closed conflict for {label}",
                )
                parsed_bad, reason_bad = ra.parse_owner_approval(
                    f"{bad_outside}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #4187\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_bad)
                self.assertIn("conflicting rejection phrase", reason_bad)

    def test_p1_followup_meta_guard_conditional_and_backtick_inner_outside_hardening(self) -> None:
        sid = "s-p1-followup-hardening"
        q_lines = "\n".join(f"Q{i}: Verified PR #4187 diff and tests." for i in range(1, 12))

        # Benign Q1-Q11 system-behavior meta descriptions (narrow whitelist on `we reject/block`) MUST NOT false-positive
        for benign_line in (
            "Q3: Verified that we reject stale SHAs in unit tests.",
            "Q4: Confirmed that we block invalid inputs in middleware.",
            "Q6: Noted that we reject unauthenticated requests in middleware.",
            "Q2: Checked that when tests fail, we reject malformed payloads.",
        ):
            with self.subTest(benign_line=benign_line):
                self.assertFalse(ra.has_outside_body_rejection_conflict(benign_line))
                parsed, reason = ra.parse_owner_approval(
                    f"{q_lines}\n{benign_line}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified Q1-Q11 meta descriptions without false positive\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                    require_eleven_questions=True,
                )
                self.assertIsNotNone(parsed, reason)
                assert parsed is not None
                self.assertEqual(parsed.verdict, "APPROVE")

        # Adversarial bypasses MUST fail closed
        for label, bad_body in (
            ("no_comma_even_if", "Even if CI is green I cannot approve this PR"),
            ("no_comma_if", "If CI is green I still cannot approve this PR"),
            ("no_comma_when", "When tests pass I reject this PR"),
            ("meta_verb_targeting_this_pr", "Q3: Verified that we cannot approve this PR."),
            ("backtick_nested_verdict", "Q11: Note: Verdict: `REJECT`"),
            ("backtick_nested_status", "Q11: Note: `Status`: `BLOCKED`"),
        ):
            with self.subTest(adversarial=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_body), f"Expected conflict for {label}")
                parsed_bad, reason_bad = ra.parse_owner_approval(
                    f"{bad_body}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #4187\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_bad)
                self.assertIn("conflicting rejection phrase", reason_bad)

        # inner_outside inside trailing fence with backtick verdict line MUST fail closed
        for label, inner_bad in (
            ("inner_outside_backtick_verdict", "1. Q11: Note: Verdict: `REJECT`"),
            ("inner_outside_backtick_label_and_val", "`Verdict`: `REJECT`"),
        ):
            with self.subTest(inner_outside=label):
                tf_body = (
                    "```yaml\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #4187\n"
                    f"\n{inner_bad}\n"
                    "```\n"
                )
                parsed_tf, reason_tf = ra.parse_owner_approval(
                    tf_body,
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_tf)
                self.assertIn("conflicting rejection phrase", reason_tf)

    def test_r1_blind_audit_p0_redos_p1_bypasses_and_p2_summary_backtick(self) -> None:
        import time

        sid = "s-r1-blind-audit-hardening"

        # P0: O(N) linear-time guarantee on repeated meta-reporting verbs (no O(N^2) ReDoS)
        for label, payload, expected in (
            ("repeated_verified_candidate", ("verified " * 10000) + "I cannot approve this", True),
            ("repeated_verified_non_candidate", ("verified " * 10000) + "I cannot approve unverified commits", True),
            ("repeated_non_verb_that_tail", ("checked_not " * 10000) + "that I cannot approve unverified commits", True),
            (
                "repeated_verified_that_i_cannot_fail_closed",
                ("verified " * 10000) + "that I cannot approve unverified commits",
                True,
            ),
            (
                "repeated_verified_that_we_reject_benign",
                ("verified " * 10000) + "that we reject invalid inputs",
                False,
            ),
        ):
            with self.subTest(redos=label):
                t0 = time.perf_counter()
                actual = ra.has_outside_body_rejection_conflict(payload)
                elapsed = time.perf_counter() - t0
                self.assertEqual(actual, expected, f"Unexpected result for {label}")
                self.assertLess(elapsed, 0.5, f"ReDoS regression on {label}: {elapsed:.3f}s")

        # P1-1 (<wbr> inline strip), P1-2 (Even if concessive prefix), P1-3 (expanded candidate target)
        for label, bad_body in (
            ("wbr_cannot", "I can<wbr>not approve this PR"),
            ("wbr_self_closing", "I can<wbr/>not approve this PR"),
            ("wbr_verdict", "Verdict: RE<wbr>JECT"),
            ("even_if_adjacent", "Even if I cannot approve this PR"),
            ("even_if_multi_space", "Even   if I cannot approve this PR"),
            ("even_when_adjacent", "Even when I cannot approve this PR"),
            ("even_assuming_adjacent", "Even assuming I cannot approve this PR"),
            ("meta_that_bare_this", "Q3: Verified that we cannot approve this."),
            ("meta_that_this_fix", "Q3: Verified that we cannot approve this fix."),
            ("meta_colon_bare_this", "Q3: Verified: we cannot approve this."),
            ("meta_that_bare_that", "Q3: Verified that we cannot approve that."),
            ("meta_that_this_diff", "Q3: Verified that we cannot approve this diff."),
            ("meta_that_this_version", "Q3: Verified that we cannot approve this version."),
            ("meta_that_this_batch", "Q3: Verified that we cannot approve this batch."),
            ("meta_that_this_candidate", "Q3: Verified that we cannot approve this candidate."),
        ):
            with self.subTest(p1_bypass=label):
                self.assertTrue(
                    ra.has_outside_body_rejection_conflict(bad_body),
                    f"Expected fail-closed conflict for {label}",
                )
                parsed_bad, reason_bad = ra.parse_owner_approval(
                    f"{bad_body}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #4187\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_bad)
                self.assertIn("conflicting rejection phrase", reason_bad)

        # Benign narrow-whitelist system-behavior meta descriptions remain non-conflicting
        for benign_line in (
            "Q3: Verified that we reject stale SHAs in unit tests.",
            "Q4: Confirmed that we block unsigned artifacts in gate tests.",
            "Q5: Noted that we reject unauthenticated requests in middleware.",
        ):
            with self.subTest(benign_meta=benign_line):
                self.assertFalse(ra.has_outside_body_rejection_conflict(benign_line))

        # P2: _summary_has_body_conflict detects inline backtick verdict lines
        bad_summary = "Verified PR #4187; `Verdict`: `REJECT`"
        self.assertTrue(ra._summary_has_body_conflict(bad_summary))
        parsed_sum_bad, reason_sum_bad = ra.parse_owner_approval(
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            f"summary: {bad_summary}\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNone(parsed_sum_bad)
        self.assertIn("conflicting rejection phrase", reason_sum_bad)

        benign_summary = "Verified PR #4187; `status: ok` and `reject_count` guard"
        self.assertFalse(ra._summary_has_body_conflict(benign_summary))
        parsed_sum_ok, reason_sum_ok = ra.parse_owner_approval(
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            f"summary: {benign_summary}\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
        )
        self.assertIsNotNone(parsed_sum_ok, reason_sum_ok)
        assert parsed_sum_ok is not None
        self.assertEqual(parsed_sum_ok.verdict, "APPROVE")

    def test_r2_dual_track_audit_p1_p2_regression_suite(self) -> None:
        import time

        sid = "s-r2-dual-track-audit"
        q_lines = "\n".join(f"Q{i}: Verified PR #296 diff and tests." for i in range(1, 12))

        # P1-1: multiple first-person rejection matches in one clause must not short-circuit on exempt first match
        for label, bad_line in (
            ("p1_1_verified_and_reject", "Q3: Verified that we cannot approve unverified commits and I reject this PR"),
            ("p1_1_verified_but_cannot", "Verified that we cannot approve unverified commits but I cannot approve this PR"),
            ("p1_1_if_but_cannot", "If I reject unsigned artifacts but I cannot approve this PR"),
            ("p1_1_for_example_and_cannot", "For example we reject bad inputs and I cannot approve this PR"),
            ("p1_1_zh_if_but_reject", "如果我不批准旧版但本人拒绝合入此PR"),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_line), f"Expected conflict for {label}")
                parsed_bad, reason_bad = ra.parse_owner_approval(
                    f"{bad_line}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #296\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_bad)
                self.assertIn("conflicting rejection phrase", reason_bad)

        # P1-2: expanded _EN_CANDIDATE_TARGET_RE modifiers, gerunds, quantifiers, and "for now"
        for label, bad_line in (
            ("p1_2_current_pr", "Q3: Verified that we cannot approve the current PR."),
            ("p1_2_proposed_change", "Q3: Verified that we cannot approve the proposed change."),
            ("p1_2_merging_this_pr", "Q3: Verified that we reject merging this PR."),
            ("p1_2_any_of_these_prs", "Q3: Verified that we cannot approve any of these PRs."),
            ("p1_2_for_now", "Q3: Verified that we cannot approve for now."),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_line), f"Expected conflict for {label}")
                parsed_bad, reason_bad = ra.parse_owner_approval(
                    f"{bad_line}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #296\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_bad)
                self.assertIn("conflicting rejection phrase", reason_bad)

        # Benign narrow-whitelist system-behavior meta description remains non-conflicting
        benign_policy = "Q3: Verified that we reject stale head SHAs."
        self.assertFalse(ra.has_outside_body_rejection_conflict(benign_policy))

        # P2-1: inline backtick code literals inside natural-language summaries and Q1-Q11 reviews do not false-positive
        for label, benign_summary in (
            ("p2_1_summary_verdict_literal", "Verified PR #296; `Verdict: REJECT` is blocked by the scanner."),
            ("p2_1_summary_status_literal", "Fixed parser, `status: failed`, added regression tests"),
        ):
            with self.subTest(case=label):
                self.assertFalse(ra._summary_has_body_conflict(benign_summary))
                self.assertFalse(ra.has_outside_body_rejection_conflict(benign_summary))
                parsed_ok, reason_ok = ra.parse_owner_approval(
                    f"{q_lines}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    f"summary: {benign_summary}\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                    require_eleven_questions=True,
                )
                self.assertIsNotNone(parsed_ok, reason_ok)
                assert parsed_ok is not None
                self.assertEqual(parsed_ok.verdict, "APPROVE")

        benign_q7 = "Q7: Tested edge case: `Verdict: REJECT` fails closed as expected."
        self.assertFalse(ra.has_outside_body_rejection_conflict(benign_q7))
        parsed_q7, reason_q7 = ra.parse_owner_approval(
            f"{q_lines}\n{benign_q7}\n\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #296 edge cases\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNotNone(parsed_q7, reason_q7)
        assert parsed_q7 is not None
        self.assertEqual(parsed_q7.verdict, "APPROVE")

        # P2-1 positive controls + P2-2 prefilter order (backtick-split token before prefilter)
        for label, bad_bt in (
            ("p2_1_colon_outside_both", "`Verdict`: `REJECT`"),
            ("p2_1_colon_outside_val", "Verdict: `REJECT`"),
            ("p2_1_bare_line_kv", "`Verdict: REJECT`"),
            ("p2_1_bare_q_kv", "Q11: `Verdict: REJECT`"),
            ("p2_2_split_backtick_token", "Verdict: `RE``JECT`"),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_bt), f"Expected conflict for {label}")
                parsed_bad, reason_bad = ra.parse_owner_approval(
                    f"{bad_bt}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #296\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_bad)
                self.assertIn("conflicting rejection phrase", reason_bad)

        # P1-1: colon-at-boundary backtick label fragments must be intercepted in both body and summary
        for label, bad_bt in (
            ("p1_1_colon_in_label_blocked", "`Verdict:` BLOCKED"),
            ("p1_1_colon_in_label_both_bt", "`Verdict:` `BLOCKED`"),
            ("p1_1_colon_in_label_fail", "`Verdict:` FAIL"),
            ("p1_1_colon_in_label_hold", "`Verdict:` HOLD"),
            ("p1_1_colon_in_label_nack", "`Verdict:` NACK"),
            ("p1_1_colon_in_label_veto", "`Verdict:` VETO"),
            ("p1_1_colon_in_status_blocked", "`Status:` BLOCKED"),
            ("p1_1_colon_in_zh_label", "`最终裁决：` 不批准"),
            ("p1_1_colon_trailing_ws_bt", "`Verdict: `BLOCKED"),
        ):
            with self.subTest(case=label):
                self.assertTrue(ra.has_outside_body_rejection_conflict(bad_bt), f"Expected conflict for {label}")
                self.assertTrue(
                    ra._summary_has_body_conflict(f"Verified PR #296; {bad_bt}"),
                    f"Expected summary conflict for {label}",
                )
                parsed_bad, reason_bad = ra.parse_owner_approval(
                    f"{bad_bt}\n\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: K\n"
                    f"release_sha: {SHA}\n"
                    f"session_id: {sid}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified PR #296\n",
                    expected_owner="K",
                    expected_sha=SHA,
                    expected_session_id=sid,
                    require_expected_session_id=True,
                )
                self.assertIsNone(parsed_bad)
                self.assertIn("conflicting rejection phrase", reason_bad)

        # P1-1 summary interception + benign inline KV code literal control
        parsed_sum_bad, reason_sum_bad = ra.parse_owner_approval(
            f"{q_lines}\n\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: K\n"
            f"release_sha: {SHA}\n"
            f"session_id: {sid}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified PR #296; `Verdict:` BLOCKED\n",
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=sid,
            require_expected_session_id=True,
            require_eleven_questions=True,
        )
        self.assertIsNone(parsed_sum_bad)
        self.assertIn("conflicting rejection phrase", reason_sum_bad)
        benign_inline_kv = "Verified PR #296; `Verdict: REJECT` is blocked"
        self.assertFalse(ra._summary_has_body_conflict(benign_inline_kv))
        self.assertFalse(ra.has_outside_body_rejection_conflict(benign_inline_kv))

        # 50k ReDoS linear-time guard on multi-match finditer and backtick spans
        for label, payload in (
            ("redos_50k_if_reject", "if I reject bad inputs " * 2500),
            ("redos_50k_zh_if_reject", "如果我不批准旧版 " * 5000),
            ("redos_50k_backticks", "Verdict: " + ("`a`" * 16000) + " ok"),
            ("redos_p0_1_verified_that_we_reject", "Verified that we reject x " * 2000),
        ):
            with self.subTest(redos=label):
                t0 = time.perf_counter()
                _ = ra.has_outside_body_rejection_conflict(payload)
                elapsed = time.perf_counter() - t0
                self.assertLess(elapsed, 0.5, f"ReDoS regression on {label}: {elapsed:.3f}s")

if __name__ == "__main__":
    unittest.main()

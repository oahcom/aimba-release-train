#!/usr/bin/env python3
"""Regression tests for PR #309 D1 P0/P1 body conflict scanner fixes."""

from __future__ import annotations

import re
import sys
import time
import unittest
from pathlib import Path

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

import _release_approval_body_conflict as rabc  # noqa: E402
import release_approval as ra  # noqa: E402

SHA = "a" * 40
SID = "sid-pr309-d1-fix"
FENCED_APPROVE = (
    "```yaml\n"
    "AIMBA_RELEASE_APPROVAL:\n"
    "  owner: K\n"
    f"  release_sha: {SHA}\n"
    f"  session_id: {SID}\n"
    "  verdict: APPROVE\n"
    "  rejected_prs: none\n"
    '  summary: "All checks passed"\n'
    "```\n"
)


class TestBodyConflictD1Fixes(unittest.TestCase):
    """Verify P0/P1 fixes for flex ZH multi-newline, word boundaries, HTML entities, and \\u000a."""

    def _parse(self, body: str):
        return ra.parse_owner_approval_tristate(
            body,
            expected_owner="K",
            expected_sha=SHA,
            expected_session_id=SID,
            require_expected_session_id=True,
        )

    def test_p0_zh_flex_multi_newline_and_require_newline_semantics(self) -> None:
        for label, payload in (
            ("zh_soft_dbl_nl", "不\n\n批准"),
            ("zh_bohui_dbl_nl", "驳\n\n回"),
            ("zh_html_attr_dbl_nl", '<a title="不\n\n批准">ok</a>'),
            ("zh_hard_triple_nl", "不予\n\n\n批准"),
            ("zh_zanbu_dbl_nl", "暂不\n\n批准"),
            ("zh_wufa_tongyi_hebing_nl", "无法\n\n同意\n\n合并"),
        ):
            with self.subTest(case=label):
                self.assertTrue(
                    rabc.has_outside_body_rejection_conflict(payload),
                    f"Expected outside conflict for {label}: {payload!r}",
                )
                parsed, reason = self._parse(f"{payload}\n\n{FENCED_APPROVE}")
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {label}: {reason}")
                self.assertTrue(parsed.is_bug)

        # require_newline=True must NOT match when no newline occurs inside the phrase.
        zh_hard_ml_re = re.compile(rabc._ZH_HARD_MULTILINE_PAT)
        self.assertIsNone(zh_hard_ml_re.search("无法同意\nX"))
        self.assertIsNone(zh_hard_ml_re.search("驳回"))
        self.assertIsNotNone(zh_hard_ml_re.search("无法同意\n\n合并"))
        self.assertIsNotNone(zh_hard_ml_re.search("驳\n\n回"))

    def test_p1_165kb_adversarial_payloads_under_100ms(self) -> None:
        payloads = (
            ("zanbu_165kb", "暂不" + " \t\n" * 56320 + "X"),
            ("nl_wufa_165kb", "\n" * 168960 + "无法"),
            ("html_wufa_165kb", '<a title="' + "无 法 \n" * 18773 + '">ok</a>'),
        )
        for label, payload in payloads:
            with self.subTest(payload=label):
                t0 = time.perf_counter()
                res_out = rabc.has_outside_body_rejection_conflict(payload)
                dt_out_ms = (time.perf_counter() - t0) * 1000.0
                self.assertFalse(res_out)
                self.assertLess(dt_out_ms, 100.0, f"{label} outside scan took {dt_out_ms:.2f}ms (>= 100ms)")

                t0 = time.perf_counter()
                res_own = rabc._has_owner_body_conflict(payload)
                dt_own_ms = (time.perf_counter() - t0) * 1000.0
                self.assertFalse(res_own)
                self.assertLess(dt_own_ms, 100.0, f"{label} owner scan took {dt_own_ms:.2f}ms (>= 100ms)")

    def test_p1_owner_phrase_hint_english_word_boundaries(self) -> None:
        benign = (
            "Verified undo_not_merge flag works",
            "knot approved by design",
            "my_request_changes_handler passed",
        )
        for line in benign:
            with self.subTest(benign=line):
                self.assertIsNone(rabc._OWNER_PHRASE_HINT_RE.search(line))
                self.assertFalse(rabc._has_owner_body_conflict(line))
                self.assertFalse(rabc.has_outside_body_rejection_conflict(line))
                parsed, reason = self._parse(f"{line}\n\n{FENCED_APPROVE}")
                self.assertEqual(parsed.verdict, "APPROVE", f"Benign line wrongly rejected: {line!r} ({reason})")
                summary_ok = FENCED_APPROVE.replace('summary: "All checks passed"', f'summary: "{line}"')
                parsed_s, reason_s = self._parse(summary_ok)
                self.assertEqual(parsed_s.verdict, "APPROVE", f"Benign summary wrongly rejected: {line!r} ({reason_s})")

        conflicts = (
            "changes requested",
            "changes-requested",
            "request changes",
        )
        for phrase in conflicts:
            with self.subTest(conflict=phrase):
                self.assertIsNotNone(rabc._OWNER_PHRASE_HINT_RE.search(phrase))
                self.assertTrue(rabc._has_owner_body_conflict(phrase))
                summary_bad = FENCED_APPROVE.replace('summary: "All checks passed"', f'summary: "{phrase}"')
                parsed, reason = self._parse(summary_bad)
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Conflict phrase missed: {phrase!r} ({reason})")
                self.assertTrue(parsed.is_bug)

    def test_p1_html_entity_encoded_lt_attr_conflicts(self) -> None:
        payloads = (
            ("entity_lt_u0020", '&lt;a title="cannot\\u0020approve"&gt;ok&lt;/a&gt;'),
            ("entity_dec60_zh_u", '&#60;a title="\\u4e0d\\u4e88\\u6279\\u51c6"&#62;ok&#60;/a&#62;'),
            ("entity_hex3c_en", '&#x3c;a title="cannot approve"&#x3e;ok&#x3c;/a&#x3e;'),
            ("entity_lt_verdict", '&lt;a title="verdict: REJECT"&gt;ok&lt;/a&gt;'),
        )
        for label, payload in payloads:
            with self.subTest(case=label):
                self.assertIsNotNone(rabc._build_html_attr_conflict_fn(payload))
                self.assertTrue(rabc._has_owner_body_conflict(payload))
                self.assertTrue(rabc.has_outside_body_rejection_conflict(payload))
                parsed, reason = self._parse(f"{payload}\n\n{FENCED_APPROVE}")
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {label}: {reason}")
                self.assertTrue(parsed.is_bug)

    def test_p1_html_attr_u000a_and_multiline_tag_unicode_escapes(self) -> None:
        payloads = (
            ("attr_u000a_en", '<a title="cannot\\u000aapprove">ok</a>'),
            ("attr_u000a_zh", '<a title="\\u4e0d\\u000a\\u4e88\\u6279\\u51c6">ok</a>'),
            ("multiline_tag_u0020", '<a\ntitle="cannot\\u0020approve">ok</a>'),
            ("attr_zh_nl_and_u", '<a title="\\u4e0d\\u4e88\n\\u6279\\u51c6">ok</a>'),
            ("entity_lt_plus_u000a", '&lt;a title="cannot\\u000aapprove"&gt;ok&lt;/a&gt;'),
        )
        for label, payload in payloads:
            with self.subTest(case=label):
                self.assertTrue(rabc._has_owner_body_conflict(payload))
                self.assertTrue(rabc.has_outside_body_rejection_conflict(payload))
                parsed, reason = self._parse(f"{payload}\n\n{FENCED_APPROVE}")
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {label}: {reason}")
                self.assertTrue(parsed.is_bug)


if __name__ == "__main__":
    unittest.main()

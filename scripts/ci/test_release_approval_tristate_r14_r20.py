#!/usr/bin/env python3
"""Split tristate approval regression tests (all modules < 1,000 lines)."""
from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parents[2])
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from scripts.ci._test_release_approval_tristate_helpers import (  # noqa: E402
    SHA_BASE,
    SHA_HEAD,
    SHA_MAIN,
    SID_1,
    SID_2,
    Any,
    Path,
    _block,
    _make_pr,
    gate,
    io,
    json,
    mock,
    os,
    owner_dispatch,
    owner_gate,
    owner_rejection,
    pr_preflight_cli,
    ra,
    rav,
    redirect_stderr,
    rts,
    subprocess,
    sys as _sys,
    tempfile,
    turbo_helpers,
    unittest,
)
class TestRound14ToRound20AuditRemediation(unittest.TestCase):
    def test_r14_html5_rawtext_elements_and_verdict_conflict_words_fail_closed(self) -> None:
        import time

        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"
        for tag in ("xmp", "iframe", "noembed", "noframes", "noscript"):
            for mode, suffix in (("plain", valid_b), ("fenced", fenced_b)):
                payload = f"<pre><{tag}></pre>\n{suffix}"
                with self.subTest(rawtext_tag=tag, mode=mode):
                    parsed, _ = ra.parse_owner_approval_tristate(
                        payload,
                        expected_owner="B",
                        expected_sha=SHA_HEAD,
                        expected_session_id=SID_1,
                        require_expected_session_id=True,
                    )
                    self.assertEqual(parsed.verdict, "UNKNOWN")
                    self.assertTrue(parsed.is_bug)

        conflict_lines = (
            ("strikethrough_blocked", "~~Verdict~~: BLOCKED"),
            ("request_changes", "- Verdict: REQUEST_CHANGES"),
            ("do_not_merge", "• Verdict: DO_NOT_MERGE"),
            ("nack", "• Verdict: NACK"),
            ("hold", "• Verdict: HOLD"),
        )
        for label, line in conflict_lines:
            payload = f"{line}\n\n{fenced_b}"
            with self.subTest(conflict=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

        ideographic_160kb = ("中文测试：" * 32000) + "\n"
        t_ideo = time.perf_counter()
        self.assertIsNone(rav._OWNER_BODY_CONFLICT_RE.search(ideographic_160kb))
        self.assertLess(time.perf_counter() - t_ideo, 0.05)

        pre_code_165kb_trailing = ("<pre><code>" * 15000) + f"\n</pre>\n{fenced_b}"
        t_pre = time.perf_counter()
        parsed_pre, _ = ra.parse_owner_approval_tristate(
            pre_code_165kb_trailing,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertLess(time.perf_counter() - t_pre, 0.1)
        self.assertEqual(parsed_pre.verdict, "UNKNOWN")
        self.assertTrue(parsed_pre.is_bug)

    def test_r15_top_level_html5_rawtext_and_unclosed_abort_fail_closed(self) -> None:
        from scripts.ci.release_train_eleven_questions import (
            _strip_non_authoritative_text_with_meta,
            strip_non_authoritative_both_with_meta,
        )

        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"
        rawtext_tags = ("script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript")
        for tag in rawtext_tags:
            for mode, inner in (("plain", valid_b), ("fenced", fenced_b)):
                wrapped = f"<{tag}>\n{inner}\n</{tag}>\n"
                with self.subTest(closed_rawtext=tag, mode=mode):
                    s_full, aborted = _strip_non_authoritative_text_with_meta(wrapped)
                    self.assertFalse(aborted)
                    self.assertNotIn("AIMBA_RELEASE_APPROVAL", s_full)
                    b_full, b_block, b_aborted = strip_non_authoritative_both_with_meta(wrapped)
                    self.assertFalse(b_aborted)
                    self.assertNotIn("AIMBA_RELEASE_APPROVAL", b_full)
                    self.assertNotIn("AIMBA_RELEASE_APPROVAL", b_block)
                    self.assertIsNone(rav.find_trailing_fenced_approval(wrapped))
                    parsed, _ = ra.parse_owner_approval_tristate(
                        wrapped,
                        expected_owner="B",
                        expected_sha=SHA_HEAD,
                        expected_session_id=SID_1,
                        require_expected_session_id=True,
                    )
                    self.assertEqual(parsed.verdict, "UNKNOWN")
                    self.assertTrue(parsed.is_bug)

            unclosed = f"<{tag}>\n{fenced_b}"
            with self.subTest(unclosed_rawtext=tag):
                _s, aborted = _strip_non_authoritative_text_with_meta(unclosed)
                self.assertTrue(aborted)
                _bf, _bb, b_aborted = strip_non_authoritative_both_with_meta(unclosed)
                self.assertTrue(b_aborted)
                self.assertIsNone(rav.find_trailing_fenced_approval(unclosed))
                parsed, _ = ra.parse_owner_approval_tristate(
                    unclosed,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

        legit = f"<script>console.log('ok');</script>\n{fenced_b}"
        parsed_ok, _ = ra.parse_owner_approval_tristate(
            legit,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_ok.verdict, "APPROVE")
        self.assertFalse(parsed_ok.is_bug)

    def test_r15_nested_rawtext_close_quote_aware_and_unquoted_attr_self_closing(self) -> None:
        from scripts.ci.release_train_eleven_questions import strip_non_authoritative_both_with_meta

        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"

        for payload_name, payload in (
            ("rawtext_close_quoted_gt", f'<pre><script>x</script title="></pre>">\n{fenced_b}'),
            ("unquoted_attr_slash", f"<pre title=a/>\n{fenced_b}"),
            ("empty_unquoted_attr_slash", f"<pre title=/>\n{fenced_b}"),
        ):
            with self.subTest(case=payload_name):
                _bf, _bb, aborted = strip_non_authoritative_both_with_meta(payload)
                self.assertTrue(aborted)
                self.assertIsNone(rav.find_trailing_fenced_approval(payload))
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

        for ok_name, prefix in (
            ("bare_self_close", "<pre/>"),
            ("spaced_self_close", "<pre />"),
            ("quoted_attr_self_close", '<pre title="a"/>'),
            ("unquoted_attr_spaced_self_close", "<pre title=a />"),
        ):
            with self.subTest(valid=ok_name):
                payload = f"{prefix}\n{fenced_b}"
                self.assertIsNotNone(rav.find_trailing_fenced_approval(payload))
                parsed_ok, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE")
                self.assertFalse(parsed_ok.is_bug)

    def test_r15_declined_abort_tasklist_html_json_homoglyph_and_zero_width_conflicts(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"

        conflict_payloads = (
            ("declined", "Verdict: DECLINED"),
            ("abort", "Decision: ABORT"),
            ("aborted", "Status: ABORTED"),
            ("tasklist_x", "- [x] Verdict: REJECT"),
            ("tasklist_upper_x", "* [X] **Decision**: DECLINED"),
            ("tasklist_numbered", "1. [ ] Verdict: ABORT"),
            ("html_bold", "<b>Verdict</b>: REJECT"),
            ("html_span", '<span class="v">Decision</span>: <strong>BLOCKED</strong>'),
            ("json_verdict", '{"verdict": "REJECT"}'),
            ("json_decision", '{"decision": "DECLINED"}'),
            ("json_outcome", '{"outcome": "ABORT"}'),
            ("json_result", '{"result": "FAIL"}'),
            ("json_recommendation", '{"recommendation": "DO_NOT_MERGE"}'),
            ("zero_width", "V\u200berdict: R\u200cEJECT"),
            ("bom_word_joiner", "Ver\ufeffdict\u2060: ABORT"),
            ("fullwidth_nfkc", "Ｖｅｒｄｉｃｔ：　ＲＥＪＥＣＴ"),
            ("cyrillic_homoglyph", "V\u0435rdict: R\u0415J\u0415CT"),
        )
        for label, line in conflict_payloads:
            payload = f"{line}\n\n{fenced_b}"
            with self.subTest(conflict=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

        benign = f"<b>Note</b>: Verified all checks and edge cases cleanly.\n\n{fenced_b}"
        parsed_ok, _ = ra.parse_owner_approval_tristate(
            benign,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_ok.verdict, "APPROVE")
        self.assertFalse(parsed_ok.is_bug)

    def test_r15_fast_matcher_unicode_casefold_equivalence_and_perf(self) -> None:
        import random
        import time
        import scripts.ci._release_approval_body_conflict as rabc

        def _direct_regex_hit(text: str) -> bool:
            return bool(
                rabc._OWNER_VERDICT_LINE_CONFLICT_RE.search(text)
                or rabc._OWNER_JSON_CONFLICT_RE.search(text)
                or rabc._OWNER_PHRASE_HINT_RE.search(text)
            )

        fenced_b = f"```yaml\n{_block(owner='B', sha=SHA_HEAD, session_id=SID_1, verdict='APPROVE', rejected_prs='none')}```\n"
        for label, s in (
            ("long_s_status", "statu\u017f: REJECT"),
            ("long_s_changes", "change\u017f_requested"),
            ("turkish_cap_i_decision", "dec\u0130sion: REJECT"),
            ("dotless_i_decision", "dec\u0131sion: REJECT"),
        ):
            with self.subTest(case=label):
                self.assertEqual(
                    bool(rav._OWNER_BODY_CONFLICT_RE.search(s)),
                    _direct_regex_hit(s),
                )
                self.assertIsNotNone(rav._OWNER_BODY_CONFLICT_RE.search(s))
                parsed, _ = ra.parse_owner_approval_tristate(
                    f"{s}\n\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

        rng = random.Random(20261214)
        tokens = [
            "Verdict", "verdict", "DECISION", "status", "Conclusion", "outcome", "recommendation",
            "result", "最终裁决", "REJECT", "REJECTED", "DECLINED", "ABORT", "ABORTED",
            "BLOCKED", "DENY", "VETO", "HOLD", "NACK", "DO_NOT_MERGE", "CHANGES_REQUESTED",
            "cannot approve", "not approved", "不予批准", ":", "：", "{", "}", '"', "'", "\n", " ",
            "\u017f", "\u0130", "\u0131", "\u212a", "a", "s", "i", "k", "-", "[x]", "<b>", "</b>",
        ]
        for _ in range(5000):
            parts = [rng.choice(tokens) for _ in range(rng.randint(1, 14))]
            if rng.random() < 0.25:
                parts.append(chr(rng.randint(0x80, 0x2FFF)))
            sample = "".join(parts)
            self.assertEqual(
                bool(rav._OWNER_BODY_CONFLICT_RE.search(sample)),
                _direct_regex_hit(sample),
            )

        ideographic_160kb = ("中文测试：" * 32000) + "\n"
        t0 = time.perf_counter()
        self.assertIsNone(rav._OWNER_BODY_CONFLICT_RE.search(ideographic_160kb))
        self.assertLess(time.perf_counter() - t0, 0.05)

        pre_code_165kb = ("<pre><code>" * 15000) + f"\n</pre>\n{fenced_b}"
        t1 = time.perf_counter()
        parsed_pre, _ = ra.parse_owner_approval_tristate(
            pre_code_165kb,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertLess(time.perf_counter() - t1, 0.5)
        self.assertEqual(parsed_pre.verdict, "UNKNOWN")

        backtick_165kb = ("`x " * 55000) + f"\n{fenced_b}"
        t2 = time.perf_counter()
        parsed_bt, _ = ra.parse_owner_approval_tristate(
            backtick_165kb,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertLess(time.perf_counter() - t2, 0.5)
        self.assertEqual(parsed_bt.verdict, "APPROVE")

    def test_r16_quoted_html_unicode_mn_cf_json_bool_and_html_redos(self) -> None:
        import time

        fenced_b = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified changes and all tests pass.\n"
            "```"
        )
        conflict_payloads = [
            '<b title="a>b">Verdict</b>: REJECT',
            "Verdict: <span data-x='1>2'>REJECT</span>",
            "<span data-x='1>2'>Verdict</span>: REJECT",
            '<a href="x>y">Verdict</a>: REJECT',
            '<b title="unclosed\n<b>Verdict</b>: REJECT',
            '<b a="\n<b>Verdict</b>: REJECT"',
            "V\u0307erdict: R\u0301EJECT",
            "\u1e7eerdict: \u0154EJECT",
            "Ver\u06dddict: REJECT",
            "Ver\U000e0020dict: REJECT",
            '{"approved": false}',
            '{"lgtm": false}',
            '{"merge": false}',
            '{"passed": false}',
            '{"blocked": true}',
            '{"rejected": true}',
            '{"approved": "false"}',
            '{"rejected": "true"}',
        ]
        for payload in conflict_payloads:
            with self.subTest(payload=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})")
                self.assertTrue(parsed.is_bug)

        benign_payloads = [
            '{"approved": true, "blocked": false, "rejected": false}',
            '<b title="a>b">Notes</b>: All checks passed cleanly.',
            "中文审核说明：所有检查项均通过。",
        ]
        for payload in benign_payloads:
            with self.subTest(benign=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "APPROVE", f"Expected APPROVE for {payload!r}, got {parsed.verdict} ({reason})")

        html_redos_inputs = [
            "<b " * 55000,
            '<b title="a>b">' * 11000,
            ('<b title="a' * 15000) + ">",
            ('<b ' * 55000) + 'a">',
            ("<b \n" * 4000) + ('""' * 4000) + 'a">',
            ('<b x="a"\n' * 18330) + 'z="\nx>',
        ]
        for idx, stress in enumerate(html_redos_inputs):
            with self.subTest(html_redos=idx):
                t0 = time.perf_counter()
                out = rav._strip_safe_html_inline_tags(stress)
                self.assertLess(time.perf_counter() - t0, 0.5)
                self.assertIsInstance(out, str)

        e2e_stress_inputs = [
            ("html_multiline_quotes_24kb", ("<b \n" * 4000) + ('""' * 4000) + 'a">', "APPROVE", False),
            ("html_multiline_quotes_165kb", ('<b x="a"\n' * 18330) + 'z="\nx>', "APPROVE", False),
            ("increasing_backticks_165kb", "".join("`" * k + "a" for k in range(1, 575)), "UNKNOWN", True),
        ]
        for label, stress, exp_verdict, exp_bug in e2e_stress_inputs:
            with self.subTest(r17_e2e_stress=label):
                t0 = time.perf_counter()
                parsed, _ = ra.parse_owner_approval_tristate(
                    f"{stress}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertLess(time.perf_counter() - t0, 0.5, f"e2e slow on {label}")
                self.assertEqual(parsed.verdict, exp_verdict)
                self.assertEqual(parsed.is_bug, exp_bug)

    def test_r18_unclosed_quote_recovery_does_not_skip_same_line_html_tags(self) -> None:
        import time

        strip_cases = [
            ('<b x="a<b>V</b>ERDICT: REJECT', '<b x="aVERDICT: REJECT'),
            ('<b x="a<b>VERDICT: REJECT</b>', '<b x="aVERDICT: REJECT'),
            ("<b x='a<b>V</b>ERDICT: REJECT", "<b x='aVERDICT: REJECT"),
            ('<b x="a<span>A</span>PPROVE: false', '<b x="aAPPROVE: false'),
        ]
        for raw, expected_stripped in strip_cases:
            with self.subTest(strip_raw=raw):
                self.assertEqual(rav._strip_safe_html_inline_tags(raw), expected_stripped)

        fenced_b = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified changes and all tests pass.\n"
            "```"
        )
        conflict_payloads = [
            '<b x="a <b>cannot approve</b>',
            '<b x="a <b>do_not_merge</b>',
            "<b x='a <b>changes_requested</b>",
            '<b x="a <span>"approved"</span>: false',
            '<b x="a\n<b>V</b>ERDICT: REJECT',
            '<b x="a\n<b>VERDICT: REJECT</b>',
        ]
        for payload in conflict_payloads:
            with self.subTest(r18_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})")
                self.assertTrue(parsed.is_bug)

        stress_165k = [
            ("r18_alt_quotes_gt_165k", ('<b x="a\'b' * 20625) + ">"),
            ("r18_unclosed_dq_only_165k", ('<b x="a' * 23571) + ">"),
            ("r18_unclosed_sq_only_165k", ("<b x='a" * 23571) + ">"),
            ("r18_unclosed_dq_inline_tag_165k", '<b x="a<b>' * 16500),
            ("r18_multiline_mixed_165k", ('<b x="a<b>\n<span y=\'c<b>' * 7500) + ">"),
        ]
        for label, stress in stress_165k:
            with self.subTest(r18_stress=label):
                t0 = time.perf_counter()
                out = rav._strip_safe_html_inline_tags(stress)
                self.assertLess(time.perf_counter() - t0, 0.5, f"slow on {label}")
                self.assertIsInstance(out, str)

    def test_r19_p1_unclosed_html_prefix_unicode_me_mc_and_html_entities(self) -> None:
        import time

        fenced_b = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified changes and all tests pass.\n"
            "```"
        )
        r19_conflict_payloads = [
            '<b x="a<b>V</b>ERDICT: REJECT',
            '<b x="a<b>VERDICT: REJECT</b>',
            "<b x='a<b>V</b>ERDICT: REJECT",
            '<b x="a<span>c</span>annot approve',
            '<b x="a<span>"</span>approved": false}',
            '<b x="aVERDICT: REJECT',
            "VERDICT: RE\u20ddJECT",
            "cannot\u20de approve",
            '{"approved": fal\u20ddse}',
            "VERDICT: RE\u0903JECT",
            "cannot\u0903 approve",
            '{"approved": fal\u0903se}',
            "VERDICT&#58; REJECT",
            "&#86;ERDICT: REJECT",
            "{&quot;approved&quot;: false}",
            "&lt;b&gt;V&lt;/b&gt;ERDICT: REJECT",
        ]
        for payload in r19_conflict_payloads:
            with self.subTest(r19_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})")
                self.assertTrue(parsed.is_bug)

        legit_summary_me = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified invariants but cannot\u20dd approve this change.\n"
            "```"
        )
        parsed_me, reason_me = ra.parse_owner_approval_tristate(
            legit_summary_me,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_me.verdict, "UNKNOWN", f"Expected UNKNOWN for Me in summary, got {parsed_me.verdict} ({reason_me})")
        self.assertTrue(parsed_me.is_bug)

        benign_r19 = [
            "if x < b and b > 0: all checks passed.",
            "&lt;b&gt;Note&lt;/b&gt;: Verified all checks cleanly.",
        ]
        for payload in benign_r19:
            with self.subTest(r19_benign=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "APPROVE", f"Expected APPROVE for {payload!r}, got {parsed.verdict} ({reason})")
                self.assertFalse(parsed.is_bug)

        stress_165k = ('<b x="a<b>"</b>\n' * 12000) + 'z="\nx>'
        t0 = time.perf_counter()
        parsed_stress, _ = ra.parse_owner_approval_tristate(
            f"{stress_165k}\n{fenced_b}",
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertLess(time.perf_counter() - t0, 0.5)
        self.assertEqual(parsed_stress.verdict, "APPROVE")

    def test_r20_p1_multiline_quote_html_allowlist_json_unicode_and_latency(self) -> None:
        import time

        fenced_b = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified changes and all tests pass.\n"
            "```"
        )
        r20_conflict_payloads = [
            '<b x="a<b>V</b>ERDICT: REJECT\nsay "hi>',
            '<b x="aVERDICT: REJECT\nsay "hi>',
            '<b x="a" VERDICT: REJECT\nsay hi>',
            "<tt>V</tt>ERDICT: REJECT",
            "VERDICT: <tt>RE</tt>JECT",
            "<label>V</label>ERDICT: REJECT",
            "VERDICT: <label>RE</label>JECT",
            "<bdi>V</bdi>ERDICT: REJECT",
            "VERDICT: <bdi>RE</bdi>JECT",
            "<tt>cannot</tt> approve",
            '{"<tt>approved</tt>": false}',
            "<details><summary>VERDICT: REJECT</summary></details>",
            "<section>VERDICT: REJECT</section>",
            '<b x="a{"approved": <span>"</span>false}',
            '<b x="a{"verdict": <span>"</span>REJECT}',
            "VER\u2800DICT: REJECT",
            "VERDICT: RE\u2800JECT",
            "V\u03b5RDICT: REJECT",
            "VERDICT: R\u03b5JECT",
            "verdic\u03c4: reject",
            "verdict: rejec\u03c4",
            '{\u201capproved\u201d: false}',
        ]
        for payload in r20_conflict_payloads:
            with self.subTest(r20_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})")
                self.assertTrue(parsed.is_bug)

        benign_math = "if x < b and b > 0: all checks passed cleanly."
        parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
            f"{benign_math}\n{fenced_b}",
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
        self.assertFalse(parsed_ok.is_bug)

        stress_165k = ('<b x="a<b>"</b>\n' * 12000) + 'z="\nx>'
        t0 = time.perf_counter()
        parsed_stress, _ = ra.parse_owner_approval_tristate(
            f"{stress_165k}\n{fenced_b}",
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertLess(time.perf_counter() - t0, 0.25)
        self.assertEqual(parsed_stress.verdict, "APPROVE")

if __name__ == "__main__":
    unittest.main()

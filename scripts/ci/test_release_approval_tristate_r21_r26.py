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
class TestRound21ToRound26AuditRemediation(unittest.TestCase):
    def test_r21_p0_p1_html_crlf_multiline_json_and_latency(self) -> None:
        from scripts.ci._release_approval_fence import find_trailing_fenced_approval

        fenced_inner = (
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified changes and all tests pass."
        )
        fenced_b = f"```\n{fenced_inner}\n```"
        fenced_inner_crlf = fenced_inner.replace("\n", "\r\n")
        fenced_b_crlf = f"```\r\n{fenced_inner_crlf}\r\n```"

        r21_conflict_payloads = [
            "<b x=a\nVERDICT: REJECT\nfoo>",
            "if a<b\nVERDICT: REJECT\nc>0",
            "if x <b\nVERDICT: REJECT\nand y > 0",
            "<b x=1 VERDICT: REJECT>",
            '<b x=1 {"approved": false}>',
            "<b x=1 cannot approve>",
            '<b\nVERDICT: REJECT\nx="a">',
            '<b x="a{"app<span>roved</span>": false}',
            '<b x="<!--">VERDICT: REJECT-->',
            '{"approved":\nfalse}',
            '{"verdict":\n"REJECT"}',
            '<b x="a{"approved":\nfalse}',
            "cannot\napprove",
            "do not\napprove",
            "not\napproved",
            "changes\nrequested",
            "no\t\napprove",
            "{«approved»: false}",
        ]
        for payload in r21_conflict_payloads:
            with self.subTest(r21_conflict=payload):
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
            '<b>Looks good</b> <span class="x">ready</span>',
            "if x < b and b > 0: all checks passed cleanly.",
        ]
        for benign in benign_payloads:
            with self.subTest(r21_benign=benign):
                parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
                    f"{benign}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
                self.assertFalse(parsed_ok.is_bug)

        crlf_fence_payloads = [
            f"hello\r\n  ```\r\n{fenced_inner_crlf}\r\n  ```",
            f"hello\r\n> ```\r\n> ignored\r\n\r\n{fenced_b_crlf}",
            f"hello\r\n~~~\r\n{fenced_inner_crlf}\r\n~~~",
            f"hello\r\n  ~~~\r\n{fenced_inner_crlf}\r\n  ~~~",
        ]
        for crlf_body in crlf_fence_payloads:
            with self.subTest(r21_crlf_fence=crlf_body[:32]):
                self.assertIsNotNone(find_trailing_fenced_approval(crlf_body))
                parsed_crlf, reason_crlf = ra.parse_owner_approval_tristate(
                    crlf_body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_crlf.verdict, "APPROVE", reason_crlf)
                self.assertFalse(parsed_crlf.is_bug)

    def test_r22_p0_p1_attr_pre_multiline_zh_en_prefilter_homoglyph_json_escape_and_perf(self) -> None:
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

        # 1) P0: Attribute-embedded <pre>/<code>/rawtext tags must not swallow authoritative conflict
        r22_attr_html_payloads = [
            '<b x="<pre>">VERDICT: REJECT</pre>',
            '<b x="<code>">VERDICT: REJECT</code>',
            '<b x="<script>">VERDICT: REJECT</script>',
            '<p x="<pre>">VERDICT: REJECT</pre>',
        ]
        for payload in r22_attr_html_payloads:
            with self.subTest(r22_attr_html=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})")
                self.assertTrue(parsed.is_bug)

        # 2-5) P0/P1: Chinese newline splits, 3-word EN newline splits, HTML attr cross-line,
        # prefilter dead-branch fixes, U+A789 homoglyph colon, and JSON \uXXXX escapes
        r22_conflict_payloads = [
            "不予\n批准",
            "不能\n批准",
            "拒绝\n合入",
            "驳回\n发布",
            "do\nnot\napprove",
            "unable\nto\napprove",
            '<b title="VERDICT:\nREJECT">ok</b>',
            '<b title="cannot\napprove">ok</b>',
            "do not\nmerge",
            "request\nchanges",
            "<b x=1 do not merge>",
            "<b x=1 changes requested>",
            "Verdict\ua789REJECT",
            '{"verdict": "\\u0052EJECT"}',
            '{"approved": "\\u0066alse"}',
        ]
        for payload in r22_conflict_payloads:
            with self.subTest(r22_conflict=payload):
                self.assertTrue(
                    rav.has_outside_body_rejection_conflict(payload),
                    f"has_outside_body_rejection_conflict returned False for {payload!r}",
                )
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})")
                self.assertTrue(parsed.is_bug)

        # 6) P1: 50k_task_box_fail performance regression (< 0.1s)
        payload_50k = ("- [ ] fail\n" * 50000) + fenced_b
        t0 = time.perf_counter()
        parsed_50k, reason_50k = ra.parse_owner_approval_tristate(
            payload_50k,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        elapsed_50k = time.perf_counter() - t0
        self.assertLess(elapsed_50k, 0.1, f"50k_task_box_fail took {elapsed_50k:.4f}s (>= 0.1s)")
        self.assertEqual(parsed_50k.verdict, "APPROVE", reason_50k)
        self.assertFalse(parsed_50k.is_bug)

    def test_r23_six_defects_regression(self) -> None:
        """R23 root-cause regression coverage for all 6 audit findings."""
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

        # 1) P0-1: Chinese cross-line & spaced deny phrase prefilter dead-branch bypass
        # 2) P0-2: Closing HTML tag attributes embedding <pre>/<script> swallowing VERDICT: REJECT
        # 3) P0-3: HTML attribute cross-line leading spaces / prefix words
        # 4) P1-4: English I/We subject prefix cross-line negation
        # 6) P1-6: JSON \uXXXX homoglyph normalization
        r23_conflict_payloads = [
            "不予批\n准",
            "不能批\n准",
            "不予通\n过",
            "驳\n回发布",
            "不\n予\n批\n准",
            "拒\n绝\n合\n入",
            "不予批 准",
            "驳 回 发 布",
            '</b x="<pre>">VERDICT: REJECT</pre>',
            '</div x="<script>">VERDICT: REJECT</script>',
            '<b title=" VERDICT:\nREJECT">ok</b>',
            '<b title="Note: VERDICT:\nREJECT">ok</b>',
            '<b title=" do\nnot\napprove">ok</b>',
            "I do\nnot\napprove",
            "We cannot\napprove",
            '{"verdict": "R\\u0415JECT"}',
            '{"\\u0420assed": false}',
            '{"a\\u0440proved": false}',
        ]
        for payload in r23_conflict_payloads:
            with self.subTest(r23_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)

        # 3b) P0-3 positive: single-line English quote in Q1-Q11 prose must NOT false-positive
        q1_to_q11_quote = "\n".join([
            'Q1: Verified gate emits "cannot approve stale head SHA" when stale.',
            *(f"Q{n}: Verified." for n in range(2, 12)),
            fenced_b,
        ])
        parsed_pos, reason_pos = ra.parse_owner_approval_tristate(
            q1_to_q11_quote,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_pos.verdict, "APPROVE", reason_pos)
        self.assertFalse(parsed_pos.is_bug)

        # 5) P1-5: _find_html_tag_end rollback must not corrupt memo[5] cursor
        from scripts.ci._release_approval_text_norm import _strip_safe_html_inline_tags

        sample_m5 = '<span a="<b title=1 <c>" d="unclosed>ok'
        cleaned_m5 = _strip_safe_html_inline_tags(sample_m5)
        self.assertIn("<b title=1 <c>", cleaned_m5)

    def test_r24_five_defects_regression(self) -> None:
        """R24 root-cause regression coverage for all 5 audit findings and Q1-Q11 false-positive guards."""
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

        r24_conflict_payloads = [
            # P0-1: JSON \uXXXX NFKD + Cf/Mn invisible/combining + fullwidth normalization
            '{"verdict": "REJ\\u200bECT"}',
            '{"appr\\u200boved": false}',
            '{"verdict": "REJ\\u00adECT"}',
            '{"verdict": "R\\u0301EJECT"}',
            '{"verdict": "\\uff32\\uff25\\uff2a\\uff25\\uff23\\uff34"}',
            # P0-2: Past-tense multiline negation in body and HTML attributes
            "I did\nnot approve",
            '<b title="I did\nnot\napprove">ok</b>',
            '<b title="didn\'t\napprove">ok</b>',
            '<b title="did\nnot approve">ok</b>',
            # P1-1: HTML5 bogus comments carrying "<pre>" must not swallow VERDICT: REJECT
            '</ b x="<pre>">VERDICT: REJECT</pre>',
            '</1 x="<pre>">VERDICT: REJECT</pre>',
            '<!x "<pre>">VERDICT: REJECT</pre>',
            '<?x "<pre>"?>VERDICT: REJECT</pre>',
            # P1-2: Remaining Chinese explicit reject phrases split across lines or spaces
            "无法批\n准",
            "无法通\n过",
            "无法合\n入",
            "拒绝批\n准",
            "驳\n回",
            "驳 回",
            # P1-3: HTML attribute cross-line hidden conflicts must still be caught
            '<b title=" VERDICT:\nREJECT">ok</b>',
            '<b title="Note: VERDICT:\nREJECT">ok</b>',
            '<b title=" do\nnot\napprove">ok</b>',
        ]
        for payload in r24_conflict_payloads:
            with self.subTest(r24_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)

        # P1-2 & P1-3 positive: normal Q1-Q11 English/Chinese prose must NOT false-positive
        q2_to_q11 = [f"Q{n}: Verified." for n in range(2, 12)]
        r24_benign_q1_lines = [
            'Q1: Verified gate emits "cannot\napprove stale head SHA" when stale.',
            "Q1: If stale, we cannot\napprove the release.",
            "Q1: Verified that a line with verdict:\nREJECT is caught by the parser.",
            "Q1: 驳回路径回归测试通过，边界覆盖完整。",
            "Q1: 评审中反驳了旧假设并验证驳回分支与正常批准路径均符合预期。",
        ]
        for q1_line in r24_benign_q1_lines:
            with self.subTest(r24_benign=q1_line):
                body = "\n".join([q1_line, *q2_to_q11, fenced_b])
                parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
                    body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
                self.assertFalse(parsed_ok.is_bug)

    def test_r25_four_defects_regression(self) -> None:
        """R25 root-cause regression coverage for DOCTYPE/CDATA, will/won't multiline, namespaced/unquoted-lt HTML attrs, and O(N) CDATA."""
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

        r25_conflict_payloads = [
            # P0-1: DOCTYPE / CDATA carrying <pre> must not swallow VERDICT: REJECT</pre>
            '<!DOCTYPE html "<pre>">VERDICT: REJECT</pre>',
            '<!doctype html "<pre>">VERDICT: REJECT</pre>',
            "<![CDATA[<pre>]]>VERDICT: REJECT</pre>",
            "<![CDATA[<pre>unclosed_cdata>VERDICT: REJECT</pre>",
            # P0-2: will not / won't multiline negation in body and HTML attributes
            "I will\nnot approve",
            "I will not\napprove",
            '<b title="won\'t\napprove">ok</b>',
            '<b title="won\u2019t\napprove">ok</b>',
            # P0-3: Namespaced HTML tags & unquoted attribute value containing '<'
            '<x:widget title="VERDICT: REJECT">ok</x:widget>',
            '<x:widget title="I did\nnot approve">ok</x:widget>',
            '<b data-x=a<1 title="I did\nnot approve">ok</b>',
        ]
        for payload in r25_conflict_payloads:
            with self.subTest(r25_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)

        # P0-1 positive: legitimate HTML comment stripping must remain intact
        parsed_comment, reason_comment = ra.parse_owner_approval_tristate(
            f"<!-- VERDICT: REJECT -->\n{fenced_b}",
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_comment.verdict, "APPROVE", reason_comment)
        self.assertFalse(parsed_comment.is_bug)

        # P0-1 perf: unclosed CDATA with '>' repeated 15k times must stay O(N) (< 0.25s)
        import time
        cdata_stress = ("<![CDATA[>" * 15000) + "<pre></pre>\n" + fenced_b
        t0 = time.perf_counter()
        parsed_cd, reason_cd = ra.parse_owner_approval_tristate(
            cdata_stress,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        elapsed_cd = time.perf_counter() - t0
        self.assertLess(elapsed_cd, 0.25, f"cdata_stress took {elapsed_cd:.4f}s (>= 0.25s)")
        self.assertEqual(parsed_cd.verdict, "APPROVE", reason_cd)
        self.assertFalse(parsed_cd.is_bug)

    def test_r26_four_defects_regression(self) -> None:
        """R26 root-cause regression coverage for inline HTML without auth markers, DOCTYPE/PI quotes/subsets, O(N) stress, and modal/Chinese negations."""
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

        r26_conflict_payloads = [
            # P0-1: has_auth_html == False inline HTML tag backtick/fence/blockquote swallowing bypass
            '<span data-x="`">I do not approve `</span>',
            '<a data-y="`">I cannot approve`" data-z="1">ok</a>',
            '<a data-y="`">不批准合并`" data-z="1">ok</a>',
            '<a title="\n```\n">VERDICT: REJECT\n```\n">ok</a>',
            '<a title="\n> VERDICT: REJECT\n">ok</a>',
            # P0-2: DOCTYPE / XML PI with '>' inside quotes or internal subset
            '<!DOCTYPE html ">" "<pre>">VERDICT: REJECT</pre>',
            '<!DOCTYPE html [<!ENTITY x "1">] "<pre>">VERDICT: REJECT</pre>',
            '<?xml version="1.0" a=">" "<pre>"?>VERDICT: REJECT</pre>',
            # P1-1: English modal/auxiliary single-line, multiline, HTML attr negations + Chinese 不\n批准 / 暂不\n批准
            "I shall not approve",
            "I shall\nnot approve",
            '<b title="shall not approve">ok</b>',
            '<b title="shall\nnot approve">ok</b>',
            "I would not approve",
            "I wouldn't approve",
            "I would\nnot approve",
            "I wouldn't\napprove",
            '<b title="would not approve">ok</b>',
            '<b title="wouldn\'t\napprove">ok</b>',
            "I should not approve",
            "I shouldn't approve",
            "I should\nnot approve",
            "I shouldn't\napprove",
            '<b title="should not approve">ok</b>',
            '<b title="shouldn\'t\napprove">ok</b>',
            "Owner B does not approve",
            "Owner B doesn't approve",
            "Owner B does\nnot approve",
            "Owner B doesn't\napprove",
            '<b title="does not approve">ok</b>',
            '<b title="doesn\'t\napprove">ok</b>',
            "I could not approve",
            "I couldn't approve",
            "I could\nnot approve",
            "I couldn't\napprove",
            '<b title="could not approve">ok</b>',
            '<b title="couldn\'t\napprove">ok</b>',
            "I must not approve",
            "I mustn't approve",
            "I must\nnot approve",
            "I mustn't\napprove",
            '<b title="must not approve">ok</b>',
            '<b title="mustn\'t\napprove">ok</b>',
            "我暂不\n批准",
            '<b title="不\n批准">ok</b>',
        ]
        for payload in r26_conflict_payloads:
            with self.subTest(r26_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)

        # P0-2 perf: 10k repeated unclosed DOCTYPE / XML PI must stay strictly O(N) (< 0.1s)
        for label, stress_body in (
            ("10k_unclosed_doctype", ("<!DOCTYPE " * 10000) + "\n" + fenced_b),
            ("10k_unclosed_doctype_dq", ('<!DOCTYPE html "' * 10000) + "\n" + fenced_b),
            ("10k_unclosed_xml_dq", ('<?xml "' * 10000) + "\n" + fenced_b),
        ):
            with self.subTest(r26_perf=label):
                t0 = time.perf_counter()
                parsed_s, reason_s = ra.parse_owner_approval_tristate(
                    stress_body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                elapsed_s = time.perf_counter() - t0
                self.assertLess(elapsed_s, 0.1, f"{label} took {elapsed_s:.4f}s (>= 0.1s)")
                self.assertEqual(parsed_s.verdict, "APPROVE", reason_s)
                self.assertFalse(parsed_s.is_bug)

        # P1-1 benign guard: normal Q1-Q11 prose mentioning modals must NOT false-positive
        q2_to_q11 = [f"Q{n}: Verified." for n in range(2, 12)]
        for benign_q1 in (
            "Q1: Verified that the parser does not approve stale SHAs.",
            "Q1: Confirmed the gate should not approve unsigned releases.",
            "Q1: If CI fails, the gate would not approve the release.",
        ):
            with self.subTest(r26_benign=benign_q1):
                parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
                    "\n".join([benign_q1, *q2_to_q11, fenced_b]),
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
                self.assertFalse(parsed_ok.is_bug)

    def test_r27_six_defects_regression(self) -> None:
        """R27 root-cause regression coverage for cross-mode PI/DOCTYPE isolation, O(N) DOCTYPE/PI, subset comments, perf, negations, and bounded fence cache."""
        import time
        from scripts.ci.release_train_eleven_questions import _get_close_fence_re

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

        # P0-1, P1-1, P1-3: fail-closed conflict payloads
        r27_conflict_payloads = [
            '<!DOCTYPE a <?xml "y" [ "<pre>"?>VERDICT: REJECT</pre>',
            '<!DOCTYPE html [<!-- \' -->] "<pre>">VERDICT: REJECT</pre>',
            '<!DOCTYPE html [<!-- " -->] "<pre>">VERDICT: REJECT</pre>',
            "I can not approve",
            "I can\nnot approve",
            "Owner B can not approve",
            "This PR can not be approved",
            '<b title="can not approve">ok</b>',
            '<b title="can\nnot approve">ok</b>',
            "I shan't approve",
            "I shan't\napprove",
            "Owner B shan't approve",
            "This PR shan't be approved",
            '<b title="shan\'t approve">ok</b>',
            '<b title="shan\'t\napprove">ok</b>',
            "我暂不\n通过",
            "我暂不\n同意",
            "我暂不\n放行",
            "我暂不\n合入",
            "Owner B 暂不\n批准",
            "Owner B 暂不\n通过",
        ]
        for payload in r27_conflict_payloads:
            with self.subTest(r27_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)

        # P0-2 & P1-1 & P1-2: strict O(N) performance regressions
        r27_perf_cases = [
            ("p0_2a_5k_balanced_subset_unclosed", ("<!DOCTYPE [a] " * 5000) + "[>\n" + fenced_b, 0.1, "APPROVE", False),
            ("p0_2b_10k_doctype_trailing_dq_gt", ("<!DOCTYPE " * 10000) + '">\n' + fenced_b, 0.1, "APPROVE", False),
            ("p0_2b_10k_pi_trailing_dq_pi_gt", ("<?xml " * 10000) + '"?>\n' + fenced_b, 0.1, "APPROVE", False),
            ("p1_1_5k_doctype_unclosed_subset_comment", ("<!DOCTYPE [ <!-- " * 5000) + ">\n" + fenced_b, 0.1, "UNKNOWN", True),
            ("p1_2_10k_unclosed_doctype_dq", ('<!DOCTYPE html "' * 10000) + "\n" + fenced_b, 0.1, "APPROVE", False),
            ("p1_2_stress_165k", ('<b x="a<b>"</b>\n' * 12000) + 'z="\nx>\n' + fenced_b, 0.25, "APPROVE", False),
        ]
        for label, stress_body, budget, exp_v, exp_bug in r27_perf_cases:
            with self.subTest(r27_perf=label):
                t0 = time.perf_counter()
                parsed_s, reason_s = ra.parse_owner_approval_tristate(
                    stress_body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                elapsed_s = time.perf_counter() - t0
                self.assertLess(elapsed_s, budget, f"{label} took {elapsed_s:.4f}s (>= {budget}s)")
                self.assertEqual(parsed_s.verdict, exp_v, reason_s)
                self.assertEqual(parsed_s.is_bug, exp_bug)

        # P1-3 benign guard: normal APPROVE prose must not false-positive
        for benign in (
            "Q1: Verified that can not/shan't regressions are covered by tests.",
            "Owner B 批准本次发布，所有检查已通过。",
            "我同意并通过本次发布。",
        ):
            with self.subTest(r27_benign=benign):
                parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
                    f"{benign}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
                self.assertFalse(parsed_ok.is_bug)

        # P2: _get_close_fence_re must use bounded lru_cache(maxsize=64)
        self.assertEqual(_get_close_fence_re.cache_info().maxsize, 64)

    def test_r28_zh_singleline_multiline_symmetry_regression(self) -> None:
        """R28 root-cause regression coverage for single-line/multiline/subject/label/summary Chinese deny symmetry."""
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
        long_prose = "\n".join(f"第{i}行：已完成常规代码与测试核查，当前无阻塞问题。" for i in range(1, 201))

        r28_outside_conflicts = [
            "暂不批准。",
            "暂不批准",
            "暂不批准此PR。",
            "暂不放行。",
            "暂不通过。",
            "暂不同意。",
            "暂不合入。",
            "不批准。",
            "不批准此PR。",
            "不通过。",
            "不通过本次发布。",
            f"{long_prose}\n暂不批准。",
            "我暂不同意。",
            "我暂不放行。",
            "我暂不合入。",
            "Owner B 暂不放行。",
            "Owner B 暂不同意。",
            "此PR暂不放行。",
            "结论：暂不同意",
            "结论：暂不放行",
            "结论：暂不合入",
            "不\n通过。",
        ]
        for payload in r28_outside_conflicts:
            with self.subTest(r28_conflict=payload[:40]):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload[:60]!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

        for bad_summary in (
            "经过核查后暂不批准本次发布变更。",
            "经过核查后不批准本次发布变更。",
        ):
            with self.subTest(r28_summary_conflict=bad_summary):
                body = (
                    "```\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: B\n"
                    f"release_sha: {SHA_HEAD}\n"
                    f"session_id: {SID_1}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    f"summary: {bad_summary}\n"
                    "```"
                )
                parsed, reason = ra.parse_owner_approval_tristate(
                    body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN", reason)
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

        # Benign guards: conditional/descriptive Chinese Q1-Q11 prose must NOT false-positive
        q2_to_q11 = [f"Q{n}: 已核查，无异常。" for n in range(2, 12)]
        for benign_q1 in (
            "Q1: 若未通过测试则不批准，当前所有测试均已通过。",
            "Q1: 已验证边界用例不会触发不通过。",
            "Q1: 确认当检查失败时门禁会暂不放行，目前检查全绿。",
            "Q1: 此PR不通过的条件已在文档中明确说明。",
        ):
            with self.subTest(r28_benign=benign_q1):
                parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
                    "\n".join([benign_q1, *q2_to_q11, fenced_b]),
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
                self.assertFalse(parsed_ok.is_bug)

    def test_r29_zh_multiline_deny_symmetry_and_en_conditional_fp(self):
        fenced_a = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: A\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: R29 regression test\n"
            "```"
        )
        r29_outside_conflicts = [
            "本 PR 暂不\n批准",
            "本 PR 不\n批准",
            "PR #304 暂不\n批准",
            "本次变更不\n批准",
            "此 PR 暂\n不同意",
            "本PR\n不同意合入",
            "Owner A 目前暂\n不同意",
            "结论：\n拒绝",
            "结论：\n拒绝合并",
            "最终裁决：\n拒绝",
            "结论：暂不\n批准",
            "结论：不\n批准",
            "状态：暂不\n通过",
            "不同意合并",
            "本PR不同意合入",
            "我不同意放行",
            "Owner A 不同意批准",
            "结论：不同意通过",
            "本PR不同意\n合入",
            "不同意\n放行",
            "经复核，暂不\n批准",
            '<span title="不\n通过">ok</span>',
            '<span title="暂\n不同意">ok</span>',
            "do not approve.",
            "All tests passed, do not approve.",
            "Q5: All tests passed, do not approve.",
            "If tests fail, REJECT.",
            "If tests fail, Verdict: REJECT",
        ]
        for payload in r29_outside_conflicts:
            with self.subTest(r29_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_a}",
                    expected_owner="A",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

        q_rest = [f"Q{n}: Checked and verified." for n in range(1, 12) if n != 5]
        for benign_line in (
            "Q5: If tests fail, do not approve. All tests passed.",
            "If tests fail, do not approve. All tests passed.",
            "Q5: 同意合并，所有检查均已通过。",
            "Q5: 若未通过测试则不同意合并，当前所有测试均已通过。",
            "Q5: 如果检查失败则我不同意合入，目前检查全绿。",
        ):
            with self.subTest(r29_benign=benign_line):
                parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
                    "\n".join([benign_line, *q_rest, fenced_a]),
                    expected_owner="A",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
                self.assertFalse(parsed_ok.is_bug)

    def test_r30_fail_open_false_positive_and_performance_regressions(self) -> None:
        import time

        fenced_a = (
            "```\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: A\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified all unit tests, invariants, and diff checks for release.\n"
            "```"
        )
        r30_conflicts = [
            "do not merge",
            "Please do not merge this PR yet.",
            "Verdict: do not merge",
            "[do not merge](https://example.com/issue/1)",
            '<span title="不通过">ok</span>',
            '<span title="不能\n通过">ok</span>',
            "本PR不\n能通过",
            "不能\n通过",
            "拒绝\n合并",
            "建议\n打回",
            "无法\n同意",
            "无法\n同意合入",
            "不予\n合入",
            "LGTM! 但是不同意合并。",
            "整体看起来不错 APPROVE，不过本PR拒绝合并。",
            "APPROVE, but blocked on migration.",
            "LGTM overall, however this PR is blocked.",
            "After review, I cannot\napprove this PR.",
            "Sorry, we do not\napprove this PR.",
            "Blocked\nuntil CI is fixed.",
            "blocked until security audit passes",
            "conditional approve pending fix",
            "Conditionally approved pending tests",
            "All tests passed, do not approve.",
            "本PR不同意合入",
            "If tests fail, REJECT.",
            "如果测试失败，Verdict: REJECT",
            r'{\u0022approved\u0022: false}',
            "Some line\n{\\u0022approved\\u0022: false}",
            r'{\u0022approved\u0022\u003a false}',
        ]
        for payload in r30_conflicts:
            with self.subTest(r30_conflict=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_a}",
                    expected_owner="A",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

        q_rest = [f"Q{n}: Checked and verified." for n in range(1, 12) if n != 5]
        for benign_line in (
            "If tests fail, do not merge. All tests passed.",
            "If tests fail, do not approve. All tests passed.",
            "We should not approve if CI is red, and CI is green now so APPROVE.",
            "如果测试失败，我们不批准此PR。目前全部绿灯。",
        ):
            with self.subTest(r30_benign=benign_line):
                parsed_ok, reason_ok = ra.parse_owner_approval_tristate(
                    "\n".join([benign_line, *q_rest, fenced_a]),
                    expected_owner="A",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed_ok.verdict, "APPROVE", reason_ok)
                self.assertFalse(parsed_ok.is_bug)

        perf_cases = [
            ("long_sep_emphasis_170kb", ("***___~~~---   " * 12000) + "\n" + fenced_a, 60.0),
            ("unclosed_html_170kb", ("<span title='ok' " * 10000) + "\n" + fenced_a, 60.0),
            (
                "unique_20k_lines_zh_en",
                "\n".join(f"Item {i}: approved merge check 已通过核查，无异常。" for i in range(20000))
                + "\n"
                + fenced_a,
                80.0,
            ),
            ("dos_165kb_en", ("Checked all invariants and approved cleanly. " * 3700) + "\n" + fenced_a, 50.0),
            ("dos_165kb_zh", ("本轮核查全部通过且同意合入，未发现风险。" * 4100) + "\n" + fenced_a, 50.0),
        ]
        for name, body, budget_ms in perf_cases:
            with self.subTest(r30_perf=name):
                t0 = time.perf_counter()
                parsed_p, reason_p = ra.parse_owner_approval_tristate(
                    body,
                    expected_owner="A",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                self.assertEqual(parsed_p.verdict, "APPROVE", reason_p)
                self.assertLess(
                    elapsed_ms,
                    budget_ms,
                    f"{name} took {elapsed_ms:.2f}ms (budget < {budget_ms:.0f}ms)",
                )



    def test_r32_closed_html_attr_unicode_escaped_json_conflict(self) -> None:
        fenced_a = (
                    "```\n"
                    "AIMBA_RELEASE_APPROVAL:\n"
                    "owner: A\n"
                    f"release_sha: {SHA_HEAD}\n"
                    f"session_id: {SID_1}\n"
                    "verdict: APPROVE\n"
                    "rejected_prs: none\n"
                    "summary: Verified all unit tests, invariants, and diff checks for release.\n"
                    "```"
                )
        payloads = (
            r'<span data-v="{\u0022approved\u0022\u003a false}">ok</span>',
            r'<span data-v="{\u0022verdict\u0022\u003a\u0022\u0052EJECT\u0022}">ok</span>',
        )
        for payload in payloads:
            with self.subTest(r32_html_attr_unicode_json=payload):
                parsed, reason = ra.parse_owner_approval_tristate(
                    f"{payload}\n{fenced_a}",
                    expected_owner="A",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(
                    parsed.verdict,
                    "UNKNOWN",
                    f"Expected UNKNOWN for {payload!r}, got {parsed.verdict} ({reason})",
                )
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

    def test_r33_owner_body_conflict_escaped_colon_json(self) -> None:
        from scripts.ci._release_approval_body_conflict import _has_owner_body_conflict
        self.assertTrue(_has_owner_body_conflict(r'{\u0022approved\u0022\u003a false}'))
        self.assertTrue(_has_owner_body_conflict(r'{\u0022verdict\u0022\u003a\u0022\u0052EJECT\u0022}'))
        body = f"```\nAIMBA_RELEASE_APPROVAL:\nowner: A\nrelease_sha: {SHA_HEAD}\nsession_id: {SID_1}\nverdict: APPROVE\nrejected_prs: none\nsummary: Verified all checks cleanly.\n" + r'{\u0022approved\u0022\u003a false}' + "\n```"
        parsed, _ = ra.parse_owner_approval_tristate(body, expected_owner="A", expected_sha=SHA_HEAD, expected_session_id=SID_1, require_expected_session_id=True)
        self.assertEqual((parsed.verdict, parsed.is_bug), ("UNKNOWN", True))

if __name__ == "__main__":
    unittest.main()

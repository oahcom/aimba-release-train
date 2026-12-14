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
class TestRound8ToRound13AuditRemediation(unittest.TestCase):
    def test_r8_p1_1_reject_plus_missing_owner_returns_unknown_bug_and_blocks_rejection_validation(self) -> None:
        from scripts.ci import release_train_owner_rejection as rejection
        dec = rav.verify_all_owner_approvals(
            ["B", "C"],
            "A",
            [
                rav.OwnerApproval(
                    owner="B", release_sha=SHA_HEAD, session_id=SID_1,
                    verdict="REJECT", rejected_prs=(101,), summary="PR #101 breaks invariant",
                ),
                rav.OwnerApproval(
                    owner="A", release_sha=SHA_HEAD, session_id=SID_2,
                    verdict="APPROVE", rejected_prs=(), summary="Chief review ok",
                ),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec.approved)
        self.assertEqual(dec.verdict, "UNKNOWN")
        self.assertEqual(dec.verdict_classification, "bug")
        self.assertTrue(dec.is_bug)
        self.assertEqual(dec.missing_owners, ("C",))
        self.assertEqual(dec.rejected_owners, ("B",))
        self.assertEqual(dec.rejected_prs, (101,))
        self.assertTrue(dec.bug_diagnostics)
        self.assertEqual(dec.bug_diagnostics[0]["bug_code"], "missing_approval_block")
        with self.assertRaises(RuntimeError) as exc_ctx:
            rejection.validate_rejection_decision(dec, active_pr_numbers=(101,))
        self.assertIn("Fail-Closed", str(exc_ctx.exception))

        # Stage-1 short-circuit (all Stage-1 owners responded with REJECT, only Stage-2 chief A not dispatched) -> business REJECT
        dec_s1 = rav.verify_all_owner_approvals(
            ["B"],
            "A",
            [
                rav.OwnerApproval(
                    owner="B", release_sha=SHA_HEAD, session_id=SID_1,
                    verdict="REJECT", rejected_prs=(101,), summary="PR #101 breaks invariant",
                ),
            ],
            expected_sha=SHA_HEAD,
        )
        self.assertFalse(dec_s1.approved)
        self.assertEqual(dec_s1.verdict, "REJECT")
        self.assertFalse(dec_s1.is_bug)
        self.assertEqual(dec_s1.missing_owners, ())
        self.assertEqual(dec_s1.rejected_owners, ("B",))

    def test_r8_p1_2_splitlines_parity_and_malformed_identity_blocks_fail_closed(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        for sep_name, sep in (
            ("cr", "\r"),
            ("vt", "\x0b"),
            ("ff", "\x0c"),
            ("nel", "\x85"),
            ("ls", "\u2028"),
            ("ps", "\u2029"),
        ):
            with self.subTest(sep=sep_name):
                conflict_reject = (
                    "AIMBA_RELEASE_APPROVAL:\n"
                    + sep.join([
                        "owner: B",
                        f"release_sha: {SHA_HEAD}",
                        f"session_id: {SID_2}",
                        "verdict: REJECT",
                        "rejected_prs: #101",
                        "summary: Non-LF line separator reject must not be silently dropped.",
                    ])
                    + "\n"
                )
                parsed, _ = ra.parse_owner_approval_tristate(
                    f"{conflict_reject}\n\n{valid_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    ignore_other_target_blocks=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

        malformed_cases = (
            (
                "trailing_bang_owner",
                f"AIMBA_RELEASE_APPROVAL:\nowner: B!\nrelease_sha: {SHA_HEAD}\nsession_id: {SID_2}\nverdict: REJECT\nrejected_prs: #101\nsummary: Malformed owner token.\n",
            ),
            (
                "trailing_zzz_sha",
                f"AIMBA_RELEASE_APPROVAL:\nowner: B\nrelease_sha: {SHA_HEAD}zzz\nsession_id: {SID_2}\nverdict: REJECT\nrejected_prs: #101\nsummary: Malformed sha token.\n",
            ),
            (
                "double_empty_identity",
                f"AIMBA_RELEASE_APPROVAL:\nowner:\nrelease_sha:\nsession_id: {SID_2}\nverdict: REJECT\nrejected_prs: #101\nsummary: Double empty identity fields.\n",
            ),
        )
        for label, bad_block in malformed_cases:
            with self.subTest(case=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    f"{bad_block}\n\n{valid_b}",
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    ignore_other_target_blocks=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

    def test_r8_p2_redos_164kb_unclosed_fences_linear_time(self) -> None:
        import time
        payload = "```yaml\nAIMBA_RELEASE_APPROVAL:\n" * 5200
        self.assertGreaterEqual(len(payload), 160_000)
        t0 = time.perf_counter()
        parsed, _ = ra.parse_owner_approval_tristate(
            payload,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 0.5, f"ReDoS regression: took {elapsed:.3f}s on {len(payload)}B payload")
        self.assertEqual(parsed.verdict, "UNKNOWN")
        self.assertTrue(parsed.is_bug)


    def test_r9_p1_1_trailing_fence_conflict_after_12_lines_fails_closed(self) -> None:
        padding = "\n" * 8
        for label, conflict_tail in (
            ("final_verdict_reject", "Final Verdict: REJECT"),
            ("cannot_approve_phrase", "I cannot approve this release."),
        ):
            with self.subTest(case=label):
                payload = (
                    "Review complete.\n\n```yaml\n"
                    f"AIMBA_RELEASE_APPROVAL:\n"
                    f"owner: B\n"
                    f"release_sha: {SHA_HEAD}\n"
                    f"session_id: {SID_1}\n"
                    f"verdict: APPROVE\n"
                    f"rejected_prs: none\n"
                    f"summary: Verified diff and CI.\n"
                    f"{padding}\n"
                    f"{conflict_tail}\n"
                    "```\n"
                )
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

    def test_r9_p1_2_trailing_fence_unclosed_html_pre_and_prior_closing_fence(self) -> None:
        import time

        valid_inner = (
            "AIMBA_RELEASE_APPROVAL:\n"
            f"owner: B\n"
            f"release_sha: {SHA_HEAD}\n"
            f"session_id: {SID_1}\n"
            "verdict: APPROVE\n"
            "rejected_prs: none\n"
            "summary: Verified diff and CI.\n"
        )
        fenced = f"```yaml\n{valid_inner}```\n"
        for label, payload in (
            ("unclosed_html_comment", f"<!-- hidden\n{fenced}"),
            ("unclosed_pre", f"<pre>\n{fenced}"),
            ("unclosed_code", f"<code>\n{fenced}"),
            ("blockquoted_fence", "\n".join(f"> {ln}" for ln in fenced.splitlines()) + "\n"),
        ):
            with self.subTest(case=label):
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

        # Prior code block closing ``` must never be misread as an opening fence
        prior_close_payload = f"```python\nprint('hello')\n```\n{valid_inner}```\n"
        self.assertIsNone(rav.find_trailing_fenced_approval(prior_close_payload))

        # Properly closed comment/pre/code before a real trailing fence remains authoritative
        legit_payload = f"<!-- ok -->\n<pre>log</pre>\n```python\nprint(1)\n```\n{fenced}"
        self.assertIsNotNone(rav.find_trailing_fenced_approval(legit_payload))
        parsed_ok, _ = ra.parse_owner_approval_tristate(
            legit_payload,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_ok.verdict, "APPROVE")
        self.assertFalse(parsed_ok.is_bug)

        # 160KB+ adversarial payloads stay strictly O(N) (< 50ms)
        for label, huge in (
            ("160kb_unclosed_fences", ("```yaml\nAIMBA_RELEASE_APPROVAL:\n" * 5200) + "```\n"),
            ("160kb_single_line_backticks", ("`x " * 55000) + "\n```\n"),
        ):
            with self.subTest(perf=label):
                t0 = time.perf_counter()
                rav.find_trailing_fenced_approval(huge)
                elapsed = time.perf_counter() - t0
                self.assertLess(elapsed, 0.05, f"{label} took {elapsed:.4f}s")

    def test_r9_p1_3_owner_body_conflict_re_linear_time_no_redos(self) -> None:
        import time

        for size in (20_000, 80_000, 160_000):
            payload = (" " * size) + "X\n"
            t0 = time.perf_counter()
            m = ra._OWNER_BODY_CONFLICT_RE.search(payload)
            elapsed = time.perf_counter() - t0
            self.assertIsNone(m)
            self.assertLess(elapsed, 0.05, f"_OWNER_BODY_CONFLICT_RE ReDoS on {size}B: {elapsed:.4f}s")

        for positive in (
            "## Final Verdict: REJECT",
            "   **Decision**: BLOCK",
            "I cannot approve this release.",
            "最终裁决：REJECT",
            "不予批准",
        ):
            with self.subTest(positive=positive):
                self.assertIsNotNone(ra._OWNER_BODY_CONFLICT_RE.search(positive))

    def test_r9_p2_4_non_lf_line_separators_strip_blockquotes(self) -> None:
        quoted_approval = (
            "> AIMBA_RELEASE_APPROVAL:\n"
            "> owner: B\n"
            f"> release_sha: {SHA_HEAD}\n"
            f"> session_id: {SID_1}\n"
            "> verdict: APPROVE\n"
            "> rejected_prs: none\n"
            "> summary: Quoted example should be stripped.\n"
        )
        for sep_name, sep in (
            ("cr", "\r"),
            ("vt", "\x0b"),
            ("ff", "\x0c"),
            ("fs", "\x1c"),
            ("gs", "\x1d"),
            ("rs", "\x1e"),
            ("nel", "\x85"),
            ("ls", "\u2028"),
            ("ps", "\u2029"),
        ):
            with self.subTest(sep=sep_name):
                payload = f"Header line{sep}{quoted_approval}"
                stripped = ra.strip_non_authoritative_markdown(payload)
                self.assertNotIn("AIMBA_RELEASE_APPROVAL", stripped)
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

    def test_r9_p2_5_verify_all_owner_approvals_multi_reject_empty_scope_not_masked(self) -> None:
        valid_reject = rav.OwnerApproval(
            owner="B", release_sha=SHA_HEAD, session_id=SID_1,
            verdict="REJECT", rejected_prs=(101,), summary="PR #101 breaks invariant",
        )
        empty_reject = rav.OwnerApproval(
            owner="B", release_sha=SHA_HEAD, session_id=SID_2,
            verdict="REJECT", rejected_prs=(), batch_block=False, summary="Empty scope reject",
        )
        chief_ok = rav.OwnerApproval(
            owner="A", release_sha=SHA_HEAD, session_id="sid-chief-r9",
            verdict="APPROVE", rejected_prs=(), summary="Chief review ok",
        )
        for order_name, pair in (
            ("valid_then_empty", [valid_reject, empty_reject, chief_ok]),
            ("empty_then_valid", [empty_reject, valid_reject, chief_ok]),
        ):
            with self.subTest(order=order_name):
                dec = rav.verify_all_owner_approvals(["B"], "A", pair, expected_sha=SHA_HEAD)
                self.assertFalse(dec.approved)
                self.assertEqual(dec.verdict, "UNKNOWN")
                self.assertEqual(dec.verdict_classification, "bug")
                self.assertTrue(dec.is_bug)
                self.assertIn("B", dec.unknown_owners)
                self.assertTrue(any(d.get("bug_code") == "malformed_approval_block" for d in dec.bug_diagnostics))

    def test_r10_p0_2_unclosed_html_pre_code_open_tag_no_redos_linear_time(self) -> None:
        import time

        for label, payload in (
            ("160kb_unclosed_pre", ("<pre " * 32000) + "\n```\n"),
            ("160kb_unclosed_code", ("<code " * 26666) + "\n```\n"),
            ("160kb_unclosed_pre_trailing_gt", ("<pre " * 32000) + ">\n```\n"),
        ):
            with self.subTest(case=label):
                t0 = time.perf_counter()
                self.assertIsNone(rav.find_trailing_fenced_approval(payload))
                self.assertLess(time.perf_counter() - t0, 0.1, f"find_trailing ReDoS on {label}")
                t1 = time.perf_counter()
                ra.strip_non_authoritative_markdown(payload)
                self.assertLess(time.perf_counter() - t1, 0.1, f"strip_non_auth ReDoS on {label}")
                t2 = time.perf_counter()
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertLess(time.perf_counter() - t2, 0.1, f"parse_tristate ReDoS on {label}")
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

    def test_r10_p1_3_non_lf_line_separators_conflict_detection_fails_closed(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        for sep_name, sep in (
            ("cr", "\r"),
            ("vt", "\x0b"),
            ("ff", "\x0c"),
            ("fs", "\x1c"),
            ("gs", "\x1d"),
            ("rs", "\x1e"),
            ("nel", "\x85"),
            ("ls", "\u2028"),
            ("ps", "\u2029"),
        ):
            with self.subTest(sep=sep_name):
                payload = f"Review note{sep}Final Verdict: REJECT\n\n{valid_b}"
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

    def test_r10_p1_4_unicode_hws_markdown_modifiers_conflict_and_linear_perf(self) -> None:
        import time

        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        variants = (
            ("ideographic_space_lead", "\u3000Final\u3000Verdict\u3000:\u3000REJECT"),
            ("em_space_between", "\u2003final\u2003verdict\u2003：\u2003BLOCK"),
            ("nbsp_non_leading", "final\u00a0verdict\u00a0:\u00a0FAIL"),
            ("plus_list", "+ Verdict: REJECT"),
            ("ordered_list_dot", "1. Final Verdict: REJECT"),
            ("ordered_list_paren", "  2) **Decision**: CHANGES_REQUESTED"),
            ("backtick_wrapped", "`Verdict`: `REJECT`"),
        )
        for label, line in variants:
            with self.subTest(variant=label):
                payload = f"{line}\n\n{valid_b}"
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

        for size in (20_000, 80_000, 160_000):
            for ch_name, ch in (("space", " "), ("ideographic", "\u3000")):
                payload = (ch * size) + "X\n"
                t0 = time.perf_counter()
                self.assertIsNone(ra._OWNER_BODY_CONFLICT_RE.search(payload))
                elapsed = time.perf_counter() - t0
                self.assertLess(elapsed, 0.05, f"_OWNER_BODY_CONFLICT_RE slow on {size}B {ch_name}: {elapsed:.4f}s")

    def test_r10_p1_5_nested_html_pre_code_blocks_do_not_leak_forged_approval(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"
        cases = (
            ("nested_pre_plain", f"<pre><pre>inner</pre>\n{valid_b}\n</pre>"),
            ("nested_pre_fenced", f"<pre><pre>inner</pre>\n{fenced_b}</pre>"),
            ("nested_code_plain", f"<code><code>inner</code>\n{valid_b}\n</code>"),
            ("nested_code_fenced", f"<code><code>inner</code>\n{fenced_b}</code>"),
            ("nested_pre_unclosed_outer", f"<pre><pre>inner</pre>\n{fenced_b}"),
        )
        for label, payload in cases:
            with self.subTest(case=label):
                self.assertNotIn("AIMBA_RELEASE_APPROVAL", ra.strip_non_authoritative_markdown(payload))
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

    def test_r10_p2_6_unclosed_cross_line_backtick_blocks_trailing_fence_consistently(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        payload = f"Example: `\n```yaml\n{valid_b}```\n"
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

    def test_r11_p1_html_attribute_quotes_cannot_bypass_pre_code_isolation(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"
        bypass_cases = (
            ("pre_double_quote_plain", f'<pre title="> </pre>">\n{valid_b}\n</pre>'),
            ("pre_single_quote_plain", f"<pre title='> </pre>'>\n{valid_b}\n</pre>"),
            ("code_double_quote_plain", f'<code title="> </code>">\n{valid_b}\n</code>'),
            ("code_single_quote_plain", f"<code title='> </code>'>\n{valid_b}\n</code>"),
            ("PRE_upper_double_quote", f'<PRE title="> </PRE>">\n{valid_b}\n</PRE>'),
            ("CODE_upper_single_quote", f"<CODE title='> </CODE>'>\n{valid_b}\n</CODE>"),
            ("pre_double_quote_fenced", f'<pre title="> </pre>">\n{fenced_b}</pre>'),
            ("pre_single_quote_fenced", f"<pre title='> </pre>'>\n{fenced_b}</pre>"),
            ("code_double_quote_fenced", f'<code title="> </code>">\n{fenced_b}</code>'),
            ("nested_pre_double_quote", f'<pre><pre title="> </pre>">inner</pre>\n{valid_b}\n</pre>'),
            ("nested_pre_single_quote_fenced", f"<pre><pre title='> </pre>'>inner</pre>\n{fenced_b}</pre>"),
        )
        for label, payload in bypass_cases:
            with self.subTest(case=label):
                self.assertNotIn("AIMBA_RELEASE_APPROVAL", ra.strip_non_authoritative_markdown(payload))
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

        self_closing_payload = f'<pre title="a>b"/>\n{fenced_b}'
        self.assertIsNotNone(rav.find_trailing_fenced_approval(self_closing_payload))
        parsed_sc, _ = ra.parse_owner_approval_tristate(
            self_closing_payload,
            expected_owner="B",
            expected_sha=SHA_HEAD,
            expected_session_id=SID_1,
            require_expected_session_id=True,
        )
        self.assertEqual(parsed_sc.verdict, "APPROVE")
        self.assertFalse(parsed_sc.is_bug)

    def test_r11_p1_html_quote_scanner_linear_performance_on_pathological_inputs(self) -> None:
        import time

        for label, payload in (
            ("pre_dquote_32k", ('<pre "' * 32000) + "\n```\n"),
            ("pre_attr_dquote_16k", ('<pre a=" ' * 16000) + "\n```\n"),
            ("pre_dquote_32k_trailing_gt", ('<pre "' * 32000) + ">\n```\n"),
            ("pre_attr_gt_16k", ('<pre a=">' * 16000) + "\n```\n"),
        ):
            with self.subTest(case=label):
                t0 = time.perf_counter()
                self.assertIsNone(rav.find_trailing_fenced_approval(payload))
                self.assertLess(time.perf_counter() - t0, 0.1, f"find_trailing slow on {label}")
                t1 = time.perf_counter()
                ra.strip_non_authoritative_markdown(payload)
                self.assertLess(time.perf_counter() - t1, 0.1, f"strip_non_auth slow on {label}")
                t2 = time.perf_counter()
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertLess(time.perf_counter() - t2, 0.1, f"parse_tristate slow on {label}")
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

    def test_r12_p0_unclosed_html_tag_or_attr_quote_fails_closed_plain_and_fenced(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        cases = (
            ("unclosed_attr_plain", f'<pre title="unclosed > </pre>\n{valid_b}'),
            ("unclosed_attr_fenced", f'<pre title=">\n```yaml\n{valid_b}```\n'),
            ("unclosed_pre_no_gt_fenced", f'<pre\n```yaml\n{valid_b}```\n'),
            ("nested_div_attr_close_plain", f'<pre><div title="</pre>">\n{valid_b}\n</pre>'),
            ("nested_div_attr_close_fenced", f'<pre><div title="</pre>">\n```yaml\n{valid_b}```\n</pre>'),
            ("nested_html_comment_close_plain", f'<pre><!-- </pre> -->\n{valid_b}\n</pre>'),
            ("nested_html_comment_close_fenced", f'<pre><!-- </pre> -->\n```yaml\n{valid_b}```\n</pre>'),
            ("nested_unclosed_div_attr", f'<pre><div title="unclosed >\n{valid_b}\n</pre>'),
            ("nested_unclosed_html_comment", f'<pre><!-- unclosed\n</pre>\n{valid_b}'),
        )
        for label, payload in cases:
            with self.subTest(case=label):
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

    def test_r12_p0_adversarial_160kb_and_quadratic_html_payloads_under_budget(self) -> None:
        import time
        from scripts.ci.release_train_eleven_questions import strip_non_authoritative_both

        for label, payload in (
            ("pre_dquote_32k", ('<pre "' * 32000) + "\n```\n"),
            ("pre_dquote_space_20k_gt", ('<pre " ' * 20000) + ">\n```\n"),
            ("pre_space_32k", ("<pre " * 32000) + "\n```\n"),
            ("pre_a_dquote_squote_gt", ('<pre a="' * 10000) + "'" + ">\n```\n"),
            ("pre_space_dquote_gt", ('<pre ' * 10000) + '"\n>\n```\n'),
        ):
            with self.subTest(case=label):
                t0 = time.perf_counter()
                self.assertIsNone(rav.find_trailing_fenced_approval(payload))
                self.assertLess(time.perf_counter() - t0, 0.1, f"find_trailing slow on {label}")
                t1 = time.perf_counter()
                s_full, s_block = strip_non_authoritative_both(payload)
                self.assertLess(time.perf_counter() - t1, 0.1, f"strip_both slow on {label}")
                self.assertEqual(s_full, ra.strip_non_authoritative_markdown(payload))
                self.assertEqual(s_block, ra.strip_non_authoritative_block_markdown(payload))
                t2 = time.perf_counter()
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertLess(time.perf_counter() - t2, 0.1, f"parse_tristate slow on {label}")
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

    def test_r12_inline_markdown_final_verdict_variants_fail_closed(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        for label, line in (
            ("bold_verdict", "Final **Verdict**: REJECT"),
            ("italic_verdict", "Final *Verdict*: REJECT"),
            ("backtick_verdict", "Final `Verdict`: REJECT"),
        ):
            with self.subTest(case=label):
                body = f"{line}\n\n{valid_b}"
                parsed, _ = ra.parse_owner_approval_tristate(
                    body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

    def test_r13_p0_unicode_bullets_and_conflict_word_variants_fail_closed(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        conflict_lines = (
            ("bullet_blocked", "• Verdict: BLOCKED"),
            ("bullet_reject", "• Verdict: REJECT"),
            ("white_bullet_reject", "◦ Verdict: REJECT"),
            ("black_square_blocked", "▪ Final Verdict: BLOCKED"),
            ("white_square_rejected", "▫ Verdict: REJECTED"),
            ("black_circle_failed", "● Verdict: FAILED"),
            ("white_circle_denied", "○ Verdict: DENIED"),
            ("tri_bullet_deny", "‣ Verdict: DENY"),
            ("hyphen_bullet_veto", "⁃ Verdict: VETO"),
            ("tri_right_vetoed", "▸ Verdict: VETOED"),
            ("white_tri_block", "▹ Verdict: BLOCK"),
            ("black_diamond_fail", "◆ Verdict: FAIL"),
            ("white_diamond_bold_blocked", "◇ Final Verdict: **BLOCKED**"),
            ("dash_blocked", "- Verdict: BLOCKED"),
            ("bare_blocked", "Verdict: BLOCKED"),
            ("bare_rejected", "Verdict: REJECTED"),
            ("bare_failed", "Verdict: FAILED"),
        )
        for label, line in conflict_lines:
            with self.subTest(case=label):
                body = f"{line}\n\n{valid_b}"
                parsed, _ = ra.parse_owner_approval_tristate(
                    body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)
                self.assertEqual(parsed.bug_code, "conflicting_verdict_declaration")

        benign_lines = (
            "Conclusion: All checks passed and no blockers remain.",
            "Status: Ready to merge, no failed tests.",
            "Decision: Approved without veto.",
        )
        for line in benign_lines:
            with self.subTest(benign=line):
                body = f"{line}\n\n{valid_b}"
                parsed, _ = ra.parse_owner_approval_tristate(
                    body,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "APPROVE")
                self.assertFalse(parsed.is_bug)

    def test_r13_p0_html_cross_nesting_and_rawtext_pseudo_close_fail_closed(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"
        bypass_cases = (
            ("pre_code_cross_plain", f"<pre><code>\n</pre>\n{valid_b}\n</code>"),
            ("pre_code_cross_fenced", f"<pre><code>\n</pre>\n{fenced_b}</code>"),
            ("code_pre_cross_plain", f"<code><pre>\n</code>\n{valid_b}\n</pre>"),
            ("code_pre_cross_fenced", f"<code><pre>\n</code>\n{fenced_b}</pre>"),
            ("pre_script_plain", f'<pre><script>var x="</pre>";</script>\n{valid_b}\n</pre>'),
            ("pre_script_fenced", f'<pre><script>var x="</pre>";</script>\n{fenced_b}</pre>'),
            ("pre_style_fenced", f'<pre><style>.x::after{{content:"</pre>";}}</style>\n{fenced_b}</pre>'),
            ("pre_textarea_fenced", f"<pre><textarea></pre></textarea>\n{fenced_b}</pre>"),
            ("pre_title_fenced", f"<pre><title></pre></title>\n{fenced_b}</pre>"),
            ("pre_unclosed_script", f'<pre><script>var x="</pre>";\n{fenced_b}'),
        )
        for label, payload in bypass_cases:
            with self.subTest(case=label):
                self.assertNotIn("AIMBA_RELEASE_APPROVAL", ra.strip_non_authoritative_markdown(payload))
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

    def test_r13_html_self_closing_whitespace_and_html5_comment_close_not_false_positive(self) -> None:
        valid_b = _block(owner="B", sha=SHA_HEAD, session_id=SID_1, verdict="APPROVE", rejected_prs="none")
        fenced_b = f"```yaml\n{valid_b}```\n"
        ok_cases = (
            ("self_close_no_space_plain", f'<pre/>\n{valid_b}'),
            ("self_close_attr_no_space_fenced", f'<pre title="a>b" />\n{fenced_b}'),
            ("html5_comment_bang_plain", f"<!-- comment --!>\n{valid_b}"),
            ("html5_comment_bang_fenced", f"<!-- comment --!>\n{fenced_b}"),
            ("nested_pre_code_balanced", f"<pre><code>hello</code></pre>\n{fenced_b}"),
            ("pre_with_html5_comment_bang", f"<pre><!-- </pre> --!></pre>\n{fenced_b}"),
        )
        for label, payload in ok_cases:
            with self.subTest(case=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "APPROVE")
                self.assertFalse(parsed.is_bug)
        fail_closed_cases = (
            ("self_close_space_plain", f'<pre title="a>b" / >\n{valid_b}'),
            ("self_close_space_fenced", f'<pre title="a>b" / >\n{fenced_b}'),
            ("self_close_ws_fenced", f'<pre title="a>b" /\t\n >\n{fenced_b}'),
        )
        for label, payload in fail_closed_cases:
            with self.subTest(case=label):
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

    def test_r13_160kb_adversarial_html_cross_nest_rawtext_linear_performance(self) -> None:
        import time
        from scripts.ci.release_train_eleven_questions import strip_non_authoritative_both

        payloads = (
            ("pre_code_165kb", ("<pre><code>" * 15000) + "\n</pre>\n```\n"),
            ("pre_script_162kb", ("<pre><script>" * 12500) + "\n```\n"),
            ("pre_self_close_ws_160kb", ('<pre title="a>b" / >' * 8000) + "\n```\n"),
            ("pre_comment_bang_160kb", ("<pre><!-- --!>" * 10700) + "\n```\n"),
        )
        for label, payload in payloads:
            with self.subTest(case=label):
                t0 = time.perf_counter()
                self.assertIsNone(rav.find_trailing_fenced_approval(payload))
                self.assertLess(time.perf_counter() - t0, 0.5, f"find_trailing slow on {label}")
                t1 = time.perf_counter()
                s_full, s_block = strip_non_authoritative_both(payload)
                self.assertLess(time.perf_counter() - t1, 0.5, f"strip_both slow on {label}")
                self.assertEqual(s_full, ra.strip_non_authoritative_markdown(payload))
                self.assertEqual(s_block, ra.strip_non_authoritative_block_markdown(payload))
                t2 = time.perf_counter()
                parsed, _ = ra.parse_owner_approval_tristate(
                    payload,
                    expected_owner="B",
                    expected_sha=SHA_HEAD,
                    expected_session_id=SID_1,
                    require_expected_session_id=True,
                )
                self.assertLess(time.perf_counter() - t2, 0.5, f"parse_tristate slow on {label}")
                self.assertEqual(parsed.verdict, "UNKNOWN")
                self.assertTrue(parsed.is_bug)

if __name__ == "__main__":
    unittest.main()

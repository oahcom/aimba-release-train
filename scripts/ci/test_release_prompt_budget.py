#!/usr/bin/env python3
"""Boundary & regression tests for the <28,000 UTF-8 byte Owner prompt budget gate."""
from __future__ import annotations

import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.ci import chatgpt_eval_dispatch as disp
from scripts.ci import release_approval as ra
from scripts.ci import release_train_prompt_budget as pb


def _make_repo_with_prompts(
    tmp: Path,
    *,
    global_contract: str,
    owner_prompts: dict[str, str],
) -> tuple[Path, dict]:
    (tmp / "global.md").write_text(global_contract, encoding="utf-8")
    owners: dict[str, dict] = {
        "A": {
            "role": "Chief Architect",
            "is_chief_owner": True,
            "prompt_path": "owner_A.md",
            "paths": ["*"],
        }
    }
    (tmp / "owner_A.md").write_text(owner_prompts.get("A", "Chief prompt"), encoding="utf-8")
    for oid, content in owner_prompts.items():
        if oid == "A":
            continue
        p = f"owner_{oid}.md"
        (tmp / p).write_text(content, encoding="utf-8")
        owners[oid] = {
            "role": f"Module Owner {oid}",
            "is_chief_owner": False,
            "prompt_path": p,
            "path_prefixes": [f"crates/mod_{oid.lower()}/"],
        }
    config = {
        "chief_owner": "A",
        "global_contract_path": "global.md",
        "owners": owners,
    }
    return tmp, config


def _build_exact_byte_prompt_case(
    tmp: Path,
    *,
    owner_id: str,
    target_raw_bytes: int,
    scoped_files_count: int = 29,
    scoped_diff_bytes: int = 1232,
    multibyte_char: str = "x",
) -> tuple[str, str, int]:
    """Construct a real build_owner_review_prompt call whose raw prompt is exactly target_raw_bytes."""
    release_sha = "a" * 40
    changed_files = [f"crates/mod_{owner_id.lower()}/file_{i:03d}.rs" for i in range(scoped_files_count)]
    stat_lines = [f" {f} | 10 +++++-----" for f in changed_files]
    stat_lines.append(f" {scoped_files_count} files changed, 100 insertions(+), 100 deletions(-)")
    diff_summary = "\n".join(stat_lines)
    if len(diff_summary.encode("utf-8")) < scoped_diff_bytes:
        pad_needed = scoped_diff_bytes - len(diff_summary.encode("utf-8")) - 20
        if pad_needed > 0:
            diff_summary = stat_lines[0] + " " + ("+" * pad_needed) + "\n" + "\n".join(stat_lines[1:])

    _, cfg = _make_repo_with_prompts(tmp, global_contract="GLOBAL CONTRACT V2", owner_prompts={owner_id: "BASE"})
    base_prompt = ra.build_owner_review_prompt(
        tmp,
        owner_id,
        cfg,
        release_branch="release/2026-12-10",
        release_sha=release_sha,
        pr_numbers=[101, 102],
        changed_files=changed_files,
        diff_summary=diff_summary,
        domain_scoped=True,
    )
    base_bytes = len(base_prompt.encode("utf-8"))
    delta = target_raw_bytes - base_bytes
    assert delta >= 0, f"Base prompt ({base_bytes}B) already exceeds target ({target_raw_bytes}B)"

    char_bytes = len(multibyte_char.encode("utf-8"))
    reps = delta // char_bytes
    rem = delta % char_bytes
    filler = (multibyte_char * reps) + ("z" * rem)
    _, cfg2 = _make_repo_with_prompts(
        tmp,
        global_contract="GLOBAL CONTRACT V2",
        owner_prompts={owner_id: "BASE" + filler},
    )
    stderr_buf = io.StringIO()
    with redirect_stderr(stderr_buf):
        prompt = ra.build_owner_review_prompt(
            tmp,
            owner_id,
            cfg2,
            release_branch="release/2026-12-10",
            release_sha=release_sha,
            pr_numbers=[101, 102],
            changed_files=changed_files,
            diff_summary=diff_summary,
            domain_scoped=True,
        )
    return prompt, stderr_buf.getvalue(), base_bytes + delta


class PromptByteBudgetTests(unittest.TestCase):
    def test_exact_27999_bytes_is_untouched_and_untruncated(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prompt, stderr_text, expected_raw = _build_exact_byte_prompt_case(
                Path(td), owner_id="D", target_raw_bytes=27_999
            )
            self.assertEqual(expected_raw, 27_999)
            self.assertEqual(len(prompt.encode("utf-8")), 27_999)
            self.assertNotIn("PROMPT_BUDGET_TRUNCATED", prompt)
            self.assertIn("AIMBA_RELEASE_APPROVAL:", prompt)
            self.assertNotIn('"prompt_truncated": true', stderr_text)

    def test_exact_28000_bytes_triggers_hard_cap_strictly_below_28000(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prompt, stderr_text, expected_raw = _build_exact_byte_prompt_case(
                Path(td), owner_id="D", target_raw_bytes=28_000
            )
            self.assertEqual(expected_raw, 28_000)
            final_bytes = len(prompt.encode("utf-8"))
            self.assertLess(final_bytes, 28_000)
            self.assertIn("[PROMPT_BUDGET_TRUNCATED:", prompt)
            self.assertIn("raw_bytes=28000", prompt)
            self.assertIn("AIMBA_RELEASE_APPROVAL:", prompt)
            self.assertIn("release_sha: " + ("a" * 40), prompt)
            self.assertIn('"prompt_truncated": true', stderr_text)

    def test_production_replay_owner_d_28024_and_owner_i_29820(self) -> None:
        cases = [
            ("D", 28_024, 29, 1232),
            ("I", 29_820, 37, 1554),
        ]
        for owner_id, target_bytes, file_cnt, diff_bytes in cases:
            with self.subTest(owner=owner_id, raw_bytes=target_bytes):
                with tempfile.TemporaryDirectory() as td:
                    prompt, stderr_text, _ = _build_exact_byte_prompt_case(
                        Path(td),
                        owner_id=owner_id,
                        target_raw_bytes=target_bytes,
                        scoped_files_count=file_cnt,
                        scoped_diff_bytes=diff_bytes,
                    )
                    final_bytes = len(prompt.encode("utf-8"))
                    self.assertLess(final_bytes, 28_000)
                    self.assertIn(f"owner: {owner_id}", prompt)
                    self.assertIn("a" * 40, prompt)
                    self.assertIn("## Mandatory Output Contract", prompt)
                    self.assertIn("AIMBA_RELEASE_APPROVAL:", prompt)
                    self.assertIn(f"raw_bytes={target_bytes}", prompt)
                    json_line = [
                        line.split("domain prompt scope: ", 1)[1]
                        for line in stderr_text.splitlines()
                        if "domain prompt scope: " in line
                    ][-1]
                    metrics = json.loads(json_line)
                    self.assertEqual(metrics["owner"], owner_id)
                    self.assertLess(metrics["prompt_bytes"], 28_000)
                    self.assertEqual(metrics["raw_prompt_bytes"], target_bytes)
                    self.assertTrue(metrics["prompt_truncated"])
                    self.assertEqual(
                        metrics["prompt_sha256"],
                        hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                    )

    def test_multibyte_chinese_and_emoji_utf8_boundaries_never_corrupt_or_exceed(self) -> None:
        for ch, targets in [
            ("中", (28_000, 28_001, 28_002, 28_024, 29_820)),
            ("🚀", (28_000, 28_001, 28_002, 28_003, 29_500)),
        ]:
            for target in targets:
                with self.subTest(char=ch, target=target):
                    with tempfile.TemporaryDirectory() as td:
                        prompt, _, _ = _build_exact_byte_prompt_case(
                            Path(td),
                            owner_id="I",
                            target_raw_bytes=target,
                            scoped_files_count=10,
                            scoped_diff_bytes=500,
                            multibyte_char=ch,
                        )
                        encoded = prompt.encode("utf-8")
                        self.assertLess(len(encoded), 28_000)
                        self.assertEqual(encoded.decode("utf-8"), prompt)
                        self.assertIn("AIMBA_RELEASE_APPROVAL:", prompt)
                        self.assertIn("[PROMPT_BUDGET_TRUNCATED:", prompt)

    def test_truncate_utf8_bytes_multibyte_edge_cases(self) -> None:
        zh = "发布列车审查红线" * 10
        for limit in range(0, 25):
            out = pb.truncate_utf8_bytes(zh, limit, prefer_newline=False)
            raw = out.encode("utf-8")
            self.assertLessEqual(len(raw), limit)
            self.assertEqual(raw.decode("utf-8"), out)
            self.assertEqual(len(raw) % 3, 0)

        emoji = "🚀🔥✅" * 5
        for limit in range(0, 20):
            out = pb.truncate_utf8_bytes(emoji, limit, prefer_newline=False)
            raw = out.encode("utf-8")
            self.assertLessEqual(len(raw), limit)
            self.assertEqual(raw.decode("utf-8"), out)

    def test_priority_order_trims_diff_before_baseline_prompt(self) -> None:
        res = pb.enforce_owner_prompt_byte_budget(
            global_contract="GLOBAL_KEEP_ME",
            baseline_prompt="BASELINE_KEEP_ME",
            header_block="# STAGE\n- Role: Owner D\n- Candidate HEAD SHA: " + ("b" * 40) + "\n\n",
            roster_block="ROSTER_KEEP_ME\n\n",
            prior_block="",
            files_header="## Changed Files\n",
            files_body="- `crates/d/a.rs`",
            diff_header="## Diff Summary\n",
            diff_body=("diff line " * 4000),
            core_footer_block="## Mandatory Output Contract\nAIMBA_RELEASE_APPROVAL:\nowner: D\n",
        )
        self.assertTrue(res.truncated)
        self.assertLess(res.final_bytes, 28_000)
        self.assertEqual(res.truncated_sections, ("diff_summary",))
        self.assertIn("GLOBAL_KEEP_ME", res.prompt_text)
        self.assertIn("BASELINE_KEEP_ME", res.prompt_text)
        self.assertIn("ROSTER_KEEP_ME", res.prompt_text)
        self.assertIn("AIMBA_RELEASE_APPROVAL:", res.prompt_text)

    def test_deterministic_sha256_across_repeated_calls(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p1, _, _ = _build_exact_byte_prompt_case(Path(td), owner_id="I", target_raw_bytes=29_820)
        with tempfile.TemporaryDirectory() as td2:
            p2, _, _ = _build_exact_byte_prompt_case(Path(td2), owner_id="I", target_raw_bytes=29_820)
        self.assertEqual(p1, p2)
        self.assertEqual(
            hashlib.sha256(p1.encode("utf-8")).hexdigest(),
            hashlib.sha256(p2.encode("utf-8")).hexdigest(),
        )

    def test_last_resort_cap_preserves_sha_and_output_contract_even_with_huge_header(self) -> None:
        sha = "c" * 40
        huge_prs = ", ".join(f"#{i}" for i in range(1, 5000))
        header = (
            "# MODULE OWNER RELEASE GATE — Owner D (Stage 1)\n"
            "- Role: Owner D — Storage\n"
            "- Candidate Branch: `release/2026-12-10`\n"
            f"- Candidate HEAD SHA (must match verbatim): `{sha}`\n"
            f"- Included PRs: {huge_prs}\n\n"
        )
        footer = (
            "## Mandatory Output Contract\n"
            "AIMBA_RELEASE_APPROVAL:\n"
            "owner: D\n"
            f"release_sha: {sha}\n"
            "session_id: NOT_AVAILABLE\n"
            "verdict: APPROVE or REJECT\n"
            "rejected_prs: none\n"
            "summary: <rationale>\n"
        )
        res = pb.enforce_owner_prompt_byte_budget(
            global_contract="G" * 5000,
            baseline_prompt="B" * 5000,
            header_block=header,
            roster_block="R" * 1000 + "\n\n",
            prior_block="",
            files_header="## Changed Files\n",
            files_body="- `a.rs`",
            diff_header="## Diff Summary\n",
            diff_body="d" * 1000,
            core_footer_block=footer,
        )
        self.assertTrue(res.truncated)
        self.assertLess(res.final_bytes, 28_000)
        self.assertIn(sha, res.prompt_text)
        self.assertIn("AIMBA_RELEASE_APPROVAL:", res.prompt_text)
        self.assertIn("last_resort_context", res.truncated_sections)

    def test_dispatcher_fail_closed_guard_rejects_ge_28000_utf8_bytes(self) -> None:
        fake_client = mock.MagicMock()
        multibyte_over = "中" * 10_000
        self.assertLess(len(multibyte_over), 28_000)
        self.assertGreaterEqual(len(multibyte_over.encode("utf-8")), 28_000)

        with self.assertRaisesRegex(ValueError, "28000 UTF-8 byte hard limit"):
            disp._dispatch_with_retry(
                fake_client,
                multibyte_over,
                env={},
                create_timeout=10,
                send_timeout=10,
            )
        fake_client.enqueue.assert_not_called()

        stderr_buf = io.StringIO()
        with (
            mock.patch.object(sys, "stdin", io.StringIO("x" * 28_000)),
            mock.patch.object(disp, "_verify_baseline_digest") as m_digest,
            redirect_stderr(stderr_buf),
        ):
            rc = disp.main()
        self.assertEqual(rc, 8)
        self.assertIn("28000 UTF-8 byte hard limit", stderr_buf.getvalue())
        m_digest.assert_not_called()


if __name__ == "__main__":
    unittest.main()

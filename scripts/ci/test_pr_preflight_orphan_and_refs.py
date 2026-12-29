"""Orphan-path fallback, strict-orphans CLI, and git ref/SHA resolution tests for pr_preflight_cli."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import scripts.ci.pr_preflight_cli as preflight
import scripts.ci.owner_verdict as ra
import scripts.ci.release_train_drift_gate as rtdg
import scripts.ci.release_train_evidence as rte
import scripts.ci.release_train_receipt_ledger as rtgr
import scripts.ci.pr_owner_gate as rtogc
import scripts.ci.owner_gate_state as rtos
from scripts.ci._test_pr_preflight_receipt_reuse_helpers import (
    PreflightReceiptReuseTestBase,
    _git_run,
    _make_11q_reply,
    _write_fake_eval_script,
)


class PreflightOrphanAndRefsE2ETest(PreflightReceiptReuseTestBase):
    """Orphan-path and git ref/SHA resolution tests for pr_preflight_cli."""

    def test_p1_01_allow_orphan_paths_requires_chief_owner_a_full_scope_non_reusable(self) -> None:
        orphan_sha = self._commit_files(
            {"unmapped-dir/mystery.txt": "orphan content\n"},
            "chore: add unmapped orphan path",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"

        # 1) Default behavior (no flags) -> safe fallback to Chief Owner A (exit 0, domain_scoped=False, no fp)
        buf_plan = io.StringIO()
        with contextlib.redirect_stdout(buf_plan):
            rc_plan = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--include-prompts",
                ]
            )
        self.assertEqual(rc_plan, 0)
        orphan_plan = json.loads(buf_plan.getvalue())
        self.assertTrue(orphan_plan["orphan_check_passed"])
        self.assertEqual(orphan_plan["orphan_paths"], ["unmapped-dir/mystery.txt"])
        self.assertEqual(orphan_plan["orphan_fallback_owner"], "A")
        self.assertIn("owner_A", orphan_plan["prompts"])
        entry_a = orphan_plan["prompts"]["owner_A"]
        self.assertTrue(entry_a["is_chief_owner"])
        self.assertTrue(entry_a["orphan_fallback"])
        self.assertFalse(entry_a["domain_scoped"])
        self.assertIsNone(entry_a["domain_scope_fingerprint"])
        self.assertIsNone(entry_a["prompt_core_spec_sha256"])
        self.assertNotIn("Domain Scope Fingerprint", entry_a["prompt"])
        self.assertIn("unmapped-dir/mystery.txt", entry_a["prompt"])

        # 2) Explicit --strict-orphans -> Fail-Closed exit 1
        buf_strict = io.StringIO()
        with contextlib.redirect_stdout(buf_strict):
            rc_strict = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--strict-orphans",
                ]
            )
        self.assertEqual(rc_strict, 1)
        strict_plan = json.loads(buf_strict.getvalue())
        self.assertFalse(strict_plan["orphan_check_passed"])
        self.assertEqual(strict_plan["orphan_paths"], ["unmapped-dir/mystery.txt"])
        self.assertIsNone(strict_plan["orphan_fallback_owner"])

        # 3) Default --dispatch with Chief Owner A REJECT -> MUST exit 1
        sid_rej = "abababab-cdcd-4efe-8123-456789abcdef"
        eval_rej = _write_fake_eval_script(
            self.root,
            name="eval_orphan_rej",
            replies_by_owner={
                "A": (
                    _make_11q_reply(
                        "A",
                        orphan_sha,
                        verdict="REJECT",
                        session_id=sid_rej,
                        rejected_prs="601",
                        summary="Unmapped orphan file introduces unreviewed risk.",
                    ),
                    f"verified_conversation_id={sid_rej}\n",
                    0,
                )
            },
        )
        buf_rej = io.StringIO()
        with contextlib.redirect_stdout(buf_rej):
            rc_rej = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    eval_rej,
                    "--session-db",
                    str(self.session_db),
                ]
            )
        self.assertEqual(rc_rej, 1)
        self.assertEqual(self._receipt_rows(), [])

        # 4) Default --dispatch with Chief Owner A APPROVE -> exit 0, NEVER persisted
        sid_ok = "cdcdcdcd-efef-4123-8456-789abcdef012"
        eval_ok = _write_fake_eval_script(
            self.root,
            name="eval_orphan_ok",
            replies_by_owner={
                "A": (
                    _make_11q_reply("A", orphan_sha, verdict="APPROVE", session_id=sid_ok),
                    f"verified_conversation_id={sid_ok}\n",
                    0,
                )
            },
        )
        buf_ok = io.StringIO()
        with contextlib.redirect_stdout(buf_ok):
            rc_ok = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "601",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    eval_ok,
                    "--session-db",
                    str(self.session_db),
                ]
            )
        self.assertEqual(rc_ok, 0)
        data_ok = json.loads(buf_ok.getvalue())
        res_a = data_ok["dispatch_results"]["owner_A"]
        self.assertTrue(res_a["validation_ok"])
        self.assertEqual(res_a["verdict"], "APPROVE")
        self.assertFalse(res_a["receipt_persisted"])
        self.assertEqual(res_a["receipt_status"], "skipped_chief_owner")
        self.assertEqual(self._receipt_rows(), [])

    def test_p2_01_layer1_allow_orphan_paths_does_not_trigger_layer2_chief_owner_a(self) -> None:
        orphan_sha = self._commit_files(
            {"unmapped-dir/layer1_only.txt": "orphan for layer 1\n"},
            "chore: orphan path for layer 1 test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        called_keys = self.root / "layer1_dispatch_keys.txt"
        script = self.root / "layer1_eval.py"
        script.write_text(
            "import re, sys\n"
            "from pathlib import Path\n"
            "prompt = sys.stdin.read()\n"
            "m = re.search(r'^\\s*-\\s*Role:\\s*Owner\\s+([A-Z])\\b', prompt, re.MULTILINE)\n"
            "key = f'owner_{m.group(1)}' if m else 'layer1'\n"
            f"with Path({str(called_keys)!r}).open('a', encoding='utf-8') as f:\n"
            "    f.write(key + '\\n')\n"
            "sys.stdout.write('L1_OK\\nFinal Verdict: APPROVE\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "804",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "1",
                    "--allow-orphan-paths",
                    "--config",
                    str(cfg_file),
                    "--dispatch",
                    "--eval-cmd",
                    eval_cmd,
                    "--session-db",
                    str(self.session_db),
                ]
            )
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertTrue(plan["orphan_check_passed"])
        self.assertEqual(plan["orphan_paths"], ["unmapped-dir/layer1_only.txt"])
        self.assertIsNone(plan["orphan_fallback_owner"])
        self.assertEqual(list(plan["prompts"].keys()), ["layer1"])
        self.assertNotIn("owner_A", plan["prompts"])
        self.assertEqual(list(plan["dispatch_results"].keys()), ["layer1"])
        self.assertEqual(called_keys.read_text(encoding="utf-8").splitlines(), ["layer1"])

        # Meanwhile default --layer both still falls back to Chief Owner A
        plan_both = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=804,
            base_sha=self.base_sha,
            head_sha=orphan_sha,
            changed_files=["unmapped-dir/layer1_only.txt"],
            layer="both",
            config=self.owners_cfg,
            strict_orphans=False,
        )
        self.assertEqual(plan_both["orphan_fallback_owner"], "A")
        self.assertIn("layer1", plan_both["prompts"])
        self.assertIn("owner_A", plan_both["prompts"])

    def test_p2_strict_orphans_and_allow_orphan_paths_mutually_exclusive_exit_2(self) -> None:
        pr_sha = self._commit_files(
            {"unmapped-dir/conflict_flags.txt": "orphan\n"},
            "chore: mutually exclusive flags test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc = preflight.main(
                [
                    "--repo-root", str(self.repo), "--pr", "903",
                    "--base", self.base_sha, "--head", pr_sha,
                    "--strict-orphans", "--allow-orphan-paths",
                    "--config", str(cfg_file),
                    "--session-db", str(self.session_db),
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("mutually exclusive", err_buf.getvalue())

    def test_p1_02_strict_orphans_ignores_deprecated_allow_orphan_paths_noop(self) -> None:
        orphan_sha = self._commit_files(
            {"unmapped-dir/strict_noop.txt": "orphan path\n"},
            "chore: add orphan path for strict_orphans noop regression test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_conflict = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "805",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--strict-orphans",
                    "--allow-orphan-paths",
                ]
            )
        self.assertEqual(rc_conflict, 2)
        self.assertIn("mutually exclusive", err_buf.getvalue())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                [
                    "--repo-root",
                    str(self.repo),
                    "--pr",
                    "805",
                    "--base",
                    self.base_sha,
                    "--head",
                    orphan_sha,
                    "--layer",
                    "2",
                    "--config",
                    str(cfg_file),
                    "--strict-orphans",
                ]
            )
        self.assertEqual(rc, 1)
        plan = json.loads(buf.getvalue())
        self.assertFalse(plan["orphan_check_passed"])
        self.assertEqual(plan["orphan_paths"], ["unmapped-dir/strict_noop.txt"])
        self.assertIsNone(plan["orphan_fallback_owner"])

    def test_p2_1_dispatch_propagates_aimba_expected_main_sha_env(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 23 }\n"},
            "feat(mod_c): env propagation test",
        )
        plan = preflight.build_preflight_plan(
            repo="oahcom/AiMemoryBrainArchitecture",
            repo_root=self.repo,
            pr_number=803,
            base_sha=self.base_sha,
            head_sha=pr_sha,
            changed_files=["crates/mod_c/lib.rs"],
            layer="2",
            config=self.owners_cfg,
        )
        env_capture = self.root / "captured_env.txt"
        sid_c = "44444444-5555-4666-8777-888888888888"
        reply_c = _make_11q_reply("C", pr_sha, verdict="APPROVE", session_id=sid_c)
        script = self.root / "capture_env_eval.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.stdin.read()\n"
            f"Path({str(env_capture)!r}).write_text(os.environ.get('AIMBA_EXPECTED_MAIN_SHA', ''), encoding='utf-8')\n"
            f"sys.stdout.write({reply_c!r})\n"
            f"sys.stderr.write('verified_conversation_id={sid_c}\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        prev_env = os.environ.get("AIMBA_EXPECTED_MAIN_SHA")
        try:
            os.environ["AIMBA_EXPECTED_MAIN_SHA"] = "0" * 40
            dispatched = preflight.dispatch_preflight_prompts(plan, eval_cmd=eval_cmd)
            self.assertEqual(os.environ.get("AIMBA_EXPECTED_MAIN_SHA"), "0" * 40)
        finally:
            if prev_env is None:
                os.environ.pop("AIMBA_EXPECTED_MAIN_SHA", None)
            else:
                os.environ["AIMBA_EXPECTED_MAIN_SHA"] = prev_env
        self.assertEqual(env_capture.read_text(encoding="utf-8"), self.base_sha)
        self.assertTrue(dispatched["owner_C"]["validation_ok"])

    def test_p1_empty_or_symbolic_base_sha_clears_stale_aimba_expected_main_sha(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 302 }\n"},
            "feat(mod_c): clear stale env test",
        )
        env_capture = self.root / "captured_stale_env.txt"
        script = self.root / "capture_stale_env.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.stdin.read()\n"
            f"Path({str(env_capture)!r}).write_text('UNSET' if 'AIMBA_EXPECTED_MAIN_SHA' not in os.environ else os.environ['AIMBA_EXPECTED_MAIN_SHA'], encoding='utf-8')\n"
            "sys.stdout.write('L1_OK\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        for bad_base in ("", "main", "HEAD", "123456"):
            plan = {
                "base_sha": bad_base,
                "head_sha": pr_sha,
                "chief_owner": "A",
                "prompts": {"layer1": {"prompt": "test prompt"}},
            }
            prev_env = os.environ.get("AIMBA_EXPECTED_MAIN_SHA")
            try:
                os.environ["AIMBA_EXPECTED_MAIN_SHA"] = "f" * 40
                preflight.dispatch_preflight_prompts(plan, eval_cmd=eval_cmd)
                self.assertEqual(os.environ.get("AIMBA_EXPECTED_MAIN_SHA"), "f" * 40)
            finally:
                if prev_env is None:
                    os.environ.pop("AIMBA_EXPECTED_MAIN_SHA", None)
                else:
                    os.environ["AIMBA_EXPECTED_MAIN_SHA"] = prev_env
            self.assertEqual(env_capture.read_text(encoding="utf-8"), "UNSET")

    def test_p1_changed_file_mode_resolves_git_ref_and_rejects_unresolvable_symbolic_ref(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 303 }\n"},
            "feat(mod_c): changed-file ref resolution",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        # Resolvable symbolic ref in git repo -> resolved to 40-hex commit SHA
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = preflight.main(
                [
                    "--repo-root", str(self.repo), "--pr", "902",
                    "--base", "HEAD~1", "--head", "HEAD",
                    "--changed-file", "crates/mod_c/lib.rs",
                    "--layer", "1", "--config", str(cfg_file),
                    "--session-db", str(self.session_db),
                ]
            )
        self.assertEqual(rc, 0)
        plan = json.loads(buf.getvalue())
        self.assertEqual(plan["base_sha"], self.base_sha)
        self.assertEqual(plan["head_sha"], pr_sha)

        # Unresolvable symbolic ref -> Fail-Closed exit 2 (never propagates "main" or bogus ref)
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            rc_bad = preflight.main(
                [
                    "--repo-root", str(self.root), "--pr", "902",
                    "--base", "main", "--head", pr_sha,
                    "--changed-file", "crates/mod_c/lib.rs",
                    "--layer", "1", "--config", str(cfg_file),
                    "--session-db", str(self.session_db),
                ]
            )
        self.assertEqual(rc_bad, 2)
        self.assertIn("refusing to propagate symbolic ref", err_buf.getvalue())

    def test_eval_provider_defaults_to_gemini_first_inherits_env_and_allows_cli_override(self) -> None:
        pr_sha = self._commit_files(
            {"crates/mod_c/lib.rs": "pub fn c() -> u32 { 404 }\n"},
            "feat(mod_c): eval provider env propagation test",
        )
        cfg_file = self.repo / "scripts/ci/config/release-owners.json"
        env_capture = self.root / "captured_eval_provider.txt"
        script = self.root / "capture_provider_eval.py"
        script.write_text(
            "import os, sys\n"
            "from pathlib import Path\n"
            "sys.stdin.read()\n"
            f"Path({str(env_capture)!r}).write_text(os.environ.get('AIMBA_EVAL_PROVIDER', ''), encoding='utf-8')\n"
            "sys.stdout.write('L1_OK\\nFinal Verdict: APPROVE\\n')\n",
            encoding="utf-8",
        )
        eval_cmd = f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"
        base_args = [
            "--repo-root", str(self.repo),
            "--pr", "910",
            "--base", self.base_sha,
            "--head", pr_sha,
            "--layer", "1",
            "--config", str(cfg_file),
            "--dispatch",
            "--eval-cmd", eval_cmd,
            "--session-db", str(self.session_db),
        ]

        prev_env = os.environ.get("AIMBA_EVAL_PROVIDER")
        try:
            # 1) Unset env + no --provider -> defaults to gemini_with_chatgpt_fallback
            os.environ.pop("AIMBA_EVAL_PROVIDER", None)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = preflight.main(base_args)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["eval_provider"], "gemini_with_chatgpt_fallback")
            self.assertEqual(env_capture.read_text(encoding="utf-8"), "gemini_with_chatgpt_fallback")
            self.assertNotIn("AIMBA_EVAL_PROVIDER", os.environ)

            # 2) Inherit valid AIMBA_EVAL_PROVIDER from env when --provider is omitted
            os.environ["AIMBA_EVAL_PROVIDER"] = "chatgpt"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = preflight.main(base_args)
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["eval_provider"], "chatgpt")
            self.assertEqual(env_capture.read_text(encoding="utf-8"), "chatgpt")

            # 3) Explicit --provider gemini overrides env AIMBA_EVAL_PROVIDER=chatgpt
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = preflight.main(base_args + ["--provider", "gemini"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["eval_provider"], "gemini")
            self.assertEqual(env_capture.read_text(encoding="utf-8"), "gemini")
            self.assertEqual(os.environ.get("AIMBA_EVAL_PROVIDER"), "chatgpt")

            # 4) Explicit --provider chatgpt overrides env AIMBA_EVAL_PROVIDER=gemini
            os.environ["AIMBA_EVAL_PROVIDER"] = "gemini"
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = preflight.main(base_args + ["--provider", "chatgpt"])
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(buf.getvalue())["eval_provider"], "chatgpt")
            self.assertEqual(env_capture.read_text(encoding="utf-8"), "chatgpt")
            self.assertEqual(os.environ.get("AIMBA_EVAL_PROVIDER"), "gemini")

            # 5) Direct dispatch_preflight_prompts rejects invalid explicit provider
            with self.assertRaises(ValueError):
                preflight.dispatch_preflight_prompts(
                    {"base_sha": self.base_sha, "head_sha": pr_sha, "prompts": {"layer1": {"prompt": "hi"}}},
                    eval_cmd=eval_cmd,
                    provider="invalid_provider",
                )

            # 6) Non-empty invalid AIMBA_EVAL_PROVIDER env fails closed with ValueError / exit 2
            from scripts.ci import chatgpt_eval_dispatch as eval_dispatch
            self.assertIs(preflight.VALID_EVAL_PROVIDERS, eval_dispatch.VALID_EVAL_PROVIDERS)
            self.assertEqual(eval_dispatch._resolve_eval_provider({}), "chatgpt")
            self.assertEqual(eval_dispatch._resolve_eval_provider({"AIMBA_EVAL_PROVIDER": "   "}), "chatgpt")
            with self.assertRaises(ValueError):
                eval_dispatch._resolve_eval_provider({"AIMBA_EVAL_PROVIDER": "invalid_env_provider"})
            with self.assertRaises(ValueError):
                preflight._resolve_eval_provider(env={"AIMBA_EVAL_PROVIDER": "invalid_env_provider"})
            os.environ["AIMBA_EVAL_PROVIDER"] = "invalid_env_provider"
            with self.assertRaises(ValueError):
                preflight.dispatch_preflight_prompts(
                    {"base_sha": self.base_sha, "head_sha": pr_sha, "prompts": {"layer1": {"prompt": "hi"}}},
                    eval_cmd=eval_cmd,
                )
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_invalid_env = preflight.main(base_args)
            self.assertEqual(rc_invalid_env, 2)
            self.assertIn("Invalid AIMBA_EVAL_PROVIDER", err_buf.getvalue())
        finally:
            if prev_env is None:
                os.environ.pop("AIMBA_EVAL_PROVIDER", None)
            else:
                os.environ["AIMBA_EVAL_PROVIDER"] = prev_env



if __name__ == "__main__":
    unittest.main()

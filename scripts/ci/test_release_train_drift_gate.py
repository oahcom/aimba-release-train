#!/usr/bin/env python3
"""Unit tests for domain-scoped Owner prompts and host-vs-origin/main drift gate (Issue #35)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

CI_DIR = Path(__file__).resolve().parent
REPO_ROOT = CI_DIR.parent.parent
if str(CI_DIR) not in sys.path:
    sys.path.insert(0, str(CI_DIR))

import release_approval as ra
import release_train_drift_gate as dg

SHA = "a" * 40


def _init_git_repo_with_ci(root: Path) -> str:
    subprocess.run(["git", "init", "-b", "main", str(root)], check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "tester"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "tester@local"], cwd=root, check=True, capture_output=True)
    ci = root / "scripts" / "ci"
    cfg = ci / "config"
    cfg.mkdir(parents=True, exist_ok=True)
    (ci / "release_train.py").write_text("print('release_train_v1')\n", encoding="utf-8")
    (ci / "chatgpt_eval_dispatch.py").write_text("print('dispatch_v1')\n", encoding="utf-8")
    (ci / "test_dummy.py").write_text("assert True\n", encoding="utf-8")
    (cfg / "release-owners.json").write_text('{"chief_owner":"A","owners":{}}\n', encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)
    return subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


class TestDomainScopedOwnerPrompts(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.config = ra.load_release_owners(CI_DIR / "config" / "release-owners.json")

    def test_module_owners_receive_domain_scoped_files_and_diff_while_chief_keeps_global_view(self) -> None:
        changed = [
            "crates/memory-store/src/lib.rs",
            "crates/memory-compiler/src/pass.rs",
            "crates/bmcp-server/src/handler.rs",
        ]
        diff_stat = "\n".join([
            " crates/memory-store/src/lib.rs      | 12 +++++++++---",
            " crates/memory-compiler/src/pass.rs   | 40 ++++++++++++++++++++++++++++++++++++++++",
            " crates/bmcp-server/src/handler.rs    |  8 +++++---",
            " 3 files changed, 54 insertions(+), 6 deletions(-)",
        ])

        stderr_d = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr_d):
            prompt_d = ra.build_owner_review_prompt(
                REPO_ROOT,
                "D",
                self.config,
                release_branch="release-staging/2026-12-09",
                release_sha=SHA,
                pr_numbers=[101, 102],
                changed_files=changed,
                diff_summary=diff_stat,
                domain_scoped=True,
            )
        changed_d = prompt_d.split("## Changed Files", 1)[1].split("## Diff Summary", 1)[0]
        diff_d = prompt_d.split("## Diff Summary", 1)[1].split("## Anti-Bias", 1)[0]
        self.assertIn("crates/memory-store/src/lib.rs", changed_d)
        self.assertNotIn("crates/memory-compiler/src/pass.rs", changed_d)
        self.assertNotIn("crates/bmcp-server/src/handler.rs", changed_d)
        self.assertIn("Cross-module overview (3 total files)", changed_d)
        self.assertIn("crates/memory-store/src/lib.rs", diff_d)
        self.assertNotIn("crates/memory-compiler/src/pass.rs", diff_d)
        self.assertIn("Global batch total: 3 files changed, 54 insertions(+), 6 deletions(-)", diff_d)
        self.assertIn("#101, #102", prompt_d)

        # Observability log records raw vs scoped file counts and byte sizes
        log_line = [ln for ln in stderr_d.getvalue().splitlines() if "domain prompt scope:" in ln][-1]
        metrics = json.loads(log_line.split("domain prompt scope:", 1)[1].strip())
        self.assertEqual(metrics["owner"], "D")
        self.assertFalse(metrics["is_chief"])
        self.assertEqual(metrics["raw_files"], 3)
        self.assertEqual(metrics["scoped_files"], 1)
        self.assertLess(metrics["scoped_diff_bytes"], metrics["raw_diff_bytes"])
        self.assertEqual(metrics["prompt_sha256"], hashlib.sha256(prompt_d.encode("utf-8")).hexdigest())

        # Chief Owner A retains full global view
        prompt_a = ra.build_owner_review_prompt(
            REPO_ROOT,
            "A",
            self.config,
            release_branch="release-staging/2026-12-09",
            release_sha=SHA,
            pr_numbers=[101, 102],
            changed_files=changed,
            diff_summary=diff_stat,
            domain_scoped=True,
        )
        changed_a = prompt_a.split("## Changed Files", 1)[1].split("## Diff Summary", 1)[0]
        diff_a = prompt_a.split("## Diff Summary", 1)[1].split("## Anti-Bias", 1)[0]
        for path in changed:
            self.assertIn(path, changed_a)
            self.assertIn(path, diff_a)
        self.assertNotIn("Cross-module overview", changed_a)

    def test_domain_scoping_deterministic_sha256_and_empty_domain_fail_closed(self) -> None:
        changed = ["crates/memory-store/src/lib.rs", "crates/bmcp-server/src/handler.rs"]
        diff_stat = " crates/memory-store/src/lib.rs | 5 +++++\n 1 file changed, 5 insertions(+)"
        p1 = ra.build_owner_review_prompt(
            REPO_ROOT, "D", self.config,
            release_branch="release-staging/2026-12-09", release_sha=SHA,
            pr_numbers=[201], changed_files=changed, diff_summary=diff_stat, domain_scoped=True,
        )
        p2 = ra.build_owner_review_prompt(
            REPO_ROOT, "D", self.config,
            release_branch="release-staging/2026-12-09", release_sha=SHA,
            pr_numbers=[201], changed_files=changed, diff_summary=diff_stat, domain_scoped=True,
        )
        self.assertEqual(
            hashlib.sha256(p1.encode("utf-8")).hexdigest(),
            hashlib.sha256(p2.encode("utf-8")).hexdigest(),
        )
        # Non-impacted Module Owner B with 0 matched files must Fail-Closed
        with self.assertRaisesRegex(ValueError, "Domain scoping produced 0 files.*Fail-Closed"):
            ra.build_owner_review_prompt(
                REPO_ROOT, "B", self.config,
                release_branch="release-staging/2026-12-09", release_sha=SHA,
                pr_numbers=[201], changed_files=changed, diff_summary=diff_stat, domain_scoped=True,
            )

    def test_truncated_git_diff_stat_path_matches_domain_file(self) -> None:
        long_file = "crates/memory-store/src/very/deeply/nested/module/storage_engine.rs"
        diff_stat = "\n".join([
            " .../very/deeply/nested/module/storage_engine.rs | 14 +++++++-------",
            " crates/bmcp-server/src/lib.rs                   |  2 ++",
            " 2 files changed, 9 insertions(+), 7 deletions(-)",
        ])
        filtered = dg.filter_diff_summary_for_domain(
            diff_stat, [long_file], total_files=2, owner_id="D"
        )
        self.assertIn("storage_engine.rs", filtered)
        self.assertNotIn("bmcp-server", filtered)
        self.assertIn("Global batch total: 2 files changed, 9 insertions(+), 7 deletions(-)", filtered)

    def test_rename_git_diff_stat_paths_not_dropped_and_prompt_mentions_batch_block(self) -> None:
        domain_files = [
            "crates/memory-store/src/new_engine.rs",
            "crates/memory-store/src/sub/index.rs",
            "crates/memory-store/src/migrated.rs",
        ]
        diff_stat = "\n".join([
            " crates/memory-store/src/{old_engine.rs => new_engine.rs} | 18 ++++++++----------",
            " crates/memory-store/src/{ => sub}/index.rs               |  4 ++--",
            " legacy/old_migrated.rs => crates/memory-store/src/migrated.rs | 10 +++++-----",
            " crates/bmcp-server/src/{a.rs => b.rs}                    |  6 +++---",
            " 4 files changed, 19 insertions(+), 19 deletions(-)",
        ])
        filtered = dg.filter_diff_summary_for_domain(
            diff_stat, domain_files, total_files=4, owner_id="D"
        )
        self.assertIn("old_engine.rs => new_engine.rs", filtered)
        self.assertIn("{ => sub}/index.rs", filtered)
        self.assertIn("legacy/old_migrated.rs => crates/memory-store/src/migrated.rs", filtered)
        self.assertNotIn("bmcp-server", filtered)
        self.assertIn("Global batch total: 4 files changed, 19 insertions(+), 19 deletions(-)", filtered)

        prompt_d = ra.build_owner_review_prompt(
            REPO_ROOT,
            "D",
            self.config,
            release_branch="release-staging/2026-12-09",
            release_sha=SHA,
            pr_numbers=[301],
            changed_files=domain_files,
            diff_summary=diff_stat,
            domain_scoped=True,
        )
        self.assertIn("batch_block", prompt_d)


class TestHostDeploymentDriftGate(unittest.TestCase):
    def test_exact_match_passes_and_single_byte_tamper_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            host = tmp / "host"
            head_sha = _init_git_repo_with_ci(repo)

            # Copy exact managed files to host_dir
            for rel in (
                "scripts/ci/release_train.py",
                "scripts/ci/chatgpt_eval_dispatch.py",
                "scripts/ci/config/release-owners.json",
            ):
                dst = host / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((repo / rel).read_bytes())

            res = dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head_sha)
            self.assertTrue(res.ok)
            self.assertFalse(res.bypassed)
            self.assertEqual(res.checked_count, 3)
            self.assertEqual(res.findings, ())

            # 1-byte tamper in chatgpt_eval_dispatch.py -> Fail-Closed
            disp_host = host / "scripts/ci/chatgpt_eval_dispatch.py"
            disp_host.write_bytes(disp_host.read_bytes() + b" ")
            with self.assertRaises(dg.HostDeploymentDriftError) as ctx:
                dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head_sha)
            self.assertIn("scripts/ci/chatgpt_eval_dispatch.py", str(ctx.exception))
            self.assertIn("modified", str(ctx.exception))

            # Escape hatch allow_drift=True records warning and returns bypassed=True
            stderr_buf = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr_buf):
                bypassed = dg.verify_host_deployment_drift(
                    repo, host_dir=host, trusted_ref=head_sha, allow_drift=True
                )
            self.assertFalse(bypassed.ok)
            self.assertTrue(bypassed.bypassed)
            self.assertIn("WARNING", stderr_buf.getvalue())
            self.assertIn("chatgpt_eval_dispatch.py", stderr_buf.getvalue())

    def test_missing_file_and_stray_bak_hotpatch_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            host = tmp / "host"
            head_sha = _init_git_repo_with_ci(repo)
            for rel in (
                "scripts/ci/release_train.py",
                "scripts/ci/chatgpt_eval_dispatch.py",
                "scripts/ci/config/release-owners.json",
            ):
                dst = host / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((repo / rel).read_bytes())

            # Stray .bak file on host -> untracked_hotpatch
            (host / "scripts/ci/chatgpt_eval_dispatch.py.bak").write_text("old", encoding="utf-8")
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "untracked_hotpatch"):
                dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head_sha)
            (host / "scripts/ci/chatgpt_eval_dispatch.py.bak").unlink()

            # Missing managed file -> missing
            (host / "scripts/ci/release_train.py").unlink()
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "missing"):
                dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head_sha)

    def test_startup_drift_gate_noop_when_unconfigured_and_checks_dispatcher_when_enabled(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            head_sha = _init_git_repo_with_ci(repo)
            ext_disp = tmp / "chatgpt_eval_dispatch.py"
            ext_disp.write_bytes((repo / "scripts/ci/chatgpt_eval_dispatch.py").read_bytes())
            cmd = f"/usr/bin/python3 {ext_disp}"

            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertIsNone(dg.run_startup_drift_gate(repo, chatgpt_eval_cmd=cmd, trusted_ref=head_sha))

            with mock.patch.dict(os.environ, {"AIMBA_VERIFY_DISPATCHER_DRIFT": "1"}, clear=True):
                res = dg.run_startup_drift_gate(repo, chatgpt_eval_cmd=cmd, trusted_ref=head_sha)
                self.assertIsNotNone(res)
                assert res is not None
                self.assertTrue(res.ok)

            ext_disp.write_text("# hotpatch\n", encoding="utf-8")
            with mock.patch.dict(os.environ, {"AIMBA_VERIFY_DISPATCHER_DRIFT": "1"}, clear=True):
                with self.assertRaisesRegex(dg.HostDeploymentDriftError, "chatgpt_eval_dispatch.py"):
                    dg.run_startup_drift_gate(repo, chatgpt_eval_cmd=cmd, trusted_ref=head_sha)

    def test_heterogeneous_target_repo_uses_tool_repo_not_target_tmpdir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            tool_repo = tmp / "aimba-release-train"
            target_repo = tmp / "heterogeneous-business-repo"
            tool_head = _init_git_repo_with_ci(tool_repo)

            # Heterogeneous target repo has NO scripts/ci/chatgpt_eval_dispatch.py
            subprocess.run(["git", "init", "-b", "main", str(target_repo)], check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "tester"], cwd=target_repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "tester@local"], cwd=target_repo, check=True, capture_output=True)
            (target_repo / "README.md").write_text("# business app\n", encoding="utf-8")
            subprocess.run(["git", "add", "."], cwd=target_repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init target"], cwd=target_repo, check=True, capture_output=True)

            ext_disp = tmp / "chatgpt_eval_dispatch.py"
            ext_disp.write_bytes((tool_repo / "scripts/ci/chatgpt_eval_dispatch.py").read_bytes())
            cmd = f"/usr/bin/python3 {ext_disp}"

            # Verify release_train.py does not pass target tmpdir into run_startup_drift_gate
            rt_src = (CI_DIR / "release_train.py").read_text(encoding="utf-8")
            self.assertIn("run_startup_drift_gate(chatgpt_eval_cmd=chatgpt_eval_cmd)", rt_src)
            self.assertNotIn("run_startup_drift_gate(Path(tmpdir)", rt_src)

            # Default tool repo root resolves to aimba-release-train repo itself
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(dg._resolve_tool_repo_root(), REPO_ROOT)

            # With AIMBA_TOOL_REPO_DIR set, startup gate compares against tool_repo (even from target_repo cwd)
            prev_cwd = os.getcwd()
            try:
                os.chdir(target_repo)
                with mock.patch.dict(
                    os.environ,
                    {
                        "AIMBA_VERIFY_DISPATCHER_DRIFT": "1",
                        "AIMBA_TOOL_REPO_DIR": str(tool_repo),
                    },
                    clear=True,
                ):
                    res = dg.run_startup_drift_gate(chatgpt_eval_cmd=cmd, trusted_ref=tool_head)
                    self.assertIsNotNone(res)
                    assert res is not None
                    self.assertTrue(res.ok)

                    ext_disp.write_text("# tampered\n", encoding="utf-8")
                    with self.assertRaisesRegex(dg.HostDeploymentDriftError, "chatgpt_eval_dispatch.py"):
                        dg.run_startup_drift_gate(chatgpt_eval_cmd=cmd, trusted_ref=tool_head)
            finally:
                os.chdir(prev_cwd)

    def test_missing_trusted_blob_converts_called_process_error_and_respects_allow_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = tmp / "repo"
            head_sha = _init_git_repo_with_ci(repo)
            local_file = tmp / "nonexistent_in_git.py"
            local_file.write_text("print('local')\n", encoding="utf-8")

            # Direct _git_blob_sha256 converts subprocess.CalledProcessError -> HostDeploymentDriftError
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "Failed to read trusted blob"):
                dg._git_blob_sha256(repo, head_sha, "scripts/ci/does_not_exist.py")

            # Fail-Closed by default
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "trusted_blob_missing"):
                dg.verify_host_deployment_drift(
                    repo,
                    trusted_ref=head_sha,
                    extra_file_checks={"scripts/ci/does_not_exist.py": local_file},
                    allow_drift=False,
                )

            # allow_drift=True must NOT be bypassed by an uncaught CalledProcessError
            stderr_buf = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr_buf):
                bypassed = dg.verify_host_deployment_drift(
                    repo,
                    trusted_ref=head_sha,
                    extra_file_checks={"scripts/ci/does_not_exist.py": local_file},
                    allow_drift=True,
                )
            self.assertFalse(bypassed.ok)
            self.assertTrue(bypassed.bypassed)
            self.assertEqual(bypassed.findings[0].status, "trusted_blob_missing")
            self.assertIn("WARNING", stderr_buf.getvalue())


if __name__ == "__main__":
    unittest.main()

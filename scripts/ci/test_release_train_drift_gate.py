#!/usr/bin/env python3
"""Unit tests for domain-scoped Owner prompts and host-vs-origin/main drift gate (Issue #35)."""
from __future__ import annotations

import hashlib
import io
import json
import os
import re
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

    def test_trusted_ref_is_pinned_once_for_all_subsequent_git_reads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            host = root / "host"
            pinned_sha = _init_git_repo_with_ci(repo)
            for rel in (
                "scripts/ci/release_train.py",
                "scripts/ci/chatgpt_eval_dispatch.py",
                "scripts/ci/config/release-owners.json",
            ):
                target = host / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((repo / rel).read_bytes())
            extra = root / "dispatcher-copy.py"
            extra.write_bytes((repo / "scripts/ci/chatgpt_eval_dispatch.py").read_bytes())

            real_run = subprocess.run
            git_commands = []

            def record_git_run(args, *call_args, **kwargs):
                if args and args[0] == "git":
                    git_commands.append(list(args))
                return real_run(args, *call_args, **kwargs)

            with mock.patch.object(dg.subprocess, "run", side_effect=record_git_run):
                result = dg.verify_host_deployment_drift(
                    repo,
                    host_dir=host,
                    trusted_ref="refs/heads/main",
                    extra_file_checks={"scripts/ci/chatgpt_eval_dispatch.py": extra},
                )

            self.assertTrue(result.ok)
            rev_parse = [cmd for cmd in git_commands if cmd[1:3] == ["rev-parse", "--verify"]]
            self.assertEqual(len(rev_parse), 1)
            self.assertEqual(rev_parse[0][-1], "refs/heads/main^{commit}")
            self.assertEqual(len(pinned_sha), 40)
            reads = [cmd for cmd in git_commands if cmd[1] in ("ls-tree", "show")]
            self.assertTrue(reads)
            for cmd in reads:
                if cmd[1] == "ls-tree":
                    self.assertEqual(cmd[4], pinned_sha)
                else:
                    self.assertTrue(cmd[2].startswith(f"{pinned_sha}:"))

    def test_untracked_plain_python_hotpatch_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            host = root / "host"
            head_sha = _init_git_repo_with_ci(repo)
            for rel in (
                "scripts/ci/release_train.py",
                "scripts/ci/chatgpt_eval_dispatch.py",
                "scripts/ci/config/release-owners.json",
            ):
                target = host / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((repo / rel).read_bytes())

            hotpatch = host / "scripts/ci/emergency_override.py"
            hotpatch.write_text("# ordinary untracked Python hotpatch\\n", encoding="utf-8")
            self.assertFalse(hotpatch.is_symlink())
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "untracked_hotpatch"):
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


    def test_unparsed_diff_summary_is_omitted_not_transmitted(self) -> None:
        raw = "SECRET-CROSS-MODULE-PATH\nfull raw diff payload"
        filtered = dg.filter_diff_summary_for_domain(raw, ["crates/memory-store/a.py"], total_files=2, owner_id="D")
        self.assertEqual(filtered, "[diff summary omitted: unparsed format]")
        self.assertNotIn("SECRET-CROSS-MODULE-PATH", filtered)

    def test_dispatcher_enabled_without_resolvable_path_fails_closed_or_records_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            head = _init_git_repo_with_ci(repo)
            with mock.patch.dict(os.environ, {"AIMBA_VERIFY_DISPATCHER_DRIFT": "1"}, clear=True):
                with self.assertRaisesRegex(dg.HostDeploymentDriftError, "dispatcher_path_missing"):
                    dg.run_startup_drift_gate(repo, chatgpt_eval_cmd="python3 unrelated.py", trusted_ref=head)
                with mock.patch.dict(os.environ, {"AIMBA_VERIFY_DISPATCHER_DRIFT": "1", "AIMBA_ALLOW_HOST_DRIFT": "1"}, clear=True):
                    err = io.StringIO()
                    with mock.patch.object(sys, "stderr", err):
                        result = dg.run_startup_drift_gate(repo, chatgpt_eval_cmd=None, trusted_ref=head)
                    self.assertFalse(result.ok)
                    self.assertTrue(result.bypassed)
                    self.assertEqual(result.findings[0].status, "dispatcher_path_missing")
                    self.assertIn("WARNING", err.getvalue())

    def test_startup_default_trusted_ref_is_origin_main_and_missing_ref_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            head = _init_git_repo_with_ci(repo)
            subprocess.run(["git", "remote", "add", "origin", "https://example.invalid/repo.git"], cwd=repo, check=True)
            subprocess.run(["git", "update-ref", "refs/remotes/origin/main", head], cwd=repo, check=True)
            disp = Path(td) / "chatgpt_eval_dispatch.py"
            disp.write_bytes((repo / "scripts/ci/chatgpt_eval_dispatch.py").read_bytes())
            with mock.patch.dict(os.environ, {"AIMBA_VERIFY_DISPATCHER_DRIFT": "1"}, clear=True):
                result = dg.run_startup_drift_gate(repo, chatgpt_eval_cmd=f"python3 {disp}")
                self.assertEqual(result.trusted_ref, "origin/main")
            subprocess.run(["git", "update-ref", "-d", "refs/remotes/origin/main"], cwd=repo, check=True)
            with mock.patch.dict(os.environ, {"AIMBA_VERIFY_DISPATCHER_DRIFT": "1"}, clear=True):
                with self.assertRaisesRegex(dg.HostDeploymentDriftError, "origin/main.*cannot be resolved"):
                    dg.run_startup_drift_gate(repo, chatgpt_eval_cmd=f"python3 {disp}")

    def test_empty_managed_set_fails_closed_and_bypass_is_explicit(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "repo"
            host = Path(td) / "host"
            head = _init_git_repo_with_ci(repo)
            host.mkdir()
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "empty_managed_set"):
                dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head, tracked_rel_paths=[])
            err = io.StringIO()
            with mock.patch.object(sys, "stderr", err):
                result = dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head, tracked_rel_paths=[], allow_drift=True)
            self.assertFalse(result.ok)
            self.assertTrue(result.bypassed)
            self.assertEqual(result.findings[0].status, "empty_managed_set")
            self.assertIn("WARNING", err.getvalue())

    def test_real_symlinks_in_host_root_intermediate_target_and_extra_path_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            head = _init_git_repo_with_ci(repo)
            real_host = root / "real-host"
            real_host.mkdir()
            for rel in ("scripts/ci/release_train.py", "scripts/ci/chatgpt_eval_dispatch.py", "scripts/ci/config/release-owners.json"):
                dst = real_host / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((repo / rel).read_bytes())

            host_link = root / "host-link"
            host_link.symlink_to(real_host, target_is_directory=True)
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "symlink_not_allowed"):
                dg.verify_host_deployment_drift(repo, host_dir=host_link, trusted_ref=head)

            (real_host / "scripts" / "ci").rename(real_host / "scripts" / "ci-real")
            (real_host / "scripts" / "ci").symlink_to(real_host / "scripts" / "ci-real", target_is_directory=True)
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "symlink_not_allowed"):
                dg.verify_host_deployment_drift(repo, host_dir=real_host, trusted_ref=head)
            (real_host / "scripts" / "ci").unlink()
            (real_host / "scripts" / "ci-real").rename(real_host / "scripts" / "ci")

            target = real_host / "scripts/ci/release_train.py"
            target.unlink()
            target.symlink_to(repo / "scripts/ci/release_train.py")
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "symlink_not_allowed"):
                dg.verify_host_deployment_drift(repo, host_dir=real_host, trusted_ref=head)
            target.unlink()
            target.write_bytes((repo / "scripts/ci/release_train.py").read_bytes())

            untracked_link = real_host / "scripts/ci/untracked.py"
            untracked_link.symlink_to(repo / "scripts/ci/release_train.py")
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "symlink_not_allowed"):
                dg.verify_host_deployment_drift(repo, host_dir=real_host, trusted_ref=head)
            untracked_link.unlink()

            extra = root / "extra-dispatcher.py"
            extra.symlink_to(repo / "scripts/ci/chatgpt_eval_dispatch.py")
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "symlink_not_allowed"):
                dg.verify_host_deployment_drift(repo, trusted_ref=head, extra_file_checks={"scripts/ci/chatgpt_eval_dispatch.py": extra})

    def test_checkpoint_gate_executes_before_checkpoint_loader_and_main_lock(self) -> None:
        # Exercise the real run_release_train orchestration boundary: the startup
        # gate raises while a real checkpoint file exists; neither recovery nor
        # the main branch lock may be reached.
        import contextlib
        from unittest.mock import MagicMock
        import release_train as rt
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "train.lock"
            import release_train as rt
            rt._write_tx_checkpoint(lock, {"target_sha": "a" * 40})
            status = MagicMock()
            status.train_status_scope.return_value = contextlib.nullcontext(MagicMock())
            gh = MagicMock()
            gh.branch_exists.return_value = False
            gate_called = []
            def fail_gate(**kwargs):
                gate_called.append(kwargs)
                raise dg.HostDeploymentDriftError("synthetic deployed dispatcher drift")
            with mock.patch.object(rt, "_get_release_train_status", return_value=status), \
                 mock.patch.object(rt, "GitHubCLI", return_value=gh), \
                 mock.patch.object(rt, "_acquire_flock_with_retry"), \
                 mock.patch.object(rt, "_write_lock_metadata"), \
                 mock.patch.object(rt, "make_sqlite_session_verifier", return_value=None), \
                 mock.patch.object(rt, "select_eligible_prs", return_value=([], [])), \
                 mock.patch.object(rt, "_load_tx_checkpoint", side_effect=AssertionError("checkpoint loader reached")) as load_checkpoint, \
                 mock.patch.object(rt, "run_startup_drift_gate", side_effect=fail_gate):
                with self.assertRaisesRegex(dg.HostDeploymentDriftError, "synthetic deployed dispatcher drift"):
                    rt.run_release_train("owner/repo", dry_run=False, lock_file=str(lock), require_review_evidence=False, session_db=None)
            self.assertEqual(len(gate_called), 1)
            load_checkpoint.assert_not_called()
            gh.set_branch_lock.assert_not_called()

    def test_untracked_managed_extensions_sh_and_yaml_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            host = root / "host"
            head = _init_git_repo_with_ci(repo)
            host.mkdir()
            for rel in (
                "scripts/ci/release_train.py",
                "scripts/ci/chatgpt_eval_dispatch.py",
                "scripts/ci/config/release-owners.json",
            ):
                dst = host / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((repo / rel).read_bytes())

            # Baseline host matches trusted commit cleanly.
            res = dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head)
            self.assertTrue(res.ok)

            for rel_name, body in (
                ("scripts/ci/rogue_hotpatch.sh", "#!/usr/bin/env bash\necho pwned\n"),
                ("scripts/ci/config/rogue_override.yaml", "override: true\n"),
            ):
                untracked = host / rel_name
                untracked.parent.mkdir(parents=True, exist_ok=True)
                untracked.write_text(body, encoding="utf-8")
                try:
                    with self.assertRaisesRegex(
                        dg.HostDeploymentDriftError,
                        rf"{re.escape(rel_name)}.*untracked_hotpatch",
                    ):
                        dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head)
                finally:
                    untracked.unlink()

    def test_missing_host_dir_and_list_managed_error_respect_allow_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            head = _init_git_repo_with_ci(repo)
            missing_host = root / "does-not-exist"
            with self.assertRaisesRegex(dg.HostDeploymentDriftError, "Host deployment directory missing"):
                dg.verify_host_deployment_drift(repo, host_dir=missing_host, trusted_ref=head)
            err = io.StringIO()
            with mock.patch.object(sys, "stderr", err):
                res = dg.verify_host_deployment_drift(repo, host_dir=missing_host, trusted_ref=head, allow_drift=True)
            self.assertFalse(res.ok)
            self.assertTrue(res.bypassed)
            self.assertEqual(res.checked_count, 0)
            self.assertEqual(res.findings, (dg.DriftFinding(".", "missing", "", ""),))
            self.assertIn("WARNING: drift bypassed:", err.getvalue())

            host = root / "host"
            host.mkdir()
            with mock.patch.object(dg, "_list_managed_rel_paths", side_effect=dg.HostDeploymentDriftError("ls-tree boom")):
                with self.assertRaisesRegex(dg.HostDeploymentDriftError, "ls-tree boom"):
                    dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head)
                err2 = io.StringIO()
                with mock.patch.object(sys, "stderr", err2):
                    res2 = dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head, allow_drift=True)
            self.assertFalse(res2.ok)
            self.assertTrue(res2.bypassed)
            self.assertEqual(res2.findings, (dg.DriftFinding("scripts/ci", "trusted_ref_error", "", ""),))
            self.assertIn("ls-tree boom", err2.getvalue())

    def test_tracked_rel_paths_skips_untracked_scan_and_ignores_pycache_and_tests(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            host = root / "host"
            head = _init_git_repo_with_ci(repo)
            for rel in ("scripts/ci/release_train.py", "scripts/ci/chatgpt_eval_dispatch.py", "scripts/ci/config/release-owners.json"):
                dst = host / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes((repo / rel).read_bytes())
            (host / "scripts/ci/__pycache__").mkdir(parents=True)
            (host / "scripts/ci/__pycache__/mod.pyc").write_bytes(b"bytecode")
            (host / "scripts/ci/test_local_only.py").write_text("assert True\n", encoding="utf-8")
            res = dg.verify_host_deployment_drift(repo, host_dir=host, trusted_ref=head)
            self.assertTrue(res.ok)
            self.assertEqual(res.checked_count, 3)

            # Untracked hotpatch is ignored when tracked_rel_paths explicitly scopes checks
            (host / "scripts/ci/extra_untracked.py").write_text("print(1)\n", encoding="utf-8")
            scoped = dg.verify_host_deployment_drift(
                repo, host_dir=host, trusted_ref=head, tracked_rel_paths=["scripts/ci/release_train.py"]
            )
            self.assertTrue(scoped.ok)
            self.assertEqual(scoped.checked_count, 1)

    def test_host_root_symlink_bypass_and_invalid_pinned_sha_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = root / "repo"
            head = _init_git_repo_with_ci(repo)
            real_host = root / "real"
            real_host.mkdir()
            link_host = root / "link"
            link_host.symlink_to(real_host, target_is_directory=True)
            err = io.StringIO()
            with mock.patch.object(sys, "stderr", err):
                res = dg.verify_host_deployment_drift(repo, host_dir=link_host, trusted_ref=head, allow_drift=True)
            self.assertFalse(res.ok)
            self.assertTrue(res.bypassed)
            self.assertEqual(res.findings[0].status, "symlink_not_allowed")
            self.assertIn("WARNING: drift bypassed:", err.getvalue())

            fake_proc = subprocess.CompletedProcess(["git"], 0, stdout="not-a-sha\n", stderr="")
            with mock.patch.object(dg.subprocess, "run", return_value=fake_proc):
                with self.assertRaisesRegex(dg.HostDeploymentDriftError, "40-character commit SHA"):
                    dg._resolve_pinned_commit_sha(repo, "origin/main")


if __name__ == "__main__":
    unittest.main()

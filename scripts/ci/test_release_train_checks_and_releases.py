#!/usr/bin/env python3
"""Check evaluation and GitHub release creation tests split from test_release_train.py (Part of #105)."""
from __future__ import annotations

import json
import unittest

from scripts.ci.release_train import (
    CandidatePR,
    REQUIRED_CHECKS,
    evaluate_checks,
    select_eligible_prs,
    wait_for_required_checks,
)


class ReleaseTrainChecksAndReleasesTests(unittest.TestCase):
    def test_evaluate_checks_and_polling_timeout(self) -> None:
        runs = [{"name": n, "status": "completed", "conclusion": "success", "app": {"id": 15368}} for n in REQUIRED_CHECKS]
        self.assertEqual(evaluate_checks(runs), ("SUCCESS", []))
        now = {"t": 0.0}
        ok, details = wait_for_required_checks(
            lambda _s: [],
            "abc",
            timeout_seconds=15,
            poll_interval_seconds=10,
            sleep_fn=lambda s: now.__setitem__("t", now["t"] + s),
            clock_fn=lambda: now["t"],
        )
        self.assertFalse(ok)
        self.assertTrue(any("timeout" in d for d in details))

    def test_ejected_label_is_blocked_and_required_checks_match_config(self) -> None:
        from pathlib import Path
        from scripts.ci.release_train import BLOCKING_LABELS, EJECTED_LABEL, load_required_checks

        self.assertIn(EJECTED_LABEL, BLOCKING_LABELS)
        checks = load_required_checks(Path(__file__).resolve().parents[2])
        self.assertEqual(len(checks), 3)
        self.assertEqual(
            set(checks),
            {
                "BMCP conformance suite (hard gate)",
                "GOV-DOC-001 structural checks",
                "Test reachability",
            },
        )
        self.assertIn("Test reachability", checks)
        pr_ejected = CandidatePR(
            number=999,
            title="ejected pr",
            head_sha="a" * 40,
            created_at="2026-12-04T00:00:00Z",
            is_draft=False,
            labels=[EJECTED_LABEL],
            checks={c: "success" for c in checks},
            comments=[],
        )
        eligible, skipped = select_eligible_prs([pr_ejected], required=checks)
        self.assertEqual(eligible, [])
        self.assertEqual(skipped[0][0], 999)
        self.assertIn(EJECTED_LABEL, skipped[0][1])

    def test_wait_for_required_checks_accepts_custom_required_and_git_remote_uses_env(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI, wait_for_required_checks

        runs = [{"name": "custom-gate", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
        ok, failed = wait_for_required_checks(
            lambda _sha: runs,
            "a" * 40,
            required=("custom-gate",),
            timeout_seconds=10,
            sleep_fn=lambda _: None,
        )
        self.assertTrue(ok)
        self.assertEqual(failed, [])

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env") or {}
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.dict("os.environ", {"GH_TOKEN": "secret-token-xyz"}, clear=False):
            with mock.patch("scripts.ci.release_train.subprocess.run", side_effect=fake_run):
                gh._git_remote(["fetch", "origin", "main"])
        # Token must NEVER appear in argv (/proc/<pid>/cmdline)
        self.assertFalse(any("secret-token-xyz" in str(a) or "AUTHORIZATION:" in str(a) for a in captured["cmd"]))
        self.assertEqual(captured["env"].get("GIT_CONFIG_COUNT"), "5")
        cfg_map = {
            captured["env"].get(f"GIT_CONFIG_KEY_{i}"): captured["env"].get(f"GIT_CONFIG_VALUE_{i}", "")
            for i in range(5)
        }
        self.assertEqual(cfg_map.get("http.version"), "HTTP/1.1")
        self.assertIn("AUTHORIZATION: basic ", cfg_map.get("http.https://github.com/.extraheader", ""))

    def test_evaluate_checks_ignores_spoofed_app_id_and_checkpoint_roundtrip(self) -> None:
        import tempfile
        from pathlib import Path
        from pathlib import Path
        from scripts.ci.release_train import (
            _clear_tx_checkpoint,
            _load_tx_checkpoint,
            _write_tx_checkpoint,
            evaluate_checks,
        )

        spoofed = [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 99999}}]
        state, missing = evaluate_checks(spoofed, required=("rust-workspace-test",))
        self.assertEqual(state, "PENDING")
        self.assertEqual(missing, ["rust-workspace-test:missing"])

        real = [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
        state2, missing2 = evaluate_checks(real, required=("rust-workspace-test",))
        self.assertEqual(state2, "SUCCESS")
        self.assertEqual(missing2, [])

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "train.lock"
            _write_tx_checkpoint(lp, {"target_sha": "abc123", "main_before": "def456"})
            loaded = _load_tx_checkpoint(lp)
            self.assertEqual(loaded["target_sha"], "abc123")
            _clear_tx_checkpoint(lp)
            self.assertIsNone(_load_tx_checkpoint(lp))


    def test_evaluate_checks_rejects_missing_app_id(self) -> None:
        missing_app = [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success"}]
        state, missing = evaluate_checks(missing_app, required=("rust-workspace-test",))
        self.assertEqual(state, "PENDING")
        self.assertEqual(missing, ["rust-workspace-test:missing"])

    def test_evaluate_checks_queued_rerun_without_created_at_overrides_older_success(self) -> None:
        old_run = {
            "id": 100, "name": "rust-workspace-test", "app": {"id": 15368},
            "status": "completed", "conclusion": "success",
            "started_at": "2026-12-16T10:00:00Z", "completed_at": "2026-12-16T10:01:00Z",
        }
        new_rerun = {
            "id": 200, "name": "rust-workspace-test", "app": {"id": 15368},
            "status": "queued", "conclusion": None,
            "started_at": None, "completed_at": None,
        }
        for runs in ([old_run, new_rerun], [new_rerun, old_run]):
            state, details = evaluate_checks(runs, required=("rust-workspace-test",))
            self.assertEqual(state, "PENDING")
            self.assertEqual(details, ["rust-workspace-test:queued"])

        # Without id (all 0), tie-break falls back to timestamp then -idx
        no_id_older = {"name": "rust-workspace-test", "app": {"id": 15368}, "status": "completed", "conclusion": "success", "started_at": "2026-12-16T10:00:00Z"}
        no_id_newer = {"name": "rust-workspace-test", "app": {"id": 15368}, "status": "completed", "conclusion": "failure", "started_at": "2026-12-16T10:05:00Z"}
        state_ts, _ = evaluate_checks([no_id_older, no_id_newer], required=("rust-workspace-test",))
        self.assertEqual(state_ts, "FAILURE")

        no_id_first = {"name": "rust-workspace-test", "app": {"id": 15368}, "status": "completed", "conclusion": "failure"}
        no_id_second = {"name": "rust-workspace-test", "app": {"id": 15368}, "status": "completed", "conclusion": "success"}
        state_idx, _ = evaluate_checks([no_id_first, no_id_second], required=("rust-workspace-test",))
        self.assertEqual(state_idx, "FAILURE")

    def test_select_eligible_prs_enforces_review_evidence_by_default(self) -> None:
        all_green = {n: "success" for n in REQUIRED_CHECKS}
        pr_no_ev = CandidatePR(201, "no ev", "a" * 40, "2026-12-04T00:00:00Z", False, [], all_green, [])
        eligible, skipped = select_eligible_prs([pr_no_ev])
        self.assertEqual(eligible, [])
        self.assertEqual(skipped[0][0], 201)

    def test_create_github_release_is_idempotent_on_same_target_sha(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "a" * 40

        def fake_subproc(cmd, **kwargs):
            if cmd[:2] == ["gh", "api"] and "git/ref/tags/v2026.12.04" in cmd[2]:
                return mock.Mock(returncode=0, stdout=json.dumps({"object": {"type": "commit", "sha": target}}), stderr="")
            if cmd[:3] == ["gh", "release", "view"]:
                return mock.Mock(returncode=0, stdout="{}", stderr="")
            raise AssertionError(f"Unexpected subprocess call: {cmd}")

        with mock.patch("scripts.ci.release_train.subprocess.run", side_effect=fake_subproc):
            tag = gh.create_github_release("v2026.12.04", target, "notes")
        self.assertEqual(tag, "v2026.12.04")

    def test_create_github_release_creates_when_tag_exists_but_release_missing(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "a" * 40
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": target}})
            if args[:3] == ["gh", "release", "create"]:
                return "https://github.com/o/r/releases/tag/v2026.12.04"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False):
            tag = gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(tag, "v2026.12.04")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3], "v2026.12.04")
        self.assertNotIn("--target", creates[0])
        self.assertEqual(creates[0][creates[0].index("--title") + 1], "Daily Release v2026.12.04")
        self.assertEqual(creates[0][creates[0].index("--notes") + 1], "notes")

    def test_create_github_release_uses_suffixed_tag_when_target_tag_is_taken(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "b" * 40
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/v2026.12.04-r2" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": target}})
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": "a" * 40}})
            if args[:3] == ["gh", "release", "create"]:
                return "url"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False):
            tag = gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(tag, "v2026.12.04-r2")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3], "v2026.12.04-r2")
        self.assertEqual(creates[0][creates[0].index("--title") + 1], "Daily Release v2026.12.04-r2")

    def test_create_github_release_target_branch_carries_suffixed_tag_and_title(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "b" * 40
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                if args[2].endswith("/v2026.12.04"):
                    return json.dumps({"object": {"type": "commit", "sha": "a" * 40}})
                raise RuntimeError("gh: Not Found (HTTP 404)")
            if args[:3] == ["gh", "release", "create"]:
                return "url"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False):
            tag = gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(tag, "v2026.12.04-r2")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3], "v2026.12.04-r2")
        self.assertEqual(creates[0][creates[0].index("--target") + 1], target)
        self.assertEqual(creates[0][creates[0].index("--title") + 1], "Daily Release v2026.12.04-r2")
        self.assertEqual(creates[0][creates[0].index("--notes") + 1], "notes")

    def test_release_create_recovery_branch_never_retries(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "a" * 40
        creates = []

        def fake_run(args, **kwargs):
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": target}})
            if args[:3] == ["gh", "release", "create"]:
                creates.append(list(args))
                raise RuntimeError("unexpected EOF")
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False), \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(len(creates), 1)
        sleep_mock.assert_not_called()

    def test_create_github_release_advances_past_r9_to_r10(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "b" * 40
        taken = {"v2026.12.29", *(f"v2026.12.29-r{i}" for i in range(2, 10))}
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                tag_name = args[2].rsplit("/", 1)[-1]
                if tag_name in taken:
                    return json.dumps({"object": {"type": "commit", "sha": "a" * 40}})
                raise RuntimeError("gh: Not Found (HTTP 404)")
            if args[:3] == ["gh", "release", "create"]:
                return "url"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False):
            tag = gh.create_github_release("v2026.12.29", target, "notes")

        self.assertEqual(tag, "v2026.12.29-r10")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3], "v2026.12.29-r10")
        self.assertEqual(creates[0][creates[0].index("--target") + 1], target)

    def test_create_github_release_is_idempotent_at_r10(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "b" * 40
        older = {"v2026.12.29", *(f"v2026.12.29-r{i}" for i in range(2, 10))}
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                tag_name = args[2].rsplit("/", 1)[-1]
                if tag_name in older:
                    return json.dumps({"object": {"type": "commit", "sha": "a" * 40}})
                if tag_name == "v2026.12.29-r10":
                    return json.dumps({"object": {"type": "commit", "sha": target}})
                raise RuntimeError("gh: Not Found (HTTP 404)")
            if args[:3] == ["gh", "release", "create"]:
                return "url"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=True):
            tag = gh.create_github_release("v2026.12.29", target, "notes")

        self.assertEqual(tag, "v2026.12.29-r10")
        self.assertFalse(any(c[:3] == ["gh", "release", "create"] for c in calls))

    def test_create_github_release_fails_closed_when_suffixes_exhausted(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        gh._MAX_RELEASE_TAG_SUFFIX = 4
        creates = []

        def fake_run(args, **kwargs):
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": "a" * 40}})
            if args[:3] == ["gh", "release", "create"]:
                creates.append(list(args))
                return "url"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            with self.assertRaisesRegex(RuntimeError, "Exhausted release tag suffixes"):
                gh.create_github_release("v2026.12.29", "b" * 40, "notes")

        self.assertEqual(creates, [])

    def test_load_required_checks_prefers_origin_main_over_old_release_checkout(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from scripts.ci.release_train_selection import load_required_checks

        old_six = [
            "BMCP conformance suite (hard gate)",
            "GOV-DOC-001 structural checks",
            "Test reachability",
            "crate-layering",
            "rt-gates",
            "rust-workspace-test",
        ]
        new_three = [
            "BMCP conformance suite (hard gate)",
            "GOV-DOC-001 structural checks",
            "Test reachability",
        ]

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "target"
            repo.mkdir()
            git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)
            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            cfg = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)

            # Initial old commit (6 checks) -> branch release/old
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": old_six}]}), encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "old 6-check config")
            git("branch", "release/old")

            # Advance main to 3 checks and point refs/remotes/origin/main to it
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": new_three}]}), encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "new 3-check config")
            main_sha = git("rev-parse", "HEAD").stdout.strip()
            git("update-ref", "refs/remotes/origin/main", main_sha)

            # Checkout old release branch whose working tree has 6 checks
            git("checkout", "release/old")
            self.assertEqual(load_required_checks(repo), tuple(new_three))

    def test_load_required_checks_falls_back_to_working_tree_when_no_origin_main(self) -> None:
        import tempfile
        from pathlib import Path
        from scripts.ci.release_train_selection import load_required_checks

        custom = ["custom-gate-a", "custom-gate-b"]
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": custom}]}), encoding="utf-8")
            self.assertEqual(load_required_checks(root), tuple(custom))

    def test_load_required_checks_fails_closed_on_corrupt_origin_main_json(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from scripts.ci.release_train_selection import load_required_checks

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "corrupt"
            repo.mkdir()
            git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)
            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            cfg = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text("{not valid json", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "corrupt config")
            main_sha = git("rev-parse", "HEAD").stdout.strip()
            git("update-ref", "refs/remotes/origin/main", main_sha)

            with self.assertRaises(RuntimeError):
                load_required_checks(repo)

    def test_load_required_checks_fails_closed_when_origin_main_exists_and_git_show_fails(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from scripts.ci.release_train_selection import load_required_checks

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "missing_on_origin_main"
            repo.mkdir()
            git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)
            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            # Commit without main-required-contexts.json on origin/main
            (repo / "README.md").write_text("hello\n", encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "initial without config")
            main_sha = git("rev-parse", "HEAD").stdout.strip()
            git("update-ref", "refs/remotes/origin/main", main_sha)

            # Put a valid stale config only in the local working tree
            cfg = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["stale-local"]}]}), encoding="utf-8")

            with self.assertRaisesRegex(RuntimeError, "Failed to read origin/main:"):
                load_required_checks(repo)

    def test_load_required_checks_fails_closed_when_origin_main_git_show_times_out_or_oserror(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from unittest import mock
        from scripts.ci import release_train_common as rtc
        from scripts.ci.release_train_selection import load_required_checks

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "mocked_repo"
            cfg = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["stale-local"]}]}), encoding="utf-8")

            verify_ok = subprocess.CompletedProcess(["git"], 0, "abc123\n", "")
            # Case (b): TimeoutExpired on git show -> RuntimeError
            with mock.patch.object(
                rtc.subprocess,
                "run",
                side_effect=[verify_ok, subprocess.TimeoutExpired(cmd=["git", "show"], timeout=15)],
            ):
                with self.assertRaisesRegex(RuntimeError, "timed out"):
                    load_required_checks(repo)

            # Case (c): OSError on git show -> RuntimeError
            with mock.patch.object(
                rtc.subprocess,
                "run",
                side_effect=[verify_ok, OSError("git executable disappeared")],
            ):
                with self.assertRaisesRegex(RuntimeError, "git executable disappeared"):
                    load_required_checks(repo)

    def test_load_required_checks_falls_back_in_git_repo_without_origin_main(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from scripts.ci.release_train_selection import load_required_checks

        custom = ["local-only-gate"]
        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "no_origin_main"
            repo.mkdir()
            git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], check=True, capture_output=True, text=True)
            git("init", "-b", "main")
            git("config", "user.email", "test@example.com")
            git("config", "user.name", "Test")
            cfg = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": custom}]}), encoding="utf-8")
            git("add", ".")
            git("commit", "-m", "local only")

            self.assertEqual(load_required_checks(repo), tuple(custom))

    def test_load_required_checks_fails_closed_on_rev_parse_timeout_oserror_and_repo_errors(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from unittest import mock
        from scripts.ci import release_train_common as rtc
        from scripts.ci.release_train_selection import load_required_checks

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td) / "bad_git"
            cfg = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["stale-local"]}]}), encoding="utf-8")

            # rev-parse TimeoutExpired -> Fail-Closed RuntimeError
            with mock.patch.object(
                rtc.subprocess, "run", side_effect=subprocess.TimeoutExpired(cmd=["git", "rev-parse"], timeout=15)
            ):
                with self.assertRaisesRegex(RuntimeError, "git rev-parse timed out"):
                    load_required_checks(repo)

            # rev-parse OSError -> Fail-Closed RuntimeError
            with mock.patch.object(rtc.subprocess, "run", side_effect=OSError("git binary missing")):
                with self.assertRaisesRegex(RuntimeError, "git binary missing"):
                    load_required_checks(repo)

            # rev-parse rc=128 dubious ownership -> Fail-Closed RuntimeError
            dubious = subprocess.CompletedProcess(
                ["git"], 128, "", "fatal: detected dubious ownership in repository at '/repo'\n"
            )
            with mock.patch.object(rtc.subprocess, "run", return_value=dubious):
                with self.assertRaisesRegex(RuntimeError, "dubious ownership"):
                    load_required_checks(repo)

            # rev-parse rc=128 corrupt repo metadata -> Fail-Closed RuntimeError
            corrupt = subprocess.CompletedProcess(
                ["git"], 128, "", "fatal: bad object refs/remotes/origin/main\n"
            )
            with mock.patch.object(rtc.subprocess, "run", return_value=corrupt):
                with self.assertRaisesRegex(RuntimeError, "bad object"):
                    load_required_checks(repo)

    def test_load_required_checks_fails_closed_on_dangling_gitdir_pointer_or_broken_symlink(self) -> None:
        import subprocess
        import tempfile
        from pathlib import Path
        from unittest import mock
        from scripts.ci import release_train_common as rtc
        from scripts.ci.release_train_selection import load_required_checks

        with tempfile.TemporaryDirectory() as td:
            # Dangling worktree .git pointer file -> git rev-parse returns rc=128
            repo = Path(td) / "dangling_wt"
            cfg = repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["stale-local"]}]}), encoding="utf-8")
            (repo / ".git").write_text("gitdir: /nonexistent/worktree/gitdir\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Failed to verify origin/main"):
                load_required_checks(repo)

            # Deterministic cross-git-version check: rc=128 "not a git repository" when .git exists -> must fail closed
            not_git = subprocess.CompletedProcess(["git"], 128, "", "fatal: not a git repository\n")
            with mock.patch.object(rtc.subprocess, "run", return_value=not_git):
                with self.assertRaisesRegex(RuntimeError, "not a git repository"):
                    load_required_checks(repo)

            # Broken .git symlink -> os.path.lexists is True -> must also fail closed
            sym_repo = Path(td) / "broken_symlink_wt"
            sym_cfg = sym_repo / "scripts" / "ci" / "config" / "main-required-contexts.json"
            sym_cfg.parent.mkdir(parents=True)
            sym_cfg.write_text(json.dumps({"inventories": [{"effective_until": None, "contexts": ["stale-local"]}]}), encoding="utf-8")
            (sym_repo / ".git").symlink_to("/nonexistent/symlink/gitdir")
            with self.assertRaisesRegex(RuntimeError, "Failed to verify origin/main"):
                load_required_checks(sym_repo)


if __name__ == "__main__":
    unittest.main()

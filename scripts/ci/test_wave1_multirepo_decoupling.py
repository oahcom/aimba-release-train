"""Unit tests for Wave 1 Track 2 multi-repo daily_batch_ff decoupling."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts.ci import (
    _release_train_turbo_helpers as turbo_helpers,
    chatgpt_eval_dispatch as dispatch,
    owner_scope_roster as roster,
    release_train_preflight as preflight,
    release_train_selection as sel,
    release_train_turbo as turbo,
    repo_profile as rp,
)


class Wave1MultiRepoDecouplingTests(unittest.TestCase):
    def test_load_required_checks_uses_inline_profile_without_aimba_fallback(self) -> None:
        prof = rp.get_repo_profile("oahcom/aimba-release-train")
        self.assertEqual(sel.load_required_checks(profile=prof), ("pytest",))

    def test_load_required_checks_fails_closed_for_non_aimba_without_profile(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "Repo profile required"):
            sel.load_required_checks(repo="oahcom/chatgpt-session-ops")

    def test_load_required_checks_fails_closed_when_profile_file_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            prof = SimpleNamespace(
                repo="oahcom/example-repo",
                required_ci=SimpleNamespace(
                    source="repo_origin_main_file",
                    file_path="ci/custom-required.json",
                    checks=(),
                ),
            )
            with self.assertRaisesRegex(RuntimeError, "no fallback to AIMBA defaults"):
                sel.load_required_checks(Path(td), profile=prof)

    def test_load_required_checks_reads_custom_profile_rel_path(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "ci" / "custom-required.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(
                json.dumps({"inventories": [{"contexts": ["unit-tests"], "effective_until": None}]}),
                encoding="utf-8",
            )
            prof = SimpleNamespace(
                repo="oahcom/example-repo",
                required_ci=SimpleNamespace(
                    source="repo_origin_main_file",
                    file_path="ci/custom-required.json",
                    checks=(),
                ),
            )
            self.assertEqual(sel.load_required_checks(root, profile=prof), ("unit-tests",))

    def test_run_startup_preflight_skips_aimba_digest_for_non_aimba_baseline_mode(self) -> None:
        verify_mock = mock.Mock(return_value=4)
        report = preflight.run_startup_preflight(
            {},
            dry_run=False,
            chatgpt_eval_cmd="echo ok",
            verify_baseline_fn=verify_mock,
            baseline_mode="repo_baseline",
        )
        self.assertFalse(report.baseline_checked)
        verify_mock.assert_not_called()

    def test_verify_baseline_digest_skips_when_env_mode_not_aimba_digest(self) -> None:
        self.assertEqual(
            dispatch._verify_baseline_digest(
                {"AIMBA_BASELINE_MODE": "repo_baseline", "AIMBA_BASELINE_DIGEST_PATH": "/nonexistent/digest.md"}
            ),
            0,
        )

    def test_turbo_supervisor_skips_digest_wait_for_non_aimba_baseline_mode(self) -> None:
        digest_wait = mock.Mock()
        sup = turbo.TurboSupervisor(
            repo="oahcom/chatgpt-session-ops",
            release_train_cmd=["true"],
            baseline_mode="repo_baseline",
            digest_wait_fn=digest_wait,
        )
        outcome = turbo.CycleOutcome(
            exit_code=0,
            summary={"main_before": "a" * 40, "main_after": "b" * 40},
            retry_class="ok",
            retry_after_seconds=0,
            blocker_kind="",
        )
        ident = turbo.WorkIdentity("2026-12-19", "a" * 40, "release/2026-12-19", "a" * 40, ())
        action, _delay = sup._decide_post_cycle(outcome, ident, False)
        self.assertEqual(action, "progress_immediate")
        digest_wait.assert_not_called()

    def test_ensure_managed_target_repo_isolates_non_aimba_repos_by_slug(self) -> None:
        seen_dests: list[str] = []

        def fake_run(cmd, **_kw):
            if cmd[:2] == ["git", "clone"]:
                seen_dests.append(cmd[-1])
                Path(cmd[-1], ".git").mkdir(parents=True, exist_ok=True)
            return SimpleNamespace(returncode=0, stdout="false\n", stderr="")

        with tempfile.TemporaryDirectory() as td:
            env = {"AIMBA_STATE_DIR": td}
            with mock.patch("scripts.ci.release_train_git_utils.managed_repo_lock") as lock_mock:
                lock_mock.return_value.__enter__ = lambda _s: None
                lock_mock.return_value.__exit__ = lambda *_a: False
                p_aimba = turbo_helpers.ensure_managed_target_repo(
                    "oahcom/AiMemoryBrainArchitecture", env=env, run_fn=fake_run
                )
                p_cso = turbo_helpers.ensure_managed_target_repo(
                    "oahcom/chatgpt-session-ops", env=env, run_fn=fake_run
                )
        self.assertEqual(p_aimba.name, "aimba-sync-repo")
        self.assertEqual(p_cso.name, "sync-repo-oahcom__chatgpt-session-ops")
        self.assertNotEqual(p_aimba, p_cso)
        self.assertEqual(len(seen_dests), 2)

    def test_resolve_repo_owners_config_path_fails_closed_for_non_aimba(self) -> None:
        with self.assertRaisesRegex(FileNotFoundError, "Refusing silent fallback"):
            roster.resolve_repo_owners_config_path("oahcom/chatgpt-session-ops")
        self.assertEqual(
            roster.resolve_repo_owners_config_path("oahcom/AiMemoryBrainArchitecture"),
            roster.DEFAULT_CONFIG_PATH,
        )

    def test_is_forbidden_auto_merge_repo_preserves_vm43_ops_guard(self) -> None:
        self.assertTrue(rp.is_forbidden_auto_merge_repo("oahcom/vm43-ops"))
        self.assertTrue(rp.is_forbidden_auto_merge_repo("OAHCOM/VM43-OPS"))
        self.assertFalse(rp.is_forbidden_auto_merge_repo("oahcom/chatgpt-session-ops"))

    def test_pr_preflight_cli_main_fails_closed_for_non_aimba_without_config(self) -> None:
        from scripts.ci import pr_preflight_cli

        base_sha = "a" * 40
        head_sha = "b" * 40
        repo_root = Path(__file__).resolve().parents[2]
        with tempfile.TemporaryDirectory() as td:
            for root_dir in (td, str(repo_root)):
                with self.assertRaisesRegex(FileNotFoundError, "has no owners_config_path configured"):
                    pr_preflight_cli.main([
                        "--repo", "oahcom/chatgpt-session-ops",
                        "--repo-root", root_dir,
                        "--pr", "1",
                        "--base", base_sha,
                        "--head", head_sha,
                        "--changed-file", "README.md",
                        "--layer", "1",
                    ])

        with mock.patch.object(
            pr_preflight_cli,
            "check_reusable_owner_receipts",
            return_value={},
        ):
            rc = pr_preflight_cli.main([
                "--repo", "oahcom/AiMemoryBrainArchitecture",
                "--repo-root", str(repo_root),
                "--pr", "1",
                "--base", base_sha,
                "--head", head_sha,
                "--changed-file", "README.md",
                "--layer", "1",
            ])
        self.assertEqual(rc, 0)

    def test_validate_baseline_mode_fails_closed_on_invalid_values(self) -> None:
        self.assertIsNone(rp.validate_baseline_mode(None))
        self.assertIsNone(rp.validate_baseline_mode(""))
        self.assertIsNone(rp.validate_baseline_mode("   "))
        self.assertEqual(rp.validate_baseline_mode("repo_baseline"), "repo_baseline")
        self.assertEqual(rp.validate_baseline_mode("aimba_digest"), "aimba_digest")
        for bad in ("aimba_digets", "invalid", 123):
            with self.assertRaises(ValueError):
                rp.validate_baseline_mode(bad)

    def test_chatgpt_eval_dispatch_fails_closed_on_invalid_baseline_mode(self) -> None:
        self.assertEqual(
            dispatch._verify_baseline_digest({"AIMBA_BASELINE_MODE": "aimba_digets"}),
            6,
        )

    def test_run_startup_preflight_fails_closed_on_invalid_baseline_mode(self) -> None:
        with self.assertRaisesRegex(ValueError, "Invalid baseline_mode"):
            preflight.run_startup_preflight(
                {},
                dry_run=False,
                chatgpt_eval_cmd="echo ok",
                verify_baseline_fn=mock.Mock(return_value=0),
                baseline_mode="aimba_digets",
            )

    def test_turbo_supervisor_baseline_mode_fail_closed_and_no_non_aimba_leak(self) -> None:
        with self.assertRaisesRegex(ValueError, "Invalid baseline_mode"):
            turbo.TurboSupervisor(
                repo="oahcom/chatgpt-session-ops",
                release_train_cmd=["true"],
                baseline_mode="aimba_digets",
            )

        with mock.patch("scripts.ci.release_train_locking.resolve_optional_repo_profile", return_value=None):
            sup_other = turbo.TurboSupervisor(
                repo="oahcom/unknown-other-repo",
                release_train_cmd=["true"],
            )
            self.assertIsNone(sup_other.baseline_mode)

            sup_aimba = turbo.TurboSupervisor(
                repo="oahcom/AiMemoryBrainArchitecture",
                release_train_cmd=["true"],
            )
            self.assertEqual(sup_aimba.baseline_mode, "aimba_digest")

        sup_other.baseline_mode = "invalid"
        outcome = turbo.CycleOutcome(
            exit_code=0,
            summary={"main_before": "a" * 40, "main_after": "b" * 40},
            retry_class="ok",
            retry_after_seconds=0,
            blocker_kind="",
        )
        ident = turbo.WorkIdentity("2026-12-19", "a" * 40, "release/2026-12-19", "a" * 40, ())
        with self.assertRaisesRegex(ValueError, "Invalid baseline_mode"):
            sup_other._decide_post_cycle(outcome, ident, False)

    def test_stage_preflight_forwards_null_baseline_mode_for_aimba_release_train(self) -> None:
        from datetime import date, datetime
        from scripts.ci import release_train_stages as stg

        captured: dict = {}

        def fake_preflight(env, **kwargs):
            captured["env"] = dict(env)
            captured["kwargs"] = dict(kwargs)

        rt = SimpleNamespace(
            GitHubCLI=lambda repo, dry_run=False: SimpleNamespace(repo=repo, dry_run=dry_run),
            make_sqlite_session_verifier=lambda *_a, **_kw: None,
            _verify_baseline_digest=lambda *_a, **_kw: 4,
            _resolve_baseline_digest_path=lambda *_a, **_kw: Path("/nonexistent/digest.md"),
            run_startup_preflight=fake_preflight,
            resolve_target_release_branch=lambda *_a, **_kw: SimpleNamespace(
                target_date=date(2026, 12, 19),
                today_branch="release/2026-12-19",
                next_branch="release/2026-12-20",
                today_branch_exists=False,
                selection_status="no_today_branch",
            ),
            datetime=datetime,
            CST=None,
            daily_release_branches=lambda *_a, **_kw: ("release/2026-12-19", "release/2026-12-20"),
            daily_release_tag=lambda *_a, **_kw: "v2026.12.19",
            load_required_checks=lambda *_a, **_kw: ("pytest",),
            select_eligible_prs=lambda *_a, **_kw: ([], []),
            _tx_checkpoint_path=lambda lp: Path(lp).with_suffix(".tx"),
            _may_unlock_unpromoted_release=lambda *_a, **_kw: False,
        )
        with tempfile.TemporaryDirectory() as td:
            db_path = Path(td) / "sessions.db"
            db_path.write_bytes(b"")
            cfg = SimpleNamespace(
                repo="oahcom/aimba-release-train",
                dry_run=False,
                session_db=db_path,
                require_review_evidence=False,
                strict_release_mode=False,
                chatgpt_eval_cmd="echo ok",
                approval_issue=None,
                lock_path=Path(td) / "test-art.lock",
            )
            train_status = SimpleNamespace(mark_running=lambda **_kw: None)
            release_guard = SimpleNamespace(callback=lambda *_a, **_kw: None)
            with mock.patch.dict("os.environ", {"AIMBA_BASELINE_MODE": "aimba_digest"}, clear=False):
                stg.stage_preflight_and_branch(
                    cfg,
                    release_date=date(2026, 12, 19),
                    train_status=train_status,
                    release_guard=release_guard,
                    rt=rt,
                )
        self.assertIn("baseline_mode", captured["kwargs"])
        self.assertIsNone(captured["kwargs"]["baseline_mode"])
        self.assertNotIn("AIMBA_BASELINE_MODE", captured["env"])

    def test_resolve_repo_owners_config_path_control_plane_fallback_aimba_only(self) -> None:
        aimba_prof = rp.get_repo_profile("oahcom/AiMemoryBrainArchitecture")
        with tempfile.TemporaryDirectory() as td:
            target_checkout = Path(td)
            resolved = roster.resolve_repo_owners_config_path(
                "oahcom/AiMemoryBrainArchitecture",
                profile=aimba_prof,
                repo_root=target_checkout,
            )
            self.assertEqual(resolved, roster.DEFAULT_CONFIG_PATH)

            local_cfg = target_checkout / "scripts" / "ci" / "config" / "release-owners.json"
            local_cfg.parent.mkdir(parents=True, exist_ok=True)
            local_cfg.write_text("{}", encoding="utf-8")
            self.assertEqual(
                roster.resolve_repo_owners_config_path(
                    "oahcom/AiMemoryBrainArchitecture",
                    profile=aimba_prof,
                    repo_root=target_checkout,
                ),
                local_cfg,
            )

        with tempfile.TemporaryDirectory() as td_other:
            non_aimba_prof = SimpleNamespace(
                repo="oahcom/other-repo",
                review_gate=SimpleNamespace(owners_config_path="scripts/ci/config/release-owners.json"),
            )
            with self.assertRaisesRegex(FileNotFoundError, "Missing isolated release-owners config"):
                roster.resolve_repo_owners_config_path(
                    "oahcom/other-repo",
                    profile=non_aimba_prof,
                    repo_root=Path(td_other),
                )

    def test_resolve_repo_owners_config_path_rejects_traversal_and_symlink_escape(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "target"
            root.mkdir()
            outside = Path(td) / "outside-owners.json"
            outside.write_text("{}", encoding="utf-8")

            traversal_prof = SimpleNamespace(
                repo="oahcom/AiMemoryBrainArchitecture",
                review_gate=SimpleNamespace(owners_config_path="../scripts/ci/config/release-owners.json"),
            )
            with self.assertRaisesRegex(ValueError, "Path traversal"):
                roster.resolve_repo_owners_config_path(
                    "oahcom/AiMemoryBrainArchitecture",
                    profile=traversal_prof,
                    repo_root=root,
                )

            link_path = root / "scripts" / "ci" / "config" / "release-owners.json"
            link_path.parent.mkdir(parents=True, exist_ok=True)
            link_path.symlink_to(outside)
            symlink_prof = SimpleNamespace(
                repo="oahcom/other-repo",
                review_gate=SimpleNamespace(owners_config_path="scripts/ci/config/release-owners.json"),
            )
            with self.assertRaisesRegex(ValueError, "escapes root"):
                roster.resolve_repo_owners_config_path(
                    "oahcom/other-repo",
                    profile=symlink_prof,
                    repo_root=root,
                )


if __name__ == "__main__":
    unittest.main()

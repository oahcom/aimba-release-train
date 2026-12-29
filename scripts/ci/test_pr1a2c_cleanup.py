"""PR 1A-2c tests: PR #522 R4 non-blocking follow-ups, multi-repo default_branch turbo wiring, and phase2 cancellable git."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CI_DIR = _REPO_ROOT / "scripts" / "ci"
for _p in (str(_REPO_ROOT), str(_CI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _governance_path_guard as gpg
import _release_train_locking_helpers as lh
import _release_train_turbo_helpers as th
import _release_train_turbo_lifecycle as tl
import release_train_phase2 as p2
from release_train_signal_guard import ShutdownSignalGuard


def _write_develop_profile(pdir: Path, state_root: Path, repo: str = "oahcom/dev-repo") -> None:
    slug = repo.replace("/", "__")
    sr = state_root / slug
    sr.mkdir(parents=True, exist_ok=True)
    doc = {
        "schema_version": 1,
        "repo": repo,
        "enabled": True,
        "default_branch": "develop",
        "merge_strategy": {
            "mode": "single_pr_squash",
            "target_branch_pattern": "^develop$",
            "max_diff_bytes": 65536,
            "max_commits_per_batch": 1,
            "require_linked_issue": False,
        },
        "review_gate": {
            "provider": "gemini_receipts",
            "owners_config_path": None,
            "eval_provider": None,
            "require_review_evidence": True,
            "clean_review_rounds": 1,
            "reviews_per_round": 1,
            "gemini_hmac_key_path": "/etc/aimba/gemini-receipt-hmac.key",
            "baseline_mode": "repo_baseline",
            "trusted_logins": ["oahcom"],
        },
        "required_ci": {
            "source": "inline_checks",
            "file_path": None,
            "checks": [{"context": "ci", "app_id": 15368}],
        },
        "branch_protection": {
            "lock_main": True,
            "watchdog_enabled": True,
            "strict_status_checks": False,
            "enforce_admins": True,
            "allow_force_pushes": False,
            "allow_deletions": False,
            "required_linear_history": False,
            "required_conversation_resolution": False,
            "reconcile_daily_release_branches": False,
        },
        "post_merge_deploy": {
            "deploy_service": None,
            "circuit_breaker_path": None,
            "deploy_unit_globs": [],
            "lockfile_globs": [],
        },
        "state_isolation": {
            "lock_file": str(sr / "train.lock"),
            "status_file": str(sr / "status.json"),
            "attempt_state_file": str(sr / "attempts.json"),
        },
        "hotfix_priority": {"enabled": False, "label": "priority:p0-hotfix", "trusted_only": True},
    }
    (pdir / f"{slug}.json").write_text(json.dumps(doc), encoding="utf-8")


class TestPr1a2cCleanup(unittest.TestCase):
    def test_multi_repo_cli_honors_env_profiles_dir_when_flag_omitted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            _write_develop_profile(pdir, root / "state")
            seen: list[str] = []

            def _locks(repo: str, *, lock_file: str) -> dict[str, Any]:
                seen.append(f"{repo}:{os.environ.get('AIMBA_REPO_PROFILES_DIR')}")
                return {"status": "reconciled", "lock_file": lock_file}

            with mock.patch.dict(os.environ, {"AIMBA_REPO_PROFILES_DIR": str(pdir)}):
                rc = lh.maybe_run_multi_repo_cli(["--ensure-locks-all"], ensure_locks_fn=_locks)
            self.assertEqual(rc, 0)
            self.assertEqual(seen, [f"oahcom/dev-repo:{pdir}"])

    def test_ensure_locks_all_passes_profile_without_mutating_process_environ(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            _write_develop_profile(pdir, root / "state")
            captured: list[tuple[str, Any, Any, str | None]] = []

            def _locks_aware(repo: str, *, lock_file: str, profile: Any = None, profiles_dir: Any = None) -> dict[str, Any]:
                captured.append((repo, profile, profiles_dir, os.environ.get("AIMBA_REPO_PROFILES_DIR")))
                return {"status": "reconciled", "lock_file": lock_file}

            sentinel = "/sentinel/untouched/profiles"
            with mock.patch.dict(os.environ, {"AIMBA_REPO_PROFILES_DIR": sentinel}):
                out = lh.ensure_locks_all(profiles_dir=pdir, ensure_locks_fn=_locks_aware)
                self.assertEqual(os.environ.get("AIMBA_REPO_PROFILES_DIR"), sentinel)
            self.assertEqual(out["status"], "ok")
            self.assertEqual(len(captured), 1)
            self.assertEqual(captured[0][0], "oahcom/dev-repo")
            self.assertEqual(getattr(captured[0][1], "default_branch", None), "develop")
            self.assertEqual(Path(captured[0][2]), pdir)
            self.assertEqual(captured[0][3], sentinel)

    def test_governance_run_git_bytes_uses_binary_mode_preserving_crlf_and_non_utf8(self) -> None:
        from release_train_signal_guard import run_cancellable_subprocess
        with ShutdownSignalGuard(install_handlers=False) as guard:
            # Real subprocess verification: zero mock!
            proc = run_cancellable_subprocess(
                [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'a\\r\\nb\\xff')"],
                timeout=5.0, guard=guard, text=False,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout, b"a\r\nb\xff")
            with mock.patch("scripts.ci.release_train_signal_guard.run_cancellable_subprocess") as mock_rcs:
                mock_rcs.return_value = mock.Mock(returncode=0, stdout=b"a\r\nb\xff", stderr=b"")
                raw = gpg._run_git_bytes(["status"], cwd=Path(tempfile.gettempdir()), timeout=5.0)
                self.assertIs(mock_rcs.call_args.kwargs.get("text"), False)
                self.assertEqual(raw, b"a\r\nb\xff")

    def test_turbo_helpers_and_lifecycle_honor_non_main_default_branch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pdir = root / "profiles"
            pdir.mkdir()
            _write_develop_profile(pdir, root / "state", repo="oahcom/dev-repo")
            seen_default_branches: list[str] = []
            seen_refs: list[str] = []

            def _fake_sel(gh: Any, *, release_date: Any = None, now: Any = None, default_branch: str = "main") -> Any:
                seen_default_branches.append(default_branch)
                return mock.Mock(today_branch="release/2026-12-28", today_branch_exists=False)

            def _fake_gh(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
                seen_refs.append(cmd[2])
                return subprocess.CompletedProcess(cmd, 0, stdout=("a" * 40) + "\n", stderr="")

            with mock.patch.dict(os.environ, {"AIMBA_REPO_PROFILES_DIR": str(pdir)}):
                with mock.patch("scripts.ci.release_train_phase2.resolve_target_release_branch", side_effect=_fake_sel):
                    br = th.resolve_active_release_branch_for_cst_date(
                        "oahcom/dev-repo", "2026-12-28", gh_cli_factory=lambda *a, **kw: mock.Mock(),
                    )
                self.assertEqual(br, "release/2026-12-28")
                with mock.patch.object(tl, "resolve_target_release_branch", side_effect=_fake_sel):
                    wid = tl.fetch_work_identity(
                        "oahcom/dev-repo", "2026-12-28", gh_pr_list_limit=10,
                        run_gh_fn=_fake_gh, build_gh_cli_fn=lambda: mock.Mock(),
                    )
                self.assertEqual(wid.main_sha, "a" * 40)
            self.assertEqual(seen_refs, ["repos/oahcom/dev-repo/git/ref/heads/develop"])
            self.assertEqual(seen_default_branches, ["develop", "develop"])

    def test_phase2_git_uses_safe_flags_and_cancellable_runner_under_guard(self) -> None:
        with ShutdownSignalGuard(install_handlers=False) as guard:
            with mock.patch("release_train_signal_guard.run_cancellable_subprocess") as mock_rcs:
                mock_rcs.return_value = subprocess.CompletedProcess(["git"], 0, stdout="HEAD\n", stderr="")
                p2._run_phase2_git(["rev-parse", "HEAD"], cwd=str(_REPO_ROOT), timeout=5.0)
                argv = mock_rcs.call_args.args[0]
                self.assertIn("gc.auto=0", argv)
                self.assertIs(mock_rcs.call_args.kwargs.get("guard"), guard)


if __name__ == "__main__":
    unittest.main()

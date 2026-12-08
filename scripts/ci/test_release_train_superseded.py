"""End-to-end real-git and production call-chain tests for fail-closed superseded detection."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci.release_train_integration import diagnose_superseded_integrations
from scripts.ci.release_train_selection import audit_and_replay_integration_branch


def _git(cwd: str | Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout.strip()


class RealGitSupersededVerificationTests(unittest.TestCase):
    """Real git-object tests for verify_pr_superseded_in_git and production call-chain wiring."""

    def _init_repo(self, td: str) -> str:
        _git(td, "init", "-b", "main")
        _git(td, "config", "user.name", "Test")
        _git(td, "config", "user.email", "test@example.com")
        (Path(td) / "INDEX.md").write_text("line1\nline2\nline3\nline4\nline5\n", encoding="utf-8")
        _git(td, "add", "INDEX.md")
        _git(td, "commit", "-m", "init")
        return _git(td, "rev-parse", "HEAD")

    def test_different_edit_to_same_file_is_not_superseded(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = self._init_repo(td)
            _git(td, "checkout", "-b", "release/2026-12-08")
            (Path(td) / "INDEX.md").write_text("LINE1_INT\nline2\nline3\nline4\nline5\n", encoding="utf-8")
            _git(td, "commit", "-am", "integrated (#100)")
            int_sha = _git(td, "rev-parse", "HEAD")

            _git(td, "checkout", "-b", "pr/101", base)
            (Path(td) / "INDEX.md").write_text("line1\nline2\nline3\nline4\nLINE5_PR\n", encoding="utf-8")
            _git(td, "commit", "-am", "open pr (#101)")
            pr_sha = _git(td, "rev-parse", "HEAD")

            report = diagnose_superseded_integrations(
                [{"number": 101, "issue_numbers": [50], "changed_files": ["INDEX.md"], "headRefOid": pr_sha}],
                [{"sha": int_sha, "pr_number": 100, "issue_numbers": [50], "changed_files": ["INDEX.md"]}],
                repo_dir=td,
                target_ref="release/2026-12-08",
            )
            self.assertEqual(report["matches"], [])
            self.assertEqual(len(report["overlap_candidates"]), 1)
            self.assertIn("not subsumed", report["overlap_candidates"][0]["verification_reason"])

    def test_squashed_identical_change_is_superseded_via_merge_tree(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = self._init_repo(td)
            _git(td, "checkout", "-b", "release/2026-12-08")
            (Path(td) / "INDEX.md").write_text("LINE1_SAME\nline2\nline3\nline4\nline5\n", encoding="utf-8")
            _git(td, "commit", "-am", "integrated (#200)")
            int_sha = _git(td, "rev-parse", "HEAD")

            _git(td, "checkout", "-b", "pr/201", base)
            (Path(td) / "INDEX.md").write_text("LINE1_SAME\nline2\nline3\nline4\nline5\n", encoding="utf-8")
            _git(td, "commit", "-am", "open pr (#201)")
            pr_sha = _git(td, "rev-parse", "HEAD")

            report = diagnose_superseded_integrations(
                [{"number": 201, "issue_numbers": [60], "changed_files": ["INDEX.md"], "headRefOid": pr_sha}],
                [{"sha": int_sha, "pr_number": 200, "issue_numbers": [60], "changed_files": ["INDEX.md"]}],
                repo_dir=td,
                target_ref="release/2026-12-08",
            )
            self.assertEqual(len(report["matches"]), 1)
            self.assertEqual(report["matches"][0]["pr_number"], 201)
            self.assertEqual(report["matches"][0]["verified_via"], "zero_net_diff_merge_tree")
            self.assertEqual(report["overlap_candidates"], [])

    def test_production_call_chain_wires_repo_dir_and_target_ref_end_to_end(self) -> None:
        """Exercise audit_and_replay_integration_branch -> _emit_integration_diagnostics -> diagnose_superseded_integrations."""
        today = "release/2026-12-08"
        staging = "release-staging/2026-12-08"
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bare = root / "origin.git"
            seed = root / "seed"
            work = root / "work"
            seed.mkdir()
            _git(root, "init", "--bare", str(bare))
            base = self._init_repo(str(seed))
            _git(seed, "remote", "add", "origin", str(bare))
            _git(seed, "push", "origin", "main")

            # Integrated PR #300 on release/2026-12-08 edits line1
            _git(seed, "checkout", "-b", today)
            (seed / "INDEX.md").write_text("LINE1_INT\nline2\nline3\nline4\nline5\n", encoding="utf-8")
            _git(seed, "commit", "-am", "feat: integrated (#300)")
            int_sha = _git(seed, "rev-parse", "HEAD")
            _git(seed, "push", "origin", today)

            # Open PR #301 has identical net change (genuinely superseded)
            _git(seed, "checkout", "-b", "pr/301", base)
            (seed / "INDEX.md").write_text("LINE1_INT\nline2\nline3\nline4\nline5\n", encoding="utf-8")
            _git(seed, "commit", "-am", "feat: dup (#301)")
            superseded_sha = _git(seed, "rev-parse", "HEAD")
            _git(seed, "push", "origin", f"{superseded_sha}:refs/heads/pr-301")

            # Open PR #302 edits line5 of same file (overlap, NOT superseded)
            _git(seed, "checkout", "-b", "pr/302", base)
            (seed / "INDEX.md").write_text("line1\nline2\nline3\nline4\nLINE5_PR\n", encoding="utf-8")
            _git(seed, "commit", "-am", "feat: other (#302)")
            active_sha = _git(seed, "rev-parse", "HEAD")
            _git(seed, "push", "origin", f"{active_sha}:refs/heads/pr-302")

            _git(root, "clone", "--no-tags", "--single-branch", "--branch", "main", str(bare), str(work))
            _git(work, "config", "user.name", "Test")
            _git(work, "config", "user.email", "test@example.com")

            captured_reports: dict[str, dict] = {}
            real_emit = rt._emit_integration_diagnostics

            def spy_emit(*args, **kwargs):
                res = real_emit(*args, **kwargs)
                captured_reports.update(res)
                return res

            gh = mock.Mock()
            gh._run.side_effect = lambda args, cwd=None: _git(cwd or work, *args[1:])
            gh._git_remote.side_effect = lambda subargs, cwd=None: _git(cwd or work, *subargs)
            gh.list_open_prs_for_diagnostics.return_value = [
                {"number": 301, "headRefOid": superseded_sha, "baseRefName": today, "closingIssuesReferences": [{"number": 900}], "files": [{"path": "INDEX.md"}]},
                {"number": 302, "headRefOid": active_sha, "baseRefName": today, "closingIssuesReferences": [{"number": 900}], "files": [{"path": "INDEX.md"}]},
            ]
            gh.get_check_runs.return_value = []

            verified_item = {
                "commit": {"sha": int_sha, "subject": "feat: integrated (#300)"},
                "pr_number": 300,
                "pr_meta": {
                    "number": 300, "title": "integrated", "headRefOid": int_sha,
                    "createdAt": "2026-12-08T00:00:00Z", "labels": [], "statusCheckRollup": [],
                    "comments": [], "closingIssuesReferences": [{"number": 900}], "files": [{"path": "INDEX.md"}],
                },
            }
            audit_and_replay_integration_branch(
                gh, "oahcom/test", str(work), base, today, staging, ("ci",),
                timeout_per_pr=60, integration_sess_verifier=None, ejected=[],
                push_staging_fn=lambda: None,
                fetch_release_branch_fn=rt.fetch_release_branch,
                audit_integrated_commits_fn=lambda commits, _meta, _ver, **_kw: ([verified_item], []),
                emit_diagnostics_fn=spy_emit,
                initialize_staging_branch_fn=lambda *_a, **_kw: (int_sha, [], []),
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: 300,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
            )

            sup = captured_reports["superseded_integrations"]
            self.assertEqual(sup["status"], "complete")
            self.assertEqual([m["pr_number"] for m in sup["matches"]], [301])
            self.assertEqual(sup["matches"][0]["verified_via"], "zero_net_diff_merge_tree")
            self.assertEqual([c["pr_number"] for c in sup["overlap_candidates"]], [302])
            self.assertIn("not subsumed", sup["overlap_candidates"][0]["verification_reason"])

    def test_list_open_prs_for_diagnostics_requests_head_ref_oid(self) -> None:
        gh = rt.GitHubCLI("oahcom/test")
        with mock.patch.object(gh, "_run", return_value=json.dumps([])) as run_mock:
            gh.list_open_prs_for_diagnostics()
        cmd = run_mock.call_args.args[0]
        fields = cmd[cmd.index("--json") + 1].split(",")
        self.assertIn("headRefOid", fields)


if __name__ == "__main__":
    unittest.main()

"""Real-git regressions for the F4 follow-up findings on 56b169b."""
from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import release_train_integration as rti
from scripts.ci._release_train_attested_replay import truncate_prepared_batch
from scripts.ci._release_train_conflict_reconciliation import _item_commit_sha
from scripts.ci.release_train_git_utils import _replay_commit_into, replay_verified_commits
from scripts.ci.release_train_integration import audit_integrated_commits
from scripts.ci.release_train_selection_replay import _initialize_and_top_up_staging_branch


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, check=False,
    )


def _ok(cwd: Path, *args: str) -> str:
    proc = _git(cwd, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _commit(cwd: Path, files: dict[str, str], message: str) -> str:
    for rel, content in files.items():
        path = cwd / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _ok(cwd, "add", "-A")
    _ok(cwd, "-c", "user.name=test", "-c", "user.email=test@local", "commit", "-m", message)
    return _ok(cwd, "rev-parse", "HEAD")


def _init(cwd: Path) -> None:
    _ok(cwd, "init", "-b", "main")
    _ok(cwd, "config", "user.name", "test")
    _ok(cwd, "config", "user.email", "test@local")


def _superseding_item(sha: str, pr_number: int, supersedes: list[str]) -> dict:
    return {
        "commit": {"sha": sha},
        "pr_number": pr_number,
        "pr_meta": {"number": pr_number, "headRefOid": sha},
        "review_evidence": {
            "verified_head_sha": sha,
            "verified_via": "ci_gate",
            "supersedes_commits": list(supersedes),
        },
    }


def _attestation_block(shas: list[str]) -> str:
    payload = {"version": 1, "attested_commits": shas, "reason": "audited"}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


class F4FollowupTests(unittest.TestCase):



    def test_convergence_isolation_reset_clears_supersedes_credit(self) -> None:
        """P1-NEW-3: isolation reset also discards stale supersedes credit."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init(repo)
            base = _commit(
                repo, {"f.txt": "base\n", "rel-p.txt": "rp-base\n", "rel-b.txt": "rb-base\n"}, "base",
            )
            _ok(repo, "checkout", "-b", "release", base)
            release_tip = _commit(
                repo, {"rel-p.txt": "rp-release\n", "rel-b.txt": "rb-release\n"}, "rel-only (#100)",
            )
            _ok(repo, "checkout", "-b", "pr-p", base)
            prior = _commit(
                repo, {"f.txt": "base\nP\n", "rel-p.txt": "rp-P\n"}, "feat: p (#110)",
            )
            _ok(repo, "checkout", "-b", "pr-a", base)
            victim = _commit(repo, {"f.txt": "base\nA\n", "aonly.txt": "a\n"}, "feat: a (#101)")
            _ok(repo, "checkout", "-b", "pr-b", base)
            superseder = _commit(
                repo, {"rel-b.txt": "rb-B\n", "b.txt": "b\n"}, "feat: b (#102)",
            )
            _ok(repo, "checkout", "main")
            hotfix = _commit(repo, {"hotfix.txt": "hotfix\n"}, "hotfix (#104)")
            _ok(repo, "checkout", "-b", "staging", hotfix)
            run_git = lambda args: _git(repo, *args)
            verified = [
                {"commit": {"sha": prior}, "pr_number": 110},
                {"commit": {"sha": victim}, "pr_number": 101},
                _superseding_item(superseder, 102, [victim]),
            ]
            replayed, ejected = replay_verified_commits(verified, run_git, convergence_ref=release_tip)
            self.assertEqual([item["pr_number"] for item in replayed], [101], f"ejected={ejected}")
            self.assertFalse(any(e.get("reason") == "supersedes_commit_not_replayed" for e in ejected))
            self.assertEqual((repo / "f.txt").read_text(encoding="utf-8"), "base\nA\n")
            self.assertTrue((repo / "aonly.txt").exists())
            self.assertEqual((repo / "rel-p.txt").read_text(encoding="utf-8"), "rp-base\n")
            self.assertEqual((repo / "rel-b.txt").read_text(encoding="utf-8"), "rb-base\n")
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")

    def test_cap_deferred_truncation_forces_partial_batch_without_bridge(self) -> None:
        """P1-NEW-4: truncation must clear the bridge cut and stale full-branch flag."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init(repo)
            c0 = _commit(repo, {"c0.txt": "c0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-17", c0)
            c1 = _commit(repo, {"c1.txt": "c1\n"}, "feat: c1 (#901)")
            c2 = _commit(repo, {"c2.txt": "c2\n"}, "feat: c2 (#902)")
            extra = _commit(repo, {"extra.txt": "extra\n"}, "feat: extra (#903)")
            _ok(repo, "checkout", "main")
            captured: list = []
            batch_state: dict = {"full_branch_fast_forward": True}

            def _wrap_init(staging_branch, main_sha, verified, run_git, **kwargs):
                captured.append(kwargs.get("integration_ref"))
                return main_sha, [dict(item) for item in verified], []

            verified = [
                {"commit": {"sha": c1}, "pr_number": 901, "pr_meta": {"number": 901}},
                {"commit": {"sha": c2}, "pr_number": 902, "pr_meta": {"number": 902}},
                {"commit": {"sha": extra}, "pr_number": 903, "pr_meta": {"number": 903}},
            ]
            ejected: list = []
            bridge_state: dict = {}
            _initialize_and_top_up_staging_branch(
                object(), str(repo), c0, "release/2026-12-17", "release-staging/f4",
                "refs/heads/release/2026-12-17",
                cut_sha=c2, partial_batch=True, raw_commit_shas=[c0, c1, c2, extra],
                already_replayed_shas={c0}, commit_shas=[c1, c2], commit_shas_count=2,
                verified_integrated=verified, unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=False, ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []), initialize_staging_branch_fn=_wrap_init,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                bridge_state=bridge_state,
            )
            self.assertEqual(batch_state.get("cap_deferred_commits"), [extra])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertFalse(batch_state.get("full_branch_fast_forward"))
            self.assertIsNone(captured[0])
            self.assertIs(bridge_state.get("skipped_bridge"), True)
            self.assertIn(
                bridge_state.get("skip_reason"),
                {"batch_rewritten", "unverified_commits_present", "invalid_bridge_inputs"},
            )


    def test_tail_blocked_only_does_not_repeat_attestation_apply(self) -> None:
        """P2: a tail_blocked-only scan must not rerun apply_retroactive with no new inputs."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init(repo)
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            c0 = _commit(repo, {"a.txt": "a\n"}, "feat: change one (#7100)")
            c1 = _commit(
                repo, {"b.txt": "b\n"},
                "chore(audit): attest earlier commit (#7200)\n\n" + _attestation_block([c0]),
            )
            metas = {
                7100: {
                    "number": 7100, "state": "MERGED", "mergedAt": "2026-12-16T00:00:00Z",
                    "baseRefName": "release/2026-12-16", "mergeCommit": {"oid": c0},
                    "labels": [], "comments": [],
                },
                7200: {
                    "number": 7200, "state": "MERGED", "mergedAt": "2026-12-16T00:00:00Z",
                    "baseRefName": "release/2026-12-16", "mergeCommit": {"oid": c1},
                    "labels": [{"name": "release-ejected"}], "comments": [],
                },
            }

            def verify(meta):
                return (False, "evidence rejected") if meta.get("number") == 7100 else (True, "ok")

            real_apply = rti._int_helpers.apply_retroactive_pr_attestations
            calls = []

            def counting_apply(*args, **kwargs):
                calls.append(1)
                return real_apply(*args, **kwargs)

            tail_ledger: list = []
            with mock.patch.object(
                rti._int_helpers, "apply_retroactive_pr_attestations", side_effect=counting_apply,
            ):
                verified, unverified = audit_integrated_commits(
                    [{"sha": c0, "subject": "feat: change one (#7100)"}],
                    lambda number: metas[number], verify,
                    repo_dir=str(repo), integration_branch="release/2026-12-16",
                    tail_commit_shas=[c1], tail_blocked_attestor_ledger=tail_ledger,
                )
            self.assertEqual(verified, [])
            self.assertEqual([rec["commit"]["sha"] for rec in unverified], [c0])
            self.assertEqual([rec["commit"]["sha"] for rec in tail_ledger], [c1])
            self.assertEqual(len(calls), 1, "redundant apply_retroactive_pr_attestations call")


class F5ClosureTests(unittest.TestCase):
    """FX3 boundary regressions: closure cap, cascade ledger, skipped_empty bundle, convergence."""


    def test_supersedes_cascade_keeps_earlier_victim_ejection(self) -> None:
        """P1-FX3-1: a later unbacked round must not drop an earlier victim's ejection."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init(repo)
            base = _commit(
                repo,
                {"f.txt": "base\n", "g.txt": "g-base\n", "h.txt": "h-base\n",
                 "x.txt": "x-base\n", "rel.txt": "rel-base\n"},
                "base",
            )
            _ok(repo, "checkout", "-b", "release", base)
            release_tip = _commit(repo, {"rel.txt": "rel-release\n"}, "rel-only (#100)")
            _ok(repo, "checkout", "-b", "pr-v1", base)
            victim = _commit(
                repo, {"f.txt": "base\nA\n", "h.txt": "h-base\nA1\n"}, "feat: a (#101)",
            )
            _ok(repo, "checkout", "-b", "pr-s1", base)
            first_superseder = _commit(repo, {"g.txt": "g-base\nB\n"}, "feat: b (#102)")
            _ok(repo, "checkout", "-b", "pr-v2", base)
            second_victim = _commit(
                repo, {"f.txt": "base\nV2\n", "x.txt": "x-base\nV2x\n"}, "feat: v2 (#103)",
            )
            _ok(repo, "checkout", "-b", "pr-s2", victim)
            second_superseder = _commit(
                repo, {"h.txt": "h-base\nA1\nS2\n"}, "feat: s2 (#104)",
            )
            _ok(repo, "checkout", "main")
            hotfix = _commit(
                repo, {"f.txt": "base\nhotfix\n", "g.txt": "g-base\nhotfix\n"}, "hotfix (#105)",
            )
            _ok(repo, "checkout", "-b", "staging", hotfix)
            run_git = lambda args: _git(repo, *args)
            verified = [
                {"commit": {"sha": victim}, "pr_number": 101},
                _superseding_item(first_superseder, 102, [victim]),
                {"commit": {"sha": second_victim}, "pr_number": 103},
                _superseding_item(second_superseder, 104, [second_victim]),
            ]
            replayed, ejected = replay_verified_commits(
                verified, run_git, convergence_ref=release_tip,
            )
            ejected_shas = {str(entry.get("commit") or "").lower() for entry in ejected}
            self.assertEqual(replayed, [], f"ejected={ejected}")
            self.assertIn(victim.lower(), ejected_shas, f"ejected={ejected}")
            self.assertIn(second_victim.lower(), ejected_shas, f"ejected={ejected}")
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), hotfix)
            self.assertEqual(_ok(repo, "status", "--porcelain"), "")





if __name__ == "__main__":
    unittest.main()

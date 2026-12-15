"""Unit tests for Issue #324 unified convergence (attest + revert via retroactive attestation) and guardrails."""
from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List

from scripts.ci._release_train_integration_helpers import (
    apply_retroactive_pr_attestations,
    parse_retroactive_attestation_commits,
)
from scripts.ci.release_train_convergence import (
    ConvergenceDecision,
    build_convergence_attestation_block,
    check_convergence_guardrails,
    find_blocking_ancestors,
    validate_convergence_decision,
)


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
    return proc.stdout.strip()


class _MiniGitRepo:
    def __init__(self, root: Path) -> None:
        self.root = root
        _git(root, "init", "-q")
        _git(root, "config", "user.name", "test")
        _git(root, "config", "user.email", "test@example.com")
        self.commit("init.txt", "init\n", "chore: init")

    def commit(self, rel: str, content: str, msg: str) -> str:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        _git(self.root, "add", rel)
        _git(self.root, "commit", "-q", "-m", msg)
        return _git(self.root, "rev-parse", "HEAD")


class ReleaseTrainConvergenceTests(unittest.TestCase):
    def test_01_verified_pr_converges_release_ejected_ancestor_via_attestation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _MiniGitRepo(Path(td))
            sha_a = repo.commit("a.txt", "v1\n", "feat: prior ejected (#101)")
            block = build_convergence_attestation_block([sha_a], reason="reverted by #102")
            sha_b = repo.commit("a.txt", "v0\n", f"revert: undo #101 (#102)\n\n{block}")

            blocked_a: Dict[str, Any] = {
                "commit": {"sha": sha_a, "subject": "feat: prior ejected (#101)"},
                "pr_number": 101,
                "pr_meta": {
                    "number": 101,
                    "state": "MERGED",
                    "mergedAt": "2026-12-15T01:00:00Z",
                    "mergeCommit": {"oid": sha_a},
                    "labels": [{"name": "release-ejected"}],
                },
            }
            verified_b: Dict[str, Any] = {
                "commit": {"sha": sha_b, "subject": "revert: undo #101 (#102)"},
                "pr_number": 102,
                "pr_meta": {
                    "number": 102,
                    "state": "MERGED",
                    "mergedAt": "2026-12-15T02:00:00Z",
                    "mergeCommit": {"oid": sha_b},
                    "labels": [],
                },
            }
            order = {sha_a: 0, sha_b: 1}
            verified_out, unverified_out = apply_retroactive_pr_attestations(
                [verified_b],
                [],
                repo_dir=td,
                commit_order=order,
                append_verified_via_fn=lambda rec, m: rec.__setitem__("verified_via", m),
                blocked_attestors=[blocked_a],
            )
            self.assertEqual(unverified_out, [])
            self.assertEqual([r["pr_number"] for r in verified_out], [101, 102])
            self.assertEqual(verified_out[0]["attested_by_pr"], 102)
            self.assertEqual(verified_out[0]["verified_via"], "retroactive_pr_attestation")

    def test_02_do_not_merge_stays_fail_closed_even_if_attested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            repo = _MiniGitRepo(Path(td))
            sha_a = repo.commit("a.txt", "v1\n", "feat: dnm (#201)")
            block = build_convergence_attestation_block([sha_a], reason="attempt converge")
            sha_b = repo.commit("b.txt", "v2\n", f"fix: attest (#202)\n\n{block}")
            blocked_a = {
                "commit": {"sha": sha_a},
                "pr_number": 201,
                "pr_meta": {
                    "number": 201, "state": "MERGED", "mergedAt": "2026-12-15T01:00:00Z",
                    "mergeCommit": {"oid": sha_a}, "labels": [{"name": "do-not-merge"}],
                },
            }
            verified_b = {
                "commit": {"sha": sha_b},
                "pr_number": 202,
                "pr_meta": {
                    "number": 202, "state": "MERGED", "mergedAt": "2026-12-15T02:00:00Z",
                    "mergeCommit": {"oid": sha_b}, "labels": [],
                },
            }
            verified_out, _ = apply_retroactive_pr_attestations(
                [verified_b], [], repo_dir=td, commit_order={sha_a: 0, sha_b: 1},
                append_verified_via_fn=lambda rec, m: rec.__setitem__("verified_via", m),
                blocked_attestors=[blocked_a],
            )
            self.assertEqual([r["pr_number"] for r in verified_out], [202])

    def test_03_build_attestation_block_roundtrips_strict_parser(self) -> None:
        sha = "a" * 40
        block = build_convergence_attestation_block([sha.upper()], reason="preserve verified ancestor")
        parsed = parse_retroactive_attestation_commits(block)
        self.assertEqual(parsed, frozenset({sha}))
        with self.assertRaises(ValueError):
            build_convergence_attestation_block(["short"], reason="bad")

    def test_04_find_blocking_ancestors_ranks_and_skips_ignored_merges(self) -> None:
        commits = [
            {"sha": "0" * 40, "pr_number": None, "subject": "merge main", "files": ["f1.py", "f2.py"]},
            {"sha": "1" * 40, "pr_number": 10, "subject": "ejected base", "files": ["f1.py", "f2.py"]},
            {"sha": "2" * 40, "pr_number": 11, "subject": "ejected minor", "files": ["f2.py"]},
            {"sha": "3" * 40, "pr_number": 20, "subject": "downstream 1", "files": ["f1.py"]},
            {"sha": "4" * 40, "pr_number": 21, "subject": "downstream 2", "files": ["f1.py", "f2.py"]},
        ]
        blockers = find_blocking_ancestors(
            commits,
            [20, 21],
            labels_by_pr={10: ["release-ejected"], 11: ["release-ejected"]},
            ignore_shas=["0" * 40],
        )
        self.assertEqual([b.pr_number for b in blockers], [10, 11])
        self.assertEqual(blockers[0].downstream_prs, (20, 21))
        self.assertEqual(blockers[1].downstream_prs, (21,))

    def test_05_convergence_guardrails_fail_closed(self) -> None:
        sha = "b" * 40
        ok_dec = ConvergenceDecision("revert", sha, 301, "superseded by #400", (sha,))
        self.assertEqual(validate_convergence_decision(ok_dec), (True, "ok"))
        self.assertEqual(check_convergence_guardrails(ok_dec, target_subject="feat: old (#301)"), (True, "ok"))
        # Recursive revert blocked
        ok, msg = check_convergence_guardrails(ok_dec, target_subject="Revert \"feat: old\" (#302)")
        self.assertFalse(ok)
        self.assertIn("recursive", msg)
        # Inflight PR blocked
        ok, msg = check_convergence_guardrails(ok_dec, has_inflight_pr=True)
        self.assertFalse(ok)
        self.assertEqual(msg, "inflight_convergence_pr_exists")
        # Attempt cap blocked
        ok, msg = check_convergence_guardrails(ok_dec, prior_attempts=2, max_attempts=2)
        self.assertFalse(ok)
        self.assertIn("max_convergence_attempts_reached", msg)


if __name__ == "__main__":
    unittest.main()

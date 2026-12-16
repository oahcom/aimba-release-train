"""Real-git regression tests for three-tier merge consolidation and cross-batch retroactive attestation."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from scripts.ci import _release_train_issue_consolidation as tier_mod
from scripts.ci import release_train_git_utils as rtgu
from scripts.ci import release_train_selection_replay as rtsr
from scripts.ci.release_train_integration import (
    audit_integrated_commits,
    fetch_release_branch,
    initialize_staging_branch,
)
from scripts.ci.release_train_selection import (
    CandidatePR,
    audit_and_replay_integration_branch,
    select_eligible_prs,
)


def _run_git(repo: Path, args: Sequence[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(repo: Path, *args: str) -> str:
    proc = _run_git(repo, args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _init_repo(tmp: Path) -> Tuple[Path, str]:
    repo = tmp / "repo"
    repo.mkdir()
    _ok(repo, "init", "-b", "main")
    _ok(repo, "config", "user.name", "Three-Tier Tester")
    _ok(repo, "config", "user.email", "tester@example.invalid")
    (repo / "base.txt").write_text("base\n", encoding="utf-8")
    _ok(repo, "add", ".")
    _ok(repo, "commit", "-m", "chore: initial base")
    return repo, _ok(repo, "rev-parse", "HEAD")


def _attestation_block(shas: Sequence[str], *, reason: str = "retroactive audit") -> str:
    payload = {"version": 1, "attested_commits": list(shas), "reason": reason}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _make_pr_meta(
    pr_num: int,
    sha: str,
    *,
    today_branch: str = "release/2026-12-16",
    title: str = "feat: change",
    body: str = "",
    state: str = "MERGED",
    merged_at: Optional[str] = "2026-12-16T01:00:00Z",
    merge_commit_oid: Optional[str] = None,
    closing_issues: Sequence[int] = (),
    repo_name: str = "oahcom/AiMemoryBrainArchitecture",
    labels: Sequence[str] = (),
) -> Dict[str, Any]:
    return {
        "number": pr_num,
        "title": title,
        "body": body,
        "state": state,
        "mergedAt": merged_at,
        "baseRefName": today_branch,
        "headRefOid": sha,
        "mergeCommit": {"oid": sha if merge_commit_oid is None else merge_commit_oid},
        "createdAt": "2026-12-16T00:30:00Z",
        "labels": [{"name": lb} for lb in labels],
        "comments": [],
        "statusCheckRollup": [{"name": "rt-gates", "conclusion": "SUCCESS"}],
        "closingIssuesReferences": [
            {"number": n, "repository": {"nameWithOwner": repo_name}} for n in closing_issues
        ],
    }


class _LocalBareRepoHarness:
    """Real bare + worktree git harness for end-to-end audit_and_replay_integration_branch tests."""

    def __init__(self, root: Path, today_branch: str = "release/2026-12-16") -> None:
        self.root = root
        self.bare = root / "origin.git"
        self.work = root / "work"
        self.today = today_branch
        subprocess.run(["git", "init", "--bare", str(self.bare)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-b", "main", str(self.work)], check=True, capture_output=True)
        _ok(self.work, "config", "user.name", "Three-Tier Harness")
        _ok(self.work, "config", "user.email", "harness@example.invalid")
        (self.work / "base.txt").write_text("base\n", encoding="utf-8")
        _ok(self.work, "add", "base.txt")
        _ok(self.work, "commit", "-m", "chore: base")
        self.main_sha = _ok(self.work, "rev-parse", "HEAD")
        _ok(self.work, "remote", "add", "origin", str(self.bare))
        _ok(self.work, "push", "origin", "main")

    def commit(self, filename: str, content: str, message: str) -> str:
        target = self.work / filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        _ok(self.work, "add", filename)
        _ok(self.work, "commit", "-m", message)
        return _ok(self.work, "rev-parse", "HEAD")


class _LocalGH:
    def __init__(self, cwd: Path, pr_meta: Dict[int, Dict[str, Any]], repo: str = "oahcom/AiMemoryBrainArchitecture") -> None:
        self.cwd = cwd
        self.pr_meta = pr_meta
        self.repo = repo

    def _git_remote(self, args: List[str], *, cwd: Optional[str] = None, timeout: int = 120) -> str:
        proc = subprocess.run(["git", *args], cwd=cwd or str(self.cwd), text=True, capture_output=True, timeout=timeout)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def _run(self, args: List[str], *, cwd: Optional[str] = None, **kwargs: Any) -> str:
        proc = subprocess.run(args, cwd=cwd or str(self.cwd), text=True, capture_output=True, **kwargs)
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr or proc.stdout)
        return proc.stdout

    def get_pr_metadata_for_integration_audit(self, pr_number: int) -> Optional[Dict[str, Any]]:
        return self.pr_meta.get(pr_number)

    def verify_issue_exists(self, issue_number: int) -> Tuple[bool, str]:
        return (True, "ok") if issue_number > 0 else (False, "invalid")


class Tier1IssueConsolidationTests(unittest.TestCase):
    """Tier 1: Issue-level consolidation (All-or-Nothing + Fail-Closed on query errors)."""

    def test_same_issue_two_prs_one_pass_one_fail_blocks_entire_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier1-bundle-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            _ok(repo, "add", "a.txt")
            _ok(repo, "commit", "-m", "feat: initial impl (#5001)")
            sha1 = _ok(repo, "rev-parse", "HEAD")

            (repo / "a.txt").write_text("v2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "fix: followup patch (#5002)")
            sha2 = _ok(repo, "rev-parse", "HEAD")

            (repo / "b.txt").write_text("independent\n", encoding="utf-8")
            _ok(repo, "add", "b.txt")
            _ok(repo, "commit", "-m", "feat: unrelated (#5003)")
            sha3 = _ok(repo, "rev-parse", "HEAD")

            metas = {
                5001: _make_pr_meta(5001, sha1, closing_issues=[777]),
                5002: _make_pr_meta(5002, sha2, closing_issues=[777]),
                5003: _make_pr_meta(5003, sha3, closing_issues=[888]),
            }

            def verify_ev(meta: Dict[str, Any]) -> Tuple[bool, str]:
                if meta["number"] == 5002:
                    return False, "missing second independent review"
                return True, "ok"

            verified, unverified = audit_integrated_commits(
                [
                    {"sha": sha1, "subject": "feat: initial impl (#5001)"},
                    {"sha": sha2, "subject": "fix: followup patch (#5002)"},
                    {"sha": sha3, "subject": "feat: unrelated (#5003)"},
                ],
                fetch_pr_meta=metas.get,
                verify_evidence=verify_ev,
                repo_dir=str(repo),
                integration_branch="release/2026-12-16",
                repo_name="oahcom/AiMemoryBrainArchitecture",
                issue_verifier=lambda n: (True, "ok"),
            )

            self.assertEqual([v["pr_number"] for v in verified], [5003])
            self.assertEqual([u["pr_number"] for u in unverified], [5001, 5002])
            self.assertIn("issue_bundle_blocked(issue:#777)", unverified[0]["reason"])
            self.assertIn("missing second independent review", unverified[1]["reason"])

    def test_issue_query_failure_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier1-failclosed-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")
            (repo / "a.txt").write_text("v1\n", encoding="utf-8")
            _ok(repo, "add", "a.txt")
            _ok(repo, "commit", "-m", "feat: impl (#5010)")
            sha1 = _ok(repo, "rev-parse", "HEAD")

            metas = {5010: _make_pr_meta(5010, sha1, closing_issues=[999])}

            def broken_issue_verifier(_issue_num: int) -> Tuple[bool, str]:
                raise RuntimeError("GitHub API rate limit exceeded")

            verified, unverified = audit_integrated_commits(
                [{"sha": sha1, "subject": "feat: impl (#5010)"}],
                fetch_pr_meta=metas.get,
                verify_evidence=lambda _m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-16",
                repo_name="oahcom/AiMemoryBrainArchitecture",
                issue_verifier=broken_issue_verifier,
            )

            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 1)
            self.assertEqual(unverified[0]["pr_number"], 5010)
            self.assertIn("issue_consolidation_query_failed", unverified[0]["reason"])

    def test_open_pr_select_eligible_blocks_same_issue_when_sibling_skipped(self) -> None:
        pr_pass = CandidatePR(
            number=6001, title="feat: part 1", head_sha="a" * 40,
            created_at="2026-12-16T01:00:00Z", is_draft=False,
            labels=[], checks={"chk": "success"}, comments=[],
            body="Closes #1234", closing_issues=[1234],
        )
        pr_fail = CandidatePR(
            number=6002, title="fix: part 2", head_sha="b" * 40,
            created_at="2026-12-16T02:00:00Z", is_draft=False,
            labels=[], checks={"chk": "failure"}, comments=[],
            body="Closes #1234", closing_issues=[1234],
        )
        pr_other = CandidatePR(
            number=6003, title="feat: other", head_sha="c" * 40,
            created_at="2026-12-16T03:00:00Z", is_draft=False,
            labels=[], checks={"chk": "success"}, comments=[],
            body="Closes #5678", closing_issues=[5678],
        )
        eligible, skipped = select_eligible_prs(
            [pr_pass, pr_fail, pr_other],
            required=("chk",),
            require_review_evidence=False,
            require_linked_issue=True,
            issue_verifier=lambda _n: (True, "ok"),
            repo_name="oahcom/AiMemoryBrainArchitecture",
        )
        self.assertEqual([p.number for p in eligible], [6003])
        skipped_by_num = dict(skipped)
        self.assertIn(6001, skipped_by_num)
        self.assertIn("issue_bundle_blocked(issue:#1234)", skipped_by_num[6001])
        self.assertIn(6002, skipped_by_num)


class Tier2PRSquashTests(unittest.TestCase):
    """Tier 2: Multi-commit Open PR based directly on main squashes to 1 commit without losing governance markers."""

    def test_main_based_multi_commit_open_pr_squashes_and_preserves_attestation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier2-squash-") as tmp:
            repo, main_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "pr-7001-main-based", main_sha)

            target_sha = "1" * 40
            att_block = _attestation_block([target_sha], reason="preserve across squash")
            (repo / "f1.txt").write_text("part 1\n", encoding="utf-8")
            _ok(repo, "add", "f1.txt")
            _ok(repo, "commit", "-m", f"feat: step 1\n\n{att_block}\nSupersedes-Commit: {'2' * 40}")

            (repo / "f2.txt").write_text("part 2\n", encoding="utf-8")
            _ok(repo, "add", "f2.txt")
            _ok(repo, "commit", "-m", "feat: step 2")
            pr_head = _ok(repo, "rev-parse", "HEAD")

            commits, err = rtgu.resolve_open_pr_replay_commits(
                str(repo), pr_head, main_sha, pr_number=7001, subject="feat: combined work",
            )
            self.assertIsNone(err)
            self.assertEqual(len(commits), 1)
            squash_sha = commits[0]
            self.assertNotEqual(squash_sha, pr_head)
            # Parent is main_sha (linear 1-parent commit)
            parents = _ok(repo, "rev-list", "--parents", "-n", "1", squash_sha).split()
            self.assertEqual(parents, [squash_sha, main_sha])
            # Tree matches pr_head exactly
            self.assertEqual(_ok(repo, "rev-parse", f"{squash_sha}^{{tree}}"), _ok(repo, "rev-parse", f"{pr_head}^{{tree}}"))
            # Governance markers (attestation + supersedes) are preserved in squash commit message
            squash_msg = _ok(repo, "show", "-s", "--format=%B", squash_sha)
            self.assertIn(att_block, squash_msg)
            self.assertIn(f"Supersedes-Commit: {'2' * 40}", squash_msg)


class Tier3CommitSupersedesAndAttestorHardeningTests(unittest.TestCase):
    """Tier 3: Real-git regression tests (zero mocks) for supersedes direction, tampering, and attestor contracts."""

    def _setup_conflict_repo(self, root: Path) -> Tuple[Path, str, str]:
        repo, base_sha = _init_repo(root)
        (repo / "shared.txt").write_text("v0\n", encoding="utf-8")
        _ok(repo, "add", "shared.txt")
        _ok(repo, "commit", "-m", "add shared.txt")
        common_sha = _ok(repo, "rev-parse", "HEAD")

        # Main hotfix modifies shared.txt
        (repo / "shared.txt").write_text("main-hotfix-v2\n", encoding="utf-8")
        _ok(repo, "commit", "-am", "hotfix: main change on shared.txt")
        main_sha = _ok(repo, "rev-parse", "HEAD")
        return repo, common_sha, main_sha

    def test_legacy_supersedes_commit_trailer_reconciles_and_toggle_blocks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier3-legacy-") as tmp:
            repo, common_sha, main_sha = self._setup_conflict_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16", common_sha)

            (repo / "shared.txt").write_text("old-release-edit\n", encoding="utf-8")
            (repo / "keep.txt").write_text("keep-me\n", encoding="utf-8")
            _ok(repo, "add", ".")
            _ok(repo, "commit", "-m", "feat: old release change (#8001)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            # Later commit reconciles shared.txt to main-hotfix-v2 and carries legacy Supersedes-Commit: <40hex>
            (repo / "shared.txt").write_text("main-hotfix-v2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", f"fix: reconcile shared (#8002)\n\nSupersedes-Commit: {c_old}")
            c_new = _ok(repo, "rev-parse", "HEAD")

            verified = [
                {"commit": {"sha": c_old}, "pr_number": 8001},
                {"commit": {"sha": c_new}, "pr_number": 8002},
            ]

            # Default enabled -> reconciles cleanly
            _ok(repo, "checkout", "-B", "staging-enabled", main_sha)
            replayed, ejected = rtgu.replay_verified_commits(
                verified, lambda args: _run_git(repo, args), convergence_ref=c_new,
            )
            self.assertEqual(ejected, [])
            self.assertIn(8001, [it["pr_number"] for it in replayed])
            self.assertEqual((repo / "keep.txt").read_text(encoding="utf-8"), "keep-me\n")
            self.assertEqual((repo / "shared.txt").read_text(encoding="utf-8"), "main-hotfix-v2\n")

            # Explicitly disabled via env var -> fails closed when convergence_ref is omitted
            prev_env = os.environ.get(tier_mod.ALLOW_LEGACY_SUPERSEDES_TRAILER_ENV)
            os.environ[tier_mod.ALLOW_LEGACY_SUPERSEDES_TRAILER_ENV] = "0"
            try:
                _ok(repo, "checkout", "-B", "staging-disabled", main_sha)
                replayed2, ejected2 = rtgu.replay_verified_commits(
                    verified, lambda args: _run_git(repo, args), convergence_ref=None,
                )
                self.assertEqual([e["number"] for e in ejected2], [8001])
                self.assertEqual(ejected2[0]["reason"], "cherry_pick_conflict_after_main_hotfix")
            finally:
                if prev_env is None:
                    os.environ.pop(tier_mod.ALLOW_LEGACY_SUPERSEDES_TRAILER_ENV, None)
                else:
                    os.environ[tier_mod.ALLOW_LEGACY_SUPERSEDES_TRAILER_ENV] = prev_env

    def test_no_supersedes_marker_and_superseded_head_sha_prose_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier3-nomarker-") as tmp:
            repo, common_sha, main_sha = self._setup_conflict_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16", common_sha)

            (repo / "shared.txt").write_text("old-edit\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "feat: conflict commit (#8010)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            # Prose mentioning `Superseded HEAD SHA:` must NOT be treated as a commit-supersedes directive
            (repo / "other.txt").write_text("other\n", encoding="utf-8")
            _ok(repo, "add", "other.txt")
            _ok(repo, "commit", "-m", f"docs: unrelated (#8011)\n\n### HISTORICAL_ONLY\n- Superseded HEAD SHA: `{c_old}`")
            c_new = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-B", "staging-nomarker", main_sha)
            replayed, ejected = rtgu.replay_verified_commits(
                [
                    {"commit": {"sha": c_old}, "pr_number": 8010},
                    {"commit": {"sha": c_new}, "pr_number": 8011},
                ],
                lambda args: _run_git(repo, args),
                convergence_ref=None,
            )
            self.assertEqual([it["pr_number"] for it in replayed], [8011])
            self.assertEqual([e["number"] for e in ejected], [8010])

    def test_supersedes_pointing_to_other_commit_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier3-wrongtarget-") as tmp:
            repo, common_sha, main_sha = self._setup_conflict_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16", common_sha)

            (repo / "unrelated.txt").write_text("u\n", encoding="utf-8")
            _ok(repo, "add", "unrelated.txt")
            _ok(repo, "commit", "-m", "feat: unrelated (#8020)")
            c_unrelated = _ok(repo, "rev-parse", "HEAD")

            (repo / "shared.txt").write_text("conflict-edit\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "feat: conflict (#8021)")
            c_conflict = _ok(repo, "rev-parse", "HEAD")

            (repo / "shared.txt").write_text("main-hotfix-v2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", f"fix: supersedes wrong commit (#8022)\n\nSupersedes-Commit: {c_unrelated}")
            c_later = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-B", "staging-wrong", main_sha)
            _replayed, ejected = rtgu.replay_verified_commits(
                [
                    {"commit": {"sha": c_conflict}, "pr_number": 8021},
                    {"commit": {"sha": c_later}, "pr_number": 8022},
                ],
                lambda args: _run_git(repo, args),
                convergence_ref=None,
            )
            self.assertEqual([e["number"] for e in ejected], [8021])

    def test_reversed_direction_earlier_supersedes_later_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier3-reverse-") as tmp:
            repo, common_sha, main_sha = self._setup_conflict_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16", common_sha)

            # Create c_later first on branch, then create an unrelated/earlier commit claiming to supersede c_later
            (repo / "early.txt").write_text("early\n", encoding="utf-8")
            _ok(repo, "add", "early.txt")
            _ok(repo, "commit", "-m", "feat: early commit (#8030)")
            c_early = _ok(repo, "rev-parse", "HEAD")

            (repo / "shared.txt").write_text("conflict-later\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "feat: later conflict (#8031)")
            c_later = _ok(repo, "rev-parse", "HEAD")

            # Pass c_early in later_items with review_evidence trying to supersede c_later (reversed ancestry!)
            _ok(repo, "checkout", "-B", "staging-reverse", main_sha)
            _replayed, ejected = rtgu.replay_verified_commits(
                [
                    {"commit": {"sha": c_later}, "pr_number": 8031},
                    {
                        "commit": {"sha": c_early},
                        "pr_number": 8030,
                        "review_evidence": {"supersedes_commits": [c_later]},
                    },
                ],
                lambda args: _run_git(repo, args),
                convergence_ref=None,
            )
            self.assertEqual([e["number"] for e in ejected], [8031])

    def test_tampered_pr_body_digest_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier3-tamper-") as tmp:
            repo, common_sha, main_sha = self._setup_conflict_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16", common_sha)

            (repo / "shared.txt").write_text("conflict-edit\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "feat: conflict (#8040)")
            c_old = _ok(repo, "rev-parse", "HEAD")

            (repo / "shared.txt").write_text("main-hotfix-v2\n", encoding="utf-8")
            _ok(repo, "commit", "-am", "fix: later (#8041)")
            c_new = _ok(repo, "rev-parse", "HEAD")

            original_body = "Original reviewed PR body without supersedes"
            tampered_body = f"{original_body}\n<!-- aimba-supersedes-commit: {c_old} -->"
            original_digest = hashlib.sha256(original_body.encode("utf-8")).hexdigest()

            _ok(repo, "checkout", "-B", "staging-tamper", main_sha)
            _replayed, ejected = rtgu.replay_verified_commits(
                [
                    {"commit": {"sha": c_old}, "pr_number": 8040},
                    {
                        "commit": {"sha": c_new},
                        "pr_number": 8041,
                        "pr_meta": {"body": tampered_body, "headRefOid": c_new},
                        "review_evidence": {
                            "verified_pr_body_sha256": original_digest,
                            "verified_head_sha": c_new,
                        },
                    },
                ],
                lambda args: _run_git(repo, args),
                convergence_ref=None,
            )
            self.assertEqual([e["number"] for e in ejected], [8040])

    def test_attestor_not_merged_or_missing_merged_at_or_oid_mismatch_stays_unverified(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier3-attestor-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")

            (repo / "bare.txt").write_text("bare\n", encoding="utf-8")
            _ok(repo, "add", "bare.txt")
            _ok(repo, "commit", "-m", "chore: direct bare commit without pr")
            bare_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "att.txt").write_text("att\n", encoding="utf-8")
            _ok(repo, "add", "att.txt")
            _ok(repo, "commit", "-m", f"chore: attest bare (#8050)\n\n{_attestation_block([bare_sha])}")
            att_sha = _ok(repo, "rev-parse", "HEAD")

            for case_name, bad_meta in [
                ("not_merged", _make_pr_meta(8050, att_sha, state="OPEN")),
                ("empty_merged_at", _make_pr_meta(8050, att_sha, merged_at="")),
                ("oid_mismatch", _make_pr_meta(8050, att_sha, merge_commit_oid="f" * 40)),
            ]:
                with self.subTest(case=case_name):
                    verified, unverified = audit_integrated_commits(
                        [
                            {"sha": bare_sha, "subject": "chore: direct bare commit without pr"},
                            {"sha": att_sha, "subject": "chore: attest bare (#8050)"},
                        ],
                        fetch_pr_meta=lambda n, m=bad_meta: m if n == 8050 else None,
                        verify_evidence=lambda _m: (True, "ok"),
                        repo_dir=str(repo),
                        integration_branch="release/2026-12-16",
                    )
                    self.assertEqual(verified, [])
                    self.assertEqual(len(unverified), 2)
                    self.assertEqual(unverified[0]["commit"]["sha"], bare_sha)

    def test_retroactively_promoted_attestor_cannot_attest_another_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-tier3-transitive-") as tmp:
            repo, _ = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16")

            (repo / "a.txt").write_text("a\n", encoding="utf-8")
            _ok(repo, "add", "a.txt")
            _ok(repo, "commit", "-m", "chore: bare commit A")
            sha_a = _ok(repo, "rev-parse", "HEAD")

            # Commit B tries to attest A, but B itself has no direct PR (only attested by C)
            (repo / "b.txt").write_text("b\n", encoding="utf-8")
            _ok(repo, "add", "b.txt")
            _ok(repo, "commit", "-m", f"chore: bare commit B\n\n{_attestation_block([sha_a])}")
            sha_b = _ok(repo, "rev-parse", "HEAD")

            # Commit C is a valid merged PR attesting B (NOT A)
            (repo / "c.txt").write_text("c\n", encoding="utf-8")
            _ok(repo, "add", "c.txt")
            _ok(repo, "commit", "-m", f"chore: attest B (#8060)\n\n{_attestation_block([sha_b])}")
            sha_c = _ok(repo, "rev-parse", "HEAD")

            metas = {8060: _make_pr_meta(8060, sha_c, closing_issues=[9060])}
            verified, unverified = audit_integrated_commits(
                [
                    {"sha": sha_a, "subject": "chore: bare commit A"},
                    {"sha": sha_b, "subject": "chore: bare commit B"},
                    {"sha": sha_c, "subject": "chore: attest B (#8060)"},
                ],
                fetch_pr_meta=metas.get,
                verify_evidence=lambda _m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-16",
            )
            verified_shas = [v["commit"]["sha"] for v in verified]
            unverified_shas = [u["commit"]["sha"] for u in unverified]
            self.assertEqual(verified_shas, [sha_b, sha_c])
            self.assertEqual(unverified_shas, [sha_a])


class CrossBatchRetroactiveAttestationTests(unittest.TestCase):
    """Cross-batch attestation: bare commit at pos 12 attested by PR at pos 45 with max_commits=15 (3x=45)."""

    def test_cross_batch_attestation_unblocks_bare_commit_without_enlarging_batch_window(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-crossbatch-") as tmp:
            harness = _LocalBareRepoHarness(Path(tmp), today_branch="release/2026-12-16")
            _ok(harness.work, "checkout", "-b", harness.today, harness.main_sha)

            pr_metas: Dict[int, Dict[str, Any]] = {}
            bare_sha = ""
            attestor_sha = ""
            # Create 50 commits: pos 5 is bare (like 27cfd2cf at pos 63), pos 45 is attestor (like 2652664 at pos 140),
            # with max_commits=10 (so 3x expansion = 30 < 45 — attestor is strictly outside batch & 3x window!).
            for idx in range(1, 51):
                if idx == 5:
                    bare_sha = harness.commit(
                        f"file_{idx}.txt",
                        f"bare {idx}\n",
                        "chore(ci): bare commit without PR suffix",
                    )
                elif idx == 45:
                    pr_num = 4187
                    attestor_sha = harness.commit(
                        f"file_{idx}.txt",
                        f"attest {idx}\n",
                        f"chore(ci): retroactively attest bare commit (#{pr_num})\n\n{_attestation_block([bare_sha])}",
                    )
                    pr_metas[pr_num] = _make_pr_meta(
                        pr_num, attestor_sha, today_branch=harness.today, closing_issues=[9187],
                    )
                else:
                    pr_num = 4000 + idx
                    sha = harness.commit(
                        f"file_{idx}.txt",
                        f"content {idx}\n",
                        f"feat: commit {idx} (#{pr_num})",
                    )
                    pr_metas[pr_num] = _make_pr_meta(
                        pr_num, sha, today_branch=harness.today, closing_issues=[9000 + idx],
                    )

            _ok(harness.work, "push", "origin", harness.today)
            gh = _LocalGH(harness.work, pr_metas)
            ejected: List[Dict[str, Any]] = []
            batch_state: Dict[str, Any] = {}
            init_calls: List[Dict[str, Any]] = []

            def spy_init_staging(*args: Any, **kwargs: Any) -> Any:
                init_calls.append({"integration_ref": kwargs.get("integration_ref"), "has_unverified": kwargs.get("has_unverified")})
                return initialize_staging_branch(*args, **kwargs)

            staging_sha, integrated_prs = audit_and_replay_integration_branch(
                gh,
                "oahcom/AiMemoryBrainArchitecture",
                str(harness.work),
                harness.main_sha,
                harness.today,
                "release-staging/2026-12-16",
                ["rt-gates"],
                timeout_per_pr=30,
                integration_sess_verifier=None,
                ejected=ejected,
                push_staging_fn=lambda: None,
                fetch_release_branch_fn=fetch_release_branch,
                audit_integrated_commits_fn=audit_integrated_commits,
                invoke_audit_fn=lambda fn, commits, fetch_m, ver_f, kw: fn(
                    commits, fetch_m, lambda _m: (True, "ok"),
                    repo_dir=kw["repo_dir"],
                    integration_branch=kw["integration_branch"],
                    resolve_pr_number=kw["resolve_pr_number"],
                    repo_name=kw["repo_name"],
                    issue_verifier=kw["issue_verifier"],
                ),
                emit_diagnostics_fn=lambda *_a, **_kw: {},
                initialize_staging_branch_fn=spy_init_staging,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                resolve_pr_number_by_commit_sha_fn=lambda *_a, **_kw: None,
                wait_for_checks_fn=lambda *_a, **_kw: (True, []),
                max_commits=10,
                batch_state=batch_state,
                isolate_unverified=True,
                defer_ci_to_promotion=True,
            )

            # Batch window stayed strictly at 10 (not enlarged), zero unverified, FF shortcut stayed active!
            self.assertEqual(ejected, [])
            self.assertEqual(batch_state.get("selected_commits"), 10)
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertFalse(batch_state.get("has_isolated_commits", False))
            self.assertEqual(len(init_calls), 1)
            self.assertFalse(init_calls[0]["has_unverified"])
            # Issue #324 atomic (A, B) pairing pulls cross-batch attestor PR #4187 into staging replay
            # without enlarging the 10-commit batch window; FF to cut_sha is disabled so #4187 is actually replayed.
            self.assertIsNone(init_calls[0]["integration_ref"])
            self.assertEqual(len(integrated_prs), 10)
            self.assertIn(4187, {p.number for p in integrated_prs})
            self.assertEqual(int(_ok(harness.work, "rev-list", "--count", f"{harness.main_sha}..{staging_sha}")), 11)


class P1FailClosedAndAtomicRollbackRegressionTests(unittest.TestCase):
    """Regression tests for P1-1, P1-2, and P1-3 Fail-Closed / Tier 1 All-or-Nothing fixes."""

    def test_p1_1_extract_authoritative_issue_keys_fails_closed_on_partial_multi_issue_failure(self) -> None:
        meta = _make_pr_meta(101, "a" * 40, closing_issues=[501, 502])

        def partial_verifier(num: int) -> Tuple[bool, str]:
            if num == 501:
                return True, "ok"
            return False, "gh api timeout"

        keys, err = tier_mod.extract_authoritative_issue_keys(
            meta,
            repo_name="oahcom/AiMemoryBrainArchitecture",
            pr_number=101,
            issue_verifier=partial_verifier,
        )
        self.assertEqual(keys, ())
        self.assertIsNotNone(err)
        self.assertIn("issue_consolidation_query_failed", str(err))
        self.assertIn("#502", str(err))

        def raising_verifier(num: int) -> Tuple[bool, str]:
            if num == 501:
                return True, "ok"
            raise RuntimeError("transient network reset")

        keys2, err2 = tier_mod.extract_authoritative_issue_keys(
            meta,
            repo_name="oahcom/AiMemoryBrainArchitecture",
            pr_number=101,
            issue_verifier=raising_verifier,
        )
        self.assertEqual(keys2, ())
        self.assertIsNotNone(err2)
        self.assertIn("issue_consolidation_query_failed", str(err2))
        self.assertIn("#502", str(err2))

        res = tier_mod.consolidate_integrated_items_by_issue(
            [{"commit": {"sha": "a" * 40}, "pr_number": 101, "pr_meta": meta}],
            [],
            repo_name="oahcom/AiMemoryBrainArchitecture",
            issue_verifier=partial_verifier,
        )
        self.assertEqual(res.verified_items, [])
        self.assertEqual(len(res.unverified_items), 1)
        self.assertIn("issue_consolidation_query_failed", res.unverified_items[0]["reason"])

    def test_p1_2_real_git_fixed_point_bundle_rollback_and_reset_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p12-fp-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            # Build commits on integration branch off base_sha:
            # 1) B1_pr1: creates shared_dep.txt (issue:#701)
            # 2) B2_pr1: creates b2_part1.txt (issue:#702)
            # 3) B1_pr2: modifies conflict.txt (issue:#701) -> will conflict with main hotfix
            # 4) B2_pr2: modifies shared_dep.txt created by B1_pr1 (issue:#702) -> fails ONLY after B1 rolls back!
            # 5) S1: standalone file solo.txt -> survives both rollback passes
            _ok(repo, "checkout", "-b", "release/2026-12-16", base_sha)
            (repo / "shared_dep.txt").write_text("line1\n", encoding="utf-8")
            _ok(repo, "add", "shared_dep.txt")
            _ok(repo, "commit", "-m", "feat: b1 part1 (#11)")
            b1_pr1 = _ok(repo, "rev-parse", "HEAD")

            (repo / "b2_part1.txt").write_text("b2-1\n", encoding="utf-8")
            _ok(repo, "add", "b2_part1.txt")
            _ok(repo, "commit", "-m", "feat: b2 part1 (#21)")
            b2_pr1 = _ok(repo, "rev-parse", "HEAD")

            (repo / "conflict.txt").write_text("release version\n", encoding="utf-8")
            _ok(repo, "add", "conflict.txt")
            _ok(repo, "commit", "-m", "feat: b1 part2 (#12)")
            b1_pr2 = _ok(repo, "rev-parse", "HEAD")

            (repo / "shared_dep.txt").write_text("line1\nline2-from-b2\n", encoding="utf-8")
            _ok(repo, "add", "shared_dep.txt")
            _ok(repo, "commit", "-m", "feat: b2 part2 depending on b1 (#22)")
            b2_pr2 = _ok(repo, "rev-parse", "HEAD")

            (repo / "solo.txt").write_text("solo\n", encoding="utf-8")
            _ok(repo, "add", "solo.txt")
            _ok(repo, "commit", "-m", "feat: standalone (#31)")
            solo_sha = _ok(repo, "rev-parse", "HEAD")

            # Add conflicting hotfix on main for conflict.txt
            _ok(repo, "checkout", "main")
            (repo / "conflict.txt").write_text("main hotfix version\n", encoding="utf-8")
            _ok(repo, "add", "conflict.txt")
            _ok(repo, "commit", "-m", "fix: hotfix conflict.txt")
            hotfix_main = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "staging-test", hotfix_main)
            verified = [
                {"commit": {"sha": b1_pr1}, "pr_number": 11, "issue_bundle_key": "issue:#701"},
                {"commit": {"sha": b2_pr1}, "pr_number": 21, "issue_bundle_key": "issue:#702"},
                {"commit": {"sha": b1_pr2}, "pr_number": 12, "issue_bundle_key": "issue:#701"},
                {"commit": {"sha": b2_pr2}, "pr_number": 22, "issue_bundle_key": "issue:#702"},
                {"commit": {"sha": solo_sha}, "pr_number": 31},
            ]
            replayed, ejected = rtgu.replay_verified_commits(
                verified,
                lambda args: _run_git(repo, args),
            )

            # Only standalone S1 survives; both B1 (#11,#12) and cascading B2 (#21,#22) rolled back atomically!
            self.assertEqual([it["pr_number"] for it in replayed], [31])
            self.assertTrue((repo / "solo.txt").exists())
            self.assertFalse((repo / "shared_dep.txt").exists())
            self.assertFalse((repo / "b2_part1.txt").exists())
            self.assertEqual(int(_ok(repo, "rev-list", "--count", f"{hotfix_main}..HEAD")), 1)
            rollback_reasons = {ej["number"]: ej["reason"] for ej in ejected if "issue_bundle_replay_rollback" in ej["reason"]}
            self.assertEqual(rollback_reasons.get(11), "issue_bundle_replay_rollback(issue:#701)")
            self.assertEqual(rollback_reasons.get(21), "issue_bundle_replay_rollback(issue:#702)")

            # Verify Fail-Closed when git reset --hard returns non-zero during rollback
            _ok(repo, "checkout", "-B", "staging-reset-fail", hotfix_main)

            def fail_reset_git(args: Sequence[str]) -> subprocess.CompletedProcess[str]:
                if list(args[:2]) == ["reset", "--hard"]:
                    return subprocess.CompletedProcess(list(args), 128, "", "simulated reset failure")
                return _run_git(repo, args)

            with self.assertRaises(RuntimeError) as ctx:
                rtgu.replay_verified_commits(
                    [
                        {"commit": {"sha": b1_pr1}, "pr_number": 11, "issue_bundle_key": "issue:#701"},
                        {"commit": {"sha": b1_pr2}, "pr_number": 12, "issue_bundle_key": "issue:#701"},
                    ],
                    fail_reset_git,
                )
            self.assertIn("Fail-Closed: git reset --hard", str(ctx.exception))

    def test_p1_2_real_git_convergence_conflict_expands_whole_issue_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p12-conv-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            # Create a side branch with bundle commits B1_pr1 (clean file) & B1_pr2 (conflicting file) + S1 (clean file)
            _ok(repo, "checkout", "-b", "feature-source", base_sha)
            (repo / "bundle_part1.txt").write_text("part1\n", encoding="utf-8")
            _ok(repo, "add", "bundle_part1.txt")
            _ok(repo, "commit", "-m", "feat: bundle part1 (#41)")
            b1_pr1 = _ok(repo, "rev-parse", "HEAD")

            (repo / "conv_shared.txt").write_text("staging side\n", encoding="utf-8")
            _ok(repo, "add", "conv_shared.txt")
            _ok(repo, "commit", "-m", "feat: bundle part2 (#42)")
            b1_pr2 = _ok(repo, "rev-parse", "HEAD")

            (repo / "solo_ok.txt").write_text("solo ok\n", encoding="utf-8")
            _ok(repo, "add", "solo_ok.txt")
            _ok(repo, "commit", "-m", "feat: solo (#43)")
            solo_sha = _ok(repo, "rev-parse", "HEAD")

            # Create convergence_ref branch off base_sha modifying conv_shared.txt differently
            _ok(repo, "checkout", "-b", "release/2026-12-16", base_sha)
            (repo / "conv_shared.txt").write_text("release branch side\n", encoding="utf-8")
            _ok(repo, "add", "conv_shared.txt")
            _ok(repo, "commit", "-m", "chore: release branch divergence on conv_shared.txt")

            _ok(repo, "checkout", "-b", "staging-conv", base_sha)
            verified = [
                {"commit": {"sha": b1_pr1}, "pr_number": 41, "issue_bundle_key": "issue:#700"},
                {"commit": {"sha": b1_pr2}, "pr_number": 42, "issue_bundle_key": "issue:#700"},
                {"commit": {"sha": solo_sha}, "pr_number": 43},
            ]
            replayed, ejected = rtgu.replay_verified_commits(
                verified,
                lambda args: _run_git(repo, args),
                convergence_ref="release/2026-12-16",
            )

            # B1_pr2 conflicts with convergence_ref -> BOTH #41 and #42 ejected together; only #43 survives!
            self.assertEqual([it["pr_number"] for it in replayed], [43])
            self.assertEqual({ej["number"] for ej in ejected}, {41, 42})
            self.assertTrue((repo / "solo_ok.txt").exists())
            self.assertFalse((repo / "bundle_part1.txt").exists())
            self.assertFalse((repo / "conv_shared.txt").exists())
            self.assertEqual(int(_ok(repo, "rev-list", "--count", f"{base_sha}..HEAD")), 1)

    def test_p1_2_real_git_max_replayed_truncation_rolls_back_incomplete_bundle(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p12-max-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16", base_sha)
            (repo / "s1.txt").write_text("s1\n", encoding="utf-8")
            _ok(repo, "add", "s1.txt")
            _ok(repo, "commit", "-m", "feat: s1 (#51)")
            s1_sha = _ok(repo, "rev-parse", "HEAD")

            (repo / "b1_a.txt").write_text("b1a\n", encoding="utf-8")
            _ok(repo, "add", "b1_a.txt")
            _ok(repo, "commit", "-m", "feat: b1a (#52)")
            b1_a = _ok(repo, "rev-parse", "HEAD")

            (repo / "b1_b.txt").write_text("b1b\n", encoding="utf-8")
            _ok(repo, "add", "b1_b.txt")
            _ok(repo, "commit", "-m", "feat: b1b (#53)")
            b1_b = _ok(repo, "rev-parse", "HEAD")

            _ok(repo, "checkout", "-b", "staging-max", base_sha)
            verified = [
                {"commit": {"sha": s1_sha}, "pr_number": 51},
                {"commit": {"sha": b1_a}, "pr_number": 52, "issue_bundle_key": "issue:#800"},
                {"commit": {"sha": b1_b}, "pr_number": 53, "issue_bundle_key": "issue:#800"},
            ]
            replayed, ejected = rtgu.replay_verified_commits(
                verified,
                lambda args: _run_git(repo, args),
                max_replayed=2,
            )

            # #52 cannot ship without #53; rolled back cleanly to only #51 without false failure ejection
            self.assertEqual([it["pr_number"] for it in replayed], [51])
            self.assertEqual(ejected, [])
            self.assertTrue((repo / "s1.txt").exists())
            self.assertFalse((repo / "b1_a.txt").exists())
            self.assertEqual(int(_ok(repo, "rev-list", "--count", f"{base_sha}..HEAD")), 1)

    def test_p1_3_cross_batch_attestation_reruns_tier1_consolidation_both_unblock_and_block(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-p13-cross-") as tmp:
            repo, base_sha = _init_repo(Path(tmp))
            _ok(repo, "checkout", "-b", "release/2026-12-16", base_sha)
            (repo / "p1.txt").write_text("p1\n", encoding="utf-8")
            _ok(repo, "add", "p1.txt")
            _ok(repo, "commit", "-m", "feat: part 1 (#101)")
            sha_101 = _ok(repo, "rev-parse", "HEAD")

            (repo / "p2.txt").write_text("p2\n", encoding="utf-8")
            _ok(repo, "add", "p2.txt")
            _ok(repo, "commit", "-m", "feat: part 2 (#102)")
            sha_102 = _ok(repo, "rev-parse", "HEAD")

            (repo / "att.txt").write_text("att\n", encoding="utf-8")
            _ok(repo, "add", "att.txt")
            _ok(
                repo,
                "commit",
                "-m",
                f"chore: attest #102 (#200)\n\n{_attestation_block([sha_102])}",
            )
            sha_200 = _ok(repo, "rev-parse", "HEAD")

            meta_101 = _make_pr_meta(101, sha_101, closing_issues=[500])
            meta_102 = _make_pr_meta(102, sha_102, closing_issues=[500])
            meta_200 = _make_pr_meta(200, sha_200, closing_issues=[999])
            commit_shas = [sha_101, sha_102]
            pending = [sha_101, sha_102, sha_200]
            repo_name = "oahcom/AiMemoryBrainArchitecture"

            def fake_audit_lookahead(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                out = []
                for s in shas:
                    if s == sha_200:
                        out.append({"commit": {"sha": sha_200}, "pr_number": 200, "pr_meta": meta_200})
                return out, []

            # Case A: #101 was verified, #102 was unverified -> initial Tier 1 downgraded #101 with issue_bundle_blocked.
            # Cross-batch lookahead #200 attests #102 -> re-consolidation clears stale block and verifies BOTH!
            init_res = tier_mod.consolidate_integrated_items_by_issue(
                [{"commit": {"sha": sha_101}, "pr_number": 101, "pr_meta": meta_101}],
                [{"commit": {"sha": sha_102}, "pr_number": 102, "pr_meta": meta_102, "reason": "missing evidence"}],
                repo_name=repo_name,
            )
            self.assertEqual(init_res.verified_items, [])
            self.assertEqual(len(init_res.unverified_items), 2)

            ver_a, unv_a = rtsr._apply_cross_batch_retroactive_attestations(
                init_res.verified_items,
                init_res.unverified_items,
                commit_shas=commit_shas,
                pending=pending,
                tmpdir=str(repo),
                run_audit_fn=fake_audit_lookahead,
                repo_name=repo_name,
            )
            self.assertEqual([it["pr_number"] for it in ver_a], [101, 102])
            self.assertEqual(unv_a, [])
            self.assertTrue(all(it.get("issue_bundle_key") == "issue:#500" for it in ver_a))

            # Case B: BOTH #101 and #102 were unverified; lookahead #200 attests ONLY #102.
            # Re-consolidation MUST keep #102 blocked alongside unverified #101 (no partial-bundle leak!).
            init_b = tier_mod.consolidate_integrated_items_by_issue(
                [],
                [
                    {"commit": {"sha": sha_101}, "pr_number": 101, "pr_meta": meta_101, "reason": "missing evidence 101"},
                    {"commit": {"sha": sha_102}, "pr_number": 102, "pr_meta": meta_102, "reason": "missing evidence 102"},
                ],
                repo_name=repo_name,
            )
            ver_b, unv_b = rtsr._apply_cross_batch_retroactive_attestations(
                init_b.verified_items,
                init_b.unverified_items,
                commit_shas=commit_shas,
                pending=pending,
                tmpdir=str(repo),
                run_audit_fn=fake_audit_lookahead,
                repo_name=repo_name,
            )
            self.assertEqual(ver_b, [])
            self.assertEqual([it["pr_number"] for it in unv_b], [101, 102])
            by_pr_b = {it["pr_number"]: it for it in unv_b}
            self.assertIn("issue_bundle_blocked(issue:#500)", by_pr_b[102]["reason"])


if __name__ == "__main__":
    unittest.main()

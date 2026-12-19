"""Regression and fail-closed tests for recognizing main-promoted supersedes/attestation PRs."""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts" / "ci") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts" / "ci"))

from scripts.ci._release_train_attestation_helpers import parse_supersedes_commit_refs
from scripts.ci.release_train_integration import audit_integrated_commits


def _git(cwd: str, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp: str) -> str:
    _git(tmp, "init", "-b", "main")
    _git(tmp, "config", "user.name", "Test User")
    _git(tmp, "config", "user.email", "test@example.com")
    (Path(tmp) / "README.md").write_text("base\n", encoding="utf-8")
    _git(tmp, "add", "README.md")
    _git(tmp, "commit", "-m", "chore: base commit")
    return _git(tmp, "rev-parse", "HEAD").lower()


def _commit_file(tmp: str, rel: str, content: str, message: str) -> str:
    path = Path(tmp) / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    _git(tmp, "add", rel)
    _git(tmp, "commit", "-m", message)
    return _git(tmp, "rev-parse", "HEAD").lower()


def _pr_meta(pr_num: int, sha: str, *, base: str = "release/2026-12-19", state: str = "MERGED") -> Dict[str, Any]:
    return {
        "number": pr_num,
        "state": state,
        "mergedAt": "2026-12-19T12:00:00Z" if state == "MERGED" else None,
        "baseRefName": base,
        "headRefOid": "a" * 40,
        "mergeCommit": {"oid": sha},
        "labels": [],
    }


class TestMainPromotedAttestorSkip(unittest.TestCase):
    def test_parse_supersedes_commit_refs_strict(self) -> None:
        sha1 = "27cfd2cf2da0508a7efb6a5e746615be8608c1e1"
        sha2 = "1" * 40
        msg = (
            f"docs: reconcile\n\n"
            f"Aimba-Supersedes-Commit: {sha1}\n"
            f"<!-- aimba-supersedes-commit: {sha2} -->\n"
        )
        self.assertEqual(parse_supersedes_commit_refs(msg), frozenset({sha1, sha2}))
        # Code-fenced and inline markers must be ignored.
        fenced = f"```md\nAimba-Supersedes-Commit: {sha1}\n```\n`<!-- aimba-supersedes-commit: {sha2} -->`"
        self.assertEqual(parse_supersedes_commit_refs(fenced), frozenset())
        # Short / non-hex tokens fail closed.
        self.assertEqual(parse_supersedes_commit_refs("Aimba-Supersedes-Commit: 27cfd2cf2da0"), frozenset())
        self.assertEqual(parse_supersedes_commit_refs(f"Aimba-Supersedes-Commit: {sha1.upper()}"), frozenset())
        # A malformed non-hex marker co-occurring with a valid marker must fail closed on the whole message.
        mixed_trailer = f"Aimba-Supersedes-Commit: {sha1}\nAimba-Supersedes-Commit: not-a-sha\n"
        self.assertEqual(parse_supersedes_commit_refs(mixed_trailer), frozenset())
        mixed_html = f"<!-- aimba-supersedes-commit: {sha1} -->\n<!-- aimba-supersedes-commit: zzz-bad -->\n"
        self.assertEqual(parse_supersedes_commit_refs(mixed_html), frozenset())

    def test_cycle2_cherry_picked_attestor_in_already_replayed_clears_bare_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base_sha = _init_repo(tmp)
            _git(tmp, "checkout", "-b", "release/2026-12-19")
            # Bare commit mimicking 27cfd2cf2da0 sitting on release/2026-12-19.
            bare_sha = _commit_file(
                tmp,
                "workflow.yml",
                "cancel-in-progress: true\n",
                "chore(ci): enable concurrency cancel-in-progress",
            )
            # Attestor/superseder PR #4388 merged onto release/2026-12-19.
            att_block = json.dumps(
                {"version": 1, "attested_commits": [bare_sha], "reason": "superseded on release/2026-12-19"}
            )
            rel_pr_sha = _commit_file(
                tmp,
                "docs/reconcile-4388.md",
                "reconciled\n",
                f"docs(governance): reconcile bare commit (#4388)\n\n"
                f"Aimba-Supersedes-Commit: {bare_sha}\n"
                f"<!-- aimba-retroactive-attestation: {att_block} -->\n",
            )
            # Cycle 1 cherry-picked #4388 onto main (different SHA, identical patch-id).
            _git(tmp, "checkout", "main")
            _git(tmp, "cherry-pick", rel_pr_sha)
            main_sha = _git(tmp, "rev-parse", "HEAD").lower()
            self.assertNotEqual(main_sha, rel_pr_sha)

            metas = {4388: _pr_meta(4388, rel_pr_sha)}
            verified, unverified = audit_integrated_commits(
                [{"sha": bare_sha, "subject": "chore(ci): enable concurrency cancel-in-progress"}],
                fetch_pr_meta=lambda n: metas.get(n),
                verify_evidence=lambda m: (True, "ok"),
                repo_dir=tmp,
                resolve_pr_number=lambda sha: None,
                integration_branch="release/2026-12-19",
                main_sha=main_sha,
                already_replayed_shas={rel_pr_sha},
            )
            self.assertEqual(verified, [])
            self.assertEqual(unverified, [])
            self.assertTrue(base_sha != main_sha)

    def test_direct_ancestor_on_main_with_supersedes_clears_bare_commit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            _git(tmp, "checkout", "-b", "release/2026-12-19")
            bare_sha = _commit_file(tmp, "a.txt", "1\n", "bare commit without pr")
            sup_sha = _commit_file(
                tmp,
                "docs/sup.md",
                "sup\n",
                f"docs: supersede bare commit (#4356)\n\n<!-- aimba-supersedes-commit: {bare_sha} -->\n",
            )
            # Fast-forward main to include both commits (direct ancestor case).
            _git(tmp, "checkout", "main")
            _git(tmp, "merge", "--ff-only", sup_sha)
            main_sha = _git(tmp, "rev-parse", "HEAD").lower()

            metas = {4356: _pr_meta(4356, sup_sha)}
            verified, unverified = audit_integrated_commits(
                [{"sha": bare_sha, "subject": "bare commit without pr"}],
                fetch_pr_meta=lambda n: metas.get(n),
                verify_evidence=lambda m: (True, "ok"),
                repo_dir=tmp,
                resolve_pr_number=lambda sha: None,
                integration_branch="release/2026-12-19",
                main_sha=main_sha,
                already_replayed_shas=set(),
            )
            self.assertEqual(verified, [])
            self.assertEqual(unverified, [])

    def test_negative_truly_unattested_bare_commit_remains_unverified(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            main_sha = _init_repo(tmp)
            _git(tmp, "checkout", "-b", "release/2026-12-19")
            bare_sha = _commit_file(tmp, "evil.txt", "x\n", "chore: unattested bare commit")

            verified, unverified = audit_integrated_commits(
                [{"sha": bare_sha, "subject": "chore: unattested bare commit"}],
                fetch_pr_meta=lambda n: None,
                verify_evidence=lambda m: (True, "ok"),
                repo_dir=tmp,
                resolve_pr_number=lambda sha: None,
                integration_branch="release/2026-12-19",
                main_sha=main_sha,
                already_replayed_shas=set(),
            )
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 1)
            self.assertEqual(unverified[0]["commit"]["sha"], bare_sha)

    def test_negative_unverified_or_fenced_marker_on_main_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            _git(tmp, "checkout", "-b", "release/2026-12-19")
            bare_sha = _commit_file(tmp, "b.txt", "1\n", "bare commit")
            rel_pr_sha = _commit_file(
                tmp,
                "docs/reconcile-bad.md",
                "bad\n",
                f"docs: bad reconcile (#4399)\n\nAimba-Supersedes-Commit: {bare_sha}\n",
            )
            _git(tmp, "checkout", "main")
            _git(tmp, "cherry-pick", rel_pr_sha)
            main_sha = _git(tmp, "rev-parse", "HEAD").lower()

            # Evidence verification fails for #4399 -> must NOT skip bare_sha.
            metas = {4399: _pr_meta(4399, rel_pr_sha)}
            verified, unverified = audit_integrated_commits(
                [{"sha": bare_sha, "subject": "bare commit"}],
                fetch_pr_meta=lambda n: metas.get(n),
                verify_evidence=lambda m: (False, "missing review evidence"),
                repo_dir=tmp,
                resolve_pr_number=lambda sha: None,
                integration_branch="release/2026-12-19",
                main_sha=main_sha,
                already_replayed_shas={rel_pr_sha},
            )
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 1)
            self.assertEqual(unverified[0]["commit"]["sha"], bare_sha)

    def test_negative_mismatched_patch_id_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _init_repo(tmp)
            _git(tmp, "checkout", "-b", "release/2026-12-19")
            bare_sha = _commit_file(tmp, "c.txt", "1\n", "bare commit")
            rel_pr_sha = _commit_file(
                tmp,
                "docs/rel.md",
                "release content\n",
                f"docs: rel reconcile (#4400)\n\nAimba-Supersedes-Commit: {bare_sha}\n",
            )
            _git(tmp, "checkout", "main")
            main_sha = _commit_file(
                tmp,
                "docs/rel.md",
                "DIFFERENT content on main\n",
                f"docs: rel reconcile (#4400)\n\nAimba-Supersedes-Commit: {bare_sha}\n",
            )

            metas = {4400: _pr_meta(4400, rel_pr_sha)}
            verified, unverified = audit_integrated_commits(
                [{"sha": bare_sha, "subject": "bare commit"}],
                fetch_pr_meta=lambda n: metas.get(n),
                verify_evidence=lambda m: (True, "ok"),
                repo_dir=tmp,
                resolve_pr_number=lambda sha: None,
                integration_branch="release/2026-12-19",
                main_sha=main_sha,
                already_replayed_shas={rel_pr_sha},
            )
            self.assertEqual(verified, [])
            self.assertEqual(len(unverified), 1)
            self.assertEqual(unverified[0]["commit"]["sha"], bare_sha)


if __name__ == "__main__":
    unittest.main()

"""Real-Git regression tests for verified Aimba-Supersedes-Commit reconciliation
at the post-replay merge_back_conflict_with_release_branch stage.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Sequence

_CI_DIR = str(Path(__file__).resolve().parent)
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)

from _release_train_conflict_reconciliation import reconcile_post_replay_merge_back_conflict
from _release_train_git_probes import merge_tree_conflicts
from release_train_git_utils import replay_verified_commits


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=False,
    )


def _git_ok(repo: Path, *args: str) -> str:
    proc = _git(repo, *args)
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return proc.stdout.strip()


def _commit(repo: Path, files: Dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        _git_ok(repo, "add", rel)
    _git_ok(repo, "commit", "-m", msg)
    return _git_ok(repo, "rev-parse", "HEAD")


def _verified_superseder_item(pr_number: int, sha: str, superseded_sha: str, title: str) -> Dict[str, Any]:
    body = f"{title}\n\nAimba-Supersedes-Commit: {superseded_sha}\n"
    return {
        "pr_number": pr_number,
        "commit": {"sha": sha},
        "pr_meta": {"number": pr_number, "headRefOid": sha, "body": body},
        "review_evidence": {
            "verified_pr_body_sha256": hashlib.sha256(body.encode("utf-8")).hexdigest(),
            "verified_head_sha": sha,
            "verified_via": "ci_gate",
        },
    }


def _init_repo(repo: Path) -> None:
    _git_ok(repo, "init", "-b", "main")
    _git_ok(repo, "config", "user.name", "tester")
    _git_ok(repo, "config", "user.email", "tester@example.com")


class TestSupersedesMergeBackConflict(unittest.TestCase):
    def test_in_batch_bare_commit_and_attested_pr_reconcile_merge_back_conflict_with_supersedes(self) -> None:
        """Positive (in-batch stacked): bare commit A (attested by #4303) conflicts on wf.yml at cherry-pick
        AND on test_lifecycle.py at merge-back with release/*; in-batch verified B supersedes A on both.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-inbatch-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {
                    "wf.yml": "wf-base\n",
                    "test_lifecycle.py": "line1\nline2\nline3\n",
                    "attest_doc.md": "doc-base\n",
                },
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {
                    "wf.yml": "wf-from-bare-a\n",
                    "test_lifecycle.py": "line1-bare-a\nline2\nline3\n",
                },
                "chore: bare lifecycle edit",
            )
            sha_4303 = _commit(
                repo,
                {"attest_doc.md": "doc-from-4303\n"},
                "docs: attest bare commit (#4303)",
            )
            sha_b = _commit(
                repo,
                {
                    "wf.yml": "wf-from-main-hotfix\n",
                    "test_lifecycle.py": "line1-final-4376\nline2\nline3\n",
                },
                "fix: supersede bare lifecycle edit (#4376)",
            )
            _git_ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"wf.yml": "wf-from-main-hotfix\n"},
                "hotfix: main updates wf.yml",
            )
            _git_ok(repo, "checkout", "release/2026-12-19")
            _git_ok(repo, "merge", "--no-edit", "-X", "ours", "main")
            release_tip = _git_ok(repo, "rev-parse", "HEAD")

            _git_ok(repo, "checkout", "-B", "staging", main_sha)
            run_git = lambda args: _git(repo, *args)

            verified = [
                {"pr_number": None, "attested_by_pr": 4303, "commit": {"sha": sha_a}},
                {"pr_number": 4303, "commit": {"sha": sha_4303}},
                _verified_superseder_item(4376, sha_b, sha_a, "fix: supersede bare lifecycle edit (#4376)"),
            ]
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                replayed, ejected = replay_verified_commits(
                    verified, run_git, convergence_ref=release_tip,
                )

            self.assertEqual(ejected, [], f"unexpected ejections: {ejected}")
            self.assertEqual([r["pr_number"] for r in replayed], [None, 4303, 4376])
            self.assertEqual((repo / "test_lifecycle.py").read_text(encoding="utf-8"), "line1-final-4376\nline2\nline3\n")
            self.assertEqual((repo / "attest_doc.md").read_text(encoding="utf-8"), "doc-from-4303\n")
            mt_conflict, mt_files = merge_tree_conflicts(release_tip, "HEAD", run_git)
            self.assertFalse(mt_conflict, f"expected clean merge-tree, got {mt_files}")
            events = [json.loads(ln) for ln in buf.getvalue().splitlines() if ln.strip().startswith("{")]
            self.assertTrue(
                any(
                    ev.get("event") == "conflict_reconciliation_merge_back_defer_to_superseder"
                    and ev.get("trigger") == "verified_supersedes_merge_back"
                    and ev.get("commit_sha") == sha_a
                    and ev.get("supersedes_commit") == sha_b
                    for ev in events
                ),
                f"missing merge-back audit event in {events}",
            )

    def test_cross_batch_tail_superseder_pulled_and_preserves_non_conflicting_files(self) -> None:
        """Positive (cross-batch tail stacked): A touches clean_keep.py AND test_lifecycle.py;
        test_lifecycle.py hits merge-back conflict with release/*; external tail B supersedes A on
        test_lifecycle.py -> B is pulled atomically, both land cleanly, clean_keep.py preserved.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-tail-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {"clean_keep.py": "keep-base\n", "test_lifecycle.py": "v0\n"},
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {"clean_keep.py": "keep-from-a\n", "test_lifecycle.py": "v1-from-a\n"},
                "feat: commit A (#501)",
            )
            sha_b = _commit(
                repo,
                {"test_lifecycle.py": "v2-from-b\n"},
                "fix: commit B supersedes A (#502)",
            )
            release_tip = sha_b

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            run_git = lambda args: _git(repo, *args)

            item_a = {"pr_number": 501, "commit": {"sha": sha_a}}
            item_b = _verified_superseder_item(502, sha_b, sha_a, "fix: commit B supersedes A (#502)")

            def external_tail(target_sha: str) -> Sequence[Dict[str, Any]]:
                return [item_b] if target_sha.lower() == sha_a.lower() else []

            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                replayed, ejected = replay_verified_commits(
                    [item_a],
                    run_git,
                    convergence_ref=release_tip,
                    external_later_items_fn=external_tail,
                    commit_order={sha_a: 0, sha_b: 1},
                )

            self.assertEqual(ejected, [], f"unexpected ejections: {ejected}")
            self.assertEqual([r["pr_number"] for r in replayed], [501, 502])
            self.assertEqual((repo / "clean_keep.py").read_text(encoding="utf-8"), "keep-from-a\n")
            self.assertEqual((repo / "test_lifecycle.py").read_text(encoding="utf-8"), "v2-from-b\n")
            mt_conflict, mt_files = merge_tree_conflicts(release_tip, "HEAD", run_git)
            self.assertFalse(mt_conflict, f"expected clean merge-tree, got {mt_files}")
            events = [json.loads(ln) for ln in buf.getvalue().splitlines() if ln.strip().startswith("{")]
            self.assertTrue(
                any(
                    ev.get("event") == "conflict_reconciliation_merge_back_defer_to_superseder"
                    and ev.get("trigger") == "verified_supersedes_merge_back"
                    for ev in events
                ),
                f"missing merge-back defer audit event in {events}",
            )
            self.assertTrue(
                any(ev.get("event") == "conflict_reconciliation_supersedes_pulled_tail" for ev in events),
                f"missing pulled tail audit event in {events}",
            )

    def test_independent_superseder_restores_prev_head_and_amends_victim(self) -> None:
        """Positive (cross-batch tail independent): B is authored after test_lifecycle.py was reverted
        back to v0 on release/*, so B's diff applies cleanly to prev_head (v0) and conflicts with cur_head (v1).
        Reconciliation must restore test_lifecycle.py to prev_head, amend A keeping clean_keep.py,
        pull B atomically, and leave merge-tree clean.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-indep-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {"clean_keep.py": "keep-base\n", "test_lifecycle.py": "v0\n"},
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {"clean_keep.py": "keep-from-a\n", "test_lifecycle.py": "v1-from-a\n"},
                "feat: commit A (#511)",
            )
            # Intermediate commit reverts test_lifecycle.py back to v0, then B applies v0 -> v2
            _commit(repo, {"test_lifecycle.py": "v0\n"}, "revert: intermediate reset")
            sha_b = _commit(
                repo,
                {"test_lifecycle.py": "v2-from-b\n"},
                "fix: independent B supersedes A (#512)",
            )
            release_tip = sha_b

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            run_git = lambda args: _git(repo, *args)

            item_a = {"pr_number": 511, "commit": {"sha": sha_a}}
            item_b = _verified_superseder_item(512, sha_b, sha_a, "fix: independent B supersedes A (#512)")

            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                replayed, ejected = replay_verified_commits(
                    [item_a],
                    run_git,
                    convergence_ref=release_tip,
                    external_later_items_fn=lambda s: [item_b] if s.lower() == sha_a.lower() else [],
                    commit_order={sha_a: 0, sha_b: 1},
                )

            self.assertEqual(ejected, [], f"unexpected ejections: {ejected}")
            self.assertEqual([r["pr_number"] for r in replayed], [511, 512])
            self.assertEqual((repo / "clean_keep.py").read_text(encoding="utf-8"), "keep-from-a\n")
            self.assertEqual((repo / "test_lifecycle.py").read_text(encoding="utf-8"), "v2-from-b\n")
            mt_conflict, mt_files = merge_tree_conflicts(release_tip, "HEAD", run_git)
            self.assertFalse(mt_conflict, f"expected clean merge-tree, got {mt_files}")
            events = [json.loads(ln) for ln in buf.getvalue().splitlines() if ln.strip().startswith("{")]
            self.assertTrue(
                any(
                    ev.get("event") == "conflict_reconciliation_drop"
                    and ev.get("trigger") == "verified_supersedes_merge_back"
                    and ev.get("dropped_paths") == ["test_lifecycle.py"]
                    for ev in events
                ),
                f"missing amend drop audit event in {events}",
            )

    def test_fail_closed_without_valid_supersedes_still_ejects_commit(self) -> None:
        """Negative 1: Without a valid Aimba-Supersedes-Commit covering A, merge-back conflict ejects A."""
        with tempfile.TemporaryDirectory(prefix="art-mb-nosup-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(repo, {"test_lifecycle.py": "v0\n", "other.py": "o0\n"}, "chore: base")
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(repo, {"test_lifecycle.py": "v1-from-a\n"}, "feat: A (#601)")
            sha_b = _commit(repo, {"test_lifecycle.py": "v2-from-b\n"}, "fix: B without supersedes (#602)")
            release_tip = sha_b

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            run_git = lambda args: _git(repo, *args)

            item_a = {"pr_number": 601, "commit": {"sha": sha_a}}
            item_b_no_sup = {
                "pr_number": 602,
                "commit": {"sha": sha_b},
                "pr_meta": {"number": 602, "headRefOid": sha_b, "body": "no supersedes here"},
            }
            replayed, ejected = replay_verified_commits(
                [item_a],
                run_git,
                convergence_ref=release_tip,
                external_later_items_fn=lambda _s: [item_b_no_sup],
            )
            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["commit"], sha_a)
            self.assertIn("merge_back_conflict_with_release_branch", ejected[0]["reason"])

    def test_fail_closed_when_pulled_superseder_fails_replay_rolls_back_victim(self) -> None:
        """Negative 2: When pulled independent superseder B itself fails to replay,
        eject_unbacked_supersedes_replays must fail-closed roll back and eject A with
        supersedes_commit_not_replayed.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-unbacked-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {"clean_keep.py": "keep0\n", "test_lifecycle.py": "v0\n", "b_conflict.py": "c0\n"},
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {"clean_keep.py": "keep-a\n", "test_lifecycle.py": "v1-from-a\n"},
                "feat: A (#701)",
            )
            _commit(repo, {"test_lifecycle.py": "v0\n"}, "revert: intermediate reset")
            sha_b = _commit(
                repo,
                {"test_lifecycle.py": "v2-from-b\n", "b_conflict.py": "c-from-b\n"},
                "fix: B supersedes A but conflicts on b_conflict.py (#702)",
            )
            _git_ok(repo, "checkout", "main")
            main_sha = _commit(
                repo,
                {"b_conflict.py": "c-from-main-hotfix\n"},
                "hotfix: main breaks B on b_conflict.py",
            )
            _git_ok(repo, "checkout", "release/2026-12-19")
            _git_ok(repo, "merge", "--no-edit", "-X", "ours", "main")
            release_tip = _git_ok(repo, "rev-parse", "HEAD")

            _git_ok(repo, "checkout", "-B", "staging", main_sha)
            run_git = lambda args: _git(repo, *args)

            item_a = {"pr_number": 701, "commit": {"sha": sha_a}}
            item_b = _verified_superseder_item(702, sha_b, sha_a, "fix: B (#702)")

            replayed, ejected = replay_verified_commits(
                [item_a],
                run_git,
                convergence_ref=release_tip,
                external_later_items_fn=lambda s: [item_b] if s.lower() == sha_a.lower() else [],
                commit_order={sha_a: 0, sha_b: 1},
            )
            self.assertEqual(replayed, [], f"A must not survive when B fails: {replayed}")
            reasons_by_sha = {e["commit"]: e["reason"] for e in ejected}
            self.assertEqual(reasons_by_sha.get(sha_a), "supersedes_commit_not_replayed")
            self.assertEqual((repo / "clean_keep.py").read_text(encoding="utf-8"), "keep0\n")

    def test_fail_closed_when_pre_commit_head_already_conflicts_on_file(self) -> None:
        """Negative 3: If pre_commit_head itself already conflicts with convergence_ref on F,
        post-replay reconciliation must never strip F even with a valid superseder B.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-prehead-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(repo, {"test_lifecycle.py": "v0\n", "other.py": "o0\n"}, "chore: base")
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(repo, {"test_lifecycle.py": "v1-a\n", "other.py": "o1-a\n"}, "feat: A (#801)")
            sha_b = _commit(repo, {"test_lifecycle.py": "v2-b\n"}, "fix: B (#802)")
            release_tip = sha_b

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            prev_head = _commit(repo, {"test_lifecycle.py": "v-prehead-conflict\n"}, "hotfix: prehead conflict")
            cur_head = _commit(repo, {"test_lifecycle.py": "v-cur-after-a\n", "other.py": "o1-a\n"}, "replayed A")

            run_git = lambda args: _git(repo, *args)
            mt_prev, prev_files = merge_tree_conflicts(release_tip, prev_head, run_git)
            self.assertTrue(mt_prev and "test_lifecycle.py" in prev_files)

            item_b = _verified_superseder_item(802, sha_b, sha_a, "fix: B (#802)")
            credit: Dict[str, str] = {}
            pulled: List[Dict[str, Any]] = []
            status = reconcile_post_replay_merge_back_conflict(
                sha_a,
                prev_head,
                cur_head,
                [item_b],
                release_tip,
                run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                supersedes_credit_out=credit,
                pulled_superseder_out=pulled,
            )
            self.assertEqual(status, "replayed")
            self.assertEqual(credit, {})
            self.assertEqual(pulled, [])
            self.assertEqual(_git_ok(repo, "rev-parse", "HEAD"), cur_head)


    def test_pure_doc_reconciliation_pr_restores_victim_conflict_file_to_prev_head(self) -> None:
        """P0: Pure-doc reconciliation PR (#4388, touching only docs/report.md) declaring
        Aimba-Supersedes-Commit: <A> must reconcile A's merge-back conflict on F when a later
        commit on release/* (#4376) already overwrote F, restoring F to prev_head and landing A + B.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-puredoc-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {"clean_keep.py": "keep-base\n", "test_lifecycle.py": "v0\n"},
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {"clean_keep.py": "keep-from-a\n", "test_lifecycle.py": "v1-from-a\n"},
                "feat: commit A (#901)",
            )
            # Later commit #4376 on release/* overwrites test_lifecycle.py
            _commit(
                repo,
                {"test_lifecycle.py": "v2-from-4376\n"},
                "fix: overwrite test_lifecycle.py (#4376)",
            )
            # Pure-doc reconciliation PR #4388 only adds docs/report.md and declares Aimba-Supersedes-Commit: A
            sha_b = _commit(
                repo,
                {"docs/report.md": "reconciliation report for A\n"},
                "docs: reconciliation report superseding A (#4388)",
            )
            release_tip = sha_b

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            run_git = lambda args: _git(repo, *args)

            item_a = {"pr_number": 901, "commit": {"sha": sha_a}}
            item_b = _verified_superseder_item(
                4388, sha_b, sha_a, "docs: reconciliation report superseding A (#4388)",
            )

            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                replayed, ejected = replay_verified_commits(
                    [item_a],
                    run_git,
                    convergence_ref=release_tip,
                    external_later_items_fn=lambda s: [item_b] if s.lower() == sha_a.lower() else [],
                    commit_order={sha_a: 0, sha_b: 1},
                )

            self.assertEqual(ejected, [], f"unexpected ejections: {ejected}")
            self.assertEqual([r["pr_number"] for r in replayed], [901, 4388])
            self.assertEqual((repo / "clean_keep.py").read_text(encoding="utf-8"), "keep-from-a\n")
            self.assertEqual((repo / "test_lifecycle.py").read_text(encoding="utf-8"), "v0\n")
            self.assertEqual((repo / "docs/report.md").read_text(encoding="utf-8"), "reconciliation report for A\n")
            mt_conflict, mt_files = merge_tree_conflicts(release_tip, "HEAD", run_git)
            self.assertFalse(mt_conflict, f"expected clean merge-tree, got {mt_files}")

    def test_pass2_isolation_preserves_reconciled_supersedes_pair_when_unrelated_commit_conflicts(self) -> None:
        """P1: When Pass 1 reconciles an independent-superseder pair (A, B) and an unrelated commit C
        in the same batch triggers _isolate_convergence_conflicts Pass 2, Pass 2 must also run
        reconcile_merge_back so C is isolated while (A, B) both survive intact.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-pass2-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {
                    "clean_keep.py": "keep-base\n",
                    "test_lifecycle.py": "v0\n",
                    "unrelated_conflict.py": "u0\n",
                },
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {"clean_keep.py": "keep-from-a\n", "test_lifecycle.py": "v1-from-a\n"},
                "feat: commit A (#911)",
            )
            _commit(repo, {"test_lifecycle.py": "v0\n"}, "revert: intermediate reset")
            sha_b = _commit(
                repo,
                {"test_lifecycle.py": "v2-from-b\n"},
                "fix: independent B supersedes A (#912)",
            )
            sha_c = _commit(
                repo,
                {"unrelated_conflict.py": "u1-from-c\n"},
                "feat: unrelated C (#913)",
            )
            # Later unincluded commit on release/* diverges unrelated_conflict.py so C hits merge-back conflict
            release_tip = _commit(
                repo,
                {"unrelated_conflict.py": "u2-on-release\n"},
                "chore: release tip diverges unrelated_conflict.py",
            )

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            run_git = lambda args: _git(repo, *args)

            item_a = {"pr_number": 911, "commit": {"sha": sha_a}}
            item_b = _verified_superseder_item(912, sha_b, sha_a, "fix: independent B supersedes A (#912)")
            item_c = {"pr_number": 913, "commit": {"sha": sha_c}}

            replayed, ejected = replay_verified_commits(
                [item_a, item_b, item_c],
                run_git,
                convergence_ref=release_tip,
            )

            self.assertEqual([r["pr_number"] for r in replayed], [911, 912], f"ejected={ejected}")
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 913)
            self.assertIn("merge_back_conflict_with_release_branch", ejected[0]["reason"])
            self.assertIn("unrelated_conflict.py", ejected[0]["reason"])
            self.assertEqual((repo / "clean_keep.py").read_text(encoding="utf-8"), "keep-from-a\n")
            self.assertEqual((repo / "test_lifecycle.py").read_text(encoding="utf-8"), "v2-from-b\n")
            mt_conflict, mt_files = merge_tree_conflicts(release_tip, "HEAD", run_git)
            self.assertFalse(mt_conflict, f"expected clean merge-tree, got {mt_files}")

    def test_supersedes_credit_out_none_reconciles_without_silent_rollback(self) -> None:
        """Calling reconcile_post_replay_merge_back_conflict with supersedes_credit_out=None
        must still resolve supersedes_sha via internal credit_map and reconcile cleanly.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-credit-none-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {"clean_keep.py": "keep0\n", "test_lifecycle.py": "v0\n"},
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {"clean_keep.py": "keep-a\n", "test_lifecycle.py": "v1-a\n"},
                "feat: A (#921)",
            )
            _commit(repo, {"test_lifecycle.py": "v2-4376\n"}, "fix: overwrite (#4376)")
            sha_b = _commit(
                repo,
                {"docs/audit_note.md": "pure doc reconciliation\n"},
                "docs: reconcile A (#922)",
            )
            release_tip = sha_b

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            prev_head = _commit(repo, {"main_only.py": "m1\n"}, "chore: main diverges")
            _git_ok(repo, "cherry-pick", sha_a)
            cur_head = _git_ok(repo, "rev-parse", "HEAD")
            run_git = lambda args: _git(repo, *args)

            item_b = _verified_superseder_item(922, sha_b, sha_a, "docs: reconcile A (#922)")
            status = reconcile_post_replay_merge_back_conflict(
                sha_a,
                prev_head,
                cur_head,
                [item_b],
                release_tip,
                run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                supersedes_credit_out=None,
            )
            self.assertEqual(status, "replayed")
            self.assertNotEqual(_git_ok(repo, "rev-parse", "HEAD"), cur_head)
            self.assertEqual((repo / "clean_keep.py").read_text(encoding="utf-8"), "keep-a\n")
            self.assertEqual((repo / "test_lifecycle.py").read_text(encoding="utf-8"), "v0\n")
            mt_conflict, mt_files = merge_tree_conflicts(release_tip, "HEAD", run_git)
            self.assertFalse(mt_conflict, f"expected clean merge-tree, got {mt_files}")

    def test_fail_closed_non_doc_disjoint_code_pr_cannot_bypass_pure_doc_branch(self) -> None:
        """Fail-Closed: a disjoint non-doc code PR (e.g. scripts/unrelated_tool.py) declaring
        Aimba-Supersedes-Commit: <A> must NOT bypass the pure-doc branch when it does not touch F.
        """
        with tempfile.TemporaryDirectory(prefix="art-mb-nondoc-") as td:
            repo = Path(td)
            _init_repo(repo)
            base_sha = _commit(
                repo,
                {"clean_keep.py": "keep0\n", "test_lifecycle.py": "v0\n"},
                "chore: base",
            )
            _git_ok(repo, "checkout", "-b", "release/2026-12-19", base_sha)
            sha_a = _commit(
                repo,
                {"clean_keep.py": "keep-a\n", "test_lifecycle.py": "v1-a\n"},
                "feat: A (#931)",
            )
            _commit(repo, {"test_lifecycle.py": "v2-later\n"}, "fix: overwrite (#932)")
            sha_b = _commit(
                repo,
                {"scripts/unrelated_tool.py": "print('unrelated')\n"},
                "feat: unrelated code PR claiming supersedes A (#933)",
            )
            release_tip = sha_b

            _git_ok(repo, "checkout", "-B", "staging", base_sha)
            run_git = lambda args: _git(repo, *args)

            item_a = {"pr_number": 931, "commit": {"sha": sha_a}}
            item_b = _verified_superseder_item(933, sha_b, sha_a, "feat: unrelated code PR (#933)")
            replayed, ejected = replay_verified_commits(
                [item_a, item_b],
                run_git,
                convergence_ref=release_tip,
            )
            self.assertEqual([r["pr_number"] for r in replayed], [933])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 931)
            self.assertIn("merge_back_conflict_with_release_branch", ejected[0]["reason"])
            self.assertIn("test_lifecycle.py", ejected[0]["reason"])

if __name__ == "__main__":
    unittest.main()

"""Real-git unit & integration tests for verified main-landed supersedes reconciliation (Issue #451)."""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_CI_DIR = Path(__file__).resolve().parent
if str(_CI_DIR) not in sys.path:
    sys.path.insert(0, str(_CI_DIR))

from _release_train_attested_replay import (
    build_tail_supersedes_provider,
    rollback_unpaired_replayed_commits,
)
from _release_train_conflict_reconciliation import (
    _extract_superseded_commit_refs,
    _is_commit_already_landed_on_head,
    _matches_commit_sha,
    eject_unbacked_supersedes_replays,
    load_tail_supersedes_candidates,
    reconcile_post_replay_merge_back_conflict,
    select_conflict_reconciliation_strategy,
)
from release_train_git_utils import (
    merge_tree_conflicts,
    replay_verified_commits,
)


def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=check,
    )


def _init_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


def _commit_file(repo: Path, rel_path: str, content: str, message: str) -> str:
    full = repo / rel_path
    full.parent.mkdir(parents=True, exist_ok=True)
    full.write_text(content, encoding="utf-8")
    _git(repo, "add", rel_path)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _commit_files(repo: Path, files: Dict[str, str], message: str) -> str:
    for rel_path, content in files.items():
        full = repo / rel_path
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_text(content, encoding="utf-8")
        _git(repo, "add", rel_path)
    _git(repo, "commit", "-m", message)
    return _git(repo, "rev-parse", "HEAD").stdout.strip()


def _make_verified_item(
    sha: str,
    pr_number: int,
    *,
    supersedes_commits: Sequence[str] = (),
    body: str = "",
    include_body_digest: bool = True,
    merged_at: str = "2026-12-15T00:00:00Z",
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    review_evidence: Dict[str, Any] = {
        "verified_head_sha": sha,
        "verified_via": "owner_review_evidence",
    }
    if supersedes_commits:
        review_evidence["supersedes_commits"] = list(supersedes_commits)
    if body and include_body_digest:
        review_evidence["verified_pr_body_sha256"] = hashlib.sha256(body.encode("utf-8")).hexdigest()
    item: Dict[str, Any] = {
        "pr_number": pr_number,
        "commit": {"sha": sha, "subject": f"PR #{pr_number}"},
        "pr_meta": {
            "number": pr_number,
            "state": "MERGED",
            "mergedAt": merged_at,
            "headRefOid": sha,
            "mergeCommit": {"oid": sha},
            "body": body,
        },
        "review_evidence": review_evidence,
    }
    if extra:
        item.update(extra)
    return item


def _parse_audit_events(stderr_text: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    for line in stderr_text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and "event" in obj:
            events.append(obj)
    return events


class TestMainLandedSupersedesReconciliation(unittest.TestCase):
    """Verify fail-closed reconciliation when verified superseding PRs are already on main."""

    def test_main_landed_cherry_picked_superseder_reconciles_without_false_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_files(repo, {"shared.py": "v = 0\n", "keep.py": "k = 0\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")

            victim_sha = _commit_files(
                repo,
                {"shared.py": "v = 1  # victim\n", "keep.py": "k = 1  # keep\n"},
                "PR #3945: victim change",
            )
            sup_sha = _commit_file(
                repo,
                "shared.py",
                "v = 2  # final superseder\n",
                f"PR #4334: supersede victim\n\nAimba-Supersedes-Commit: {victim_sha}",
            )
            release_tip = sup_sha

            _git(repo, "checkout", "main")
            _commit_file(repo, "shared.py", "v = 99  # main hotfix\n", "main hotfix")
            # Promote superseder to main via cherry-pick -x (producing a distinct main commit with footer).
            cp = _git(repo, "cherry-pick", "-x", "-X", "theirs", sup_sha, check=False)
            self.assertEqual(cp.returncode, 0, cp.stderr)
            main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()
            self.assertNotEqual(main_tip, sup_sha)

            victim_item = _make_verified_item(victim_sha, 3945)
            sup_item = _make_verified_item(sup_sha, 4334, supersedes_commits=[victim_sha])

            audited_batches: List[List[str]] = []

            def run_audit_fn(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
                audited_batches.append(list(shas))
                return ([sup_item] if sup_sha in shas else []), []

            provider = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha, sup_sha],
                already_replayed_shas={sup_sha},
                in_batch_verified=[victim_item],
                run_audit_fn=run_audit_fn,
                full_convergence_ref=release_tip,
            )

            _git(repo, "checkout", "-b", "staging", main_tip)
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                replayed, ejected = replay_verified_commits(
                    [victim_item],
                    run_git,
                    convergence_ref=release_tip,
                    external_later_items_fn=provider,
                )

            self.assertEqual(audited_batches, [[sup_sha]])
            self.assertEqual(ejected, [])
            self.assertEqual([it["pr_number"] for it in replayed], [3945])
            # Non-conflicting hunk survived, main's superseded file kept intact, no duplicate replay.
            self.assertEqual((repo / "keep.py").read_text(encoding="utf-8"), "k = 1  # keep\n")
            self.assertEqual((repo / "shared.py").read_text(encoding="utf-8"), "v = 2  # final superseder\n")
            events = _parse_audit_events(stderr_buf.getvalue())
            drop_ev = [e for e in events if e.get("event") == "conflict_reconciliation_drop"]
            self.assertEqual(len(drop_ev), 1)
            self.assertEqual(drop_ev[0]["supersedes_commit"], sup_sha)
            self.assertTrue(drop_ev[0].get("supersedes_landed_on_main"))
            self.assertFalse(any(e.get("event") == "conflict_reconciliation_supersedes_pulled_tail" for e in events))

    def test_main_landed_tree_equivalent_squash_superseder_reconciles(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_files(repo, {"shared.py": "v = 0\n", "keep.py": "k = 0\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_files(
                repo,
                {"shared.py": "v = 1\n", "keep.py": "k = 1\n"},
                "PR #4046: victim",
            )
            sup_sha = _commit_file(repo, "shared.py", "v = 2\n", "PR #4380: superseder")

            # Re-author identical change directly on main (no cherry-pick footer, not direct ancestor).
            _git(repo, "checkout", "main")
            main_tip = _commit_file(repo, "shared.py", "v = 2\n", "squash landing of #4380 without footer")
            self.assertTrue(_is_commit_already_landed_on_head(sup_sha, main_tip, run_git))

            victim_item = _make_verified_item(victim_sha, 4046)
            sup_item = _make_verified_item(sup_sha, 4380, supersedes_commits=[victim_sha])
            provider = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha, sup_sha],
                already_replayed_shas={sup_sha},
                in_batch_verified=[victim_item],
                run_audit_fn=lambda shas: ([sup_item] if sup_sha in shas else [], []),
                full_convergence_ref=sup_sha,
            )

            _git(repo, "checkout", "-b", "staging", main_tip)
            replayed, ejected = replay_verified_commits(
                [victim_item],
                run_git,
                convergence_ref=sup_sha,
                external_later_items_fn=provider,
            )
            self.assertEqual(ejected, [])
            self.assertEqual([it["pr_number"] for it in replayed], [4046])
            self.assertEqual((repo / "keep.py").read_text(encoding="utf-8"), "k = 1\n")

    def test_main_landed_superseder_skipped_empty_victim_no_false_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_file(repo, "only.py", "v = 0\n", "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_file(repo, "only.py", "v = 1\n", "PR #4023: victim")
            sup_sha = _commit_file(repo, "only.py", "v = 2\n", "PR #4359: superseder")

            _git(repo, "checkout", "main")
            _commit_file(repo, "only.py", "v = 99\n", "main hotfix")
            _git(repo, "cherry-pick", "-x", "-X", "theirs", sup_sha)
            main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()

            victim_item = _make_verified_item(victim_sha, 4023)
            sup_item = _make_verified_item(sup_sha, 4359, supersedes_commits=[victim_sha])
            provider = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha, sup_sha],
                already_replayed_shas={sup_sha},
                in_batch_verified=[victim_item],
                run_audit_fn=lambda shas: ([sup_item] if sup_sha in shas else [], []),
                full_convergence_ref=sup_sha,
            )

            _git(repo, "checkout", "-b", "staging", main_tip)
            replayed, ejected = replay_verified_commits(
                [victim_item],
                run_git,
                convergence_ref=sup_sha,
                external_later_items_fn=provider,
            )
            self.assertEqual(ejected, [])
            self.assertEqual(replayed, [])
            self.assertEqual((repo / "only.py").read_text(encoding="utf-8"), "v = 2\n")

    def test_direct_ancestor_superseder_on_main_is_accepted_without_pull(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_file(repo, "a.py", "v = 0\n", "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_file(repo, "a.py", "v = 1\n", "victim")
            sup_sha = _commit_file(repo, "a.py", "v = 2\n", "superseder")

            # Fast-forward main to include sup_sha directly as ancestor.
            _git(repo, "checkout", "main")
            _git(repo, "merge", "--ff-only", sup_sha)
            main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()

            sup_item = _make_verified_item(sup_sha, 4329, supersedes_commits=[victim_sha])
            credit: Dict[str, Any] = {}
            pulled: List[Any] = []
            strategy = select_conflict_reconciliation_strategy(
                victim_sha,
                {"a.py"},
                [],
                sup_sha,
                run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                extract_superseded_refs_fn=_extract_superseded_commit_refs,
                matches_commit_sha_fn=_matches_commit_sha,
                supersedes_credit_out=credit,
                external_later_items_fn=lambda _s: [sup_item],
                pulled_superseder_out=pulled,
                head_ref=main_tip,
            )
            self.assertEqual(strategy, "ours")
            self.assertEqual(pulled, [])
            self.assertEqual(credit[victim_sha], {f"main:{sup_sha}"})

    def test_unverified_or_ejected_pr_on_main_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_file(repo, "a.py", "v = 0\n", "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_file(repo, "a.py", "v = 1\n", "victim")
            sup_sha = _commit_file(repo, "a.py", "v = 2\n", "unverified superseder")

            _git(repo, "checkout", "main")
            _commit_file(repo, "a.py", "v = 99\n", "main hotfix")
            _git(repo, "cherry-pick", "-x", "-X", "theirs", sup_sha)
            main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()

            victim_item = _make_verified_item(victim_sha, 3945)
            provider = build_tail_supersedes_provider(
                raw_commit_shas=[victim_sha, sup_sha],
                already_replayed_shas={sup_sha},
                in_batch_verified=[victim_item],
                # Auditor rejects sup_sha as unverified.
                run_audit_fn=lambda shas: ([], [{"commit": {"sha": s}, "reason": "unverified"} for s in shas]),
                full_convergence_ref=sup_sha,
            )
            self.assertEqual(provider(victim_sha), [])

            _git(repo, "checkout", "-b", "staging", main_tip)
            replayed, ejected = replay_verified_commits(
                [victim_item],
                run_git,
                convergence_ref=sup_sha,
                external_later_items_fn=provider,
            )
            self.assertEqual(replayed, [])
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["commit"], victim_sha)

    def test_missing_verified_pr_body_sha256_on_main_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_file(repo, "a.py", "v = 0\n", "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_file(repo, "a.py", "v = 1\n", "victim")
            sup_sha = _commit_file(repo, "a.py", "v = 2\n", "superseder")

            _git(repo, "checkout", "main")
            _commit_file(repo, "a.py", "v = 99\n", "main hotfix")
            _git(repo, "cherry-pick", "-x", "-X", "theirs", sup_sha)
            main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()

            body = f"Aimba-Supersedes-Commit: {victim_sha}\n"
            # Missing verified_pr_body_sha256 -> must fail closed.
            unverified_body_sup = _make_verified_item(
                sup_sha,
                4334,
                body=body,
                include_body_digest=False,
                extra={"supersedes_already_landed_on_main": True},
            )
            self.assertIsNone(
                select_conflict_reconciliation_strategy(
                    victim_sha,
                    {"a.py"},
                    [],
                    sup_sha,
                    run_git,
                    merge_tree_conflicts_fn=merge_tree_conflicts,
                    extract_superseded_refs_fn=_extract_superseded_commit_refs,
                    matches_commit_sha_fn=_matches_commit_sha,
                    external_later_items_fn=lambda _s: [unverified_body_sup],
                    head_ref=main_tip,
                )
            )
            # With matching verified_pr_body_sha256 -> passes.
            verified_body_sup = _make_verified_item(
                sup_sha,
                4334,
                body=body,
                include_body_digest=True,
                extra={"supersedes_already_landed_on_main": True},
            )
            self.assertEqual(
                select_conflict_reconciliation_strategy(
                    victim_sha,
                    {"a.py"},
                    [],
                    sup_sha,
                    run_git,
                    merge_tree_conflicts_fn=merge_tree_conflicts,
                    extract_superseded_refs_fn=_extract_superseded_commit_refs,
                    matches_commit_sha_fn=_matches_commit_sha,
                    external_later_items_fn=lambda _s: [verified_body_sup],
                    head_ref=main_tip,
                ),
                "ours",
            )

    def test_false_main_landed_flag_empty_commit_and_prose_footer_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_file(repo, "a.py", "v = 0\n", "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_file(repo, "a.py", "v = 1\n", "victim")
            unlanded_sup_sha = _commit_file(repo, "a.py", "v = 2\n", "unlanded superseder")
            _git(repo, "commit", "--allow-empty", "-m", "empty commit")
            empty_sha = _git(repo, "rev-parse", "HEAD").stdout.strip()

            _git(repo, "checkout", "main")
            # Mention cherry-pick phrase only in prose (NOT a standalone footer line).
            main_tip = _commit_file(
                repo,
                "other.py",
                "o = 1\n",
                f"note: discussing (cherry picked from commit {unlanded_sup_sha}) in prose only",
            )

            self.assertFalse(_is_commit_already_landed_on_head(unlanded_sup_sha, main_tip, run_git))
            self.assertFalse(_is_commit_already_landed_on_head(empty_sha, main_tip, run_git))

            for forged_flag in (True, "yes"):
                forged_item = _make_verified_item(
                    unlanded_sup_sha,
                    4999,
                    supersedes_commits=[victim_sha],
                    extra={"supersedes_already_landed_on_main": forged_flag},
                )
                self.assertIsNone(
                    select_conflict_reconciliation_strategy(
                        victim_sha,
                        {"a.py"},
                        [],
                        unlanded_sup_sha,
                        run_git,
                        merge_tree_conflicts_fn=merge_tree_conflicts,
                        extract_superseded_refs_fn=_extract_superseded_commit_refs,
                        matches_commit_sha_fn=_matches_commit_sha,
                        external_later_items_fn=lambda _s: [forged_item],
                        head_ref=main_tip,
                    )
                )

            empty_item = _make_verified_item(
                empty_sha,
                5000,
                supersedes_commits=[victim_sha],
                extra={"supersedes_already_landed_on_main": True},
            )
            self.assertIsNone(
                select_conflict_reconciliation_strategy(
                    victim_sha,
                    {"a.py"},
                    [],
                    empty_sha,
                    run_git,
                    merge_tree_conflicts_fn=merge_tree_conflicts,
                    extract_superseded_refs_fn=_extract_superseded_commit_refs,
                    matches_commit_sha_fn=_matches_commit_sha,
                    external_later_items_fn=lambda _s: [empty_item],
                    head_ref=main_tip,
                )
            )

    def test_post_cutoff_superseder_on_main_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_file(repo, "a.py", "v = 0\n", "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_file(repo, "a.py", "v = 1\n", "victim")
            sup_sha = _commit_file(repo, "a.py", "v = 2\n", "post-cutoff superseder")

            _git(repo, "checkout", "main")
            _git(repo, "cherry-pick", "-x", "-X", "theirs", sup_sha)
            main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # PR #4432 cutoff is 2026-12-21T02:27:30Z; post-cutoff mergedAt MUST fail closed.
            post_cutoff_sup = _make_verified_item(
                sup_sha,
                4450,
                supersedes_commits=[victim_sha],
                merged_at="2026-12-22T00:00:00Z",
                extra={"supersedes_already_landed_on_main": True},
            )
            self.assertIsNone(
                select_conflict_reconciliation_strategy(
                    victim_sha,
                    {"a.py"},
                    [],
                    sup_sha,
                    run_git,
                    merge_tree_conflicts_fn=merge_tree_conflicts,
                    extract_superseded_refs_fn=_extract_superseded_commit_refs,
                    matches_commit_sha_fn=_matches_commit_sha,
                    external_later_items_fn=lambda _s: [post_cutoff_sup],
                    head_ref=main_tip,
                )
            )

    def test_post_replay_merge_back_p1_1_partial_vs_full_path_coverage_for_main_landed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            run_git = lambda args: _git(repo, *args, check=False)

            _commit_files(repo, {"p1.py": "a = 0\n", "p2.py": "b = 0\n", "ok.py": "c = 0\n"}, "base")
            _git(repo, "checkout", "-b", "release/2026-12-22")
            victim_sha = _commit_files(
                repo,
                {"p1.py": "a = 1\n", "p2.py": "b = 1\n", "ok.py": "c = 1\n"},
                "victim touches p1, p2, ok",
            )
            # Partial superseder only touches p1.py, NOT p2.py.
            partial_sup_sha = _commit_file(repo, "p1.py", "a = 2\n", "partial superseder")
            # Full superseder touches both p1.py and p2.py.
            full_sup_sha = _commit_files(
                repo,
                {"p1.py": "a = 3\n", "p2.py": "b = 3\n"},
                "full superseder",
            )

            # Main has divergent changes on both p1.py and p2.py via cherry-picking full_sup_sha.
            _git(repo, "checkout", "main")
            _commit_files(repo, {"p1.py": "a = 90\n", "p2.py": "b = 90\n"}, "main base")
            _git(repo, "cherry-pick", "-x", "-X", "theirs", partial_sup_sha)
            _git(repo, "cherry-pick", "-x", "-X", "theirs", full_sup_sha)
            main_tip = _git(repo, "rev-parse", "HEAD").stdout.strip()

            # Stage a commit on staging that introduces merge-back conflicts on both p1.py and p2.py
            # against full_sup_sha (convergence_ref) while prev_head (main_tip) has zero conflicts.
            _git(repo, "checkout", "-b", "staging", main_tip)
            cur_head = _commit_files(
                repo,
                {"p1.py": "a = 1\n", "p2.py": "b = 1\n", "ok.py": "c = 1\n"},
                "replayed victim creating merge-back conflict on p1 & p2",
            )
            # Verify merge-back conflict exists on both p1.py and p2.py against full_sup_sha.
            mt_c, mt_files = merge_tree_conflicts(full_sup_sha, cur_head, run_git)
            self.assertTrue(mt_c)
            self.assertTrue({"p1.py", "p2.py"}.issubset(set(mt_files)))

            # Case 1: partial superseder (only p1.py) MUST fail closed under P1-1.
            partial_item = _make_verified_item(
                partial_sup_sha,
                4330,
                supersedes_commits=[victim_sha],
                extra={"supersedes_already_landed_on_main": True},
            )
            credit_partial: Dict[str, Any] = {}
            status_partial = reconcile_post_replay_merge_back_conflict(
                victim_sha,
                main_tip,
                cur_head,
                [],
                full_sup_sha,
                run_git,
                merge_tree_conflicts_fn=merge_tree_conflicts,
                supersedes_credit_out=credit_partial,
                external_later_items_fn=lambda _s: [partial_item],
            )
            self.assertEqual(status_partial, "replayed")
            self.assertEqual(credit_partial, {})
            self.assertEqual(_git(repo, "rev-parse", "HEAD").stdout.strip(), cur_head)

            # Case 2: full superseder (both p1.py and p2.py) succeeds, amends out p1/p2, keeps ok.py,
            # and does NOT defer to keep_for_superseder.
            full_item = _make_verified_item(
                full_sup_sha,
                4331,
                supersedes_commits=[victim_sha],
                extra={"supersedes_already_landed_on_main": True},
            )
            credit_full: Dict[str, Any] = {}
            stderr_buf = io.StringIO()
            with redirect_stderr(stderr_buf):
                status_full = reconcile_post_replay_merge_back_conflict(
                    victim_sha,
                    main_tip,
                    cur_head,
                    [],
                    full_sup_sha,
                    run_git,
                    merge_tree_conflicts_fn=merge_tree_conflicts,
                    supersedes_credit_out=credit_full,
                    external_later_items_fn=lambda _s: [full_item],
                )
            self.assertEqual(status_full, "replayed")
            self.assertEqual(credit_full[victim_sha], {f"main:{full_sup_sha}"})
            self.assertEqual((repo / "ok.py").read_text(encoding="utf-8"), "c = 1\n")
            self.assertEqual((repo / "p1.py").read_text(encoding="utf-8"), "a = 3\n")
            self.assertEqual((repo / "p2.py").read_text(encoding="utf-8"), "b = 3\n")
            events = _parse_audit_events(stderr_buf.getvalue())
            self.assertFalse(any(e.get("event") == "conflict_reconciliation_merge_back_defer_to_superseder" for e in events))
            drop_ev = [e for e in events if e.get("event") == "conflict_reconciliation_drop"]
            self.assertEqual(len(drop_ev), 1)
            self.assertTrue(drop_ev[0].get("supersedes_landed_on_main"))

    def test_paired_attestation_rollback_atomicity_and_mixed_credit(self) -> None:
        sha_victim = "a" * 40
        sha_main_sup = "b" * 40
        sha_pending_sup = "c" * 40
        sha_attested = "d" * 40
        sha_attestor = "e" * 40

        # 1. Pure main-landed credit is satisfied with empty landed_shas.
        replayed_only_main = [_make_verified_item(sha_victim, 101)]
        ejected_only_main: List[Dict[str, Any]] = []
        removed = eject_unbacked_supersedes_replays(
            replayed_only_main,
            ejected_only_main,
            {sha_victim: {f"main:{sha_main_sup}"}},
            landed_shas=set(),
        )
        self.assertEqual(removed, set())
        self.assertEqual(ejected_only_main, [])
        self.assertEqual(len(replayed_only_main), 1)

        # 2. Mixed credit {main:sup1, pending_sup2}: fails closed if pending_sup2 did NOT land.
        replayed_mixed = [_make_verified_item(sha_victim, 101)]
        ejected_mixed: List[Dict[str, Any]] = []
        removed_mixed = eject_unbacked_supersedes_replays(
            replayed_mixed,
            ejected_mixed,
            {sha_victim: {f"main:{sha_main_sup}", sha_pending_sup}},
            landed_shas=set(),
        )
        self.assertEqual(removed_mixed, {sha_victim})
        self.assertEqual(replayed_mixed, [])
        self.assertEqual(ejected_mixed[0]["reason"], "supersedes_commit_not_replayed")

        # 3. Mixed credit succeeds once pending_sup2 lands.
        replayed_mixed_ok = [_make_verified_item(sha_victim, 101)]
        ejected_mixed_ok: List[Dict[str, Any]] = []
        removed_ok = eject_unbacked_supersedes_replays(
            replayed_mixed_ok,
            ejected_mixed_ok,
            {sha_victim: {f"main:{sha_main_sup}", sha_pending_sup}},
            landed_shas={sha_pending_sup},
        )
        self.assertEqual(removed_ok, set())
        self.assertEqual(ejected_mixed_ok, [])

        # 4. Paired-attestation rollback atomicity still rolls back unpaired attested commit.
        attested_item = _make_verified_item(sha_attested, 201, extra={"attested_by_pr": 202})
        attestor_item = _make_verified_item(sha_attestor, 202)
        victim_item = _make_verified_item(sha_victim, 101)

        reinit_calls: List[List[int]] = []

        def fake_init(
            staging_branch: str,
            main_sha: str,
            items: Sequence[Dict[str, Any]],
            run_git_fn: Any,
            **kwargs: Any,
        ) -> Tuple[str, List[Dict[str, Any]], List[Dict[str, Any]]]:
            reinit_calls.append([it["pr_number"] for it in items])
            return main_sha, list(items), []

        _, final_replayed, final_ejected = rollback_unpaired_replayed_commits(
            "staging",
            "0" * 40,
            "0" * 40,
            [victim_item, attested_item],
            [{"number": 202, "commit": sha_attestor, "reason": "conflict"}],
            fake_init,
            lambda _args: subprocess.CompletedProcess([], 0, "", ""),
            {},
            original_verified=[victim_item, attested_item, attestor_item],
        )
        self.assertEqual(reinit_calls, [[101]])
        self.assertEqual([it["pr_number"] for it in final_replayed], [101])
        self.assertTrue(any(e.get("commit") == sha_attested for e in final_ejected))

    def test_tail_scan_state_already_scanned_audits_only_unscanned_replayed_shas(self) -> None:
        sha_in_batch = "1" * 40
        sha_scanned_main = "2" * 40
        sha_unscanned_main = "3" * 40
        sha_order = {sha_in_batch: 0, sha_scanned_main: 1, sha_unscanned_main: 2}

        item_scanned = _make_verified_item(sha_scanned_main, 4301)
        item_unscanned = _make_verified_item(sha_unscanned_main, 4302)
        audited: List[List[str]] = []

        def run_audit_fn(shas: Sequence[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
            audited.append(list(shas))
            return ([item_unscanned] if sha_unscanned_main in shas else []), []

        candidates = load_tail_supersedes_candidates(
            [sha_in_batch, sha_scanned_main, sha_unscanned_main],
            sha_order,
            {sha_in_batch},
            [],
            {sha_scanned_main, sha_unscanned_main},
            run_audit_fn,
            tail_scan_state={"scanned": True, "extra_verified": [item_scanned]},
        )
        # Only sha_unscanned_main is audited; sha_scanned_main is NOT redundantly re-audited.
        self.assertEqual(audited, [[sha_unscanned_main]])
        self.assertEqual([c["pr_number"] for c in candidates], [4301, 4302])
        self.assertTrue(all(c.get("supersedes_already_landed_on_main") is True for c in candidates))


if __name__ == "__main__":
    unittest.main()

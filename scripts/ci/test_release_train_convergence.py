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
from scripts.ci.test_git_gh_helpers_support import commit_files, init_git_repo, run_git


def _git(cwd: Path, *args: str) -> str:
    return run_git(cwd, *args, check=True).stdout.strip()


class _MiniGitRepo:
    def __init__(self, root: Path) -> None:
        self.root = init_git_repo(root, name="test", email="test@example.com", initial_files={"init.txt": "init\n"}, initial_message="chore: init")

    def commit(self, rel: str, content: str, msg: str) -> str:
        return commit_files(self.root, {rel: content}, msg)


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
        from release_train_convergence import find_blocking_ancestors
        commits = [
            {"sha": "1" * 40, "subject": "older", "pr_number": 1, "files": ["app.py"]},
            {"sha": "2" * 40, "subject": "downstream", "pr_number": 2, "files": ["app.py"]},
        ]
        # Omitting labels_by_pr is a valid public call; unlabeled PRs are not blocked candidates.
        self.assertEqual(find_blocking_ancestors(commits, [2]), [])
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

    def test_06_symmetric_pair_atomicity_and_bool_filtering(self) -> None:
        from release_train_convergence import (
            bundle_attested_convergence_pairs,
            enforce_replayed_pair_atomicity,
        )
        kept, deferred = bundle_attested_convergence_pairs(
            [
                {"pr_number": True, "commit": {"sha": "a" * 40}},
                {"pr_number": 7, "attested_by_pr": 1, "commit": {"sha": "b" * 40}},
            ],
            extra_verified=[{"pr_number": True, "commit": {"sha": "c" * 40}}],
        )
        self.assertEqual([x["pr_number"] for x in kept], [True])
        self.assertEqual([x["pr_number"] for x in deferred], [7])

        safe, extra, needed = enforce_replayed_pair_atomicity(
            [{"pr_number": 4201, "commit": {"sha": "b" * 40}}, {"pr_number": 4300, "commit": {"sha": "c" * 40}}],
            [{"number": 3944, "attested_by_pr": 4201, "commit": "a" * 40, "reason": "conflict", "transient": True}],
        )
        self.assertTrue(needed)
        self.assertEqual([x["pr_number"] for x in safe], [4300])
        self.assertEqual(extra[0]["number"], 4201)
        self.assertIn("attested_pair_a_ejected_atomic_rollback", extra[0]["reason"])

        # Transitive chain A -> B -> missing C must defer both B and A
        kept_t, deferred_t = bundle_attested_convergence_pairs([
            {"pr_number": 10, "attested_by_pr": 20, "commit": {"sha": "a" * 40}},
            {"pr_number": 20, "attested_by_pr": 999, "commit": {"sha": "b" * 40}},
            {"pr_number": 30, "commit": {"sha": "c" * 40}},
        ])
        self.assertEqual([x["pr_number"] for x in kept_t], [30])
        self.assertEqual({x["pr_number"] for x in deferred_t}, {10, 20})

    def test_07_cross_container_transitive_and_safe_collect_exception(self) -> None:
        from unittest import mock
        from release_train_convergence import bundle_attested_convergence_pairs, safe_collect_blocking_ancestors_for_summary
        import io
        import contextlib

        # Cross-container transitive A (batch) -> B (extra) -> missing C must defer A and not pull B
        kept_m, deferred_m = bundle_attested_convergence_pairs(
            [{"pr_number": 10, "attested_by_pr": 20, "commit": {"sha": "a" * 40}}],
            extra_verified=[{"pr_number": 20, "attested_by_pr": 999, "commit": {"sha": "b" * 40}}],
        )
        self.assertEqual(kept_m, [])
        self.assertEqual([x["pr_number"] for x in deferred_m], [10])

        # Cross-container transitive A (batch) -> B (extra) -> C (extra) must pull both B and C
        kept_ok, deferred_ok = bundle_attested_convergence_pairs(
            [{"pr_number": 10, "attested_by_pr": 20, "commit": {"sha": "a" * 40}}],
            extra_verified=[
                {"pr_number": 20, "attested_by_pr": 30, "commit": {"sha": "b" * 40}},
                {"pr_number": 30, "commit": {"sha": "c" * 40}},
            ],
        )
        self.assertEqual([x["pr_number"] for x in kept_ok], [10, 20, 30])
        self.assertEqual(deferred_ok, [])

        # safe_collect_blocking_ancestors_for_summary must log to stderr without NameError
        stderr_buf = io.StringIO()
        with mock.patch("release_train_convergence_evidence.collect_blocking_ancestors_for_summary", side_effect=RuntimeError("boom")):
            with contextlib.redirect_stderr(stderr_buf):
                ancestors, reasons = safe_collect_blocking_ancestors_for_summary(
                    None, "oahcom/aimba-release-train", ".", "0" * 40, "release/2026-12-15", [],
                )
        self.assertEqual(ancestors, [])
        self.assertEqual(reasons, {"__scan_error__": "scan_incomplete:exception:RuntimeError: boom"})
        self.assertIn("WARNING: failed to collect blocking_ancestors: RuntimeError: boom", stderr_buf.getvalue())

    def test_08_missing_pr_meta_fail_closed_in_hard_non_convergeable(self) -> None:
        from _release_train_integration_helpers import _has_hard_non_convergeable_label

        self.assertTrue(_has_hard_non_convergeable_label({"pr_number": 3944}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_number": 3944, "pr_meta": None}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_number": 3944, "pr_meta": {}}))
        self.assertFalse(_has_hard_non_convergeable_label({"pr_number": 3944, "pr_meta": {"labels": []}}))
        self.assertTrue(_has_hard_non_convergeable_label({"pr_number": 3944, "pr_meta": {"labels": [{"name": "do-not-merge"}]}}))


    def test_09_collect_blocking_ancestors_normalizes_labels_and_reports_git_errors(self) -> None:
        import io
        import contextlib
        from unittest import mock
        from types import SimpleNamespace
        from release_train_convergence import collect_blocking_ancestors_for_summary

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            repo = _MiniGitRepo(root)
            main_sha = _git(root, "rev-parse", "HEAD")
            sha_a = repo.commit("shared.txt", "A\n", "feat: blocked A (#8101)")
            sha_b = repo.commit("shared.txt", "A\nB\n", "feat: downstream B (#8102)")
            _git(root, "update-ref", "refs/remotes/origin/release/2026-12-15", sha_b)

            class _GH:
                def get_pr_metadata_for_integration_audit(self, number):
                    return {"labels": [{"name": " RELEASE-EJECTED "}] if number == 8101 else []}

            payload, _reasons = collect_blocking_ancestors_for_summary(
                _GH(), "oahcom/aimba-release-train", td, main_sha,
                "release/2026-12-15",
                [{"number": 8102, "commit": sha_b, "reason": "replay conflict", "transient": True}],
                resolve_pr_number_fn=lambda sha: 8101 if sha == sha_a else 8102,
            )
            self.assertEqual(payload[0]["labels"], ["release-ejected"])

        stderr_buf = io.StringIO()
        failed = SimpleNamespace(returncode=128, stderr="missing remote ref", stdout="")
        with mock.patch("release_train_convergence_evidence.subprocess.run", return_value=failed):
            with contextlib.redirect_stderr(stderr_buf):
                payload, reasons = collect_blocking_ancestors_for_summary(
                    None, "oahcom/aimba-release-train", ".", "0" * 40, "release/2026-12-15",
                    [{"number": 8102, "commit": "a" * 40, "reason": "failed", "transient": True}],
                )
        self.assertEqual(payload, [])
        self.assertIn("__git_log_error__", reasons)
        self.assertIn("WARNING: git log failed", stderr_buf.getvalue())

    def test_10_diff_tree_failure_is_reported_not_silently_skipped(self) -> None:
        import io
        import contextlib
        from unittest import mock
        from types import SimpleNamespace
        from release_train_convergence import collect_blocking_ancestors_for_summary

        log_ok = SimpleNamespace(returncode=0, stderr="", stdout=f'{"a" * 40}\tfeat: ancestor (#8201)\n')
        diff_fail = SimpleNamespace(returncode=128, stderr="bad object", stdout="")
        stderr_buf = io.StringIO()
        with mock.patch("release_train_convergence_evidence.subprocess.run", side_effect=[log_ok, diff_fail]):
            with contextlib.redirect_stderr(stderr_buf):
                payload, reasons = collect_blocking_ancestors_for_summary(
                    None, "oahcom/aimba-release-train", ".", "0" * 40, "release/2026-12-15",
                    [{"number": 8202, "commit": "b" * 40, "reason": "failed", "transient": True}],
                )
        self.assertEqual(payload, [])
        self.assertIn("__git_diff_tree_error__:" + "a" * 40, reasons)
        self.assertIn("WARNING: git diff-tree failed", stderr_buf.getvalue())

    def test_11_pr_resolution_and_metadata_failures_are_scan_incomplete(self) -> None:
        from unittest import mock
        from types import SimpleNamespace
        from release_train_convergence import collect_blocking_ancestors_for_summary
        sha = "a" * 40
        log_ok = SimpleNamespace(returncode=0, stderr="", stdout=f"{sha}\tfeat: ancestor (#8301)\n")
        files_ok = SimpleNamespace(returncode=0, stderr="", stdout="file.py\n")
        ejected = [{"number": 8302, "commit": "b" * 40, "reason": "replay conflict", "transient": True}]
        with mock.patch("release_train_convergence_evidence.subprocess.run", side_effect=[log_ok, files_ok]):
            _payload, reasons = collect_blocking_ancestors_for_summary(
                None, "oahcom/aimba-release-train", ".", "0" * 40, "release/2026-12-15", ejected,
                resolve_pr_number_fn=lambda _sha: (_ for _ in ()).throw(RuntimeError("resolver offline")),
            )
        self.assertTrue(any(key.startswith("scan_incomplete:resolve_pr:") for key in reasons))

        class BrokenGH:
            def get_pr_metadata_for_integration_audit(self, _number):
                raise RuntimeError("metadata API unavailable")

        with mock.patch("release_train_convergence_evidence.subprocess.run", side_effect=[log_ok, files_ok]):
            _payload, reasons = collect_blocking_ancestors_for_summary(
                BrokenGH(), "oahcom/aimba-release-train", ".", "0" * 40, "release/2026-12-15", ejected,
                resolve_pr_number_fn=lambda _sha: 8301,
            )
        self.assertTrue(any(key.startswith("scan_incomplete:pr_metadata:") for key in reasons))

    def test_collect_blocking_ancestors_marks_owner_reject_isolation_comment(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        from release_train_convergence import collect_blocking_ancestors_for_summary
        sha_a, sha_b = "a" * 40, "b" * 40
        log_ok = SimpleNamespace(returncode=0, stderr="", stdout=f"{sha_a}\tfeat: A (#8401)\n{sha_b}\tfeat: B (#8402)\n")
        files_ok = SimpleNamespace(returncode=0, stderr="", stdout="file.py\n")
        ejected = [{"number": 8402, "commit": sha_b, "reason": "replay conflict", "transient": True}]

        class CommentRejectGH:
            def get_pr_metadata_for_integration_audit(self, pr_num):
                if pr_num == 8401:
                    return {"labels": {"nodes": [{"name": "release-ejected"}]}, "comments": {"nodes": [{"body": "<!-- aimba-owner-reject-isolation -->"}]}}
                return {"labels": {"nodes": []}, "comments": {"nodes": []}}

        with mock.patch("release_train_convergence_evidence.subprocess.run", side_effect=[log_ok, files_ok, files_ok]):
            payload, _reasons = collect_blocking_ancestors_for_summary(
                CommentRejectGH(), "oahcom/aimba-release-train", ".", "0" * 40, "release/2026-12-15", ejected,
                resolve_pr_number_fn=lambda s: 8401 if s == sha_a else 8402,
            )
        self.assertEqual(len(payload), 1)
        self.assertIn("owner-reject", payload[0]["labels"])


    def test_collect_blocking_ancestors_malformed_metadata_fails_closed(self) -> None:
        from types import SimpleNamespace
        from unittest import mock
        from release_train_convergence import collect_blocking_ancestors_for_summary
        sha_a, sha_b = "a" * 40, "b" * 40
        log_ok = SimpleNamespace(returncode=0, stderr="", stdout=f"{sha_a}\tfeat: A (#8411)\n{sha_b}\tfeat: B (#8412)\n")
        files_ok = SimpleNamespace(returncode=0, stderr="", stdout="file.py\n")
        ejected = [{"number": 8412, "commit": sha_b, "reason": "replay conflict", "transient": True}]

        class MalformedGH:
            def get_pr_metadata_for_integration_audit(self, pr_num):
                if pr_num == 8411:
                    return {"labels": {"edges": []}, "comments": {"nodes": []}}
                return {"labels": [], "comments": []}

        with mock.patch("release_train_convergence_evidence.subprocess.run", side_effect=[log_ok, files_ok, files_ok]):
            payload, reasons = collect_blocking_ancestors_for_summary(
                MalformedGH(), "oahcom/aimba-release-train", ".", "0" * 40, "release/2026-12-15",
                ejected, resolve_pr_number_fn=lambda s: 8411 if s == sha_a else 8412,
            )
        self.assertIn(f"scan_incomplete:pr_metadata:{sha_a}", reasons)
        self.assertEqual(len(payload), 1)
        self.assertIn("owner-reject", payload[0]["labels"])

    def test_12_landed_shas_attestor_pair_atomicity_and_fail_closed_edges(self) -> None:
        from types import SimpleNamespace
        from _release_train_attested_replay import rollback_unpaired_replayed_commits
        from release_train_convergence import (
            enforce_replayed_pair_atomicity,
            resolve_landed_attestor_prs,
        )

        sha_a = "57752862f0ec" + "0" * 28
        sha_b1 = "cc99151a630a" + "1" * 28
        sha_b2 = "deadbeef0000" + "2" * 28
        item_a = {"pr_number": 3971, "attested_by_pr": 4495, "commit": {"sha": sha_a}}
        item_b1 = {"pr_number": 4495, "commit": {"sha": sha_b1}}
        item_b2 = {"pr_number": 4495, "commit": {"sha": sha_b2}}
        run_git = lambda _args: SimpleNamespace(returncode=0, stdout="", stderr="")
        reinit_calls: list = []

        def fake_init(staging_branch, main_sha, items, _run_git, landed_shas_out=None, **_kwargs):
            reinit_calls.append([it["pr_number"] for it in items])
            if landed_shas_out is not None:
                landed_shas_out.clear()
            return "1" * 40, list(items), []

        # (a) Attestor B (#4495) cleanly skipped into landed_shas -> A (#3971) stays replayed
        landed_a = {sha_a, sha_b1}
        base_a, replayed_a, ej_a = rollback_unpaired_replayed_commits(
            "staging", "0" * 40, "2" * 40, [dict(item_a)], [],
            fake_init, run_git, {},
            landed_shas=landed_a, original_verified=[item_a, item_b1],
        )
        self.assertEqual(base_a, "2" * 40)
        self.assertEqual([it["pr_number"] for it in replayed_a], [3971])
        self.assertEqual(ej_a, [])
        self.assertEqual(landed_a, {sha_a, sha_b1})
        self.assertEqual(reinit_calls, [])

        # (b) Attestor B ejected -> A rolled back fail-closed (even if landed_prs includes B)
        safe_b, extra_b, needed_b = enforce_replayed_pair_atomicity(
            [dict(item_a)],
            [{"number": 4495, "commit": sha_b1, "reason": "conflict"}],
            landed_shas={sha_b1},
            landed_prs={4495},
        )
        self.assertTrue(needed_b)
        self.assertEqual(safe_b, [])
        self.assertEqual(extra_b[0]["number"], 3971)
        self.assertEqual(extra_b[0]["reason"], "attested_pair_ejected_atomic_rollback:#4495")

        # (c) Multi-commit attestor B: 1 landed + 1 ejected -> A rolled back fail-closed
        landed_c = {sha_a, sha_b1}
        ej_c = [{"number": 4495, "commit": sha_b2, "reason": "conflict"}]
        self.assertNotIn(4495, resolve_landed_attestor_prs([item_a, item_b1, item_b2], [item_a], ej_c, landed_c))
        _base_c, replayed_c, final_ej_c = rollback_unpaired_replayed_commits(
            "staging", "0" * 40, "2" * 40, [dict(item_a)], list(ej_c),
            fake_init, run_git, {},
            landed_shas=landed_c, original_verified=[item_a, item_b1, item_b2],
        )
        self.assertEqual(replayed_c, [])
        self.assertTrue(any(e.get("number") == 3971 and "attested_pair_ejected_atomic_rollback:#4495" in e.get("reason", "") for e in final_ej_c))

        # (d) Multi-commit attestor B: 1 landed + 1 silently missing -> A rolled back fail-closed
        self.assertNotIn(4495, resolve_landed_attestor_prs([item_a, item_b1, item_b2], [item_a], [], {sha_a, sha_b1}))
        _base_d, replayed_d, final_ej_d = rollback_unpaired_replayed_commits(
            "staging", "0" * 40, "2" * 40, [dict(item_a)], [],
            fake_init, run_git, {},
            landed_shas={sha_a, sha_b1}, original_verified=[item_a, item_b1, item_b2],
        )
        self.assertEqual(replayed_d, [])
        self.assertTrue(any(e.get("number") == 3971 for e in final_ej_d))

        # (e) Symmetric: attested ancestor A cleanly skipped in landed_shas -> B stays replayed
        safe_e, extra_e, needed_e = enforce_replayed_pair_atomicity(
            [dict(item_b1)], [], landed_shas={sha_a}, landed_prs={3971},
        )
        self.assertFalse(needed_e)
        self.assertEqual([it["pr_number"] for it in safe_e], [4495])
        self.assertEqual(extra_e, [])

        # (f) Empty replayed_integrated (all skipped as landed) -> no false rollback
        landed_f = {sha_a, sha_b1}
        base_f, replayed_f, ej_f = rollback_unpaired_replayed_commits(
            "staging", "0" * 40, "2" * 40, [], [],
            fake_init, run_git, {},
            landed_shas=landed_f, original_verified=[item_a, item_b1],
        )
        self.assertEqual(base_f, "2" * 40)
        self.assertEqual(replayed_f, [])
        self.assertEqual(ej_f, [])
        self.assertEqual(landed_f, {sha_a, sha_b1})

        # (g) Malformed entry for attestor B (empty commit SHA) -> fail-closed
        item_b_bad = {"pr_number": 4495, "commit": {"sha": ""}}
        self.assertNotIn(4495, resolve_landed_attestor_prs([item_a, item_b1, item_b_bad], [item_a], [], {sha_a, sha_b1}))


if __name__ == "__main__":
    unittest.main()

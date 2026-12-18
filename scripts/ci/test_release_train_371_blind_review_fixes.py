"""Adversarial regression tests for all 7 dual-blind-review defects on PR #371."""
from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from scripts.ci import release_train as rt
from scripts.ci import release_train_git_utils as rtgu
from scripts.ci import release_train_integration as rti
from scripts.ci import release_train_selection as rts
from scripts.ci._release_train_attested_replay import (
    _eject_isolated_unverified_prs,
    enforce_replayed_pair_atomicity,
    rollback_unpaired_replayed_commits,
)
from scripts.ci._release_train_conflict_reconciliation import (
    _extract_superseded_commit_refs,
    _extract_verified_pr_body,
    _has_verifiable_non_retroactive_evidence,
    eject_unbacked_supersedes_replays,
)
from scripts.ci.gh_transient_retry import (
    clear_commit_pr_cache,
    resolve_pr_number_by_commit_sha,
)
from scripts.ci.release_train_selection_replay import (
    _initialize_and_top_up_staging_branch,
    _top_up_replayed_slots,
)


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _ok(cwd: Path, *args: str) -> str:
    res = _git(cwd, *args)
    if res.returncode != 0:
        raise AssertionError(f"git {args} failed: {res.stderr or res.stdout}")
    return res.stdout.strip()


def _init_repo(cwd: Path) -> None:
    _ok(cwd, "init", "-b", "main")
    _ok(cwd, "config", "user.name", "Test")
    _ok(cwd, "config", "user.email", "test@local")


def _commit(cwd: Path, files: dict[str, str], msg: str) -> str:
    for rel, content in files.items():
        p = cwd / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _ok(cwd, "add", "-A")
    _ok(cwd, "commit", "-m", msg)
    return _ok(cwd, "rev-parse", "HEAD")


def _attestation_block(shas: list[str]) -> str:
    payload = {"version": 1, "attested_commits": shas, "reason": "audited"}
    return f"<!-- aimba-retroactive-attestation: {json.dumps(payload)} -->"


def _issue_meta(pr_num: int, issues: list[int], **extra) -> dict:
    return {
        "number": pr_num,
        "closingIssuesReferences": [{"number": n} for n in issues],
        **extra,
    }


class TestPR371BlindReviewFixes(unittest.TestCase):
    # ------------------------------------------------------------------
    # Defect 1 [P0-1]: cap_deferred promoted isolated PR not permanently
    # ejected + cap_starved Fail-Closed flag
    # ------------------------------------------------------------------
    def test_p0_1_cap_deferred_promoted_isolated_pr_not_permanently_ejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c0 = _commit(repo, {"c0.txt": "c0\n"}, "feat: c0 (#100)")
            c_a = _commit(repo, {"a.txt": "a\n"}, "feat: isolated A (#10)")
            c_b = _commit(repo, {"b.txt": "b\n"}, f"chore: attest A (#11)\n\n{_attestation_block([c_a])}")
            _ok(repo, "checkout", "main")

            item_c0 = {"commit": {"sha": c0}, "pr_number": 100, "pr_meta": {"number": 100}}
            item_a_iso = {
                "commit": {"sha": c_a},
                "pr_number": 10,
                "pr_meta": {"number": 10, "labels": [], "comments": []},
                "reason": "missing_evidence",
            }
            item_b_att = {
                "commit": {"sha": c_b},
                "pr_number": 11,
                "pr_meta": {
                    "number": 11,
                    "state": "MERGED",
                    "mergedAt": "2026-12-18T00:00:00Z",
                    "mergeCommit": {"oid": c_b},
                    "labels": [],
                    "body": _attestation_block([c_a]),
                },
            }

            captured_refs = []

            def _init_staging(staging_branch, main_sha, verified, run_git, **kw):
                captured_refs.append(kw.get("integration_ref"))
                return main_sha, [dict(x) for x in verified], []

            gh_mock = mock.Mock()
            remaining_iso: list = []
            batch_state: dict = {}
            ejected: list = []

            _initialize_and_top_up_staging_branch(
                gh_mock, str(repo), base, "release/2026-12-18", "staging/p01",
                "refs/heads/release/2026-12-18",
                cut_sha=c_b, partial_batch=True,
                raw_commit_shas=[base, c0, c_a, c_b],
                already_replayed_shas={base},
                commit_shas=[c0, c_a, c_b], commit_shas_count=3,
                verified_integrated=[item_c0, item_b_att],
                unverified_integrated=[item_a_iso],
                isolated_unverified=[item_a_iso],
                effective_max=2, isolate_unverified=True,
                ejected=ejected, batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=_init_staging,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
                remaining_isolated_out=remaining_iso,
            )
            # (A, B) was promoted then cap-deferred: A must NOT be in remaining_iso
            self.assertEqual(remaining_iso, [])
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c_a, c_b])
            self.assertIsNone(captured_refs[0])
            _eject_isolated_unverified_prs(gh_mock, remaining_iso, "release/2026-12-18")
            gh_mock.eject_pr.assert_not_called()

    def test_p0_1_cap_starved_sets_flag_when_head_unit_exceeds_effective_max(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c1 = _commit(repo, {"f1.txt": "1\n"}, "feat: b1 (#201)")
            c2 = _commit(repo, {"f2.txt": "2\n"}, "feat: b2 (#202)")
            _ok(repo, "checkout", "main")

            v1 = {"commit": {"sha": c1}, "pr_number": None, "attested_by_pr": 202}
            v2 = {"commit": {"sha": c2}, "pr_number": 202}
            batch_state: dict = {}
            _initialize_and_top_up_staging_branch(
                object(), str(repo), base, "release/2026-12-18", "staging/starved",
                "refs/heads/release/2026-12-18",
                cut_sha=c2, partial_batch=False,
                raw_commit_shas=[base, c1, c2],
                already_replayed_shas={base},
                commit_shas=[c1, c2], commit_shas_count=2,
                verified_integrated=[v1, v2],
                unverified_integrated=[], isolated_unverified=[],
                effective_max=1, isolate_unverified=False,
                ejected=[], batch_state=batch_state,
                run_audit_fn=lambda shas: ([], []),
                initialize_staging_branch_fn=lambda sb, ms, v, rg, **kw: (ms, list(v), []),
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )
            self.assertTrue(batch_state.get("cap_starved"))
            self.assertEqual(batch_state.get("selected_commits"), 0)
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c1, c2])

    # ------------------------------------------------------------------
    # Defect 3 [P0-3]: cap_deferred prevents out-of-order top-up
    # ------------------------------------------------------------------
    def test_p0_3_cap_deferred_blocks_out_of_order_top_up(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c0 = _commit(repo, {"shared.txt": "rel-conflict\n"}, "feat: c0 (#401)")
            c1 = _commit(repo, {"c1.txt": "1\n"}, "feat: c1 (#402)")
            c2 = _commit(repo, {"c2.txt": "2\n"}, "feat: c2 (#403)")
            c3 = _commit(repo, {"c3.txt": "3\n"}, "feat: c3 (#404)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"shared.txt": "main-hotfix\n"}, "hotfix")

            audit_calls: list = []

            def _run_audit(shas):
                audit_calls.append(list(shas))
                return [], []

            v_items = [
                {"commit": {"sha": c0}, "pr_number": 401, "pr_meta": {"number": 401}},
                {"commit": {"sha": c1}, "pr_number": 402, "pr_meta": {"number": 402}},
                {"commit": {"sha": c2}, "pr_number": 403, "pr_meta": {"number": 403}},
            ]
            batch_state: dict = {}
            _, replayed, replay_ej = _initialize_and_top_up_staging_branch(
                object(), str(repo), main_sha, "release/2026-12-18", "staging/p03",
                "refs/heads/release/2026-12-18",
                cut_sha=c2, partial_batch=True,
                raw_commit_shas=[base, c0, c1, c2, c3],
                already_replayed_shas={base},
                commit_shas=[c0, c1, c2], commit_shas_count=3,
                verified_integrated=v_items,
                unverified_integrated=[], isolated_unverified=[],
                effective_max=2, isolate_unverified=True,
                ejected=[], batch_state=batch_state,
                run_audit_fn=_run_audit,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                eject_replay_failures_fn=lambda *_a, **_kw: None,
            )
            # c2 was cap_deferred, c0 conflicted -> top-up must NOT jump over c2 to audit c3
            self.assertEqual(batch_state.get("cap_deferred_commits"), [c2])
            self.assertEqual(audit_calls, [])
            self.assertEqual([x["pr_number"] for x in replayed], [402])
            self.assertTrue(any(e.get("number") == 401 for e in replay_ej))


    # ------------------------------------------------------------------
    # Defect 4 [P0-4]: skipped_empty victim preserves pr_number & attested_by_pr
    # ------------------------------------------------------------------
    def test_p0_4_skipped_empty_victim_preserves_pr_number_and_triggers_pair_rollback(self) -> None:
        sha_a = "a" * 40
        sha_b = "b" * 40
        sha_sup = "c" * 40
        # Bare commit A replayed, attestor B was skipped_empty with unbacked supersedes credit
        item_a = {"commit": {"sha": sha_a}, "pr_number": None, "attested_by_pr": 502}
        item_b = {"commit": {"sha": sha_b}, "pr_number": 502}
        replayed = [dict(item_a)]
        ejected: list = []
        removed = eject_unbacked_supersedes_replays(
            replayed,
            ejected,
            supersedes_credit={sha_b: sha_sup},
            landed_shas={sha_a},
            items_by_sha={sha_a: item_a, sha_b: item_b},
        )
        self.assertEqual(removed, {sha_b})
        self.assertEqual(len(ejected), 1)
        self.assertEqual(ejected[0]["number"], 502)
        self.assertEqual(ejected[0]["commit"], sha_b)
        # enforce_replayed_pair_atomicity must now catch attestor #502 and roll back bare commit A!
        safe, extra_ej, rollback_needed = enforce_replayed_pair_atomicity(replayed, ejected)
        self.assertTrue(rollback_needed)
        self.assertEqual(safe, [])
        self.assertTrue(any(e.get("commit") == sha_a for e in extra_ej))


    # ------------------------------------------------------------------
    # Defect 5 [P1-1] + Self-Check #3: Real GitHub Squash Merge
    # (headRefOid != mergeCommit.oid) succeeds; missing mergeCommit
    # fails closed when headRefOid != item_sha
    # ------------------------------------------------------------------
    def test_p1_1_supersedes_real_squash_merge_and_fail_closed_without_merge_commit(self) -> None:
        target = "1" * 40
        pr_head = "2" * 40
        merge_sha = "3" * 40
        old_reviewed = "4" * 40
        body = f"fix: squash\n\nSupersedes-Commit: {target}"
        digest = hashlib.sha256(body.encode("utf-8")).hexdigest()

        # 1. Real GitHub Squash Merge: headRefOid != mergeCommit.oid == item_sha
        squash_item = {
            "commit": {"sha": merge_sha},
            "pr_number": 701,
            "pr_meta": {
                "number": 701,
                "headRefOid": pr_head,
                "mergeCommit": {"oid": merge_sha},
                "body": body,
            },
            "review_evidence": {
                "verified_head_sha": pr_head,
                "verified_pr_body_sha256": digest,
                "supersedes_commits": [target],
                "verified_via": "ci_gate",
            },
        }
        self.assertEqual(_extract_verified_pr_body(squash_item, merge_sha), body)
        self.assertTrue(_has_verifiable_non_retroactive_evidence(squash_item, merge_sha))
        self.assertEqual(_extract_superseded_commit_refs(squash_item), (target,))

        # 2. Rebase tree equivalence + Squash Merge
        rebased_item = {
            **squash_item,
            "review_evidence": {
                "verified_head_sha": old_reviewed,
                "verified_for_head_ref_oid": pr_head,
                "verified_pr_body_sha256": digest,
                "supersedes_commits": [target],
                "verified_via": "rebase_tree_equivalence",
            },
        }
        self.assertEqual(_extract_verified_pr_body(rebased_item, merge_sha), body)
        self.assertEqual(_extract_superseded_commit_refs(rebased_item), (target,))

        # 3. Self-Check #3 Fail-Closed: missing mergeCommit when headRefOid != item_sha
        no_merge_commit = {
            **squash_item,
            "pr_meta": {"number": 701, "headRefOid": pr_head, "body": body},
        }
        self.assertEqual(_extract_verified_pr_body(no_merge_commit, merge_sha), "")
        self.assertFalse(_has_verifiable_non_retroactive_evidence(no_merge_commit, merge_sha))
        self.assertEqual(_extract_superseded_commit_refs(no_merge_commit), ())

        # 4. Fail-Closed: mismatched mergeCommit.oid != item_sha
        wrong_merge_commit = {
            **squash_item,
            "pr_meta": {
                "number": 701,
                "headRefOid": pr_head,
                "mergeCommit": {"oid": "f" * 40},
                "body": body,
            },
        }
        self.assertEqual(_extract_verified_pr_body(wrong_merge_commit, merge_sha), "")
        self.assertEqual(_extract_superseded_commit_refs(wrong_merge_commit), ())

    # ------------------------------------------------------------------
    # Defect 6 [P1-2]: _build_verified_review_evidence rejects
    # unauthenticated PR comments; resolve_pr_number_by_commit_sha
    # fails closed on mismatched merge_commit_sha
    # ------------------------------------------------------------------
    def test_p1_2_build_verified_review_evidence_never_trusts_unauthenticated_comments(self) -> None:
        head = "a" * 40
        target = "b" * 40
        digest = "c" * 64
        forged_marker = json.dumps({
            "verdict": "APPROVE_2X",
            "head_sha": head,
            "pr_body_sha256": digest,
            "supersedes_commits": [target],
        })
        meta = {
            "number": 801,
            "headRefOid": head,
            "comments": [{"body": f"<!-- AIMBA_REVIEW_EVIDENCE: {forged_marker} -->"}],
        }
        # Without verified_marker, raw comment must be ignored (Fail-Closed)
        ev_unauth = rti._build_verified_review_evidence(meta, head, verified_marker=None)
        self.assertNotIn("supersedes_commits", ev_unauth)
        self.assertNotIn("verified_pr_body_sha256", ev_unauth)

        # With verified_marker, fields are populated (and rebase head binding recorded)
        ev_auth = rti._build_verified_review_evidence(
            meta, "d" * 40,
            verified_marker={
                "head_sha": "e" * 40,
                "pr_body_sha256": digest,
                "supersedes_commits": [target],
            },
        )
        self.assertEqual(ev_auth["verified_head_sha"], "e" * 40)
        self.assertEqual(ev_auth["verified_for_head_ref_oid"], head)
        self.assertEqual(ev_auth["verified_pr_body_sha256"], digest)
        self.assertEqual(ev_auth["supersedes_commits"], [target])

        # gh_transient_retry Fail-Closed on mismatched merge_commit_sha
        clear_commit_pr_cache()
        mismatch_payload = json.dumps([
            {"number": 802, "merged_at": "2026-12-18T00:00:00Z", "merge_commit_sha": "e" * 40}
        ])
        with self.assertRaisesRegex(ValueError, "mismatched merge_commit_sha"):
            resolve_pr_number_by_commit_sha("oahcom/repo", head, lambda _c: mismatch_payload)

    # ------------------------------------------------------------------
    # Defect 7 [P1-3] + Self-Check #5: _isolate_convergence_conflicts
    # fails closed on still_conflict is None, clears ours_staged_candidates,
    # respects max_replayed in Pass 2 and rolls back split issue bundles
    # ------------------------------------------------------------------
    def test_p1_3_isolate_convergence_conflicts_fail_closed_on_none_and_clears_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n", "conflict.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_ok = _commit(repo, {"ok.txt": "1\n"}, "feat: ok (#901)")
            c_bad = _commit(repo, {"conflict.txt": "rel\n"}, "feat: bad (#902)")
            rel_tip = _ok(repo, "rev-parse", "HEAD")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"conflict.txt": "main\n"}, "hotfix")
            _ok(repo, "checkout", "-b", "staging/p13", main_sha)
            run_git = lambda args: _git(repo, *args)

            # Replay c_ok onto staging so surviving=[c_ok]
            item_ok = {"commit": {"sha": c_ok}, "pr_number": 901}
            item_bad = {"commit": {"sha": c_bad}, "pr_number": 902}
            _ok(repo, "cherry-pick", c_ok)

            sup_credit = {c_ok: c_bad}
            landed = {c_ok}
            calls = iter([(True, ["conflict.txt"]), (None, [])])

            with mock.patch.object(rtgu, "merge_tree_conflicts", side_effect=lambda *a, **k: next(calls)):
                res = rtgu._isolate_convergence_conflicts(
                    rel_tip, main_sha, False, set(),
                    [item_ok, item_bad], [], run_git,
                    verified=[item_ok, item_bad],
                    supersedes_credit=sup_credit,
                    landed_shas=landed,
                )
            self.assertIsNone(res)
            self.assertEqual(_ok(repo, "rev-parse", "HEAD"), main_sha)
            self.assertEqual(sup_credit, {})
            self.assertEqual(landed, set())


    # ------------------------------------------------------------------
    # Round-2 Dual-Blind-Review Adversarial Regression Tests (6 cases)
    # ------------------------------------------------------------------

    def test_r2_2_top_up_window_boundary_never_orphans_attested_a_without_b(self) -> None:
        """P1-2: _top_up_replayed_slots passes remaining_tail and defers unpaired attested_by_pr."""
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_x = _commit(repo, {"x.txt": "x\n"}, "feat: X (#199)")
            c_a = _commit(repo, {"a.txt": "a\n"}, "feat: unreviewed A")
            c_b = _commit(repo, {"b.txt": "b\n"}, "feat: attestor B (#200)")
            _ok(repo, "checkout", "-B", "staging/r2-2", base)
            run_git = lambda args: _git(repo, *args)

            replayed, _ = rtgu.replay_verified_commits(
                [{"commit": {"sha": c_x}, "pr_number": 199}], run_git,
            )
            self.assertEqual([x["pr_number"] for x in replayed], [199])
            replay_ej: list = []
            seen_tail_args: list = []

            def _audit(shas, *, tail_shas=None):
                seen_tail_args.append(tail_shas)
                # Even if an audit returns A with attested_by_pr=200 while B (#200) is not in chunk,
                # _top_up_replayed_slots must defer cleanly without replaying or ejecting A.
                if list(shas) == [c_a]:
                    return [{"commit": {"sha": c_a}, "pr_number": None, "attested_by_pr": 200}], []
                return [{"commit": {"sha": c_b}, "pr_number": 200}], []

            batch_state: dict = {}
            _top_up_replayed_slots(
                None, str(repo), [c_x, c_a, c_b], set(), 1,
                replayed, replay_ej,
                effective_max=2, convergence_ref="refs/heads/release/2026-12-18",
                run_audit_fn=_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=[],
                staging_branch="staging/r2-2", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
            )
            # remaining_tail is passed so A is recognized as attested, then deferred without ejecting A or landing B.
            self.assertEqual(seen_tail_args, [[c_b]])
            self.assertEqual([x["pr_number"] for x in replayed], [199])
            self.assertEqual(replay_ej, [])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertFalse((repo / "a.txt").exists())
            self.assertFalse((repo / "b.txt").exists())



    def test_r2_5_cap_starved_preserves_truncation_flags_and_blocks_run_release_train(self) -> None:
        """cap_starved latches prefix_truncated/partial_batch and unconditionally raises IntegrationAuditBlockedError."""
        batch_state = {
            "partial_batch": True,
            "prefix_truncated": True,
            "cap_starved": True,
            "cap_deferred_commits": ["1" * 40, "2" * 40],
        }
        out = rts._finalize_replayed_batch(
            mock.Mock(), "oahcom/repo", "release/2026-12-18", "0" * 40,
            [], [{"commit": {"sha": "3" * 40}, "pr_number": 1, "reason": "no_ev"}], [],
            integrated_commit_shas_out={},
            batch_state=batch_state,
            has_candidate_prs=True,
            defer_ci_to_promotion=True,
            active_required=(),
            timeout_per_pr=10,
            push_staging_fn=lambda: None,
            wait_for_checks_fn=lambda *_a, **_kw: (True, []),
        )
        self.assertEqual(out, [])
        self.assertTrue(batch_state["partial_batch"])
        self.assertTrue(batch_state["prefix_truncated"])
        self.assertNotIn("deferred_unverified_commits", batch_state)

        # run_release_train must raise IntegrationAuditBlockedError even if surviving_prs is non-empty
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gh = mock.Mock()
            preflight = mock.Mock(
                gh=gh, branch_sel=mock.Mock(selection_status="existing"),
                today_branch="release/2026-12-18", next_branch="release/2026-12-19",
                target_now=None, tag_base="v2026.12.18", today_branch_exists=True,
                sess_verifier=None, integration_sess_verifier=None,
                eligible=[mock.Mock(number=999)], skipped=[],
            )
            unlock_guard = mock.Mock()
            staging_lease = mock.Mock()
            staging_lease.push = lambda: None

            def _fake_audit(*_a, **kw):
                bs = kw["batch_state"]
                bs["cap_starved"] = True
                bs["cap_deferred_commits"] = ["1" * 40, "2" * 40]
                bs["partial_batch"] = True
                return "0" * 40, []

            with (
                mock.patch.object(rt, "resolve_optional_repo_profile", return_value=None),
                mock.patch.object(rt, "enter_cycle_signal_guard_and_gc"),
                mock.patch.object(rt, "stage_preflight_and_branch", return_value=(preflight, unlock_guard)),
                mock.patch.object(rt, "run_startup_drift_gate"),
                mock.patch.object(rt, "_load_tx_checkpoint", return_value=None),
                mock.patch.object(rt, "prepare_staging_workspace", return_value=("0" * 40, (), "staging/t", staging_lease)),
                mock.patch.object(rt, "audit_and_replay_integration_branch", side_effect=_fake_audit),
                mock.patch.object(rt, "run_staging_integration_batches", return_value=("0" * 40, [mock.Mock(number=999)])),
                mock.patch.object(rt, "run_decoupled_promotion_with_owner_gate") as mock_promo,
            ):
                with self.assertRaisesRegex(rt.IntegrationAuditBlockedError, "cap_starved"):
                    rt.run_release_train(
                        "oahcom/test-repo",
                        lock_file=str(tmp_path / "train.lock"),
                        status_file=str(tmp_path / "status.json"),
                        max_commits=1,
                    )
                mock_promo.assert_not_called()

    def test_r2_6_isolate_convergence_conflicts_pass1_none_fails_closed(self) -> None:
        """_isolate_convergence_conflicts Pass 1 merge_tree_conflicts=(None, []) returns None (Fail-Closed)."""
        with mock.patch.object(rtgu, "merge_tree_conflicts", return_value=(None, [])):
            res = rtgu._isolate_convergence_conflicts(
                "refs/heads/release/2026-12-18",
                "0" * 40,
                False,
                set(),
                [{"commit": {"sha": "1" * 40}, "pr_number": 1001}],
                [],
                lambda _args: mock.Mock(returncode=0, stdout="", stderr=""),
            )
        self.assertIsNone(res)

    # ------------------------------------------------------------------
    # Round 3 Blind-Review Closure Tests (5 adversarial regressions)
    # ------------------------------------------------------------------


    def test_r3_3_init_convergence_baseline_rc128_fails_closed_with_runtime_error(self) -> None:
        """_init_convergence_baseline raises RuntimeError when merge-tree returns rc=128 (None)."""
        def _fake_git(args):
            if list(args)[:1] == ["merge-tree"]:
                return subprocess.CompletedProcess(list(args), 128, "", "fatal: bad object")
            return subprocess.CompletedProcess(list(args), 0, "0" * 40 + "\n", "")

        item = {"commit": {"sha": "1" * 40}, "pr_number": 301}
        with self.assertRaisesRegex(RuntimeError, "Fail-Closed: convergence baseline merge-tree probe failed"):
            rtgu.replay_verified_commits(
                [item], _fake_git, convergence_ref="refs/heads/release/2026-12-18",
            )


    def test_r3_5_cap_starved_blocks_before_run_staging_integration_batches(self) -> None:
        """cap_starved=True raises IntegrationAuditBlockedError before run_staging_integration_batches
        even when prefix_truncated=False was previously written into batch_state.
        """
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            gh = mock.Mock()
            preflight = mock.Mock(
                gh=gh, branch_sel=mock.Mock(selection_status="existing"),
                today_branch="release/2026-12-18", next_branch="release/2026-12-19",
                target_now=None, tag_base="v2026.12.18", today_branch_exists=True,
                sess_verifier=None, integration_sess_verifier=None,
                eligible=[mock.Mock(number=999)], skipped=[],
            )
            unlock_guard = mock.Mock()
            staging_lease = mock.Mock()
            staging_lease.push = lambda: None

            def _fake_audit(*_a, **kw):
                bs = kw["batch_state"]
                bs["prefix_truncated"] = False
                bs["cap_starved"] = True
                bs["cap_deferred_commits"] = ["1" * 40, "2" * 40]
                bs["partial_batch"] = True
                return "0" * 40, []

            with (
                mock.patch.object(rt, "resolve_optional_repo_profile", return_value=None),
                mock.patch.object(rt, "enter_cycle_signal_guard_and_gc"),
                mock.patch.object(rt, "stage_preflight_and_branch", return_value=(preflight, unlock_guard)),
                mock.patch.object(rt, "run_startup_drift_gate"),
                mock.patch.object(rt, "_load_tx_checkpoint", return_value=None),
                mock.patch.object(rt, "prepare_staging_workspace", return_value=("0" * 40, (), "staging/t", staging_lease)),
                mock.patch.object(rt, "audit_and_replay_integration_branch", side_effect=_fake_audit),
                mock.patch.object(rt, "run_staging_integration_batches") as mock_batches,
                mock.patch.object(rt, "run_decoupled_promotion_with_owner_gate") as mock_promo,
            ):
                with self.assertRaisesRegex(rt.IntegrationAuditBlockedError, "cap_starved"):
                    rt.run_release_train(
                        "oahcom/test-repo",
                        lock_file=str(tmp_path / "train.lock"),
                        status_file=str(tmp_path / "status.json"),
                        max_commits=1,
                    )
                mock_batches.assert_not_called()
                mock_promo.assert_not_called()

    def test_init_convergence_baseline_rev_parse_head_failure_fails_closed(self) -> None:
        with mock.patch.object(rtgu, "merge_tree_conflicts", return_value=(False, [])):
            rc_fail = mock.Mock(returncode=1, stdout="", stderr="fatal: not a git repo")
            with self.assertRaisesRegex(RuntimeError, "rev-parse HEAD"):
                rtgu._init_convergence_baseline("refs/heads/main", lambda _args: rc_fail)
            empty_stdout = mock.Mock(returncode=0, stdout="   \n", stderr="")
            with self.assertRaisesRegex(RuntimeError, "rev-parse HEAD"):
                rtgu._init_convergence_baseline("refs/heads/main", lambda _args: empty_stdout)

    # ------------------------------------------------------------------
    # Round-3 Blind-Review Defect 1 [P0/P1]: apply_retroactive_pr_attestations
    # must be idempotent and never duplicate promoted blocked_attestors on 2nd call
    # ------------------------------------------------------------------
    def test_r3_1_apply_retroactive_pr_attestations_second_call_no_duplicate_blocked_attestor(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r3-d1-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_blocked = _commit(repo, {"blk.txt": "blk\n"}, "feat: soft-blocked (#101)")
            c_att1 = _commit(
                repo,
                {"att1.txt": "att1\n"},
                f"chore: attest blocked (#102)\n\n{_attestation_block([c_blocked])}",
            )
            c_bare = _commit(repo, {"bare.txt": "bare\n"}, "chore: direct bare commit")
            c_tail = _commit(
                repo,
                {"tail.txt": "tail\n"},
                f"chore: tail attest (#103)\n\n{_attestation_block([c_bare, c_blocked])}",
            )
            meta = {
                101: {
                    "number": 101, "state": "MERGED", "mergedAt": "2026-12-18T00:00:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_blocked},
                    "labels": ["release-ejected"], "comments": [],
                },
                102: {
                    "number": 102, "state": "MERGED", "mergedAt": "2026-12-18T00:01:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_att1},
                    "labels": [], "comments": [],
                },
                103: {
                    "number": 103, "state": "MERGED", "mergedAt": "2026-12-18T00:02:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_tail},
                    "labels": [], "comments": [],
                },
            }
            verified, unverified = rti.audit_integrated_commits(
                [
                    {"sha": c_blocked, "subject": "feat: soft-blocked (#101)"},
                    {"sha": c_att1, "subject": "chore: attest blocked (#102)"},
                    {"sha": c_bare, "subject": "chore: direct bare commit"},
                ],
                fetch_pr_meta=lambda n: meta.get(n),
                verify_evidence=lambda _m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-18",
                tail_commit_shas=[c_tail],
                resolve_pr_number=lambda _: None,
            )
            shas = [x["commit"]["sha"] for x in verified]
            self.assertEqual(unverified, [])
            self.assertEqual(shas, [c_blocked, c_att1, c_bare])
            self.assertEqual(shas.count(c_blocked), 1)

            # Direct idempotency check: invoking apply_retroactive_pr_attestations a second time
            # with the same blocked_attestors must not duplicate c_blocked in verified.
            blocked_row = {
                "commit": {"sha": c_blocked, "subject": "feat: soft-blocked (#101)"},
                "pr_number": 101,
                "pr_meta": meta[101],
                "reason": "blocked_attestor:release-ejected",
            }
            v_again, u_again = rti._int_helpers.apply_retroactive_pr_attestations(
                verified,
                [],
                repo_dir=str(repo),
                commit_order={c_blocked: 0, c_att1: 1, c_bare: 2},
                append_verified_via_fn=rti._append_verified_via,
                blocked_attestors=[blocked_row],
            )
            self.assertEqual(u_again, [])
            self.assertEqual([x["commit"]["sha"] for x in v_again], [c_blocked, c_att1, c_bare])

    # ------------------------------------------------------------------
    # Round-3 Blind-Review Defect 2 [P1]: audit_integrated_commits tail scan
    # must discover and promote soft-blocked attestors even when unverified is empty
    # ------------------------------------------------------------------
    def test_r3_2_tail_scan_promotes_soft_blocked_attestor_when_unverified_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r3-d2-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_soft = _commit(repo, {"soft.txt": "soft\n"}, "feat: soft-blocked (#201)")
            c_hard = _commit(repo, {"hard.txt": "hard\n"}, "feat: hard-blocked (#202)")
            c_ok = _commit(repo, {"ok.txt": "ok\n"}, "feat: normal (#203)")
            c_tail = _commit(
                repo,
                {"tail.txt": "tail\n"},
                f"chore: tail attest (#204)\n\n{_attestation_block([c_soft, c_hard])}",
            )
            meta = {
                201: {
                    "number": 201, "state": "MERGED", "mergedAt": "2026-12-18T00:00:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_soft},
                    "labels": ["release-ejected"], "comments": [],
                },
                202: {
                    "number": 202, "state": "MERGED", "mergedAt": "2026-12-18T00:01:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_hard},
                    "labels": ["release-ejected", "do-not-merge"], "comments": [],
                },
                203: {
                    "number": 203, "state": "MERGED", "mergedAt": "2026-12-18T00:02:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_ok},
                    "labels": [], "comments": [],
                },
                204: {
                    "number": 204, "state": "MERGED", "mergedAt": "2026-12-18T00:03:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_tail},
                    "labels": [], "comments": [],
                },
            }
            verified, unverified = rti.audit_integrated_commits(
                [
                    {"sha": c_soft, "subject": "feat: soft-blocked (#201)"},
                    {"sha": c_hard, "subject": "feat: hard-blocked (#202)"},
                    {"sha": c_ok, "subject": "feat: normal (#203)"},
                ],
                fetch_pr_meta=lambda n: meta.get(n),
                verify_evidence=lambda _m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-18",
                tail_commit_shas=[c_tail],
            )
            self.assertEqual([x["commit"]["sha"] for x in verified], [c_soft, c_ok])
            self.assertEqual(verified[0].get("attested_by_pr"), 204)
            self.assertEqual([x["commit"]["sha"] for x in unverified], [c_hard])

    # ------------------------------------------------------------------
    # Round-3 Blind-Review Defect 3 [P1]: _isolate_convergence_conflicts Pass 2
    # must preserve convergence_ref and Pass-1 skipped_empty superseder commits
    # ------------------------------------------------------------------
    def test_r3_3_isolate_convergence_conflicts_pass2_keeps_convergence_ref_and_skipped_empty(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r3-d3-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "v0\n", "conflict.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_old = _commit(repo, {"shared.txt": "v1\n"}, "feat: old shared (#301)")
            c_sup = _commit(
                repo,
                {"shared.txt": "v2\n", "sup.txt": "sup\n"},
                f"feat: supersede old (#302)\n\nAimba-Supersedes-Commit: {c_old}",
            )
            c_bad = _commit(repo, {"conflict.txt": "release-bad\n"}, "feat: conflicting unrelated (#303)")

            # convergence_ref diverges on conflict.txt so c_bad triggers Pass 2 isolation.
            _ok(repo, "checkout", "-b", "conv-target", base)
            _commit(repo, {"conflict.txt": "main-conflict\n"}, "main: diverge conflict.txt")
            conv_sha = _ok(repo, "rev-parse", "HEAD")

            # Staging base already contains shared.txt="v1\n" so c_old becomes skipped_empty in Pass 1.
            _ok(repo, "checkout", "-b", "staging", base)
            _commit(repo, {"shared.txt": "v1\n"}, "staging: already has v1")
            staging_base = _ok(repo, "rev-parse", "HEAD")

            verified = [
                {
                    "commit": {"sha": c_old, "subject": "feat: old shared (#301)"},
                    "pr_number": 301,
                    "pr_meta": {"number": 301, "headRefOid": c_old, "mergeCommit": {"oid": c_old}},
                },
                {
                    "commit": {"sha": c_sup, "subject": "feat: supersede old (#302)"},
                    "pr_number": 302,
                    "pr_meta": {
                        "number": 302,
                        "headRefOid": c_sup,
                        "mergeCommit": {"oid": c_sup},
                        "body": f"Aimba-Supersedes-Commit: {c_old}",
                    },
                    "review_evidence": {"verified_head_sha": c_sup},
                },
                {
                    "commit": {"sha": c_bad, "subject": "feat: conflicting unrelated (#303)"},
                    "pr_number": 303,
                    "pr_meta": {"number": 303, "headRefOid": c_bad, "mergeCommit": {"oid": c_bad}},
                },
            ]

            pass2_calls: list[tuple[str, str | None]] = []
            real_replay_into = rtgu._replay_commit_into
            in_pass2 = {"active": False}
            real_isolate = rtgu._isolate_convergence_conflicts

            def _spy_replay_into(item, *args, **kwargs):
                if in_pass2["active"]:
                    pass2_calls.append((item["commit"]["sha"], kwargs.get("convergence_ref")))
                return real_replay_into(item, *args, **kwargs)

            def _spy_isolate(*args, **kwargs):
                in_pass2["active"] = True
                try:
                    return real_isolate(*args, **kwargs)
                finally:
                    in_pass2["active"] = False

            def _run_git(args):
                return _git(repo, *args)

            with (
                mock.patch.object(rtgu, "_replay_commit_into", side_effect=_spy_replay_into),
                mock.patch.object(rtgu, "_isolate_convergence_conflicts", side_effect=_spy_isolate),
            ):
                replayed, ejected = rtgu.replay_verified_commits(
                    verified,
                    _run_git,
                    convergence_ref=conv_sha,
                )

            self.assertEqual([x["commit"]["sha"] for x in replayed], [c_sup])
            self.assertEqual([e["commit"] for e in ejected], [c_bad])
            self.assertIn("merge_back_conflict_with_release_branch", ejected[0]["reason"])
            # Pass 2 must have re-run both the skipped_empty c_old and keep_item c_sup with convergence_ref.
            self.assertEqual(pass2_calls, [(c_old, conv_sha), (c_sup, conv_sha)])
            self.assertEqual((repo / "sup.txt").read_text(encoding="utf-8"), "sup\n")
            self.assertEqual((repo / "shared.txt").read_text(encoding="utf-8"), "v2\n")
            self.assertNotEqual(_ok(repo, "rev-parse", "HEAD"), staging_base)

    # ------------------------------------------------------------------
    # Round-3 Blind-Review Defect 4 [P1]: apply_retroactive_pr_attestations
    # must require confirmed_bare_commit is True when pr_number is None (Fail-Closed)
    # ------------------------------------------------------------------
    def test_r3_4_apply_retroactive_pr_attestations_fail_closed_without_confirmed_bare_commit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r3-d4-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_no_pr = _commit(repo, {"bare.txt": "bare\n"}, "chore: commit without pr ref")
            c_att = _commit(
                repo,
                {"att.txt": "att\n"},
                f"chore: attest bare (#401)\n\n{_attestation_block([c_no_pr])}",
            )
            meta = {
                401: {
                    "number": 401, "state": "MERGED", "mergedAt": "2026-12-18T00:00:00Z",
                    "baseRefName": "release/2026-12-18", "mergeCommit": {"oid": c_att},
                    "labels": [], "comments": [],
                },
            }
            commits = [
                {"sha": c_no_pr, "subject": "chore: commit without pr ref"},
                {"sha": c_att, "subject": "chore: attest bare (#401)"},
            ]

            # 1) Without resolve_pr_number -> confirmed_bare_commit absent -> Fail-Closed (not promoted)
            v_unconfirmed, u_unconfirmed = rti.audit_integrated_commits(
                commits,
                fetch_pr_meta=lambda n: meta.get(n),
                verify_evidence=lambda _m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-18",
            )
            self.assertEqual([x["commit"]["sha"] for x in v_unconfirmed], [c_att])
            self.assertEqual([x["commit"]["sha"] for x in u_unconfirmed], [c_no_pr])

            # 2) Direct helper call with confirmed_bare_commit missing / False / truthy non-bool -> Fail-Closed
            att_row = {"commit": {"sha": c_att, "subject": "chore: attest bare (#401)"}, "pr_number": 401, "pr_meta": meta[401]}
            for bad_rec in (
                {"commit": {"sha": c_no_pr}, "pr_number": None, "reason": "no PR"},
                {"commit": {"sha": c_no_pr}, "pr_number": None, "confirmed_bare_commit": False, "reason": "no PR"},
                {"commit": {"sha": c_no_pr}, "pr_number": None, "confirmed_bare_commit": "yes", "reason": "no PR"},
            ):
                v_dir, u_dir = rti._int_helpers.apply_retroactive_pr_attestations(
                    [att_row],
                    [bad_rec],
                    repo_dir=str(repo),
                    commit_order={c_no_pr: 0, c_att: 1},
                    append_verified_via_fn=rti._append_verified_via,
                )
                self.assertEqual([x["commit"]["sha"] for x in v_dir], [c_att])
                self.assertEqual([x["commit"]["sha"] for x in u_dir], [c_no_pr])

            # 3) Explicit resolve_pr_number=lambda _: None -> confirmed_bare_commit=True -> promoted
            v_confirmed, u_confirmed = rti.audit_integrated_commits(
                commits,
                fetch_pr_meta=lambda n: meta.get(n),
                verify_evidence=lambda _m: (True, "ok"),
                repo_dir=str(repo),
                integration_branch="release/2026-12-18",
                resolve_pr_number=lambda _: None,
            )
            self.assertEqual([x["commit"]["sha"] for x in v_confirmed], [c_no_pr, c_att])
            self.assertEqual(u_confirmed, [])

    # ------------------------------------------------------------------
    # Round-4 P1-1: _promote_attested_blocked_records must guard
    # metadata_validation_error and structural_skip identically to unverified
    # ------------------------------------------------------------------
    def test_r4_p1_1_promote_attested_blocked_records_guards_metadata_error_and_structural_skip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r4-p11-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_meta = _commit(repo, {"meta.txt": "m\n"}, "feat: meta err (#601)")
            c_struct = _commit(repo, {"struct.txt": "s\n"}, "chore: structural skip (#602)")
            c_ok = _commit(repo, {"ok.txt": "o\n"}, "feat: soft blocked (#603)")
            att_msg = (
                "chore: attest blocked (#604)\n\n"
                "<!-- aimba-retroactive-attestation: "
                + json.dumps({"version": 1, "attested_commits": [c_meta, c_struct, c_ok], "reason": "audited"})
                + " -->"
            )
            c_att = _commit(repo, {"att.txt": "a\n"}, att_msg)
            clean_meta = lambda num, sha: {
                "number": num,
                "state": "MERGED",
                "mergedAt": "2026-12-18T00:00:00Z",
                "mergeCommit": {"oid": sha},
                "labels": [],
                "comments": [],
            }
            att_row = {
                "commit": {"sha": c_att, "message": att_msg},
                "pr_number": 604,
                "pr_meta": clean_meta(604, c_att),
            }
            blocked = [
                {
                    "commit": {"sha": c_meta},
                    "pr_number": 601,
                    "pr_meta": clean_meta(601, c_meta),
                    "metadata_validation_error": True,
                    "reason": "metadata_error",
                },
                {
                    "commit": {"sha": c_struct},
                    "pr_number": 602,
                    "pr_meta": clean_meta(602, c_struct),
                    "structural_skip": True,
                    "reason": "structural_skip",
                },
                {
                    "commit": {"sha": c_ok},
                    "pr_number": 603,
                    "pr_meta": clean_meta(603, c_ok),
                    "reason": "soft_block",
                },
            ]
            v_out, _u_out = rti._int_helpers.apply_retroactive_pr_attestations(
                [att_row],
                [],
                repo_dir=str(repo),
                commit_order={c_meta: 0, c_struct: 1, c_ok: 2, c_att: 3},
                append_verified_via_fn=rti._append_verified_via,
                blocked_attestors=blocked,
            )
            self.assertEqual([x["commit"]["sha"] for x in v_out], [c_ok, c_att])
            self.assertEqual(v_out[0].get("attested_by_pr"), 604)

    # ------------------------------------------------------------------
    # Round-4 P1-3: replay_verified_commits retry (attempt > 0) must filter
    # eligible_verified (not truncated attempted) when max_replayed > 0
    # ------------------------------------------------------------------
    def test_r4_p1_3_replay_retry_uses_eligible_verified_when_max_replayed_truncates_attempt0(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r4-p13-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"f1.txt": "base\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_a = _commit(repo, {"f1.txt": "a\n", "a_only.txt": "a\n"}, "feat: A (#701)")
            c_b = _commit(repo, {"f1.txt": "main\n", "b_only.txt": "b\n"}, "fix: B supersedes A (#702)")
            c_c = _commit(repo, {"c_only.txt": "c\n"}, "feat: C (#703)")
            _ok(repo, "checkout", "main")
            main_sha = _commit(repo, {"f1.txt": "main\n"}, "hotfix: main f1")
            _ok(repo, "checkout", "release/2026-12-18")
            _ok(repo, "merge", "--no-edit", "-X", "ours", "main")
            release_tip = _ok(repo, "rev-parse", "HEAD")
            _ok(repo, "checkout", "-B", "staging/r4-p13", main_sha)
            run_git = lambda args: _git(repo, *args)
            verified = [
                {"pr_number": 701, "commit": {"sha": c_a}},
                {
                    "pr_number": 702,
                    "commit": {"sha": c_b},
                    "pr_meta": {"number": 702, "headRefOid": c_b},
                    "review_evidence": {
                        "verified_head_sha": c_b,
                        "verified_via": "ci_gate",
                        "supersedes_commits": [c_a],
                    },
                },
                {"pr_number": 703, "commit": {"sha": c_c}},
            ]
            replayed, ejected = rtgu.replay_verified_commits(
                verified, run_git, convergence_ref=release_tip, max_replayed=1,
            )
            # Attempt 0 replays A (via supersedes backed by B) then stops at max_replayed=1 -> B never
            # landed -> A is ejected as supersedes_commit_not_replayed. Attempt 1 must replay from
            # eligible_verified minus {A}, landing B (not silently returning empty).
            self.assertEqual([r["pr_number"] for r in replayed], [702], f"ejected={ejected}")
            self.assertEqual(len(ejected), 1)
            self.assertEqual(ejected[0]["number"], 701)
            self.assertEqual(ejected[0]["reason"], "supersedes_commit_not_replayed")
            self.assertTrue((repo / "b_only.txt").exists())
            self.assertFalse((repo / "a_only.txt").exists())

    # ------------------------------------------------------------------
    # Round-4 P2-1: verified_via == "retroactive_pr_attestation" must be
    # rejected identically to "retroactive_attestation" for supersedes
    # ------------------------------------------------------------------
    def test_r4_p2_1_retroactive_pr_attestation_verified_via_cannot_supersede(self) -> None:
        from scripts.ci._release_train_conflict_reconciliation import (
            _extract_superseded_commit_refs,
            _has_verifiable_non_retroactive_evidence,
        )
        sha = "a" * 40
        victim = "b" * 40
        for via in ("retroactive_attestation", "retroactive_pr_attestation"):
            item = {
                "commit": {"sha": sha},
                "pr_number": 801,
                "pr_meta": {"number": 801, "headRefOid": sha},
                "review_evidence": {
                    "verified_head_sha": sha,
                    "verified_via": via,
                    "supersedes_commits": [victim],
                },
            }
            self.assertFalse(_has_verifiable_non_retroactive_evidence(item, sha))
            self.assertEqual(_extract_superseded_commit_refs(item), ())

    # ------------------------------------------------------------------
    # Round-5 P0: _top_up_replayed_slots passes remaining_tail to real
    # audit_integrated_commits and defers cross-window (A, B) atomically
    # without ejecting A or landing B alone
    # ------------------------------------------------------------------
    def test_r5_p0_top_up_passes_tail_shas_and_defers_cross_window_pair_atomically(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r5-p0-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"base.txt": "0\n"}, "base")
            _ok(repo, "checkout", "-b", "release/2026-12-18", base)
            c_x = _commit(repo, {"x.txt": "x\n"}, "feat: X (#199)")
            c_a = _commit(repo, {"a.txt": "a\n"}, "chore: bare commit A")
            c_b = _commit(
                repo,
                {"b.txt": "b\n"},
                f"chore: attest A (#200)\n\n{_attestation_block([c_a])}",
            )
            _ok(repo, "checkout", "-B", "staging/r5-p0", base)
            run_git = lambda args: _git(repo, *args)

            replayed, _ = rtgu.replay_verified_commits(
                [{"commit": {"sha": c_x}, "pr_number": 199}], run_git,
            )
            self.assertEqual([x["pr_number"] for x in replayed], [199])
            meta = {
                200: {
                    "number": 200,
                    "state": "MERGED",
                    "mergedAt": "2026-12-18T00:00:00Z",
                    "baseRefName": "release/2026-12-18",
                    "mergeCommit": {"oid": c_b},
                    "labels": [],
                    "comments": [],
                },
            }
            subjects = {
                c_a: "chore: bare commit A",
                c_b: "chore: attest A (#200)",
            }
            seen_tail_args: list = []

            def _real_audit(shas, *, tail_shas=None):
                seen_tail_args.append(list(tail_shas) if tail_shas is not None else None)
                return rti.audit_integrated_commits(
                    [{"sha": s, "subject": subjects[s]} for s in shas],
                    fetch_pr_meta=lambda n: meta.get(n),
                    verify_evidence=lambda _m: (True, "ok"),
                    repo_dir=str(repo),
                    integration_branch="release/2026-12-18",
                    tail_commit_shas=list(tail_shas or ()),
                    resolve_pr_number=lambda _: None,
                )

            replay_ej: list = []
            ejected: list = []
            batch_state: dict = {}
            _top_up_replayed_slots(
                None, str(repo), [c_x, c_a, c_b], set(), 1,
                replayed, replay_ej,
                effective_max=2, convergence_ref="refs/heads/release/2026-12-18",
                run_audit_fn=_real_audit, run_git=run_git, batch_state=batch_state,
                isolate_unverified=True, ejected=ejected,
                staging_branch="staging/r5-p0", main_sha=base,
                initialize_staging_branch_fn=rti.initialize_staging_branch,
                init_kwargs={},
            )
            # tail_shas=[c_b] must be passed so A is recognized as attested_by_pr=200,
            # then deferred atomically: A is NOT permanently ejected and B does NOT land alone.
            self.assertEqual(seen_tail_args, [[c_b]])
            self.assertEqual([x["pr_number"] for x in replayed], [199])
            self.assertEqual(replay_ej, [])
            self.assertEqual(ejected, [])
            self.assertTrue(batch_state.get("partial_batch"))
            self.assertFalse((repo / "a.txt").exists())
            self.assertFalse((repo / "b.txt").exists())

    # ------------------------------------------------------------------
    # Round-5 P1: top-level item["verified_via"] containing
    # retroactive_pr_attestation (even without attested_by_pr) must be
    # rejected by both _has_verifiable_non_retroactive_evidence and
    # _extract_superseded_commit_refs
    # ------------------------------------------------------------------
    def test_r5_p1_top_level_compound_retroactive_verified_via_rejected_without_attested_by_pr(self) -> None:
        with tempfile.TemporaryDirectory(prefix="art-r5-p1-") as tmp:
            repo = Path(tmp)
            _init_repo(repo)
            base = _commit(repo, {"shared.txt": "0\n"}, "base")
            c_victim = _commit(repo, {"shared.txt": "1\n"}, "feat: victim (#901)")
            body = f"fix: supersede victim\n\nSupersedes-Commit: {c_victim}"
            c_retro = _commit(repo, {"shared.txt": "2\n"}, f"{body}\n")
            digest = hashlib.sha256(body.encode("utf-8")).hexdigest()

            base_item = {
                "commit": {"sha": c_retro},
                "pr_number": 902,
                "pr_meta": {
                    "number": 902,
                    "headRefOid": c_retro,
                    "mergeCommit": {"oid": c_retro},
                    "body": body,
                },
                "review_evidence": {
                    "verified_head_sha": c_retro,
                    "verified_pr_body_sha256": digest,
                    "verified_via": "rebase_tree_equivalence",
                    "supersedes_commits": [c_victim],
                },
            }
            # Positive control: non-retroactive top-level verified_via succeeds.
            clean_item = {**base_item, "verified_via": "rebase_tree_equivalence"}
            self.assertTrue(_has_verifiable_non_retroactive_evidence(clean_item, c_retro))
            self.assertEqual(_extract_superseded_commit_refs(clean_item), (c_victim,))

            # Compound top-level verified_via with retroactive_pr_attestation and NO attested_by_pr -> rejected.
            retro_item = {
                **base_item,
                "verified_via": "rebase_tree_equivalence+retroactive_pr_attestation",
            }
            self.assertNotIn("attested_by_pr", retro_item)
            self.assertFalse(_has_verifiable_non_retroactive_evidence(retro_item, c_retro))
            self.assertEqual(_extract_superseded_commit_refs(retro_item), ())

            # attested_by_pr set without top-level verified_via -> also rejected by both.
            attested_item = {**base_item, "attested_by_pr": 999}
            self.assertFalse(_has_verifiable_non_retroactive_evidence(attested_item, c_retro))
            self.assertEqual(_extract_superseded_commit_refs(attested_item), ())


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit tests for scripts/ci/release_train.py (#2691, #2697, #2698)."""
from __future__ import annotations

import json
import unittest
from datetime import datetime, timezone

from scripts.ci.release_train import (
    CandidatePR,
    READY_LABEL,
    REQUIRED_CHECKS,
    bisect_batch,
    daily_release_branches,
    daily_release_tag,
    evaluate_checks,
    format_release_notes,
    select_eligible_prs,
    verify_review_evidence,
    wait_for_required_checks,
)


def _ev_comment(sha: str, w: str = "s-worker", r1: str = "s-rev1", r2: str = "s-rev2", v: str = "APPROVE_2X") -> str:
    payload = json.dumps({"head_sha": sha, "worker_session": w, "reviewer_1": r1, "reviewer_2": r2, "verdict": v})
    return f"Review complete\n<!-- AIMBA_REVIEW_EVIDENCE: {payload} -->"


class ReleaseTrainTests(unittest.TestCase):
    def test_list_ready_prs_uses_lightweight_list_then_per_pr_enrichment_for_57_plus(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        metadata = [{
            "number": n, "title": f"PR {n}", "headRefName": f"feature/{n}",
            "headRefOid": f"{n:040x}", "baseRefName": "main", "isDraft": False,
            "mergeable": "MERGEABLE", "labels": [{"name": READY_LABEL}],
            "updatedAt": "2026-12-06T00:00:00Z", "createdAt": f"2026-12-{(n % 28) + 1:02d}T00:00:00Z",
            "url": f"https://github.com/oahcom/AiMemoryBrainArchitecture/pull/{n}",
            "author": {"login": "contributor"},
        } for n in range(1, 61)]
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[1:3] == ["pr", "list"]:
                return json.dumps(metadata)
            if args[1:3] == ["pr", "view"]:
                return json.dumps({
                    "headRefOid": f"{int(args[3]):040x}",
                    "statusCheckRollup": [{"name": REQUIRED_CHECKS[0], "conclusion": "success"}],
                    "comments": [{"body": f"evidence for {args[3]}"}],
                })
            raise AssertionError(args)

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=fake_run):
            prs = gh.list_ready_prs()

        self.assertEqual(len(prs), 60)
        self.assertEqual(sum(call[1:3] == ["pr", "list"] for call in calls), 1)
        self.assertEqual(sum(call[1:3] == ["pr", "view"] for call in calls), 60)
        list_calls = [call for call in calls if call[1:3] == ["pr", "list"]]
        self.assertTrue(all("statusCheckRollup" not in call[-1] and "comments" not in call[-1] and "mergeable" not in call[-1] for call in list_calls))
        self.assertEqual(list_calls[0][-1], "number,title,headRefOid,baseRefName,isDraft,labels,createdAt,updatedAt")
        self.assertTrue(all("headRefOid,statusCheckRollup,comments" in call[-1] for call in calls if call[1:3] == ["pr", "view"]))
        self.assertEqual(prs[0].checks, {REQUIRED_CHECKS[0]: "success"})
        self.assertEqual(prs[0].comments, ["evidence for 1"])

    def test_list_ready_prs_skips_enrichment_for_drafts_wrong_bases_and_blocked_labels(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import BLOCKING_LABELS, GitHubCLI

        metadata = [
            {"number": 1, "title": "draft", "headRefOid": "a" * 40, "baseRefName": "main", "isDraft": True, "labels": []},
            {"number": 2, "title": "wrong base", "headRefOid": "b" * 40, "baseRefName": "develop", "isDraft": False, "labels": []},
            {"number": 3, "title": "blocked", "headRefOid": "c" * 40, "baseRefName": "main", "isDraft": False, "labels": [{"name": BLOCKING_LABELS[0]}]},
            {"number": 4, "title": "candidate", "headRefOid": "d" * 40, "baseRefName": "main", "isDraft": False, "labels": []},
        ]
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[1:3] == ["pr", "list"]:
                return json.dumps(metadata)
            return json.dumps({"statusCheckRollup": [], "comments": []})

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=fake_run):
            prs = gh.list_ready_prs(today_branch="release/2026-12-06")

        self.assertEqual([pr.number for pr in prs], [1, 3, 4])
        self.assertEqual([call[3] for call in calls if call[1:3] == ["pr", "view"]], ["4"])
        self.assertEqual(prs[0].checks, {})
        self.assertEqual(prs[1].checks, {})

    def test_list_ready_prs_retries_stage_one_and_requests_only_lightweight_fields(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        metadata = [{"number": 1, "title": "candidate", "headRefOid": "a" * 40, "baseRefName": "main", "isDraft": False, "labels": []}]
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        list_output = json.dumps(metadata)
        detail_output = json.dumps({"headRefOid": "a" * 40, "statusCheckRollup": [], "comments": []})
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("HTTP 502: Bad Gateway"), list_output, detail_output]) as run, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep:
            prs = gh.list_ready_prs()
        self.assertEqual(len(prs), 1)
        self.assertEqual(run.call_count, 3)
        self.assertEqual(run.call_args_list[0].args[0], run.call_args_list[1].args[0])
        stage_one = run.call_args_list[0].args[0]
        self.assertEqual(stage_one[stage_one.index("--json") + 1], "number,title,headRefOid,baseRefName,isDraft,labels,createdAt,updatedAt")
        self.assertNotIn("mergeable", stage_one[stage_one.index("--json") + 1])
        self.assertTrue(0.5 <= sleep.call_args_list[0].args[0] <= 0.625)

    def test_list_ready_prs_preserves_requested_release_base_when_metadata_omits_base_name(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        release = "release/2026-12-06"
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")

        def fake_run(args, **kwargs):
            if args[1:3] == ["pr", "list"]:
                if args[args.index("--base") + 1] == "main":
                    return "[]"
                return json.dumps([{"number": 9, "title": "release candidate", "headRefOid": "9" * 40, "isDraft": False, "labels": []}])
            return json.dumps({"headRefOid": "9" * 40, "statusCheckRollup": [], "comments": []})

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            prs = gh.list_ready_prs(today_branch=release)
        self.assertEqual(len(prs), 1)
        self.assertEqual(prs[0].base_branch, release)

    def test_list_ready_prs_uses_stage_two_head_sha_for_matching_snapshot(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        stage_one_sha = "1" * 40
        stage_two_sha = "2" * 40
        metadata = [{"number": 1, "title": "advanced during scan", "headRefOid": stage_one_sha, "baseRefName": "main", "isDraft": False, "labels": []}]
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")

        def fake_run(args, **kwargs):
            if args[1:3] == ["pr", "list"]:
                return json.dumps(metadata)
            self.assertIn("headRefOid,statusCheckRollup,comments", args[-1])
            return json.dumps({"headRefOid": stage_two_sha, "statusCheckRollup": [{"name": "CI", "conclusion": "success"}], "comments": [{"body": "snapshot for new head"}]})

        with mock.patch.object(gh, "_run", side_effect=fake_run):
            prs = gh.list_ready_prs()
        self.assertEqual(prs[0].head_sha, stage_two_sha)
        self.assertEqual(prs[0].comments, ["snapshot for new head"])

    def test_list_ready_prs_aborts_when_stage_two_enrichment_exhausts_retries(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        metadata = [
            {"number": 1, "title": "first", "headRefOid": "a" * 40, "baseRefName": "main", "isDraft": False, "labels": []},
            {"number": 2, "title": "second", "headRefOid": "b" * 40, "baseRefName": "main", "isDraft": False, "labels": []},
        ]
        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")

        def fake_run(args, **kwargs):
            if args[1:3] == ["pr", "list"]:
                return json.dumps(metadata)
            if args[3] == "1":
                return json.dumps({"headRefOid": "a" * 40, "statusCheckRollup": [], "comments": []})
            raise RuntimeError("HTTP 502: Bad Gateway")

        with mock.patch.object(gh, "_run", side_effect=fake_run) as run, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "502"):
                gh.list_ready_prs()
        self.assertEqual(sum(call.args[0][1:3] == ["pr", "view"] and call.args[0][3] == "2" for call in run.call_args_list), 3)
        self.assertEqual(sleep.call_count, 2)

    def test_list_ready_prs_fails_closed_on_malformed_labels_and_never_returns_candidate(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        malformed_label_values = (["BLOCKED"], "BLOCKED", [{"id": 1}], [None])
        for malformed_labels in malformed_label_values:
            with self.subTest(labels=malformed_labels):
                gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
                metadata = [{
                    "number": 987, "title": "malformed label", "headRefOid": "e" * 40,
                    "baseRefName": "main", "isDraft": False, "labels": malformed_labels,
                }]
                with mock.patch.object(gh, "_run", return_value=json.dumps(metadata)) as run:
                    with self.assertRaisesRegex(ValueError, "Malformed labels|Malformed label"):
                        gh.list_ready_prs()
                self.assertEqual(run.call_count, 1)

    def test_list_ready_prs_fails_closed_on_malformed_enrichment_collections(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        metadata = [{
            "number": 988, "title": "candidate", "headRefOid": "f" * 40,
            "baseRefName": "main", "isDraft": False, "labels": [],
        }]
        malformed_details = (
            {"statusCheckRollup": "success", "comments": []},
            {"statusCheckRollup": ["success"], "comments": []},
            {"statusCheckRollup": [], "comments": "looks fine"},
            {"statusCheckRollup": [], "comments": ["not an object"]},
            {"headRefOid": 123, "statusCheckRollup": [], "comments": []},
        )
        for details in malformed_details:
            with self.subTest(details=details):
                gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")

                def fake_run(args, **kwargs):
                    if args[1:3] == ["pr", "list"]:
                        return json.dumps(metadata)
                    return json.dumps(details)

                with mock.patch.object(gh, "_run", side_effect=fake_run):
                    with self.assertRaisesRegex(ValueError, "Malformed"):
                        gh.list_ready_prs()

    def test_list_ready_prs_retries_transient_gateway_errors_with_bounded_backoff(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("HTTP 502: Bad Gateway"), RuntimeError("HTTP 503: Service Unavailable"), "{}"] ) as run, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep:
            self.assertEqual(gh._run_with_transient_retry(["gh", "pr", "view", "1"], attempts=3), "{}")
        self.assertEqual(run.call_count, 3)
        delays = [call.args[0] for call in sleep.call_args_list]
        self.assertEqual(len(delays), 2)
        self.assertTrue(0.5 <= delays[0] <= 0.625 and 1.0 <= delays[1] <= 1.25, delays)

        with mock.patch.object(gh, "_run", side_effect=RuntimeError("HTTP 502: Bad Gateway")) as failed, \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep:
            with self.assertRaisesRegex(RuntimeError, "502"):
                gh._run_with_transient_retry(["gh", "pr", "view", "1"], attempts=3)
        self.assertEqual(failed.call_count, 3)
        self.assertEqual(sleep.call_count, 2)

        with mock.patch.object(gh, "_run", side_effect=[RuntimeError("HTTP 504: Gateway Timeout"), "{}"] ) as timeout_retry, \
             mock.patch("scripts.ci.release_train.time.sleep") as timeout_sleep:
            self.assertEqual(gh._run_with_transient_retry(["gh", "pr", "view", "1"]), "{}")
        self.assertEqual(timeout_retry.call_count, 2)
        self.assertTrue(0.5 <= timeout_sleep.call_args_list[0].args[0] <= 0.625)

        with mock.patch.object(gh, "_run", side_effect=RuntimeError("authentication failed")) as nontransient, \
             mock.patch("scripts.ci.release_train.time.sleep") as no_sleep:
            with self.assertRaisesRegex(RuntimeError, "authentication failed"):
                gh._run_with_transient_retry(["gh", "pr", "view", "1"])
        self.assertEqual(nontransient.call_count, 1)
        no_sleep.assert_not_called()

    def test_daily_release_branches_and_tag_cst_year_rollover(self) -> None:
        dt = datetime(2026, 12, 31, 14, 0, 0, tzinfo=timezone.utc)
        today, nxt = daily_release_branches(dt)
        self.assertEqual(today, "release/2026-12-31")
        self.assertEqual(nxt, "release/2027-01-01")
        self.assertEqual(daily_release_tag(dt), "v2026.12.31")

    def test_verify_review_evidence_accepts_distinct_3_sessions_and_rejects_self_review_or_stale_sha(self) -> None:
        ok, _ = verify_review_evidence([_ev_comment("abcdef123456")], "abcdef1234567890")
        self.assertTrue(ok)

        # Self-review (worker == reviewer_1) must fail
        ok_self, reason_self = verify_review_evidence([_ev_comment("abcdef123456", w="s1", r1="s1", r2="s2")], "abcdef123456")
        self.assertFalse(ok_self)
        self.assertIn("distinct", reason_self)

        # Stale SHA must fail
        ok_stale, _ = verify_review_evidence([_ev_comment("0000000000001111")], "0000000000002222")
        self.assertFalse(ok_stale)

    def test_select_eligible_prs_enforces_review_evidence_and_sorts_oldest_first(self) -> None:
        all_green = {n: "success" for n in REQUIRED_CHECKS}
        prs = [
            CandidatePR(102, "newer ok", "2222222222222222", "2026-12-04T02:00:00Z", False, [READY_LABEL], all_green, [_ev_comment("2222222222222222")], closing_issues=[9102]),
            CandidatePR(101, "older ok", "1111111111111111", "2026-12-04T01:00:00Z", False, [READY_LABEL], all_green, [_ev_comment("1111111111111111")], closing_issues=[9101]),
            CandidatePR(103, "no evidence", "3333333333333333", "2026-12-04T00:30:00Z", False, [READY_LABEL], all_green, [], closing_issues=[9103]),
        ]
        eligible, skipped = select_eligible_prs(
            prs,
            require_review_evidence=True,
            issue_verifier=lambda _n: (True, "ok"),
            now=datetime(2026, 12, 4, 3, 0, tzinfo=timezone.utc),
        )
        self.assertEqual([p.number for p in eligible], [101, 102])
        self.assertEqual([n for n, _ in skipped], [103])

    def test_bisect_batch_fast_path_and_single_bad_pr_isolation(self) -> None:
        # Fast path: all 4 healthy -> 1 test call total
        calls = {"n": 0}

        def all_ok(subset):
            calls["n"] += 1
            return True, []

        ok_items, bad_items = bisect_batch([1, 2, 3, 4], all_ok)
        self.assertEqual(ok_items, [1, 2, 3, 4])
        self.assertEqual(bad_items, [])
        self.assertEqual(calls["n"], 1)

        # Single bad PR (#3) inside batch [1, 2, 3, 4] -> isolates #3 and keeps [1, 2, 4]
        def pr3_fails(subset):
            if 3 in subset:
                return False, ["rt-gates:failure"]
            return True, []

        ok2, bad2 = bisect_batch([1, 2, 3, 4], pr3_fails)
        self.assertEqual(ok2, [1, 2, 4])
        self.assertEqual([b for b, _ in bad2], [3])

    def test_format_release_notes_includes_accepted_ejected_and_branches(self) -> None:
        notes = format_release_notes(
            tag="v2026.12.04",
            today_branch="release/2026-12-04",
            next_branch="release/2026-12-05",
            main_before="aaaaaaaaaaaa1111",
            main_after="bbbbbbbbbbbb2222",
            accepted=[2680, 2684],
            ejected=[{"number": 2685, "reason": "rt-gates:failure"}],
            skipped=[(2686, "missing valid AIMBA_REVIEW_EVIDENCE")],
        )
        self.assertIn("v2026.12.04", notes)
        self.assertIn("#2680", notes)
        self.assertIn("#2685", notes)
        self.assertIn("release/2026-12-05", notes)

    def test_lock_age_preserved_across_o_rdwr_contention(self) -> None:
        import os, tempfile, time
        from pathlib import Path
        from scripts.ci.release_train import _open_lock_file, _read_lock_hold_age, _write_lock_metadata

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "train.lock"
            fd1 = _open_lock_file(lp)
            old_ts = time.time() - 6000
            _write_lock_metadata(fd1, acquired_at=old_ts)
            # Second opener (watchdog) must NOT truncate or reset acquired_at
            fd2 = _open_lock_file(lp)
            age = _read_lock_hold_age(lp)
            os.close(fd2)
            os.close(fd1)
            self.assertGreater(age, 5400)

    def test_write_tx_checkpoint_enforces_file_fsync_replace_dir_fsync_order(self) -> None:
        import os, tempfile
        from pathlib import Path
        from unittest import mock
        from scripts.ci.release_train import _write_tx_checkpoint

        events: list[str] = []
        real_fsync = os.fsync
        real_replace = os.replace

        def track_fsync(fd):
            events.append("fsync")
            return real_fsync(fd)

        def track_replace(src, dst):
            events.append("replace")
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "train.lock"
            with mock.patch("scripts.ci.release_train.os.fsync", side_effect=track_fsync),                  mock.patch("scripts.ci.release_train.os.replace", side_effect=track_replace):
                _write_tx_checkpoint(lp, {"target_sha": "abc1234", "main_before": "def5678"})
        self.assertEqual(events, ["fsync", "replace", "fsync"])

    def test_evaluate_checks_picks_newest_run_in_descending_api_order(self) -> None:
        # GitHub Check Runs API returns newest first; older SUCCESS must NEVER overwrite newer FAILURE or IN_PROGRESS
        newer_fail_older_ok = [
            {"id": 200, "name": "rust-workspace-test", "status": "completed", "conclusion": "failure", "created_at": "2026-12-04T12:00:00Z", "app": {"id": 15368}},
            {"id": 100, "name": "rust-workspace-test", "status": "completed", "conclusion": "success", "created_at": "2026-12-04T11:00:00Z", "app": {"id": 15368}},
        ]
        state1, _ = evaluate_checks(newer_fail_older_ok, required=("rust-workspace-test",))
        self.assertEqual(state1, "FAILURE")

        newer_pending_older_ok = [
            {"id": 201, "name": "rust-workspace-test", "status": "in_progress", "conclusion": None, "created_at": "2026-12-04T12:05:00Z", "app": {"id": 15368}},
            {"id": 100, "name": "rust-workspace-test", "status": "completed", "conclusion": "success", "created_at": "2026-12-04T11:00:00Z", "app": {"id": 15368}},
        ]
        state2, _ = evaluate_checks(newer_pending_older_ok, required=("rust-workspace-test",))
        self.assertEqual(state2, "PENDING")

        newer_ok_older_fail = [
            {"id": 202, "name": "rust-workspace-test", "status": "completed", "conclusion": "success", "created_at": "2026-12-04T12:10:00Z", "app": {"id": 15368}},
            {"id": 100, "name": "rust-workspace-test", "status": "completed", "conclusion": "failure", "created_at": "2026-12-04T11:00:00Z", "app": {"id": 15368}},
        ]
        state3, _ = evaluate_checks(newer_ok_older_fail, required=("rust-workspace-test",))
        self.assertEqual(state3, "SUCCESS")

if __name__ == "__main__":
    unittest.main()

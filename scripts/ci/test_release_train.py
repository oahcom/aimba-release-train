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
            CandidatePR(102, "newer ok", "2222222222222222", "2026-12-04T02:00:00Z", False, [READY_LABEL], all_green, [_ev_comment("2222222222222222")]),
            CandidatePR(101, "older ok", "1111111111111111", "2026-12-04T01:00:00Z", False, [READY_LABEL], all_green, [_ev_comment("1111111111111111")]),
            CandidatePR(103, "no evidence", "3333333333333333", "2026-12-04T00:30:00Z", False, [READY_LABEL], all_green, []),
        ]
        eligible, skipped = select_eligible_prs(
            prs,
            require_review_evidence=True,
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

    def test_evaluate_checks_and_polling_timeout(self) -> None:
        runs = [{"name": n, "status": "completed", "conclusion": "success", "app": {"id": 15368}} for n in REQUIRED_CHECKS]
        self.assertEqual(evaluate_checks(runs), ("SUCCESS", []))
        now = {"t": 0.0}
        ok, details = wait_for_required_checks(
            lambda _s: [],
            "abc",
            timeout_seconds=15,
            poll_interval_seconds=10,
            sleep_fn=lambda s: now.__setitem__("t", now["t"] + s),
            clock_fn=lambda: now["t"],
        )
        self.assertFalse(ok)
        self.assertTrue(any("timeout" in d for d in details))

    def test_ejected_label_is_blocked_and_required_checks_match_config(self) -> None:
        from pathlib import Path
        from scripts.ci.release_train import BLOCKING_LABELS, EJECTED_LABEL, load_required_checks

        self.assertIn(EJECTED_LABEL, BLOCKING_LABELS)
        checks = load_required_checks(Path(__file__).resolve().parents[2])
        self.assertEqual(len(checks), 6)
        self.assertIn("Test reachability", checks)
        pr_ejected = CandidatePR(
            number=999,
            title="ejected pr",
            head_sha="a" * 40,
            created_at="2026-12-04T00:00:00Z",
            is_draft=False,
            labels=[EJECTED_LABEL],
            checks={c: "success" for c in checks},
            comments=[],
        )
        eligible, skipped = select_eligible_prs([pr_ejected], required=checks)
        self.assertEqual(eligible, [])
        self.assertEqual(skipped[0][0], 999)
        self.assertIn(EJECTED_LABEL, skipped[0][1])

    def test_wait_for_required_checks_accepts_custom_required_and_git_remote_uses_env(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI, wait_for_required_checks

        runs = [{"name": "custom-gate", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
        ok, failed = wait_for_required_checks(
            lambda _sha: runs,
            "a" * 40,
            required=("custom-gate",),
            timeout_seconds=10,
            sleep_fn=lambda _: None,
        )
        self.assertTrue(ok)
        self.assertEqual(failed, [])

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        captured: dict = {}

        def fake_run(cmd, **kwargs):
            captured["cmd"] = cmd
            captured["env"] = kwargs.get("env") or {}
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.dict("os.environ", {"GH_TOKEN": "secret-token-xyz"}, clear=False):
            with mock.patch("scripts.ci.release_train.subprocess.run", side_effect=fake_run):
                gh._git_remote(["fetch", "origin", "main"])
        # Token must NEVER appear in argv (/proc/<pid>/cmdline)
        self.assertFalse(any("secret-token-xyz" in str(a) or "AUTHORIZATION:" in str(a) for a in captured["cmd"]))
        self.assertEqual(captured["env"].get("GIT_CONFIG_COUNT"), "5")
        cfg_map = {
            captured["env"].get(f"GIT_CONFIG_KEY_{i}"): captured["env"].get(f"GIT_CONFIG_VALUE_{i}", "")
            for i in range(5)
        }
        self.assertEqual(cfg_map.get("http.version"), "HTTP/1.1")
        self.assertIn("AUTHORIZATION: basic ", cfg_map.get("http.https://github.com/.extraheader", ""))

    def test_evaluate_checks_ignores_spoofed_app_id_and_checkpoint_roundtrip(self) -> None:
        import tempfile
        from pathlib import Path
        from pathlib import Path
        from scripts.ci.release_train import (
            _clear_tx_checkpoint,
            _load_tx_checkpoint,
            _write_tx_checkpoint,
            evaluate_checks,
        )

        spoofed = [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 99999}}]
        state, missing = evaluate_checks(spoofed, required=("rust-workspace-test",))
        self.assertEqual(state, "PENDING")
        self.assertEqual(missing, ["rust-workspace-test:missing"])

        real = [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success", "app": {"id": 15368}}]
        state2, missing2 = evaluate_checks(real, required=("rust-workspace-test",))
        self.assertEqual(state2, "SUCCESS")
        self.assertEqual(missing2, [])

        with tempfile.TemporaryDirectory() as td:
            lp = Path(td) / "train.lock"
            _write_tx_checkpoint(lp, {"target_sha": "abc123", "main_before": "def456"})
            loaded = _load_tx_checkpoint(lp)
            self.assertEqual(loaded["target_sha"], "abc123")
            _clear_tx_checkpoint(lp)
            self.assertIsNone(_load_tx_checkpoint(lp))

    def test_evaluate_checks_rejects_missing_app_id(self) -> None:
        missing_app = [{"name": "rust-workspace-test", "status": "completed", "conclusion": "success"}]
        state, missing = evaluate_checks(missing_app, required=("rust-workspace-test",))
        self.assertEqual(state, "PENDING")
        self.assertEqual(missing, ["rust-workspace-test:missing"])

    def test_select_eligible_prs_enforces_review_evidence_by_default(self) -> None:
        all_green = {n: "success" for n in REQUIRED_CHECKS}
        pr_no_ev = CandidatePR(201, "no ev", "a" * 40, "2026-12-04T00:00:00Z", False, [], all_green, [])
        eligible, skipped = select_eligible_prs([pr_no_ev])
        self.assertEqual(eligible, [])
        self.assertEqual(skipped[0][0], 201)

    def test_create_github_release_is_idempotent_on_same_target_sha(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "a" * 40

        def fake_subproc(cmd, **kwargs):
            if cmd[:2] == ["gh", "api"] and "git/ref/tags/v2026.12.04" in cmd[2]:
                return mock.Mock(returncode=0, stdout=json.dumps({"object": {"type": "commit", "sha": target}}), stderr="")
            if cmd[:3] == ["gh", "release", "view"]:
                return mock.Mock(returncode=0, stdout="{}", stderr="")
            raise AssertionError(f"Unexpected subprocess call: {cmd}")

        with mock.patch("scripts.ci.release_train.subprocess.run", side_effect=fake_subproc):
            tag = gh.create_github_release("v2026.12.04", target, "notes")
        self.assertEqual(tag, "v2026.12.04")

    def test_create_github_release_creates_when_tag_exists_but_release_missing(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "a" * 40
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": target}})
            if args[:3] == ["gh", "release", "create"]:
                return "https://github.com/o/r/releases/tag/v2026.12.04"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False):
            tag = gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(tag, "v2026.12.04")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3], "v2026.12.04")
        self.assertNotIn("--target", creates[0])
        self.assertEqual(creates[0][creates[0].index("--title") + 1], "Daily Release v2026.12.04")
        self.assertEqual(creates[0][creates[0].index("--notes") + 1], "notes")

    def test_create_github_release_uses_suffixed_tag_when_target_tag_is_taken(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "b" * 40
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/v2026.12.04-r2" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": target}})
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": "a" * 40}})
            if args[:3] == ["gh", "release", "create"]:
                return "url"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False):
            tag = gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(tag, "v2026.12.04-r2")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3], "v2026.12.04-r2")
        self.assertEqual(creates[0][creates[0].index("--title") + 1], "Daily Release v2026.12.04-r2")

    def test_create_github_release_target_branch_carries_suffixed_tag_and_title(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "b" * 40
        calls = []

        def fake_run(args, **kwargs):
            calls.append(list(args))
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                if args[2].endswith("/v2026.12.04"):
                    return json.dumps({"object": {"type": "commit", "sha": "a" * 40}})
                raise RuntimeError("gh: Not Found (HTTP 404)")
            if args[:3] == ["gh", "release", "create"]:
                return "url"
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False):
            tag = gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(tag, "v2026.12.04-r2")
        creates = [c for c in calls if c[:3] == ["gh", "release", "create"]]
        self.assertEqual(len(creates), 1)
        self.assertEqual(creates[0][3], "v2026.12.04-r2")
        self.assertEqual(creates[0][creates[0].index("--target") + 1], target)
        self.assertEqual(creates[0][creates[0].index("--title") + 1], "Daily Release v2026.12.04-r2")
        self.assertEqual(creates[0][creates[0].index("--notes") + 1], "notes")

    def test_release_create_recovery_branch_never_retries(self) -> None:
        from unittest import mock
        from scripts.ci.release_train import GitHubCLI

        gh = GitHubCLI("oahcom/AiMemoryBrainArchitecture")
        target = "a" * 40
        creates = []

        def fake_run(args, **kwargs):
            if args[:2] == ["gh", "api"] and "git/ref/tags/" in args[2]:
                return json.dumps({"object": {"type": "commit", "sha": target}})
            if args[:3] == ["gh", "release", "create"]:
                creates.append(list(args))
                raise RuntimeError("unexpected EOF")
            raise AssertionError(f"Unexpected call: {args}")

        with mock.patch.object(gh, "_run", side_effect=fake_run), \
             mock.patch.object(gh, "_gh_exists", return_value=False), \
             mock.patch("scripts.ci.release_train.time.sleep") as sleep_mock:
            with self.assertRaisesRegex(RuntimeError, "EOF"):
                gh.create_github_release("v2026.12.04", target, "notes")

        self.assertEqual(len(creates), 1)
        sleep_mock.assert_not_called()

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
